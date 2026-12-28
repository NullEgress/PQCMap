package quicprobe

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/NullEgress/PQCMap/internal/quicwire"
	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/tlswire"
	"github.com/NullEgress/PQCMap/internal/wireguard"
	"github.com/NullEgress/PQCMap/internal/x509diag"
)

const (
	// MaxInitialDatagramSize re-exports quicwire.MaxInitialDatagramSize for callers.
	MaxInitialDatagramSize = quicwire.MaxInitialDatagramSize

	// MaxCryptoReassemblyBytes re-exports quicwire.MaxCryptoReassemblyBytes for callers.
	MaxCryptoReassemblyBytes = quicwire.MaxCryptoReassemblyBytes

	// Defensive UDP wire caps enforced per QUIC connection attempt (SEC-11).
	maxUDPReadBytes      = 1024 * 1024 // 1 MiB
	maxUDPWriteBytes     = 128 * 1024  // 128 KiB
	maxUDPReadDatagrams  = 128
	maxUDPWriteDatagrams = 64

	// Bounded queue for out-of-order Handshake packets received prior to ServerHello.
	maxPendingHandshakePackets = 16
	maxPendingHandshakeBytes   = 32 * 1024

	// Cap Retry tokens at 512 B so retried Initial flights never suffer amplification or varint cliffs.
	maxRetryTokenLen = 512
)

// Options configures Pass-1 classical and Pass-2 PQC QUIC v1 / HTTP/3 probes.
type Options struct {
	DialAddr   string                  // pinned "ip:port" (IPv4 or [IPv6]:port)
	Dialer     *net.Dialer             // scanner's Exclusion-enforcing dialer (calls DialContext(ctx, "udp", DialAddr))
	ServerName string                  // TLS SNI
	VerifyHost string                  // Hostname/IP for x509diag.VerifyAndDiagnose
	ALPN       []string                // default ["h3"] if nil/empty
	ProbePQC   bool
	IncludePEM bool
	Timeout    time.Duration
	Budget     *wireguard.TargetBudget // optional; falls back to Timeout
	RootCAs    *x509.CertPool
}

// Result combines Pass-1 classical QUIC discovery, optional Pass-2 PQC probe, parsed
// certificate metadata, resolved IP, and resolved middlebox verdict.
type Result struct {
	Pass1            schema.Pass1Result
	Pass2            *schema.Pass2Result
	TLS              schema.TLSInfo
	Certs            []schema.CertRecord
	ResolvedIP       string
	MiddleboxVerdict string
}

type quicCloseError struct {
	IsApplication bool
	ErrorCode     uint64
	Reason        string
	RemoteAlert   *uint8
}

func (e *quicCloseError) Error() string {
	if e.RemoteAlert != nil {
		return fmt.Sprintf("QUIC remote CRYPTO_ERROR TLS alert %d (%s)", *e.RemoteAlert, tls.AlertError(*e.RemoteAlert).Error())
	}
	if e.Reason != "" {
		return fmt.Sprintf("QUIC CONNECTION_CLOSE code=0x%x reason=%q", e.ErrorCode, e.Reason)
	}
	return fmt.Sprintf("QUIC CONNECTION_CLOSE code=0x%x", e.ErrorCode)
}

func (e *quicCloseError) Unwrap() error {
	if e.RemoteAlert != nil {
		return tls.AlertError(*e.RemoteAlert)
	}
	return nil
}

type handshakeOutcome struct {
	state               tls.ConnectionState
	resolvedIP          string
	clientHelloBytes    int
	initialDatagrams    int
	initialBytes        int
	retryCount          int
	rxDatagrams         int64
	rxBytes             int64
	txDatagrams         int64
	txBytes             int64
	serverCryptoBytes   int64
	serverHelloReceived bool
	alertCode           *uint8
	remoteAlert         bool
	isDialErr           bool
	err                 error
}

// Probe executes Pass 1 (classical QUIC TLS 1.3) and optionally Pass 2 (hybrid PQC + CNSA 2.0
// KEX/AES-256 checks + 2-datagram padded classical QUIC control probe on middlebox drops).
// Zero HTTP/3 frames are ever transmitted.
func Probe(ctx context.Context, opts Options) Result {
	out := Result{MiddleboxVerdict: "none"}

	dialer := opts.Dialer
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	alpn := opts.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	dialAddr := strings.TrimSpace(opts.DialAddr)
	dialHost, _, splitErr := net.SplitHostPort(dialAddr)
	if splitErr != nil {
		out.Pass1.Status = "connect_error"
		out.Pass1.Error = fmt.Sprintf("invalid QUIC dial address %q: %v", dialAddr, splitErr)
		if opts.ProbePQC {
			out.Pass2 = &schema.Pass2Result{
				Status:           "skipped_pass1_failed",
				MiddleboxVerdict: "none",
			}
		}
		return out
	}

	// RFC 6066 §3: omit TLS ClientHello SNI for IP literals.
	serverName := strings.TrimSpace(opts.ServerName)
	if tlswire.IsIPLiteral(serverName) {
		serverName = ""
	}
	verifyHost := strings.Trim(strings.TrimSpace(opts.VerifyHost), "[]")
	if verifyHost == "" {
		verifyHost = strings.Trim(strings.TrimSpace(opts.ServerName), "[]")
	}
	if verifyHost == "" {
		verifyHost = strings.Trim(dialHost, "[]")
	}

	subCtx := func(maxDur time.Duration, frac float64) (context.Context, context.CancelFunc) {
		if opts.Budget != nil {
			return opts.Budget.SubContext(maxDur, frac)
		}
		return context.WithTimeout(ctx, maxDur)
	}

	// --- Pass 1: Classical QUIC TLS 1.3 ---
	p1Frac := 1.0
	if opts.ProbePQC {
		p1Frac = 0.30
	}
	p1Start := time.Now()
	p1Ctx, p1Cancel := subCtx(timeout, p1Frac)
	p1Res := runQUICHandshake(p1Ctx, ctx, dialer, dialAddr, serverName, alpn, []tls.CurveID{
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521,
	})
	p1Cancel()
	out.Pass1.DurationMS = time.Since(p1Start).Milliseconds()
	if p1Res.resolvedIP != "" {
		out.ResolvedIP = p1Res.resolvedIP
	}

	if p1Res.err != nil {
		out.Pass1.Status = classifyHandshakeErr(p1Res, ctx)
		out.Pass1.Error = p1Res.err.Error()
		if !opts.ProbePQC {
			return out
		}
		// Wire limits and non-TLS-alert Pass-1 failures skip Pass 2 immediately (SEC-04).
		if out.Pass1.Status != "tls_alert" {
			out.Pass2 = &schema.Pass2Result{
				Status:           "skipped_pass1_failed",
				MiddleboxVerdict: "none",
			}
			return out
		}
		// Strict PQC-only QUIC TLS 1.3 server rejected classical Pass 1 with a TLS alert.
		return probePQCOnlyQUIC(ctx, opts, dialer, dialAddr, serverName, verifyHost, alpn, timeout, subCtx, out)
	}

	out.Pass1.Status = "ok"
	chainOK, verifyErr, chainDiags, activeChain := x509diag.VerifyAndDiagnose(
		p1Res.state.PeerCertificates, verifyHost, opts.RootCAs, time.Now().UTC(),
	)
	activePeerTuple := x509diag.CertChainTuple(p1Res.state.PeerCertificates)
	tlsInfo := schema.TLSInfo{
		Version:          tlswire.TLSVersionName(p1Res.state.Version),
		CipherSuite:      tls.CipherSuiteName(p1Res.state.CipherSuite),
		CurveID:          tlswire.CurveName(p1Res.state.CurveID),
		ALPN:             p1Res.state.NegotiatedProtocol,
		ChainVerified:    chainOK,
		VerifyError:      verifyErr,
		ChainDiagnostics: chainDiags,
		PeerCertCount:    len(p1Res.state.PeerCertificates),
	}
	out.TLS = tlsInfo
	out.Pass1.TLS = &tlsInfo
	out.Certs = x509diag.ExtractCerts(activeChain, opts.IncludePEM)

	if !opts.ProbePQC {
		return out
	}

	// --- Pass 2: Active QUIC PQC Probe ---
	p2 := &schema.Pass2Result{MiddleboxVerdict: "none"}
	out.Pass2 = p2

	if opts.Budget != nil && opts.Budget.Expired() && ctx.Err() == nil {
		p2.Status = "timeout"
		p2.Error = context.DeadlineExceeded.Error()
		return out
	}

	p2Start := time.Now()
	p2Ctx, p2Cancel := subCtx(timeout, 0.30)
	p2Res := runQUICHandshake(p2Ctx, ctx, dialer, dialAddr, serverName, alpn, []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
		tls.MLKEM1024,
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521,
	})
	p2Cancel()
	p2.DurationMS = time.Since(p2Start).Milliseconds()
	p2.ClientHelloBytes = p2Res.clientHelloBytes
	p2.QUICInitialDatagrams = p2Res.initialDatagrams
	p2.QUICInitialBytes = p2Res.initialBytes
	p2.QUICRetryCount = p2Res.retryCount
	if out.ResolvedIP == "" && p2Res.resolvedIP != "" {
		out.ResolvedIP = p2Res.resolvedIP
	}

	if p2Res.err != nil {
		// Wire limit precedence (SEC-04): NEVER classify defensive wire limits as middlebox.
		if wireguard.IsWireLimitErr(p2Res.err) {
			p2.Status = "wire_limit_exceeded"
			p2.Error = p2Res.err.Error()
			p2.MiddleboxVerdict = "none"
			out.MiddleboxVerdict = "none"
			return out
		}
		if ctx.Err() != nil {
			p2.Status = "canceled"
			p2.Error = p2Res.err.Error()
			p2.MiddleboxVerdict = "none"
			out.MiddleboxVerdict = "none"
			return out
		}

		p2.Status = classifyHandshakeErr(p2Res, ctx)
		p2.Error = p2Res.err.Error()
		if p2Res.alertCode != nil {
			code := *p2Res.alertCode
			p2.TLSAlertCode = &code
			if p2Res.remoteAlert {
				p2.Status = "tls_alert"
				p2.MiddleboxVerdict = "pqc_rejected_tls_alert"
				out.MiddleboxVerdict = p2.MiddleboxVerdict
				return out
			}
		}

		if p2.Status == "timeout" || p2.Status == "reset" || p2.Status == "eof" {
			classifyQUICPass2Drop(ctx, opts, dialer, dialAddr, serverName, alpn, timeout, subCtx, p2Res, p2)
			out.MiddleboxVerdict = p2.MiddleboxVerdict
		}
		return out
	}

	p2.Status = "ok"
	p2.NegotiatedVersion = tlswire.TLSVersionName(p2Res.state.Version)
	p2.NegotiatedCipherSuite = tls.CipherSuiteName(p2Res.state.CipherSuite)
	p2.NegotiatedCurveID = tlswire.CurveName(p2Res.state.CurveID)

	// Synchronize certificate metadata if Pass 2 presented a different chain.
	if len(p2Res.state.PeerCertificates) > 0 {
		p2Tuple := x509diag.CertChainTuple(p2Res.state.PeerCertificates)
		if len(out.Certs) == 0 || p2Tuple != activePeerTuple {
			syncCertChain(&out, p2Res.state.PeerCertificates, verifyHost, opts.RootCAs, opts.IncludePEM)
			activePeerTuple = p2Tuple
		}
	}

	// Secondary CNSA 2.0 KEX probe (Go 1.27 ranks X25519MLKEM768 ahead of SecP384r1MLKEM1024).
	switch p2Res.state.CurveID {
	case tls.SecP384r1MLKEM1024, tls.MLKEM1024:
		p2.CNSA2KEXSupported = true
		p2.CNSA2KEXProbeCurveID = tlswire.CurveName(p2Res.state.CurveID)
	default:
		var (
			cnsaDropOutcome *handshakeOutcome
			cnsaWireErr     error
		)
		for _, grp := range []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024} {
			if ctx.Err() != nil || (opts.Budget != nil && opts.Budget.Expired()) {
				break
			}
			cCtx, cCancel := subCtx(timeout, 0.25)
			cRes := runQUICHandshake(cCtx, ctx, dialer, dialAddr, serverName, alpn, []tls.CurveID{grp})
			cCancel()

			if cRes.err == nil && (cRes.state.CurveID == tls.SecP384r1MLKEM1024 || cRes.state.CurveID == tls.MLKEM1024) {
				p2.CNSA2KEXSupported = true
				p2.CNSA2KEXProbeCurveID = tlswire.CurveName(cRes.state.CurveID)
				p2.NegotiatedCurveID = tlswire.CurveName(cRes.state.CurveID)
				p2.NegotiatedCipherSuite = tls.CipherSuiteName(cRes.state.CipherSuite)
				if cRes.clientHelloBytes > p2.ClientHelloBytes {
					p2.ClientHelloBytes = cRes.clientHelloBytes
				}
				if cRes.initialDatagrams > p2.QUICInitialDatagrams {
					p2.QUICInitialDatagrams = cRes.initialDatagrams
				}
				if cRes.initialBytes > p2.QUICInitialBytes {
					p2.QUICInitialBytes = cRes.initialBytes
				}
				if cRes.retryCount > p2.QUICRetryCount {
					p2.QUICRetryCount = cRes.retryCount
				}
				if len(cRes.state.PeerCertificates) > 0 {
					cTuple := x509diag.CertChainTuple(cRes.state.PeerCertificates)
					if len(out.Certs) == 0 || cTuple != activePeerTuple {
						syncCertChain(&out, cRes.state.PeerCertificates, verifyHost, opts.RootCAs, opts.IncludePEM)
						activePeerTuple = cTuple
					}
				}
				break
			}
			if cRes.err != nil {
				if wireguard.IsWireLimitErr(cRes.err) {
					cnsaWireErr = cRes.err
					break
				}
				if ctx.Err() == nil && cRes.initialDatagrams > 0 && !cRes.remoteAlert {
					cls := classifyHandshakeErr(cRes, ctx)
					if (cls == "timeout" || cls == "reset" || cls == "eof") && cnsaDropOutcome == nil {
						copied := cRes
						cnsaDropOutcome = &copied
					}
				}
			}
		}
		if cnsaWireErr != nil {
			clearQUICPass2Negotiated(p2)
			p2.Status = "wire_limit_exceeded"
			p2.Error = cnsaWireErr.Error()
			out.MiddleboxVerdict = "none"
			return out
		}
		if !p2.CNSA2KEXSupported {
			p2.CNSA2KEXProbeCurveID = "unsupported"
			if cnsaDropOutcome != nil && ctx.Err() == nil && (opts.Budget == nil || !opts.Budget.Expired()) {
				classifyQUICPass2Drop(ctx, opts, dialer, dialAddr, serverName, alpn, timeout, subCtx, *cnsaDropOutcome, p2)
				out.MiddleboxVerdict = p2.MiddleboxVerdict
			}
		}
	}

	// Secondary AES-256-GCM capability check for CNSA 2.0 grading parity.
	if p2.Status != "wire_limit_exceeded" {
		populateQUICAES256Support(ctx, opts, dialer, dialAddr, serverName, alpn, timeout, subCtx, p2)
		if p2.Status == "wire_limit_exceeded" {
			out.MiddleboxVerdict = "none"
			return out
		}
	}

	out.MiddleboxVerdict = p2.MiddleboxVerdict
	return out
}

func probePQCOnlyQUIC(
	ctx context.Context,
	opts Options,
	dialer *net.Dialer,
	dialAddr, serverName, verifyHost string,
	alpn []string,
	timeout time.Duration,
	subCtx func(time.Duration, float64) (context.Context, context.CancelFunc),
	out Result,
) Result {
	p2 := &schema.Pass2Result{MiddleboxVerdict: "none"}
	out.Pass2 = p2
	p2Start := time.Now()

	pqcGroups := []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.MLKEM1024,
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
	}
	var (
		okRes        *handshakeOutcome
		lastRes      handshakeOutcome
		dropRes      *handshakeOutcome
		wireLimitErr error
	)
	for _, grp := range pqcGroups {
		if ctx.Err() != nil {
			lastRes.err = ctx.Err()
			break
		}
		if opts.Budget != nil && opts.Budget.Expired() {
			lastRes.err = context.DeadlineExceeded
			break
		}
		gCtx, gCancel := subCtx(timeout, 0.25)
		r := runQUICHandshake(gCtx, ctx, dialer, dialAddr, serverName, alpn, []tls.CurveID{grp})
		gCancel()
		if out.ResolvedIP == "" && r.resolvedIP != "" {
			out.ResolvedIP = r.resolvedIP
		}
		if r.clientHelloBytes > p2.ClientHelloBytes {
			p2.ClientHelloBytes = r.clientHelloBytes
		}
		if r.initialDatagrams > p2.QUICInitialDatagrams {
			p2.QUICInitialDatagrams = r.initialDatagrams
		}
		if r.initialBytes > p2.QUICInitialBytes {
			p2.QUICInitialBytes = r.initialBytes
		}
		if r.retryCount > p2.QUICRetryCount {
			p2.QUICRetryCount = r.retryCount
		}
		if r.err == nil {
			copied := r
			okRes = &copied
			break
		}
		lastRes = r
		if wireguard.IsWireLimitErr(r.err) {
			wireLimitErr = r.err
			break
		}
		cls := classifyHandshakeErr(r, ctx)
		if ctx.Err() == nil && r.initialDatagrams > 0 && (cls == "timeout" || cls == "reset" || cls == "eof") && dropRes == nil {
			copied := r
			dropRes = &copied
		}
	}
	p2.DurationMS = time.Since(p2Start).Milliseconds()

	if wireLimitErr != nil {
		p2.Status = "wire_limit_exceeded"
		p2.Error = wireLimitErr.Error()
		p2.MiddleboxVerdict = "none"
		out.MiddleboxVerdict = "none"
		return out
	}

	if okRes != nil {
		p2.Status = "ok"
		p2.NegotiatedVersion = tlswire.TLSVersionName(okRes.state.Version)
		p2.NegotiatedCipherSuite = tls.CipherSuiteName(okRes.state.CipherSuite)
		p2.NegotiatedCurveID = tlswire.CurveName(okRes.state.CurveID)
		if okRes.state.CurveID == tls.SecP384r1MLKEM1024 || okRes.state.CurveID == tls.MLKEM1024 {
			p2.CNSA2KEXSupported = true
			p2.CNSA2KEXProbeCurveID = tlswire.CurveName(okRes.state.CurveID)
		} else {
			p2.CNSA2KEXProbeCurveID = "unsupported"
			if dropRes != nil && ctx.Err() == nil && (opts.Budget == nil || !opts.Budget.Expired()) {
				classifyQUICPass2Drop(ctx, opts, dialer, dialAddr, serverName, alpn, timeout, subCtx, *dropRes, p2)
			}
		}
		if p2.Status == "wire_limit_exceeded" {
			clearQUICPass2Negotiated(p2)
			out.MiddleboxVerdict = "none"
			return out
		}
		populateQUICAES256Support(ctx, opts, dialer, dialAddr, serverName, alpn, timeout, subCtx, p2)
		if p2.Status == "wire_limit_exceeded" {
			clearQUICPass2Negotiated(p2)
			out.MiddleboxVerdict = "none"
			return out
		}
		chainOK, verifyErr, chainDiags, activeChain := x509diag.VerifyAndDiagnose(
			okRes.state.PeerCertificates, verifyHost, opts.RootCAs, time.Now().UTC(),
		)
		tlsInfo := schema.TLSInfo{
			Version:          p2.NegotiatedVersion,
			CipherSuite:      p2.NegotiatedCipherSuite,
			CurveID:          p2.NegotiatedCurveID,
			ALPN:             okRes.state.NegotiatedProtocol,
			ChainVerified:    chainOK,
			VerifyError:      verifyErr,
			ChainDiagnostics: chainDiags,
			PeerCertCount:    len(okRes.state.PeerCertificates),
		}
		out.Pass1.Status = "ok"
		out.Pass1.Error = "classical-only pass 1 rejected; endpoint is PQC-only QUIC TLS 1.3"
		out.TLS = tlsInfo
		out.Pass1.TLS = &tlsInfo
		out.Certs = x509diag.ExtractCerts(activeChain, opts.IncludePEM)
		out.MiddleboxVerdict = p2.MiddleboxVerdict
		return out
	}

	if dropRes != nil && ctx.Err() == nil {
		p2.Status = classifyHandshakeErr(*dropRes, ctx)
		p2.Error = dropRes.err.Error()
		classifyQUICPass2Drop(ctx, opts, dialer, dialAddr, serverName, alpn, timeout, subCtx, *dropRes, p2)
		out.MiddleboxVerdict = p2.MiddleboxVerdict
		return out
	}

	p2.Status = classifyHandshakeErr(lastRes, ctx)
	if lastRes.err != nil {
		p2.Error = lastRes.err.Error()
	}
	if lastRes.alertCode != nil {
		code := *lastRes.alertCode
		p2.TLSAlertCode = &code
	}
	out.MiddleboxVerdict = p2.MiddleboxVerdict
	return out
}

func clearQUICPass2Negotiated(p2 *schema.Pass2Result) {
	p2.NegotiatedVersion = ""
	p2.NegotiatedCipherSuite = ""
	p2.NegotiatedCurveID = ""
	p2.CNSA2KEXProbeCurveID = ""
	p2.CNSA2KEXSupported = false
	p2.AES256GCMSupported = nil
	p2.DowngradeDetected = false
	p2.ReverseOrderVerified = false
	p2.TLSAlertCode = nil
	p2.MiddleboxVerdict = "none"
}

func classifyQUICPass2Drop(
	ctx context.Context,
	opts Options,
	dialer *net.Dialer,
	dialAddr, serverName string,
	alpn []string,
	timeout time.Duration,
	subCtx func(time.Duration, float64) (context.Context, context.CancelFunc),
	dropRes handshakeOutcome,
	p2 *schema.Pass2Result,
) {
	if ctx.Err() != nil || (opts.Budget != nil && opts.Budget.Expired()) {
		p2.MiddleboxVerdict = "inconclusive"
		return
	}
	// Anti-amplification stall (RFC 9000 §8.1): only when the server sent authenticated
	// ServerHello / server CRYPTO data (proving the full ClientHello arrived) AND stalled
	// to a timeout near or below the 3x amplification ceiling while no Retry validated the address.
	if dropRes.serverHelloReceived || dropRes.serverCryptoBytes > 0 {
		if classifyHandshakeErr(dropRes, ctx) == "timeout" &&
			dropRes.retryCount == 0 &&
			dropRes.txBytes > 0 &&
			dropRes.rxBytes <= 3*dropRes.txBytes+MaxInitialDatagramSize {
			p2.MiddleboxVerdict = "quic_anti_amplification_stall"
			return
		}
		p2.MiddleboxVerdict = "inconclusive"
		return
	}

	// rxDatagrams == 0: run 2-datagram padded classical QUIC Initial control probe (2,400 B).
	ctrlCtx, ctrlCancel := subCtx(timeout, 0.50)
	ctrl := runQUICControlProbe(ctrlCtx, ctx, dialer, dialAddr, serverName, alpn)
	ctrlCancel()
	p2.ControlProbe = toControlProbeInfo(ctrl)

	if ctrl.Status == "wire_limit_exceeded" {
		clearQUICPass2Negotiated(p2)
		p2.Status = "wire_limit_exceeded"
		p2.Error = ctrl.Error
		return
	}
	if ctx.Err() != nil || ctrl.Status == "canceled" {
		p2.MiddleboxVerdict = "inconclusive"
		return
	}
	if ctrl.Status == "server_hello" || ctrl.Status == "tls_alert" {
		p2.MiddleboxVerdict = "pqc_codepoint_intolerance"
		return
	}
	if opts.Budget != nil && opts.Budget.Expired() {
		p2.MiddleboxVerdict = "inconclusive"
		return
	}
	switch ctrl.Status {
	case "timeout", "reset", "eof":
		p2.MiddleboxVerdict = "quic_udp_fragmentation_drop"
	default:
		p2.MiddleboxVerdict = "inconclusive"
	}
}

func populateQUICAES256Support(
	ctx context.Context,
	opts Options,
	dialer *net.Dialer,
	dialAddr, serverName string,
	alpn []string,
	timeout time.Duration,
	subCtx func(time.Duration, float64) (context.Context, context.CancelFunc),
	p2 *schema.Pass2Result,
) {
	if p2 == nil || p2.Status != "ok" {
		return
	}
	if p2.NegotiatedCipherSuite == "TLS_AES_256_GCM_SHA384" {
		supported := true
		p2.AES256GCMSupported = &supported
		return
	}
	if ctx.Err() != nil || (opts.Budget != nil && opts.Budget.Expired()) {
		return
	}
	aCtx, aCancel := subCtx(timeout, 1.0)
	supported, err := probeQUICAES256Support(aCtx, ctx, dialer, dialAddr, serverName, alpn)
	aCancel()
	if err == nil {
		p2.AES256GCMSupported = &supported
		return
	}
	if wireguard.IsWireLimitErr(err) {
		clearQUICPass2Negotiated(p2)
		p2.Status = "wire_limit_exceeded"
		p2.Error = err.Error()
	}
}

func syncCertChain(out *Result, peerCerts []*x509.Certificate, verifyHost string, roots *x509.CertPool, includePEM bool) {
	ok, verr, diags, active := x509diag.VerifyAndDiagnose(peerCerts, verifyHost, roots, time.Now().UTC())
	out.Certs = x509diag.ExtractCerts(active, includePEM)
	out.TLS.ChainVerified = ok
	out.TLS.VerifyError = verr
	out.TLS.ChainDiagnostics = diags
	out.TLS.PeerCertCount = len(peerCerts)
	if out.Pass1.TLS != nil {
		out.Pass1.TLS.ChainVerified = ok
		out.Pass1.TLS.VerifyError = verr
		out.Pass1.TLS.ChainDiagnostics = diags
		out.Pass1.TLS.PeerCertCount = len(peerCerts)
	}
}

// dialBoundedUDP connects a UDP socket through dialer (inheriting scanner's --exclude Control
// hook and kernel peer-address filtering) and wraps it in wireguard.NewBoundedUDPConn (SEC-11).
func dialBoundedUDP(ctx context.Context, dialer *net.Dialer, dialAddr string) (*wireguard.BoundedPacketConn, string, error) {
	rawConn, err := dialer.DialContext(ctx, "udp", dialAddr)
	if err != nil {
		return nil, "", err
	}
	var ip string
	if ra, ok := rawConn.RemoteAddr().(*net.UDPAddr); ok && ra != nil && ra.IP != nil {
		ip = ra.IP.String()
	}
	bc := wireguard.NewBoundedUDPConn(
		rawConn,
		maxUDPReadBytes,
		maxUDPWriteBytes,
		maxUDPReadDatagrams,
		maxUDPWriteDatagrams,
	)
	return bc, ip, nil
}

// isValidVersionNegotiation enforces RFC 9000 §6.2 validation on a Version Negotiation packet:
// it must arrive before any authenticated server Initial or Retry, must echo the client's
// original SCID and DCID verbatim, and must not list QUIC v1 (0x00000001).
func isValidVersionNegotiation(origDCID, clientSCID []byte, adoptedServerCID bool, retryCount int, pkt quicwire.ParsedPacketHeader) bool {
	if adoptedServerCID || retryCount > 0 {
		return false
	}
	if !bytes.Equal(pkt.DCID, clientSCID) || !bytes.Equal(pkt.SCID, origDCID) {
		return false
	}
	if len(pkt.SupportedVersions) == 0 || slices.Contains(pkt.SupportedVersions, quicwire.Version1) {
		return false
	}
	return true
}

// validateRetryPacket enforces RFC 9000 §17.2.5 and RFC 9001 §5.8 checks on a Retry packet.
func validateRetryPacket(origDCID, curDCID, clientSCID []byte, pkt quicwire.ParsedPacketHeader) error {
	if len(pkt.Token) == 0 {
		return fmt.Errorf("%w: empty QUIC Retry token", quicwire.ErrProtocolMismatch)
	}
	if len(pkt.Token) > maxRetryTokenLen {
		return fmt.Errorf("%w: %w (len=%d, max=%d)", quicwire.ErrProtocolMismatch, quicwire.ErrOversizedToken, len(pkt.Token), maxRetryTokenLen)
	}
	if !bytes.Equal(pkt.DCID, clientSCID) {
		return fmt.Errorf("%w: QUIC Retry DCID mismatch", quicwire.ErrProtocolMismatch)
	}
	if bytes.Equal(pkt.SCID, curDCID) {
		return fmt.Errorf("%w: QUIC Retry SCID identical to client DCID", quicwire.ErrProtocolMismatch)
	}
	if err := quicwire.VerifyRetryIntegrityTag(origDCID, pkt.Raw); err != nil {
		return fmt.Errorf("%w: %v", quicwire.ErrProtocolMismatch, err)
	}
	return nil
}

// runQUICHandshake executes one complete QUIC v1 TLS 1.3 handshake using Go 1.27
// crypto/tls.QUICClient, supporting multi-datagram PQC Initial segmentation, up to 1 verified
// Retry, encrypted Initial & Handshake ACKs (RFC 9000 §8.1 3x anti-amplification), bounded
// 256 KiB CRYPTO reassembly, and immediate zero-HTTP/3 termination on QUICHandshakeDone.
func runQUICHandshake(
	subCtx, parentCtx context.Context,
	dialer *net.Dialer,
	dialAddr, serverName string,
	alpn []string,
	curves []tls.CurveID,
) (out handshakeOutcome) {
	dcid, scid, err := randomQUICIDs()
	if err != nil {
		out.err = err
		return out
	}
	origDCID := append([]byte(nil), dcid...)

	secrets, err := quicwire.DeriveInitialSecrets(dcid)
	if err != nil {
		out.err = err
		return out
	}

	conn, ip, err := dialBoundedUDP(subCtx, dialer, dialAddr)
	if err != nil {
		out.isDialErr = true
		out.err = err
		return out
	}
	out.resolvedIP = ip
	stop := context.AfterFunc(subCtx, func() { _ = conn.Close() })
	defer func() {
		stop()
		_ = conn.Close()
		out.rxDatagrams = conn.DatagramsRead()
		out.rxBytes = conn.BytesRead()
		out.txDatagrams = conn.DatagramsWritten()
		out.txBytes = conn.BytesWritten()
	}()
	if dl, ok := subCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	qc := tls.QUICClient(&tls.QUICConfig{
		TLSConfig: &tls.Config{
			ServerName: serverName,
			// Discovery probe captures untrusted/expired certs; verified via x509diag.VerifyAndDiagnose.
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			CurvePreferences:   curves,
			NextProtos:         alpn,
		},
	})
	defer qc.Close()
	qc.SetTransportParameters(quicwire.EncodeClientTransportParameters(scid))

	if err := qc.Start(subCtx); err != nil {
		out.err = err
		return out
	}

	var (
		clientInitOffset uint64
		clientHSOffset   uint64
		clientInitPN     uint64
		clientHSPN       uint64
		initialCHData    []byte
		retryToken       []byte
		adoptedServerCID bool
		sentHandshakePkt bool
		handshakeDone    bool

		serverHSProt *quicwire.PacketProtector
		clientHSProt *quicwire.PacketProtector

		initReasm = quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
		hsReasm   = quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
		initAck   = quicwire.NewAckTracker()
		hsAck     = quicwire.NewAckTracker()

		needInitAck bool
		needHSAck   bool

		pendingInitWrite []byte
		pendingHSWrite   []byte

		pendingHSPkts      []quicwire.ParsedPacketHeader
		pendingHSByteCount int
	)

	drainTLSEvents := func() error {
		for {
			ev := qc.NextEvent()
			switch ev.Kind {
			case tls.QUICNoEvent:
				return nil
			case tls.QUICSetReadSecret:
				if ev.Level == tls.QUICEncryptionLevelHandshake {
					p, perr := quicwire.NewPacketProtector(ev.Suite, append([]byte(nil), ev.Data...))
					if perr != nil {
						return perr
					}
					serverHSProt = p
					out.serverHelloReceived = true
				}
			case tls.QUICSetWriteSecret:
				if ev.Level == tls.QUICEncryptionLevelHandshake {
					p, perr := quicwire.NewPacketProtector(ev.Suite, append([]byte(nil), ev.Data...))
					if perr != nil {
						return perr
					}
					clientHSProt = p
				}
			case tls.QUICWriteData:
				copied := append([]byte(nil), ev.Data...)
				switch ev.Level {
				case tls.QUICEncryptionLevelInitial:
					pendingInitWrite = append(pendingInitWrite, copied...)
				case tls.QUICEncryptionLevelHandshake:
					pendingHSWrite = append(pendingHSWrite, copied...)
				}
			case tls.QUICHandshakeDone:
				handshakeDone = true
			case tls.QUICErrorEvent:
				if ev.Err != nil {
					var alertErr tls.AlertError
					if errors.As(ev.Err, &alertErr) {
						code := uint8(alertErr)
						out.alertCode = &code
					}
					return ev.Err
				}
				return errors.New("quicprobe: unspecified TLS QUIC error")
			}
		}
	}

	if err := drainTLSEvents(); err != nil {
		out.err = err
		return out
	}
	if len(pendingInitWrite) == 0 {
		out.err = errors.New("quicprobe: QUICClient emitted no Initial ClientHello")
		return out
	}

	initialCHData = append([]byte(nil), pendingInitWrite...)
	out.clientHelloBytes = len(initialCHData)
	pendingInitWrite = nil

	sendInitialFlight := func(data []byte, baseOffset uint64, recordFlightStats bool) error {
		dgrams, nextPN, totalBytes, ferr := quicwire.BuildInitialFlight(secrets.Client, dcid, scid, retryToken, clientInitPN, baseOffset, data)
		if ferr != nil {
			return ferr
		}
		if recordFlightStats {
			out.initialDatagrams = len(dgrams)
			out.initialBytes = totalBytes
		}
		for _, dg := range dgrams {
			if _, werr := conn.Write(dg); werr != nil {
				return werr
			}
		}
		clientInitPN = nextPN
		clientInitOffset = baseOffset + uint64(len(data))
		return nil
	}

	sendHandshakePayload := func(includeAck bool, cryptoData []byte) error {
		if clientHSProt == nil {
			return nil
		}
		// Handshake packet overhead: flags(1)+ver(4)+dcidLen(1)+dcid+scidLen(1)+scid+lenVarint(2)+pn(2)+tag(16).
		const hsFixedOverhead = 1 + 4 + 1 + 1 + 2 + 2 + quicwire.AEADTagSize
		maxPlaintext := MaxInitialDatagramSize - hsFixedOverhead - len(dcid) - len(scid)
		if maxPlaintext < 64 {
			return quicwire.ErrMalformedPacket
		}
		if len(cryptoData) == 0 {
			if !includeAck || !hsAck.HasPackets() {
				return nil
			}
			plain, err := hsAck.AppendAckFrame(nil)
			if err != nil {
				return err
			}
			pkt, err := quicwire.BuildHandshakePacket(clientHSProt, dcid, scid, clientHSPN, 2, plain)
			if err != nil {
				return err
			}
			if _, werr := conn.Write(pkt); werr != nil {
				return werr
			}
			clientHSPN++
			sentHandshakePkt = true
			return nil
		}

		pos := 0
		for pos < len(cryptoData) {
			var plain []byte
			if includeAck && pos == 0 && hsAck.HasPackets() {
				var err error
				plain, err = hsAck.AppendAckFrame(plain)
				if err != nil {
					return err
				}
			}
			streamOff := clientHSOffset + uint64(pos)
			cryptoHdrLen := 1 + quicwire.VarintLen(streamOff) + 2 // type + offset varint + worst-case 2-byte len varint
			avail := maxPlaintext - len(plain) - cryptoHdrLen
			if avail < 1 {
				// Flush ACK-only Handshake packet if ACK left insufficient room for CRYPTO bytes.
				ackPkt, err := quicwire.BuildHandshakePacket(clientHSProt, dcid, scid, clientHSPN, 2, plain)
				if err != nil {
					return err
				}
				if _, werr := conn.Write(ackPkt); werr != nil {
					return werr
				}
				clientHSPN++
				sentHandshakePkt = true
				plain = nil
				avail = maxPlaintext - cryptoHdrLen
			}
			chunkEnd := min(pos+avail, len(cryptoData))
			var err error
			plain, err = quicwire.AppendCryptoFrame(plain, streamOff, cryptoData[pos:chunkEnd])
			if err != nil {
				return err
			}
			pkt, err := quicwire.BuildHandshakePacket(clientHSProt, dcid, scid, clientHSPN, 2, plain)
			if err != nil {
				return err
			}
			if _, werr := conn.Write(pkt); werr != nil {
				return werr
			}
			clientHSPN++
			sentHandshakePkt = true
			pos = chunkEnd
		}
		clientHSOffset += uint64(len(cryptoData))
		return nil
	}

	sendBestEffortClose := func() {
		closeFrame, ferr := quicwire.AppendConnectionCloseFrame(nil, 0x00, 0x00, "")
		if ferr != nil {
			return
		}
		if clientHSProt != nil {
			pkt, perr := quicwire.BuildHandshakePacket(clientHSProt, dcid, scid, clientHSPN, 2, closeFrame)
			if perr == nil {
				_, _ = conn.Write(pkt)
				clientHSPN++
				return
			}
		}
		pkt, perr := quicwire.BuildInitialPacket(secrets.Client, dcid, scid, retryToken, clientInitPN, 2, closeFrame, MaxInitialDatagramSize)
		if perr == nil {
			_, _ = conn.Write(pkt)
			clientInitPN++
		}
	}

	processHandshakePacket := func(pkt quicwire.ParsedPacketHeader) error {
		if !bytes.Equal(pkt.DCID, scid) {
			return nil
		}
		plain, pn, _, uerr := serverHSProt.UnprotectPacket(pkt.Raw, pkt.PNOffset, hsAck.LargestPN())
		if uerr != nil {
			return nil // Silently discard unauthenticatable packet per RFC 9001 §6.
		}
		frames, ferr := quicwire.ParseFramesForPacketType(pkt.Type, plain)
		if ferr != nil {
			if wireguard.IsWireLimitErr(ferr) {
				return ferr
			}
			return nil
		}
		hsAck.Record(pn)
		if frames.AckEliciting {
			needHSAck = true
		}
		if frames.Close != nil {
			return closeFrameToErr(frames.Close, &out)
		}
		for _, cf := range frames.Crypto {
			chunk, cerr := hsReasm.Add(cf.Offset, cf.Data)
			if cerr != nil {
				return cerr
			}
			if len(chunk) > 0 {
				out.serverCryptoBytes += int64(len(chunk))
				if herr := qc.HandleData(tls.QUICEncryptionLevelHandshake, chunk); herr != nil {
					return recordTLSAlertErr(herr, &out)
				}
				if derr := drainTLSEvents(); derr != nil {
					return derr
				}
			}
		}
		return nil
	}

	// Send initial ClientHello flight (1 datagram for classical, 2+ for PQC; each strictly 1,200 B).
	if err := sendInitialFlight(initialCHData, 0, true); err != nil {
		out.err = normalizeIOErr(err, subCtx, parentCtx)
		return out
	}

	buf := make([]byte, 65536)
	for !handshakeDone {
		n, rerr := conn.Read(buf)
		if rerr != nil {
			out.err = normalizeIOErr(rerr, subCtx, parentCtx)
			return out
		}

		needInitAck = false
		needHSAck = false
		rem := buf[:n]

		for len(rem) > 0 && !handshakeDone {
			pkt, next, perr := quicwire.ParseNextPacket(rem)
			if perr != nil {
				break
			}
			rem = next

			switch pkt.Type {
			case quicwire.PacketTypeVersionNegotiation:
				if !isValidVersionNegotiation(origDCID, scid, adoptedServerCID, out.retryCount, pkt) {
					continue
				}
				out.err = fmt.Errorf("%w: server sent Version Negotiation without QUIC v1", quicwire.ErrProtocolMismatch)
				return out

			case quicwire.PacketTypeRetry:
				// RFC 9000 §17.2.5.2: ignore late Retry packets once an authenticated server Initial arrived.
				if adoptedServerCID {
					continue
				}
				// Max 1 verified Retry per handshake attempt (SEC-16).
				if out.retryCount >= 1 {
					out.err = fmt.Errorf("%w: server sent more than one QUIC Retry packet", quicwire.ErrProtocolMismatch)
					return out
				}
				if err := validateRetryPacket(origDCID, dcid, scid, pkt); err != nil {
					out.err = err
					return out
				}
				out.retryCount++
				dcid = append([]byte(nil), pkt.SCID...)
				retryToken = append([]byte(nil), pkt.Token...)
				secrets, err = quicwire.DeriveInitialSecrets(dcid)
				if err != nil {
					out.err = err
					return out
				}
				// Reset Initial PN / crypto reassembly for the retried DCID and resend Initial flight.
				clientInitPN = 0
				clientInitOffset = 0
				out.serverCryptoBytes = 0
				out.serverHelloReceived = false
				initReasm = quicwire.NewCryptoReassembler(MaxCryptoReassemblyBytes)
				initAck = quicwire.NewAckTracker()
				pendingHSPkts = nil
				pendingHSByteCount = 0
				if werr := sendInitialFlight(initialCHData, 0, true); werr != nil {
					out.err = normalizeIOErr(werr, subCtx, parentCtx)
					return out
				}

			case quicwire.PacketTypeInitial:
				// RFC 9000 §17.2.2: server Initials MUST have empty Token and matching client SCID.
				if len(pkt.Token) != 0 || !bytes.Equal(pkt.DCID, scid) {
					continue
				}
				plain, pn, _, uerr := secrets.Server.UnprotectPacket(pkt.Raw, pkt.PNOffset, initAck.LargestPN())
				if uerr != nil {
					continue
				}
				frames, ferr := quicwire.ParseFramesForPacketType(pkt.Type, plain)
				if ferr != nil {
					if wireguard.IsWireLimitErr(ferr) {
						out.err = ferr
						return out
					}
					continue
				}
				// RFC 9000 §7.2: adopt server's SCID as our DCID on the first authenticated server Initial.
				if !adoptedServerCID {
					dcid = append([]byte(nil), pkt.SCID...)
					adoptedServerCID = true
				}
				initAck.Record(pn)
				if frames.AckEliciting {
					needInitAck = true
				}
				if frames.Close != nil {
					out.err = closeFrameToErr(frames.Close, &out)
					return out
				}
				for _, cf := range frames.Crypto {
					chunk, cerr := initReasm.Add(cf.Offset, cf.Data)
					if cerr != nil {
						out.err = cerr
						return out
					}
					if len(chunk) > 0 {
						out.serverCryptoBytes += int64(len(chunk))
						if herr := qc.HandleData(tls.QUICEncryptionLevelInitial, chunk); herr != nil {
							out.err = recordTLSAlertErr(herr, &out)
							return out
						}
						if derr := drainTLSEvents(); derr != nil {
							out.err = derr
							return out
						}
					}
				}
				// Replay any out-of-order Handshake packets that arrived before ServerHello.
				if serverHSProt != nil && len(pendingHSPkts) > 0 {
					queued := pendingHSPkts
					pendingHSPkts = nil
					pendingHSByteCount = 0
					for _, qp := range queued {
						if perr := processHandshakePacket(qp); perr != nil {
							out.err = perr
							return out
						}
						if handshakeDone {
							break
						}
					}
				}

			case quicwire.PacketTypeHandshake:
				if !bytes.Equal(pkt.DCID, scid) {
					continue
				}
				if serverHSProt == nil {
					if len(pendingHSPkts) < maxPendingHandshakePackets && pendingHSByteCount+len(pkt.Raw) <= maxPendingHandshakeBytes {
						rawCopy := append([]byte(nil), pkt.Raw...)
						pktCopy := pkt
						pktCopy.Raw = rawCopy
						pktCopy.DCID = append([]byte(nil), pkt.DCID...)
						pktCopy.SCID = append([]byte(nil), pkt.SCID...)
						pktCopy.Token = nil
						pendingHSPkts = append(pendingHSPkts, pktCopy)
						pendingHSByteCount += len(rawCopy)
					}
					continue
				}
				if perr := processHandshakePacket(pkt); perr != nil {
					out.err = perr
					return out
				}
			}
		}

		if handshakeDone {
			break
		}

		// Flush any HelloRetryRequest Initial ClientHello bytes at the advancing CRYPTO offset.
		if len(pendingInitWrite) > 0 {
			toSend := pendingInitWrite
			pendingInitWrite = nil
			out.serverCryptoBytes = 0
			if werr := sendInitialFlight(toSend, clientInitOffset, false); werr != nil {
				out.err = normalizeIOErr(werr, subCtx, parentCtx)
				return out
			}
			needInitAck = false
		} else if needInitAck && !sentHandshakePkt && !needHSAck && initAck.HasPackets() {
			// RFC 9000 §14.1: client Initial datagrams must be padded to 1,200 bytes.
			ackPlain, err := initAck.AppendAckFrame(nil)
			if err != nil {
				out.err = err
				return out
			}
			ackPkt, perr := quicwire.BuildInitialPacket(secrets.Client, dcid, scid, retryToken, clientInitPN, 2, ackPlain, MaxInitialDatagramSize)
			if perr != nil {
				out.err = perr
				return out
			}
			if _, werr := conn.Write(ackPkt); werr != nil {
				out.err = normalizeIOErr(werr, subCtx, parentCtx)
				return out
			}
			clientInitPN++
		}

		// Send encrypted Handshake ACK (validating client address under RFC 9000 §8.1 3x limit)
		// plus any Handshake CRYPTO bytes generated by QUICClient.
		if clientHSProt != nil && (needHSAck || len(pendingHSWrite) > 0) {
			toSend := pendingHSWrite
			pendingHSWrite = nil
			if werr := sendHandshakePayload(needHSAck, toSend); werr != nil {
				out.err = normalizeIOErr(werr, subCtx, parentCtx)
				return out
			}
		}
	}

	out.state = qc.ConnectionState()
	// Zero HTTP/3 frames: send best-effort CONNECTION_CLOSE (NO_ERROR) and tear down immediately.
	sendBestEffortClose()
	return out
}

func closeFrameToErr(cf *quicwire.ParsedCloseFrame, out *handshakeOutcome) error {
	ce := &quicCloseError{
		IsApplication: cf.IsApplication,
		ErrorCode:     cf.ErrorCode,
		Reason:        cf.Reason,
	}
	if !cf.IsApplication && cf.ErrorCode >= 0x100 && cf.ErrorCode <= 0x1ff {
		alert := uint8(cf.ErrorCode - 0x100)
		ce.RemoteAlert = &alert
		out.alertCode = &alert
		out.remoteAlert = true
	}
	return ce
}

func recordTLSAlertErr(err error, out *handshakeOutcome) error {
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		code := uint8(alertErr)
		out.alertCode = &code
	}
	return err
}

func normalizeIOErr(err error, subCtx, parentCtx context.Context) error {
	if wireguard.IsWireLimitErr(err) {
		return err
	}
	if parentCtx.Err() != nil {
		return parentCtx.Err()
	}
	if errors.Is(subCtx.Err(), context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return err
}

func classifyHandshakeErr(res handshakeOutcome, parentCtx context.Context) string {
	if res.err == nil {
		return "ok"
	}
	if wireguard.IsWireLimitErr(res.err) {
		return "wire_limit_exceeded"
	}
	if parentCtx.Err() != nil {
		return "canceled"
	}
	if res.alertCode != nil {
		return "tls_alert"
	}
	if errors.Is(res.err, quicwire.ErrProtocolMismatch) || errors.Is(res.err, quicwire.ErrUnsupportedVersion) || errors.Is(res.err, quicwire.ErrOversizedToken) {
		return "protocol_mismatch"
	}
	var ce *quicCloseError
	if errors.As(res.err, &ce) {
		return "protocol_mismatch"
	}
	if res.isDialErr {
		return classifyDialQUICErr(res.err)
	}
	return classifyQUICNetErr(res.err)
}

func classifyDialQUICErr(err error) string {
	if err == nil {
		return "ok"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "dial_timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "dial_timeout"
	}
	return "connect_error"
}

func classifyQUICNetErr(err error) string {
	if err == nil {
		return "ok"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return "reset"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "connect_error"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "eof"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline exceeded"):
		return "timeout"
	case strings.Contains(msg, "reset by peer"), strings.Contains(msg, "forcibly closed"):
		return "reset"
	case strings.Contains(msg, "connection refused"):
		return "connect_error"
	case strings.Contains(msg, "eof"):
		return "eof"
	default:
		return "error"
	}
}
