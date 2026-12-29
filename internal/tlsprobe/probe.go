package tlsprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/tlswire"
	"github.com/NullEgress/PQCMap/internal/wireguard"
	"github.com/NullEgress/PQCMap/internal/x509diag"
)

const defaultVerifyCooldown = time.Second

// Options configures TLS Pass-1 classical and Pass-2 PQC active probes.
type Options struct {
	ProbePQC          bool
	IncludePEM        bool
	RootCAs           *x509.CertPool
	Timeout           time.Duration
	Dialer            *net.Dialer
	DialIP            string                                      // Optional pre-resolved IP literal to dial without re-resolving host
	Budget            *wireguard.TargetBudget                     // Optional per-target wall-clock budget; falls back to Timeout when nil
	ReverseOrderProbe bool                                        // Force reverse-order RFC 7685 verification on Pass-2 transport drops
	VerifyCooldown    time.Duration                               // Cooldown before reverse-order verification (default 1s when <= 0)
	DialFn            func(ctx context.Context) (net.Conn, error) // Optional pre-TLS connection dialer (e.g., STARTTLS upgrade)
	NextProtos        []string                                    // nil => ["h2","http/1.1"]; non-nil empty []string{} => omit ALPN completely
	ClassifyDialErr   func(error) (status string, skipPass2 bool) // Optional custom dial-error classifier (e.g., STARTTLS errors)
}

// Output combines Pass-1, optional Pass-2, parsed cert metadata, and resolved IP.
type Output struct {
	Pass1      schema.Pass1Result
	Pass2      *schema.Pass2Result
	Certs      []schema.CertRecord
	ResolvedIP string
}

func tlsSubContext(ctx context.Context, budget *wireguard.TargetBudget, perProbeMax time.Duration, maxFraction float64) (context.Context, context.CancelFunc) {
	if budget != nil {
		return budget.SubContext(perProbeMax, maxFraction)
	}
	return context.WithTimeout(ctx, perProbeMax)
}

func classifyErrWithOpts(err error, parentCtx context.Context, opts Options) (string, bool) {
	if err == nil {
		return "ok", false
	}
	if wireguard.IsWireLimitErr(err) {
		return "wire_limit_exceeded", true
	}
	if opts.ClassifyDialErr != nil {
		if status, skip := opts.ClassifyDialErr(err); status != "" {
			return status, skip
		}
	}
	if parentCtx.Err() != nil {
		return "canceled", true
	}
	return classifyTLSErr(err), false
}

// Probe executes Pass 1 (classical TLS) and optionally Pass 2 (hybrid PQC + CNSA 2.0 check
// + RFC 7685 padded classical control probe and reverse-order verification on middlebox drops).
func Probe(ctx context.Context, host string, port int, sni string, opts Options) Output {
	dialer := opts.Dialer
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialHost := host
	if opts.DialIP != "" {
		dialHost = opts.DialIP
	}
	addr := net.JoinHostPort(dialHost, strconv.Itoa(port))
	// RFC 6066 §3: leave TLS ClientHello ServerName empty for raw IP literals.
	serverName := sni
	if serverName == "" && !tlswire.IsIPLiteral(host) {
		serverName = host
	}
	// Identity verification always checks explicit SNI or the target host/IP itself.
	verifyHost := sni
	if verifyHost == "" {
		verifyHost = strings.Trim(host, "[]")
	}

	nextProtos := effectiveTLSNextProtos(opts.NextProtos)
	dialCfg := rawDialConfig{
		dialer:          dialer,
		addr:            addr,
		dialFn:          opts.DialFn,
		nextProtos:      opts.NextProtos,
		classifyDialErr: opts.ClassifyDialErr,
	}

	out := Output{}

	// --- Pass 1: Classical TLS ---
	p1Start := time.Now()
	p1Cfg := &tls.Config{
		ServerName: serverName,
		// Discovery probe must capture self-signed/expired certs; verified independently via x509diag.VerifyAndDiagnose.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
			tls.CurveP521,
		},
		NextProtos: nextProtos,
	}
	p1Frac := 1.0
	if opts.ProbePQC {
		p1Frac = 0.34
	}
	p1Ctx, p1Cancel := tlsSubContext(ctx, opts.Budget, timeout, p1Frac)
	p1State, p1IP, _, p1Err := dialTLSWithConfig(p1Ctx, ctx, dialCfg, p1Cfg)
	p1Cancel()
	out.Pass1.DurationMS = time.Since(p1Start).Milliseconds()
	if p1IP != "" {
		out.ResolvedIP = p1IP
	}
	if p1Err != nil {
		p1Status, skipPass2 := classifyErrWithOpts(p1Err, ctx, opts)
		out.Pass1.Status = p1Status
		out.Pass1.Error = p1Err.Error()
		if !opts.ProbePQC {
			return out
		}
		// A strict PQC-only TLS 1.3 server rejects classical-only Pass 1 with a TLS alert;
		// probe all supported hybrid/PQC groups directly before declaring failure.
		if skipPass2 || out.Pass1.Status != "tls_alert" {
			out.Pass2 = &schema.Pass2Result{
				Status:           "skipped_pass1_failed",
				MiddleboxVerdict: "none",
			}
			return out
		}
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
			p2State           tls.ConnectionState
			p2IP              string
			maxHelloBytes     int
			cnsaMaxHelloBytes int
			cnsaTransportFail bool
			p2Err             error
			firstTransportErr error
			firstTransportCls string
			anyTransportFail  bool
			wireLimitErr      error
			customDialStatus  string
			customDialErr     error
		)
		// Go 1.27 crypto/tls ranks X25519MLKEM768 ahead of SecP384r1MLKEM1024 internally,
		// so offer one group per attempt in priority order for PQC-only servers.
		for _, grp := range pqcGroups {
			if ctx.Err() != nil {
				p2Err = ctx.Err()
				break
			}
			if opts.Budget != nil && opts.Budget.Expired() {
				p2Err = context.DeadlineExceeded
				break
			}
			p2Cfg := &tls.Config{
				ServerName: serverName,
				// Discovery probe; chain verified independently via x509diag.VerifyAndDiagnose.
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
				MaxVersion:         tls.VersionTLS13,
				CurvePreferences:   []tls.CurveID{grp},
				NextProtos:         nextProtos,
			}
			gCtx, gCancel := tlsSubContext(ctx, opts.Budget, timeout, 0.25)
			st, ip, hb, derr := dialTLSWithConfig(gCtx, ctx, dialCfg, p2Cfg)
			gCancel()
			if hb > maxHelloBytes {
				maxHelloBytes = hb
			}
			if out.ResolvedIP == "" && ip != "" {
				out.ResolvedIP = ip
			}
			if derr == nil {
				p2State = st
				p2IP = ip
				p2Err = nil
				break
			}
			p2Err = derr
			if wireguard.IsWireLimitErr(derr) {
				wireLimitErr = derr
				break
			}
			if opts.ClassifyDialErr != nil {
				if custom, _ := opts.ClassifyDialErr(derr); custom != "" {
					customDialStatus = custom
					customDialErr = derr
					break
				}
			}
			cls := classifyTLSErr(derr)
			if ctx.Err() == nil && hb > 0 && (cls == "timeout" || cls == "reset" || cls == "eof") {
				anyTransportFail = true
				if firstTransportErr == nil {
					firstTransportErr = derr
					firstTransportCls = cls
				}
				if grp == tls.SecP384r1MLKEM1024 || grp == tls.MLKEM1024 {
					cnsaTransportFail = true
					if hb > cnsaMaxHelloBytes {
						cnsaMaxHelloBytes = hb
					}
				}
			}
		}
		p2.DurationMS = time.Since(p2Start).Milliseconds()
		p2.ClientHelloBytes = maxHelloBytes
		if out.ResolvedIP == "" && p2IP != "" {
			out.ResolvedIP = p2IP
		}
		if wireLimitErr != nil {
			p2.Status = "wire_limit_exceeded"
			p2.Error = wireLimitErr.Error()
			p2.MiddleboxVerdict = "none"
			return out
		}
		if customDialStatus != "" {
			p2.Status = customDialStatus
			p2.Error = customDialErr.Error()
			p2.MiddleboxVerdict = "none"
			return out
		}
		if p2Err == nil {
			p2.Status = "ok"
			p2.NegotiatedVersion = tlswire.TLSVersionName(p2State.Version)
			p2.NegotiatedCipherSuite = tls.CipherSuiteName(p2State.CipherSuite)
			p2.NegotiatedCurveID = tlswire.CurveName(p2State.CurveID)
			if p2State.CurveID == tls.SecP384r1MLKEM1024 || p2State.CurveID == tls.MLKEM1024 {
				p2.CNSA2KEXSupported = true
				p2.CNSA2KEXProbeCurveID = tlswire.CurveName(p2State.CurveID)
			} else {
				p2.CNSA2KEXProbeCurveID = "unsupported"
				if anyTransportFail && ctx.Err() == nil {
					ctrlSize := cnsaMaxHelloBytes
					if !cnsaTransportFail || ctrlSize <= 0 {
						ctrlSize = maxHelloBytes
					}
					if ctrlSize > 0 {
						if ctrlSize > p2.ClientHelloBytes {
							p2.ClientHelloBytes = ctrlSize
						}
						runMiddleboxControl(ctx, dialCfg, serverName, ctrlSize, timeout, opts, p2)
					}
				}
			}
			if p2.Status == "wire_limit_exceeded" {
				clearPass2Negotiated(p2)
				return out
			}
			populateAES256Support(ctx, dialCfg, serverName, timeout, opts, p2)
			if p2.Status == "wire_limit_exceeded" {
				clearPass2Negotiated(p2)
				return out
			}
			chainOK, verifyErr, chainDiags, activeChain := x509diag.VerifyAndDiagnose(p2State.PeerCertificates, verifyHost, opts.RootCAs, time.Now().UTC())
			out.Pass1.Status = "ok"
			out.Pass1.Error = "classical-only pass 1 rejected; endpoint is PQC-only TLS 1.3"
			out.Pass1.TLS = &schema.TLSInfo{
				Version:          p2.NegotiatedVersion,
				CipherSuite:      p2.NegotiatedCipherSuite,
				CurveID:          p2.NegotiatedCurveID,
				ALPN:             p2State.NegotiatedProtocol,
				ChainVerified:    chainOK,
				VerifyError:      verifyErr,
				ChainDiagnostics: chainDiags,
				PeerCertCount:    len(p2State.PeerCertificates),
			}
			out.Certs = x509diag.ExtractCerts(activeChain, opts.IncludePEM)
		} else if ctx.Err() != nil {
			p2.Status = "canceled"
			p2.Error = p2Err.Error()
		} else if anyTransportFail && firstTransportErr != nil {
			p2.Status = firstTransportCls
			p2.Error = firstTransportErr.Error()
			if maxHelloBytes > 0 {
				runMiddleboxControl(ctx, dialCfg, serverName, maxHelloBytes, timeout, opts, p2)
			}
		} else {
			p2.Status = classifyTLSErr(p2Err)
			p2.Error = p2Err.Error()
			if alertCode, ok := extractTLSAlert(p2Err); ok {
				p2.TLSAlertCode = &alertCode
			}
		}
		return out
	}

	out.Pass1.Status = "ok"
	chainOK, verifyErr, chainDiags, activeChain := x509diag.VerifyAndDiagnose(p1State.PeerCertificates, verifyHost, opts.RootCAs, time.Now().UTC())
	activePeerTuple := x509diag.CertChainTuple(p1State.PeerCertificates)
	out.Pass1.TLS = &schema.TLSInfo{
		Version:          tlswire.TLSVersionName(p1State.Version),
		CipherSuite:      tls.CipherSuiteName(p1State.CipherSuite),
		CurveID:          tlswire.CurveName(p1State.CurveID),
		ALPN:             p1State.NegotiatedProtocol,
		ChainVerified:    chainOK,
		VerifyError:      verifyErr,
		ChainDiagnostics: chainDiags,
		PeerCertCount:    len(p1State.PeerCertificates),
	}
	out.Certs = x509diag.ExtractCerts(activeChain, opts.IncludePEM)

	if !opts.ProbePQC {
		return out
	}

	// Do not send TLS 1.2/1.3 PQC ClientHello to legacy TLS 1.0/1.1 servers (avoids false alert 70 -> BLOCKED_MIDDLEBOX).
	if p1State.Version < tls.VersionTLS12 {
		out.Pass2 = &schema.Pass2Result{
			Status:           "skipped_legacy_tls",
			MiddleboxVerdict: "none",
		}
		return out
	}

	// --- Pass 2: Hybrid PQC TLS 1.3 Probe ---
	p2 := &schema.Pass2Result{MiddleboxVerdict: "none"}
	out.Pass2 = p2

	if opts.Budget != nil && opts.Budget.Expired() && ctx.Err() == nil {
		p2.Status = "timeout"
		p2.Error = context.DeadlineExceeded.Error()
		p2.MiddleboxVerdict = "none"
		return out
	}

	p2Start := time.Now()
	p2Cfg := &tls.Config{
		ServerName: serverName,
		// Discovery probe must capture self-signed/expired certs; verified independently via x509diag.VerifyAndDiagnose.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.MLKEM1024,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
			tls.CurveP521,
		},
		NextProtos: nextProtos,
	}
	p2Ctx, p2Cancel := tlsSubContext(ctx, opts.Budget, timeout, 0.34)
	p2State, p2IP, helloBytes, p2Err := dialTLSWithConfig(p2Ctx, ctx, dialCfg, p2Cfg)
	p2Cancel()
	p2.DurationMS = time.Since(p2Start).Milliseconds()
	p2.ClientHelloBytes = helloBytes
	if out.ResolvedIP == "" && p2IP != "" {
		out.ResolvedIP = p2IP
	}

	if p2Err != nil {
		if wireguard.IsWireLimitErr(p2Err) {
			p2.Status = "wire_limit_exceeded"
			p2.Error = p2Err.Error()
			p2.MiddleboxVerdict = "none"
			return out
		}
		if opts.ClassifyDialErr != nil {
			if custom, _ := opts.ClassifyDialErr(p2Err); custom != "" {
				p2.Status = custom
				p2.Error = p2Err.Error()
				p2.MiddleboxVerdict = "none"
				return out
			}
		}
		if ctx.Err() != nil {
			p2.Status = "canceled"
		} else {
			p2.Status = classifyTLSErr(p2Err)
		}
		p2.Error = p2Err.Error()
		if alertCode, ok := extractTLSAlert(p2Err); ok {
			p2.TLSAlertCode = &alertCode
			p2.MiddleboxVerdict = "pqc_rejected_tls_alert"
			return out
		}
		if ctx.Err() == nil && helloBytes > 0 && (p2.Status == "timeout" || p2.Status == "reset" || p2.Status == "eof") {
			runMiddleboxControl(ctx, dialCfg, serverName, helloBytes, timeout, opts, p2)
		} else if ctx.Err() == nil && opts.ReverseOrderProbe &&
			(p2.Status == "timeout" || p2.Status == "reset" || p2.Status == "eof" ||
				p2.Status == "dial_timeout" || p2.Status == "dial_reset") {
			runReverseOrderVerification(ctx, dialCfg, serverName, max(helloBytes, minControlHelloSize), timeout, opts, p2)
		}
		return out
	}

	p2.Status = "ok"
	p2.NegotiatedVersion = tlswire.TLSVersionName(p2State.Version)
	p2.NegotiatedCipherSuite = tls.CipherSuiteName(p2State.CipherSuite)
	p2.NegotiatedCurveID = tlswire.CurveName(p2State.CurveID)

	if p1State.Version == tls.VersionTLS13 && p2State.Version < tls.VersionTLS13 {
		p2.DowngradeDetected = true
		p2.MiddleboxVerdict = "downgrade_detected"
	}

	// Replace certs if Pass 2 presented any distinct certificate in the chain (leaf OR swapped
	// intermediate), and synchronize ChainVerified, VerifyError, and ChainDiagnostics.
	if len(p2State.PeerCertificates) > 0 {
		p2Tuple := x509diag.CertChainTuple(p2State.PeerCertificates)
		if len(out.Certs) == 0 || p2Tuple != activePeerTuple {
			p2OK, p2VErr, p2Diags, p2Chain := x509diag.VerifyAndDiagnose(p2State.PeerCertificates, verifyHost, opts.RootCAs, time.Now().UTC())
			out.Certs = x509diag.ExtractCerts(p2Chain, opts.IncludePEM)
			out.Pass1.TLS.ChainVerified = p2OK
			out.Pass1.TLS.VerifyError = p2VErr
			out.Pass1.TLS.ChainDiagnostics = p2Diags
			out.Pass1.TLS.PeerCertCount = len(p2State.PeerCertificates)
			activePeerTuple = p2Tuple
		}
	}

	// Secondary CNSA 2.0 capability check: run whenever TLS 1.3 negotiated a non-CNSA-2.0 group
	// (because Go 1.27 ranks X25519MLKEM768 ahead of SecP384r1MLKEM1024, and servers may prefer
	// classical curves or negotiate MLKEM1024 only when explicitly offered).
	if p2State.Version == tls.VersionTLS13 {
		switch p2State.CurveID {
		case tls.SecP384r1MLKEM1024, tls.MLKEM1024:
			p2.CNSA2KEXSupported = true
			p2.CNSA2KEXProbeCurveID = tlswire.CurveName(p2State.CurveID)
		default:
			var (
				cnsaMaxHelloBytes int
				cnsaTransportFail bool
				cnsaWireLimitErr  error
			)
			for _, cnsaGrp := range []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024} {
				if ctx.Err() != nil {
					break
				}
				if opts.Budget != nil && opts.Budget.Expired() {
					break
				}
				cnsaCfg := &tls.Config{
					ServerName: serverName,
					// Capability probe against discovered endpoint; chain verified independently via x509diag.VerifyAndDiagnose.
					InsecureSkipVerify: true,
					MinVersion:         tls.VersionTLS13,
					MaxVersion:         tls.VersionTLS13,
					CurvePreferences:   []tls.CurveID{cnsaGrp},
					NextProtos:         nextProtos,
				}
				cCtx, cCancel := tlsSubContext(ctx, opts.Budget, timeout, 0.30)
				cs, _, hb, cerr := dialTLSWithConfig(cCtx, ctx, dialCfg, cnsaCfg)
				cCancel()
				if cerr == nil && (cs.CurveID == tls.SecP384r1MLKEM1024 || cs.CurveID == tls.MLKEM1024) {
					p2.CNSA2KEXProbeCurveID = tlswire.CurveName(cs.CurveID)
					p2.CNSA2KEXSupported = true
					p2.NegotiatedCurveID = tlswire.CurveName(cs.CurveID)
					p2.NegotiatedCipherSuite = tls.CipherSuiteName(cs.CipherSuite)
					if len(cs.PeerCertificates) > 0 {
						cTuple := x509diag.CertChainTuple(cs.PeerCertificates)
						if len(out.Certs) == 0 || cTuple != activePeerTuple {
							cOK, cVErr, cDiags, cChain := x509diag.VerifyAndDiagnose(cs.PeerCertificates, verifyHost, opts.RootCAs, time.Now().UTC())
							out.Certs = x509diag.ExtractCerts(cChain, opts.IncludePEM)
							out.Pass1.TLS.ChainVerified = cOK
							out.Pass1.TLS.VerifyError = cVErr
							out.Pass1.TLS.ChainDiagnostics = cDiags
							out.Pass1.TLS.PeerCertCount = len(cs.PeerCertificates)
							activePeerTuple = cTuple
						}
					}
					break
				}
				if cerr != nil {
					if wireguard.IsWireLimitErr(cerr) {
						cnsaWireLimitErr = cerr
						break
					}
					if opts.ClassifyDialErr != nil {
						if custom, _ := opts.ClassifyDialErr(cerr); custom != "" {
							break
						}
					}
					if ctx.Err() == nil && hb > 0 {
						cls := classifyTLSErr(cerr)
						if cls == "timeout" || cls == "reset" || cls == "eof" {
							cnsaTransportFail = true
							if hb > cnsaMaxHelloBytes {
								cnsaMaxHelloBytes = hb
							}
						}
					}
				}
			}
			if cnsaWireLimitErr != nil {
				clearPass2Negotiated(p2)
				p2.Status = "wire_limit_exceeded"
				p2.Error = cnsaWireLimitErr.Error()
				return out
			}
			if !p2.CNSA2KEXSupported {
				p2.CNSA2KEXProbeCurveID = "unsupported"
				if cnsaTransportFail && ctx.Err() == nil && cnsaMaxHelloBytes > 0 {
					if cnsaMaxHelloBytes > p2.ClientHelloBytes {
						p2.ClientHelloBytes = cnsaMaxHelloBytes
					}
					runMiddleboxControl(ctx, dialCfg, serverName, cnsaMaxHelloBytes, timeout, opts, p2)
				}
			}
		}
		if p2.Status != "wire_limit_exceeded" {
			populateAES256Support(ctx, dialCfg, serverName, timeout, opts, p2)
		}
	}

	return out
}

func toControlProbeInfo(ctrl ControlResult) *schema.ControlProbeInfo {
	return &schema.ControlProbeInfo{
		Executed:     ctrl.Executed,
		PaddedBytes:  ctrl.PaddedBytes,
		Status:       ctrl.Status,
		DurationMS:   ctrl.DurationMS,
		Error:        ctrl.Error,
		TLSAlertCode: ctrl.TLSAlertCode,
	}
}

func isControlProbeTransportSuccess(status string) bool {
	return status == "server_hello" || status == "tls_alert" || status == "handshake_other"
}

func isControlProbePostWriteDrop(status string) bool {
	return status == "timeout" || status == "reset" || status == "eof"
}

func isControlProbeTransportFail(status string) bool {
	return isControlProbePostWriteDrop(status) || status == "dial_timeout" || status == "dial_reset"
}

func clearPass2Negotiated(p2 *schema.Pass2Result) {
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

func runMiddleboxControl(ctx context.Context, dialCfg rawDialConfig, serverName string, helloBytes int, timeout time.Duration, opts Options, p2 *schema.Pass2Result) {
	if ctx.Err() != nil {
		p2.MiddleboxVerdict = "inconclusive"
		return
	}
	if opts.Budget != nil && opts.Budget.Expired() {
		p2.MiddleboxVerdict = "inconclusive"
		return
	}

	ctrlTarget := max(helloBytes, minControlHelloSize)
	ctrlCtx, ctrlCancel := tlsSubContext(ctx, opts.Budget, timeout, 0.45)
	ctrl := runControlProbeWithConfig(ctrlCtx, ctx, dialCfg, serverName, ctrlTarget)
	ctrlCancel()
	p2.ControlProbe = toControlProbeInfo(ctrl)

	if ctrl.Status == "wire_limit_exceeded" {
		clearPass2Negotiated(p2)
		p2.Status = "wire_limit_exceeded"
		p2.Error = ctrl.Error
		return
	}
	if ctx.Err() != nil || ctrl.Status == "canceled" {
		p2.MiddleboxVerdict = "inconclusive"
		return
	}

	if isControlProbeTransportSuccess(ctrl.Status) {
		p2.MiddleboxVerdict = "pqc_codepoint_intolerance"
		return
	}
	if opts.Budget != nil && opts.Budget.Expired() {
		p2.MiddleboxVerdict = "inconclusive"
		return
	}

	switch {
	case isControlProbePostWriteDrop(ctrl.Status):
		p2.MiddleboxVerdict = "middlebox_mtu_intolerance"
		runReverseOrderVerification(ctx, dialCfg, serverName, ctrlTarget, timeout, opts, p2)
		return
	case ctrl.Status == "dial_timeout" || ctrl.Status == "dial_reset":
		p2.MiddleboxVerdict = "inconclusive"
		runReverseOrderVerification(ctx, dialCfg, serverName, ctrlTarget, timeout, opts, p2)
		return
	case ctrl.Status == "connect_error":
		p2.MiddleboxVerdict = "inconclusive"
		p2.ReverseOrderVerified = false
		return
	default:
		p2.MiddleboxVerdict = "inconclusive"
		if opts.ReverseOrderProbe && (opts.ClassifyDialErr == nil || ctrl.Status == "invalid_record" || ctrl.Status == "unexpected_record") {
			runReverseOrderVerification(ctx, dialCfg, serverName, ctrlTarget, timeout, opts, p2)
		}
		return
	}
}

func runReverseOrderVerification(ctx context.Context, dialCfg rawDialConfig, serverName string, ctrlTarget int, timeout time.Duration, opts Options, p2 *schema.Pass2Result) {
	if ctx.Err() != nil {
		p2.MiddleboxVerdict = "inconclusive"
		p2.ReverseOrderVerified = false
		return
	}
	if opts.Budget != nil && opts.Budget.Expired() {
		p2.MiddleboxVerdict = "inconclusive"
		p2.ReverseOrderVerified = false
		return
	}

	cooldown := opts.VerifyCooldown
	if cooldown <= 0 {
		cooldown = defaultVerifyCooldown
	}
	sleepDur := cooldown
	var budgetDone <-chan struct{}
	if opts.Budget != nil {
		rem := opts.Budget.Remaining()
		if rem <= 0 {
			p2.MiddleboxVerdict = "inconclusive"
			p2.ReverseOrderVerified = false
			return
		}
		if maxSleep := rem / 3; maxSleep < sleepDur {
			sleepDur = maxSleep
		}
		budgetDone = opts.Budget.Context().Done()
	} else if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			p2.MiddleboxVerdict = "inconclusive"
			p2.ReverseOrderVerified = false
			return
		}
		if maxSleep := rem / 3; maxSleep < sleepDur {
			sleepDur = maxSleep
		}
	}

	if sleepDur > 0 {
		timer := time.NewTimer(sleepDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			p2.MiddleboxVerdict = "inconclusive"
			p2.ReverseOrderVerified = false
			return
		case <-budgetDone:
			timer.Stop()
			p2.MiddleboxVerdict = "inconclusive"
			p2.ReverseOrderVerified = false
			return
		case <-timer.C:
		}
	}

	if ctx.Err() != nil || (opts.Budget != nil && opts.Budget.Expired()) {
		p2.MiddleboxVerdict = "inconclusive"
		p2.ReverseOrderVerified = false
		return
	}

	// Step 2: Run padded-classical RFC 7685 ControlProbe FIRST.
	paddedCtx, paddedCancel := tlsSubContext(ctx, opts.Budget, timeout, 0.50)
	paddedRes := runControlProbeWithConfig(paddedCtx, ctx, dialCfg, serverName, ctrlTarget)
	paddedCancel()

	p2.ControlProbe = toControlProbeInfo(paddedRes)
	p2.ControlProbeFirst = true

	if paddedRes.Status == "wire_limit_exceeded" {
		clearPass2Negotiated(p2)
		p2.Status = "wire_limit_exceeded"
		p2.Error = paddedRes.Error
		return
	}
	if ctx.Err() != nil || paddedRes.Status == "canceled" {
		p2.MiddleboxVerdict = "inconclusive"
		p2.ReverseOrderVerified = false
		return
	}

	if isControlProbeTransportSuccess(paddedRes.Status) {
		p2.MiddleboxVerdict = "stateful_ips_rate_limit"
		p2.ReverseOrderVerified = true
		return
	}
	if !isControlProbeTransportFail(paddedRes.Status) {
		p2.MiddleboxVerdict = "inconclusive"
		p2.ReverseOrderVerified = false
		return
	}

	// Step 3: Run fast unpadded classical sanity probe (~200 B).
	if ctx.Err() != nil || (opts.Budget != nil && opts.Budget.Expired()) {
		p2.MiddleboxVerdict = "inconclusive"
		p2.ReverseOrderVerified = false
		return
	}
	sanityCtx, sanityCancel := tlsSubContext(ctx, opts.Budget, timeout, 1.0)
	sanityRes := runUnpaddedSanityProbe(sanityCtx, ctx, dialCfg, serverName)
	sanityCancel()

	if sanityRes.Status == "wire_limit_exceeded" {
		clearPass2Negotiated(p2)
		p2.Status = "wire_limit_exceeded"
		p2.Error = sanityRes.Error
		return
	}
	if ctx.Err() != nil || sanityRes.Status == "canceled" {
		p2.MiddleboxVerdict = "inconclusive"
		p2.ReverseOrderVerified = false
		return
	}

	if isControlProbeTransportSuccess(sanityRes.Status) {
		if isControlProbePostWriteDrop(paddedRes.Status) {
			p2.MiddleboxVerdict = "middlebox_mtu_intolerance"
			p2.ReverseOrderVerified = true
			return
		}
		p2.MiddleboxVerdict = "inconclusive"
		p2.ReverseOrderVerified = false
		return
	}
	if opts.Budget != nil && opts.Budget.Expired() {
		p2.MiddleboxVerdict = "inconclusive"
		p2.ReverseOrderVerified = false
		return
	}
	if isControlProbeTransportFail(sanityRes.Status) {
		p2.MiddleboxVerdict = "stateful_ips_rate_limit"
		p2.ReverseOrderVerified = true
		return
	}
	p2.MiddleboxVerdict = "inconclusive"
	p2.ReverseOrderVerified = false
}

func populateAES256Support(ctx context.Context, dialCfg rawDialConfig, serverName string, timeout time.Duration, opts Options, p2 *schema.Pass2Result) {
	if p2 == nil || p2.NegotiatedVersion != "TLS 1.3" {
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
	aCtx, aCancel := tlsSubContext(ctx, opts.Budget, timeout, 1.0)
	supported, err := probeAES256CapabilityWithConfig(aCtx, ctx, dialCfg, serverName)
	aCancel()
	if err == nil {
		p2.AES256GCMSupported = &supported
		return
	}
	if wireguard.IsWireLimitErr(err) {
		clearPass2Negotiated(p2)
		p2.Status = "wire_limit_exceeded"
		p2.Error = err.Error()
	}
}

func dialTLS(ctx context.Context, dialer *net.Dialer, addr string, cfg *tls.Config, timeout time.Duration) (tls.ConnectionState, string, int, error) {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return dialTLSWithConfig(dctx, ctx, rawDialConfig{dialer: dialer, addr: addr}, cfg)
}

func dialTLSWithConfig(dctx, parentCtx context.Context, dialCfg rawDialConfig, cfg *tls.Config) (tls.ConnectionState, string, int, error) {
	bc, ip, err := dialRawConn(dctx, dialCfg)
	if err != nil {
		return tls.ConnectionState{}, "", 0, err
	}
	stop := context.AfterFunc(dctx, func() { _ = bc.Close() })
	defer stop()

	if dl, ok := dctx.Deadline(); ok {
		_ = bc.SetDeadline(dl)
	}
	tlsConn := tls.Client(bc, cfg)
	defer tlsConn.Close()

	if err := tlsConn.HandshakeContext(dctx); err != nil {
		err = normalizeTLSWireLimitErr(err, bc)
		if wireguard.IsWireLimitErr(err) {
			return tls.ConnectionState{}, ip, bc.MaxWriteSize(), err
		}
		if parentCtx.Err() == nil && errors.Is(dctx.Err(), context.DeadlineExceeded) && !isDialErr(err) {
			if _, isAlert := extractTLSAlert(err); !isAlert {
				return tls.ConnectionState{}, ip, bc.MaxWriteSize(), fmt.Errorf("%w: %v", context.DeadlineExceeded, err)
			}
		}
		return tls.ConnectionState{}, ip, bc.MaxWriteSize(), err
	}
	return tlsConn.ConnectionState(), ip, bc.MaxWriteSize(), nil
}

func classifyTLSErr(err error) string {
	if err == nil {
		return "ok"
	}
	if wireguard.IsWireLimitErr(err) {
		return "wire_limit_exceeded"
	}
	if _, ok := extractTLSAlert(err); ok {
		return "tls_alert"
	}
	if isDialErr(err) {
		return classifyDialErr(err)
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "first record does not look like a tls handshake") ||
		strings.Contains(msg, "oversized record received") {
		return "protocol_mismatch"
	}
	return wireguard.ClassifyNetErr(err, "connect_error")
}

// tlsAlertTextToCode maps every Go crypto/tls remote alert error string (0..255) back to
// its exact IANA TLS alert code, derived directly from crypto/tls.AlertError.Error().
var tlsAlertTextToCode = func() map[string]uint8 {
	m := make(map[string]uint8, 256)
	for code := range 256 {
		m[tls.AlertError(code).Error()] = uint8(code)
	}
	return m
}()

func extractTLSAlert(err error) (uint8, bool) {
	if err == nil {
		return 0, false
	}
	var recErr tls.RecordHeaderError
	if errors.As(err, &recErr) {
		return 0, false
	}
	// Go crypto/tls wraps TCP remote alerts in *net.OpError{Op: "remote error", Err: alert(code)}
	// (unexported type whose Error() matches tls.AlertError(code).Error()), and QUIC alerts in tls.AlertError.
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "remote error" && opErr.Err != nil {
		var alertErr tls.AlertError
		if errors.As(opErr.Err, &alertErr) {
			return uint8(alertErr), true
		}
		if code, ok := tlsAlertTextToCode[opErr.Err.Error()]; ok {
			return code, true
		}
	}
	return 0, false
}
