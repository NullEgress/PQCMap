package tlsprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/shade/pqcmap/internal/schema"
)

// Options configures TLS Pass-1 classical and Pass-2 PQC active probes.
type Options struct {
	ProbePQC   bool
	IncludePEM bool
	RootCAs    *x509.CertPool
	Timeout    time.Duration
	Dialer     *net.Dialer
	DialIP     string // Optional pre-resolved IP literal to dial without re-resolving host
}

// Output combines Pass-1, optional Pass-2, parsed cert metadata, and resolved IP.
type Output struct {
	Pass1      schema.Pass1Result
	Pass2      *schema.Pass2Result
	Certs      []schema.CertRecord
	ResolvedIP string
}

// countingConn records the maximum number of bytes actually written in any single
// handshake Write call so HelloRetryRequest ClientHello #2 governs RFC 7685 padding.
type countingConn struct {
	net.Conn
	maxWrite int
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > c.maxWrite {
		c.maxWrite = n
	}
	return n, err
}

// Probe executes Pass 1 (classical TLS) and optionally Pass 2 (hybrid PQC + CNSA 2.0 check
// + RFC 7685 padded classical control probe on middlebox timeout/reset/eof).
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
	if serverName == "" && !isIPLiteral(host) {
		serverName = host
	}
	// Identity verification always checks explicit SNI or the target host/IP itself.
	verifyHost := sni
	if verifyHost == "" {
		verifyHost = strings.Trim(host, "[]")
	}

	out := Output{}

	// --- Pass 1: Classical TLS ---
	p1Start := time.Now()
	p1Cfg := &tls.Config{
		ServerName: serverName,
		// Discovery probe must capture self-signed/expired certs; verified independently via verifyChain.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
			tls.CurveP521,
		},
		NextProtos: []string{"h2", "http/1.1"},
	}
	p1State, p1IP, _, p1Err := dialTLS(ctx, dialer, addr, p1Cfg, timeout)
	out.Pass1.DurationMS = time.Since(p1Start).Milliseconds()
	if p1IP != "" {
		out.ResolvedIP = p1IP
	}
	if p1Err != nil {
		out.Pass1.Status = classifyTLSErr(p1Err)
		out.Pass1.Error = p1Err.Error()
		if !opts.ProbePQC {
			return out
		}
		// A strict PQC-only TLS 1.3 server rejects classical-only Pass 1 with a TLS alert;
		// probe all supported hybrid/PQC groups directly before declaring failure.
		if out.Pass1.Status != "tls_alert" {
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
		)
		// Go 1.27 crypto/tls ranks X25519MLKEM768 ahead of SecP384r1MLKEM1024 internally,
		// so offer one group per attempt in priority order for PQC-only servers.
		for _, grp := range pqcGroups {
			if ctx.Err() != nil {
				p2Err = ctx.Err()
				break
			}
			p2Cfg := &tls.Config{
				ServerName: serverName,
				// Discovery probe; chain verified independently via verifyChain.
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
				MaxVersion:         tls.VersionTLS13,
				CurvePreferences:   []tls.CurveID{grp},
				NextProtos:         []string{"h2", "http/1.1"},
			}
			st, ip, hb, derr := dialTLS(ctx, dialer, addr, p2Cfg, timeout)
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
		if p2Err == nil {
			p2.Status = "ok"
			p2.NegotiatedVersion = tlsVersionName(p2State.Version)
			p2.NegotiatedCipherSuite = tls.CipherSuiteName(p2State.CipherSuite)
			p2.NegotiatedCurveID = curveName(p2State.CurveID)
			if p2State.CurveID == tls.SecP384r1MLKEM1024 || p2State.CurveID == tls.MLKEM1024 {
				p2.CNSA2KEXSupported = true
				p2.CNSA2KEXProbeCurveID = curveName(p2State.CurveID)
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
						runMiddleboxControl(ctx, dialer, addr, serverName, ctrlSize, timeout, p2)
					}
				}
			}
			populateAES256Support(ctx, dialer, addr, serverName, timeout, p2)
			chainOK, verifyErr, activeChain := verifyChain(p2State.PeerCertificates, verifyHost, opts.RootCAs)
			out.Pass1.Status = "ok"
			out.Pass1.Error = "classical-only pass 1 rejected; endpoint is PQC-only TLS 1.3"
			out.Pass1.TLS = &schema.TLSInfo{
				Version:       p2.NegotiatedVersion,
				CipherSuite:   p2.NegotiatedCipherSuite,
				CurveID:       p2.NegotiatedCurveID,
				ALPN:          p2State.NegotiatedProtocol,
				ChainVerified: chainOK,
				VerifyError:   verifyErr,
				PeerCertCount: len(p2State.PeerCertificates),
			}
			out.Certs = extractCerts(activeChain, opts.IncludePEM)
		} else if ctx.Err() != nil {
			p2.Status = "canceled"
			p2.Error = p2Err.Error()
		} else if anyTransportFail && firstTransportErr != nil {
			p2.Status = firstTransportCls
			p2.Error = firstTransportErr.Error()
			if maxHelloBytes > 0 {
				runMiddleboxControl(ctx, dialer, addr, serverName, maxHelloBytes, timeout, p2)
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
	chainOK, verifyErr, activeChain := verifyChain(p1State.PeerCertificates, verifyHost, opts.RootCAs)
	activePeerTuple := certChainTuple(p1State.PeerCertificates)
	out.Pass1.TLS = &schema.TLSInfo{
		Version:       tlsVersionName(p1State.Version),
		CipherSuite:   tls.CipherSuiteName(p1State.CipherSuite),
		CurveID:       curveName(p1State.CurveID),
		ALPN:          p1State.NegotiatedProtocol,
		ChainVerified: chainOK,
		VerifyError:   verifyErr,
		PeerCertCount: len(p1State.PeerCertificates),
	}
	out.Certs = extractCerts(activeChain, opts.IncludePEM)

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

	p2Start := time.Now()
	p2Cfg := &tls.Config{
		ServerName: serverName,
		// Discovery probe must capture self-signed/expired certs; verified independently via verifyChain.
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
		NextProtos: []string{"h2", "http/1.1"},
	}
	p2State, p2IP, helloBytes, p2Err := dialTLS(ctx, dialer, addr, p2Cfg, timeout)
	p2.DurationMS = time.Since(p2Start).Milliseconds()
	p2.ClientHelloBytes = helloBytes
	if out.ResolvedIP == "" && p2IP != "" {
		out.ResolvedIP = p2IP
	}

	if p2Err != nil {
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
			runMiddleboxControl(ctx, dialer, addr, serverName, helloBytes, timeout, p2)
		}
		return out
	}

	p2.Status = "ok"
	p2.NegotiatedVersion = tlsVersionName(p2State.Version)
	p2.NegotiatedCipherSuite = tls.CipherSuiteName(p2State.CipherSuite)
	p2.NegotiatedCurveID = curveName(p2State.CurveID)

	if p1State.Version == tls.VersionTLS13 && p2State.Version < tls.VersionTLS13 {
		p2.DowngradeDetected = true
		p2.MiddleboxVerdict = "downgrade_detected"
	}

	// Replace certs if Pass 2 presented any distinct certificate in the chain (leaf OR swapped
	// intermediate), and synchronize ChainVerified + VerifyError with the active verified chain.
	if len(p2State.PeerCertificates) > 0 {
		p2Tuple := certChainTuple(p2State.PeerCertificates)
		if len(out.Certs) == 0 || p2Tuple != activePeerTuple {
			p2OK, p2VErr, p2Chain := verifyChain(p2State.PeerCertificates, verifyHost, opts.RootCAs)
			out.Certs = extractCerts(p2Chain, opts.IncludePEM)
			out.Pass1.TLS.ChainVerified = p2OK
			out.Pass1.TLS.VerifyError = p2VErr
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
			p2.CNSA2KEXProbeCurveID = curveName(p2State.CurveID)
		default:
			var (
				cnsaMaxHelloBytes int
				cnsaTransportFail bool
			)
			for _, cnsaGrp := range []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024} {
				if ctx.Err() != nil {
					break
				}
				cnsaCfg := &tls.Config{
					ServerName: serverName,
					// Capability probe against discovered endpoint; chain verified independently via verifyChain.
					InsecureSkipVerify: true,
					MinVersion:         tls.VersionTLS13,
					MaxVersion:         tls.VersionTLS13,
					CurvePreferences:   []tls.CurveID{cnsaGrp},
					NextProtos:         []string{"h2", "http/1.1"},
				}
				cs, _, hb, cerr := dialTLS(ctx, dialer, addr, cnsaCfg, timeout)
				if cerr == nil && (cs.CurveID == tls.SecP384r1MLKEM1024 || cs.CurveID == tls.MLKEM1024) {
					p2.CNSA2KEXProbeCurveID = curveName(cs.CurveID)
					p2.CNSA2KEXSupported = true
					p2.NegotiatedCurveID = curveName(cs.CurveID)
					p2.NegotiatedCipherSuite = tls.CipherSuiteName(cs.CipherSuite)
					if len(cs.PeerCertificates) > 0 {
						cTuple := certChainTuple(cs.PeerCertificates)
						if len(out.Certs) == 0 || cTuple != activePeerTuple {
							cOK, cVErr, cChain := verifyChain(cs.PeerCertificates, verifyHost, opts.RootCAs)
							out.Certs = extractCerts(cChain, opts.IncludePEM)
							out.Pass1.TLS.ChainVerified = cOK
							out.Pass1.TLS.VerifyError = cVErr
							out.Pass1.TLS.PeerCertCount = len(cs.PeerCertificates)
							activePeerTuple = cTuple
						}
					}
					break
				}
				if cerr != nil && ctx.Err() == nil && hb > 0 {
					cls := classifyTLSErr(cerr)
					if cls == "timeout" || cls == "reset" || cls == "eof" {
						cnsaTransportFail = true
						if hb > cnsaMaxHelloBytes {
							cnsaMaxHelloBytes = hb
						}
					}
				}
			}
			if !p2.CNSA2KEXSupported {
				p2.CNSA2KEXProbeCurveID = "unsupported"
				if cnsaTransportFail && ctx.Err() == nil && cnsaMaxHelloBytes > 0 {
					if cnsaMaxHelloBytes > p2.ClientHelloBytes {
						p2.ClientHelloBytes = cnsaMaxHelloBytes
					}
					runMiddleboxControl(ctx, dialer, addr, serverName, cnsaMaxHelloBytes, timeout, p2)
				}
			}
		}
		populateAES256Support(ctx, dialer, addr, serverName, timeout, p2)
	}

	return out
}

func runMiddleboxControl(ctx context.Context, dialer *net.Dialer, addr, serverName string, helloBytes int, timeout time.Duration, p2 *schema.Pass2Result) {
	ctrlTarget := max(helloBytes, minControlHelloSize)
	ctrl := RunControlProbe(ctx, dialer, addr, serverName, ctrlTarget, timeout)
	p2.ControlProbe = &schema.ControlProbeInfo{
		Executed:     ctrl.Executed,
		PaddedBytes:  ctrl.PaddedBytes,
		Status:       ctrl.Status,
		DurationMS:   ctrl.DurationMS,
		Error:        ctrl.Error,
		TLSAlertCode: ctrl.TLSAlertCode,
	}
	switch ctrl.Status {
	case "timeout", "reset", "eof":
		p2.MiddleboxVerdict = "middlebox_mtu_intolerance"
	case "server_hello", "tls_alert", "handshake_other":
		p2.MiddleboxVerdict = "pqc_codepoint_intolerance"
	default:
		p2.MiddleboxVerdict = "inconclusive"
	}
}

func populateAES256Support(ctx context.Context, dialer *net.Dialer, addr, serverName string, timeout time.Duration, p2 *schema.Pass2Result) {
	if p2 == nil || p2.NegotiatedVersion != "TLS 1.3" {
		return
	}
	if p2.NegotiatedCipherSuite == "TLS_AES_256_GCM_SHA384" {
		supported := true
		p2.AES256GCMSupported = &supported
		return
	}
	if ctx.Err() != nil {
		return
	}
	if supported, err := ProbeAES256Capability(ctx, dialer, addr, serverName, timeout); err == nil {
		p2.AES256GCMSupported = &supported
	}
}

func dialTLS(ctx context.Context, dialer *net.Dialer, addr string, cfg *tls.Config, timeout time.Duration) (tls.ConnectionState, string, int, error) {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rawConn, err := dialer.DialContext(dctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, "", 0, &dialError{err: err}
	}
	stop := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
	defer stop()

	ip := ""
	if ra := rawConn.RemoteAddr(); ra != nil {
		if h, _, serr := net.SplitHostPort(ra.String()); serr == nil {
			ip = h
		}
	}
	cc := &countingConn{Conn: rawConn}
	if dl, ok := dctx.Deadline(); ok {
		_ = cc.SetDeadline(dl)
	}
	tlsConn := tls.Client(cc, cfg)
	defer tlsConn.Close()

	if err := tlsConn.HandshakeContext(dctx); err != nil {
		if ctx.Err() == nil && errors.Is(dctx.Err(), context.DeadlineExceeded) && !isDialErr(err) {
			if _, isAlert := extractTLSAlert(err); !isAlert {
				return tls.ConnectionState{}, ip, cc.maxWrite, fmt.Errorf("%w: %v", context.DeadlineExceeded, err)
			}
		}
		return tls.ConnectionState{}, ip, cc.maxWrite, err
	}
	return tlsConn.ConnectionState(), ip, cc.maxWrite, nil
}

func verifyChain(certs []*x509.Certificate, verifyHost string, roots *x509.CertPool) (bool, string, []*x509.Certificate) {
	if len(certs) == 0 {
		return false, "no peer certificates presented", nil
	}
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		DNSName:       strings.Trim(verifyHost, "[]"),
		CurrentTime:   time.Now().UTC(),
	}
	chains, err := certs[0].Verify(opts)
	if err != nil || len(chains) == 0 {
		if err == nil {
			return false, "no verified certificate chains returned", certs
		}
		return false, err.Error(), certs
	}
	return true, "", selectVerifiedChain(chains)
}

func selectVerifiedChain(chains [][]*x509.Certificate) []*x509.Certificate {
	if len(chains) == 1 {
		return chains[0]
	}
	best := chains[0]
	bestRank := chainStrengthRank(best)
	bestTuple := certChainTuple(best)
	for _, ch := range chains[1:] {
		rank := chainStrengthRank(ch)
		tuple := certChainTuple(ch)
		if rank < bestRank || (rank == bestRank && tuple < bestTuple) {
			best = ch
			bestRank = rank
			bestTuple = tuple
		}
	}
	return best
}

func chainStrengthRank(chain []*x509.Certificate) int {
	weakest := 4
	for _, c := range chain {
		r := certStrengthRank(c)
		if r < weakest {
			weakest = r
		}
	}
	return weakest
}

func certStrengthRank(c *x509.Certificate) int {
	pkAlgo, pkBits, pkParam, _ := inspectPublicKey(c)
	sigAlgo, _ := inspectSignatureAlgo(c)
	pkRank := 0
	switch strings.ToUpper(pkAlgo) {
	case "ML-DSA-87":
		pkRank = 4
	case "ML-DSA-65", "ML-DSA-44":
		pkRank = 3
	case "RSA":
		if pkBits <= 0 {
			pkRank = 0
		} else if pkBits < 2048 {
			pkRank = 1
		} else {
			pkRank = 2
		}
	case "ECDSA":
		if pkBits <= 0 {
			pkRank = 0
		} else if pkBits < 256 {
			pkRank = 1
		} else {
			pkRank = 2
		}
	case "ED25519":
		pkRank = 2
	case "DSA":
		pkRank = 1
	case "", "UNKNOWN", "UNKNOWNPUBLICKEYALGORITHM", "ML-DSA":
		switch strings.ToUpper(pkParam) {
		case "ML-DSA-87":
			pkRank = 4
		case "ML-DSA-65", "ML-DSA-44":
			pkRank = 3
		}
	default:
		pkRank = 0
	}
	sigRank := 0
	switch strings.ToUpper(sigAlgo) {
	case "ML-DSA-87", "MLDSA87":
		sigRank = 4
	case "ML-DSA-65", "MLDSA65", "ML-DSA-44", "MLDSA44":
		sigRank = 3
	case "SHA256WITHRSA", "SHA384WITHRSA", "SHA512WITHRSA",
		"SHA256-RSA", "SHA384-RSA", "SHA512-RSA",
		"SHA256WITHRSAPSS", "SHA384WITHRSAPSS", "SHA512WITHRSAPSS",
		"SHA256-RSAPSS", "SHA384-RSAPSS", "SHA512-RSAPSS",
		"ECDSAWITHSHA256", "ECDSAWITHSHA384", "ECDSAWITHSHA512",
		"ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512",
		"PUREED25519", "ED25519":
		sigRank = 2
	default:
		su := strings.ToUpper(sigAlgo)
		if strings.Contains(su, "MD2") || strings.Contains(su, "MD5") ||
			strings.Contains(su, "SHA1") || strings.Contains(su, "SHA-1") ||
			strings.HasPrefix(su, "DSA") {
			sigRank = 1
		}
	}
	return min(pkRank, sigRank)
}

func certChainTuple(certs []*x509.Certificate) string {
	if len(certs) == 0 {
		return ""
	}
	var b strings.Builder
	for i, c := range certs {
		if i > 0 {
			b.WriteByte(',')
		}
		sum := sha256.Sum256(c.Raw)
		b.WriteString("sha256:")
		b.WriteString(hex.EncodeToString(sum[:]))
	}
	return b.String()
}

func extractCerts(chain []*x509.Certificate, includePEM bool) []schema.CertRecord {
	out := make([]schema.CertRecord, 0, len(chain))
	for i, c := range chain {
		rawSum := sha256.Sum256(c.Raw)
		spkiSum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
		pkAlgo, pkBits, pkParam, pkOID := inspectPublicKey(c)
		sigAlgo, sigOID := inspectSignatureAlgo(c)

		sans := make([]string, 0, len(c.DNSNames)+len(c.IPAddresses)+len(c.URIs))
		sans = append(sans, c.DNSNames...)
		for _, ip := range c.IPAddresses {
			sans = append(sans, ip.String())
		}
		for _, u := range c.URIs {
			sans = append(sans, u.String())
		}

		rec := schema.CertRecord{
			Position:           i,
			DERBytes:           len(c.Raw),
			SHA256:             "sha256:" + hex.EncodeToString(rawSum[:]),
			SPKISHA256:         "sha256:" + hex.EncodeToString(spkiSum[:]),
			Subject:            c.Subject.String(),
			Issuer:             c.Issuer.String(),
			SANs:               sans,
			SerialHex:          strings.ToLower(c.SerialNumber.Text(16)),
			NotBefore:          c.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:           c.NotAfter.UTC().Format(time.RFC3339),
			PublicKeyAlgorithm: pkAlgo,
			PublicKeyBits:      pkBits,
			PublicKeyParam:     pkParam,
			PublicKeyOID:       pkOID,
			SignatureAlgorithm: sigAlgo,
			SignatureOID:       sigOID,
			IsCA:               c.IsCA,
			IsSelfSigned:       c.CheckSignatureFrom(c) == nil,
		}
		if includePEM {
			rec.PEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
		}
		out = append(out, rec)
	}
	return out
}

type algorithmIdentifierASN1 struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type spkiASN1 struct {
	Algorithm algorithmIdentifierASN1
	BitString asn1.BitString
}

type tbsCertPrefixASN1 struct {
	Version      int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber asn1.RawValue
	Signature    algorithmIdentifierASN1
}

var oidNameMap = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.4.1":  "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3":  "ML-KEM-1024",
	"1.2.840.113549.1.1.1":    "RSA",
	"1.2.840.10045.2.1":       "ECDSA",
	"1.3.101.112":             "Ed25519",
	"1.3.101.113":             "Ed448",
}

func inspectPublicKey(c *x509.Certificate) (algo string, bits int, param string, oid string) {
	var parsed spkiASN1
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &parsed); err == nil {
		oid = parsed.Algorithm.Algorithm.String()
	}
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen(), "", oid
	case *ecdsa.PublicKey:
		return "ECDSA", pub.Curve.Params().BitSize, pub.Curve.Params().Name, oid
	case ed25519.PublicKey:
		return "Ed25519", 255, "Curve25519", oid
	case *mldsa.PublicKey:
		p := pub.Parameters()
		return p.String(), p.PublicKeySize() * 8, p.String(), oid
	default:
		if mapped, ok := oidNameMap[oid]; ok {
			return mapped, 0, mapped, oid
		}
		return c.PublicKeyAlgorithm.String(), 0, "", oid
	}
}

func inspectSignatureAlgo(c *x509.Certificate) (algo string, oid string) {
	var tbs tbsCertPrefixASN1
	if _, err := asn1.Unmarshal(c.RawTBSCertificate, &tbs); err == nil {
		oid = tbs.Signature.Algorithm.String()
	}
	switch c.SignatureAlgorithm {
	case x509.MLDSA44:
		return "ML-DSA-44", oid
	case x509.MLDSA65:
		return "ML-DSA-65", oid
	case x509.MLDSA87:
		return "ML-DSA-87", oid
	case x509.UnknownSignatureAlgorithm:
		if mapped, ok := oidNameMap[oid]; ok {
			return mapped, oid
		}
		return "UNKNOWN", oid
	default:
		return c.SignatureAlgorithm.String(), oid
	}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func curveName(id tls.CurveID) string {
	if id == 0 {
		return "NONE"
	}
	return id.String()
}

func classifyTLSErr(err error) string {
	if err == nil {
		return "ok"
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
	return classifyNetErr(err)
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
