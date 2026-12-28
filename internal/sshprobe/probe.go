package sshprobe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/NullEgress/PQCMap/internal/detect"
	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/wireguard"
)

var errHostKeyCaptured = errors.New("host key captured; stopping before authentication")

var classicalKEXList = []string{
	ssh.KeyExchangeECDHP384,
	ssh.KeyExchangeECDHP521,
	ssh.KeyExchangeCurve25519,
	"curve25519-sha256@libssh.org",
	ssh.KeyExchangeECDHP256,
	ssh.KeyExchangeDH14SHA256,
	ssh.KeyExchangeDH16SHA512,
	"diffie-hellman-group18-sha512",
	ssh.KeyExchangeDHGEXSHA256,
	ssh.InsecureKeyExchangeDH14SHA1,
	ssh.InsecureKeyExchangeDH1SHA1,
}

// Options configures SSH discovery and optional Pass-2 PQC KEX probing.
type Options struct {
	ProbePQC  bool
	Timeout   time.Duration
	Dialer    *net.Dialer
	DialIP    string                  // Optional pre-resolved IP literal to dial without re-resolving host
	UserAgent string                  // Custom client identifier formatted as "pqcmap-<version>" (sent in SSH-2.0-<ua>)
	Budget    *wireguard.TargetBudget // Optional per-target wall-clock budget; falls back to Timeout when nil
}

func sshSubContext(ctx context.Context, budget *wireguard.TargetBudget, perProbeMax time.Duration, maxFraction float64) (context.Context, context.CancelFunc) {
	if budget != nil {
		return budget.SubContext(perProbeMax, maxFraction)
	}
	return context.WithTimeout(ctx, perProbeMax)
}

// Output combines Pass-1 classical, optional Pass-2 PQC results, and resolved IP.
type Output struct {
	Pass1      schema.Pass1Result
	Pass2      *schema.Pass2Result
	ResolvedIP string
}

// Probe captures advertised SSH KEXINIT algorithms and performs a safe KEX exchange
// aborted immediately inside HostKeyCallback so zero authentication attempts occur.
func Probe(ctx context.Context, host string, port int, opts Options) Output {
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
	out := Output{}

	clientVer := ClientVersion(opts.UserAgent)

	p1Start := time.Now()
	kexFrac := 0.50
	if opts.ProbePQC {
		kexFrac = 0.34
	}
	kexCtx, kexCancel := sshSubContext(ctx, opts.Budget, timeout, kexFrac)
	kexInfo, kerr := captureKEXInit(kexCtx, ctx, dialer, addr, clientVer)
	kexCancel()
	if kexInfo.ResolvedIP != "" {
		out.ResolvedIP = kexInfo.ResolvedIP
	}
	if kerr != nil {
		out.Pass1.DurationMS = time.Since(p1Start).Milliseconds()
		if wireguard.IsWireLimitErr(kerr) {
			out.Pass1.Status = "wire_limit_exceeded"
		} else if ctx.Err() != nil {
			out.Pass1.Status = "canceled"
		} else {
			out.Pass1.Status = classifySSHErr(kerr)
		}
		out.Pass1.Error = kerr.Error()
		if opts.ProbePQC {
			out.Pass2 = &schema.Pass2Result{Status: "skipped_pass1_failed", MiddleboxVerdict: "none"}
		}
		return out
	}

	sshInfo := &schema.SSHInfo{
		Banner:              kexInfo.Banner,
		ServerKEXAdvertised: kexInfo.KEX,
		ServerHostKeyAlgos:  kexInfo.HostKeys,
		ServerCiphers:       unionStringLists(kexInfo.CiphersS2C, kexInfo.CiphersC2S),
		ServerMACs:          unionStringLists(kexInfo.MACsS2C, kexInfo.MACsC2S),
	}

	// Pass 1 KEX negotiation using classical algorithms only.
	var (
		negKEX    string
		hk        ssh.PublicKey
		negHKAlgo string
		ip        string
		perr      error
	)
	if opts.Budget != nil && opts.Budget.Expired() && ctx.Err() == nil {
		perr = context.DeadlineExceeded
	} else {
		p1Frac := 1.0
		if opts.ProbePQC {
			p1Frac = 0.50
		}
		p1Ctx, p1Cancel := sshSubContext(ctx, opts.Budget, timeout, p1Frac)
		negKEX, hk, negHKAlgo, ip, _, perr = negotiateSSH(p1Ctx, ctx, dialer, addr, classicalKEXList, kexInfo.KEX, clientVer)
		p1Cancel()
	}
	out.Pass1.DurationMS = time.Since(p1Start).Milliseconds()
	if out.ResolvedIP == "" && ip != "" {
		out.ResolvedIP = ip
	}
	if hk != nil {
		populateSSHHostKey(sshInfo, hk, negHKAlgo, host)
	}
	if perr == nil {
		sshInfo.NegotiatedKEX = negKEX
		out.Pass1.Status = "ok"
	} else if wireguard.IsWireLimitErr(perr) {
		out.Pass1.Status = "wire_limit_exceeded"
		out.Pass1.Error = perr.Error()
	} else if errors.Is(perr, errNoCommonKEX) {
		// Server may enforce PQC-only KEX; keep advertised algorithms and record truthfully.
		out.Pass1.Status = "ok"
		out.Pass1.Error = perr.Error()
	} else {
		if ctx.Err() != nil {
			out.Pass1.Status = "canceled"
		} else {
			out.Pass1.Status = classifySSHErr(perr)
		}
		out.Pass1.Error = perr.Error()
	}
	out.Pass1.SSH = sshInfo

	if !opts.ProbePQC {
		return out
	}

	// Skip Pass 2 when Pass 1 failed outside errNoCommonKEX (avoids misclassifying
	// unreachable/flaky endpoints as PQC middlebox intolerance).
	if perr != nil && !errors.Is(perr, errNoCommonKEX) {
		out.Pass2 = &schema.Pass2Result{Status: "skipped_pass1_failed", MiddleboxVerdict: "none"}
		return out
	}

	// --- Pass 2: Active Hybrid PQC SSH KEX Probe ---
	p2 := &schema.Pass2Result{MiddleboxVerdict: "none"}
	out.Pass2 = p2

	hasMLKEM := slices.Contains(kexInfo.KEX, ssh.KeyExchangeMLKEM768X25519)
	hasSNTRUP := slices.Contains(kexInfo.KEX, "sntrup761x25519-sha512@openssh.com") ||
		slices.Contains(kexInfo.KEX, "sntrup761x25519-sha512")

	// Check ML-KEM-768 first whenever advertised so a middlebox drop/reset is never masked
	// by an advertised sntrup761 fallback.
	if hasMLKEM {
		p2Start := time.Now()
		if opts.Budget != nil && opts.Budget.Expired() && ctx.Err() == nil {
			p2.DurationMS = time.Since(p2Start).Milliseconds()
			p2.Status = "timeout"
			p2.Error = context.DeadlineExceeded.Error()
			p2.MiddleboxVerdict = "none"
			return out
		}
		p2Ctx, p2Cancel := sshSubContext(ctx, opts.Budget, timeout, 1.0)
		p2KEX, p2HK, p2HKAlgo, _, p2HybridInitSent, p2Err := negotiateSSH(
			p2Ctx, ctx, dialer, addr,
			[]string{ssh.KeyExchangeMLKEM768X25519},
			kexInfo.KEX, clientVer,
		)
		p2Cancel()
		p2.DurationMS = time.Since(p2Start).Milliseconds()
		if p2HK != nil && sshInfo.HostKeyFingerprintSHA256 == "" {
			populateSSHHostKey(sshInfo, p2HK, p2HKAlgo, host)
		}
		if p2Err == nil && p2KEX == ssh.KeyExchangeMLKEM768X25519 {
			p2.Status = "ok"
			p2.NegotiatedSSHKEX = p2KEX
			return out
		}
		if p2Err == nil {
			p2.Status = "error"
			p2.Error = "unexpected SSH KEX negotiated during ML-KEM probe: " + p2KEX
			return out
		}
		if wireguard.IsWireLimitErr(p2Err) {
			p2.Status = "wire_limit_exceeded"
			p2.Error = p2Err.Error()
			p2.MiddleboxVerdict = "none"
			return out
		}
		if ctx.Err() != nil {
			p2.Status = "canceled"
			p2.Error = p2Err.Error()
			return out
		}
		cls := classifySSHErr(p2Err)
		p2.Status = cls
		p2.Error = p2Err.Error()
		if p2HybridInitSent && (cls == "timeout" || cls == "reset" || cls == "eof") {
			p2.MiddleboxVerdict = "middlebox_mtu_intolerance"
		}
		return out
	}

	if hasSNTRUP {
		p2.Status = "advertised_only"
		p2.Error = "server advertises sntrup761 hybrid KEX but not mlkem768x25519-sha256"
		return out
	}

	if sshInfo.NegotiatedKEX == "" {
		p2.Status = "unsupported"
		p2.Error = "no supported SSH key exchange algorithm could be negotiated"
		return out
	}

	p2.Status = "ok"
	p2.NegotiatedSSHKEX = sshInfo.NegotiatedKEX
	return out
}

var errNoCommonKEX = errors.New("no common SSH key exchange algorithm")

var discoveryHostKeyAlgos = []string{
	ssh.KeyAlgoMLDSA87,
	ssh.KeyAlgoMLDSA65,
	ssh.KeyAlgoMLDSA44,
	ssh.KeyAlgoMLDSA44Ed25519,
	ssh.CertAlgoMLDSA87v01Go,
	ssh.CertAlgoMLDSA65v01Go,
	ssh.CertAlgoMLDSA44v01Go,
	ssh.CertAlgoMLDSA44Ed25519,
	ssh.KeyAlgoED25519,
	ssh.CertAlgoED25519v01,
	ssh.KeyAlgoSKED25519,
	ssh.CertAlgoSKED25519v01,
	ssh.KeyAlgoECDSA256,
	ssh.CertAlgoECDSA256v01,
	ssh.KeyAlgoSKECDSA256,
	ssh.CertAlgoSKECDSA256v01,
	ssh.KeyAlgoECDSA384,
	ssh.CertAlgoECDSA384v01,
	ssh.KeyAlgoECDSA521,
	ssh.CertAlgoECDSA521v01,
	ssh.KeyAlgoRSASHA512,
	ssh.CertAlgoRSASHA512v01,
	ssh.KeyAlgoRSASHA256,
	ssh.CertAlgoRSASHA256v01,
	ssh.KeyAlgoRSA,
	ssh.CertAlgoRSAv01,
}

const (
	maxSniffBytes    = maxSSHPacketBytes + detect.MaxPreBannerSize + 1024
	msgNewKeys       = 21
	msgKexHybridInit = 30
	maxOutBannerLen  = 255
)

type sshDialError struct {
	err error
}

func (e *sshDialError) Error() string { return e.err.Error() }
func (e *sshDialError) Unwrap() error { return e.err }

type sshOutParseState uint8

const (
	sshOutBanner sshOutParseState = iota
	sshOutPktHeader
	sshOutPktSkip
	sshOutStopped
)

type sshTrackConn struct {
	net.Conn
	mu             sync.Mutex
	readBuf        []byte
	outState       sshOutParseState
	bannerBuf      [maxOutBannerLen]byte
	bannerLen      int
	pktHdr         [6]byte
	pktHdrLen      int
	pktSkipRem     uint64
	curMsgType     byte
	kexInitSent    bool
	hybridInitSent bool
	wireLimitErr   error
}

func (c *sshTrackConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 || wireguard.IsWireLimitErr(err) {
		c.mu.Lock()
		if n > 0 {
			c.parseOutgoingLocked(p[:n])
		}
		if wireguard.IsWireLimitErr(err) && c.wireLimitErr == nil {
			c.wireLimitErr = err
		}
		c.mu.Unlock()
	}
	return n, err
}

// parseOutgoingLocked tracks unencrypted outgoing client SSH packets after the client "SSH-...\r\n"
// banner across arbitrary write chunking/coalescing, setting hybridInitSent only when a complete
// SSH_MSG_KEX_HYBRID_INIT (30) packet is written after SSH_MSG_KEXINIT (20).
func (c *sshTrackConn) parseOutgoingLocked(p []byte) {
	for len(p) > 0 && c.outState != sshOutStopped {
		switch c.outState {
		case sshOutBanner:
			nl := bytes.IndexByte(p, '\n')
			if nl < 0 {
				if c.bannerLen+len(p) > len(c.bannerBuf) {
					c.outState = sshOutStopped
					return
				}
				c.bannerLen += copy(c.bannerBuf[c.bannerLen:], p)
				return
			}
			linePart := p[:nl+1]
			if c.bannerLen+len(linePart) > len(c.bannerBuf) {
				c.outState = sshOutStopped
				return
			}
			c.bannerLen += copy(c.bannerBuf[c.bannerLen:], linePart)
			p = p[nl+1:]
			if c.bannerLen < 4 || string(c.bannerBuf[:4]) != "SSH-" {
				c.outState = sshOutStopped
				return
			}
			c.outState = sshOutPktHeader

		case sshOutPktHeader:
			need := len(c.pktHdr) - c.pktHdrLen
			take := min(need, len(p))
			c.pktHdrLen += copy(c.pktHdr[c.pktHdrLen:], p[:take])
			p = p[take:]
			if c.pktHdrLen < len(c.pktHdr) {
				return
			}
			pktLen := binary.BigEndian.Uint32(c.pktHdr[0:4])
			padLen := uint32(c.pktHdr[4])
			msgType := c.pktHdr[5]
			// RFC 4253 §6: minimum unencrypted packet_length is 12, aligned to 8-byte blocks,
			// with padLen >= 4 and at least 1 payload byte (msgType at pktHdr[5]).
			if pktLen < 12 || pktLen > maxSSHPacketBytes || (4+uint64(pktLen))%8 != 0 ||
				padLen < 4 || padLen > pktLen-2 {
				c.outState = sshOutStopped
				return
			}
			c.pktHdrLen = 0
			c.curMsgType = msgType
			// Remaining bytes after the 6-byte header (4 len + 1 padLen + 1 msgType) = pktLen - 2.
			c.pktSkipRem = uint64(pktLen) - 2
			c.outState = sshOutPktSkip

		case sshOutPktSkip:
			take := min(uint64(len(p)), c.pktSkipRem)
			p = p[take:]
			c.pktSkipRem -= take
			if c.pktSkipRem > 0 {
				return
			}
			switch c.curMsgType {
			case msgKexInit:
				c.kexInitSent = true
			case msgKexHybridInit:
				if c.kexInitSent {
					c.hybridInitSent = true
				}
			case msgNewKeys:
				c.outState = sshOutStopped
				return
			}
			c.outState = sshOutPktHeader
		}
	}
}

func (c *sshTrackConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 || wireguard.IsWireLimitErr(err) {
		c.mu.Lock()
		if n > 0 && len(c.readBuf) < maxSniffBytes {
			take := min(n, maxSniffBytes-len(c.readBuf))
			c.readBuf = append(c.readBuf, p[:take]...)
		}
		if wireguard.IsWireLimitErr(err) && c.wireLimitErr == nil {
			c.wireLimitErr = err
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *sshTrackConn) snapshot() (bool, []byte) {
	c.mu.Lock()
	hybridInitSent := c.hybridInitSent
	sniffed := append([]byte(nil), c.readBuf...)
	c.mu.Unlock()
	return hybridInitSent, sniffed
}

func (c *sshTrackConn) wireLimitError() error {
	c.mu.Lock()
	err := c.wireLimitErr
	c.mu.Unlock()
	return err
}

func negotiateSSH(
	dctx, parentCtx context.Context,
	dialer *net.Dialer,
	addr string,
	clientKEX, serverKEX []string,
	clientVer string,
) (string, ssh.PublicKey, string, string, bool, error) {
	chosen := selectFirstCommon(clientKEX, serverKEX)
	if chosen == "" {
		return "", nil, "", "", false, errNoCommonKEX
	}

	rawConn, err := dialer.DialContext(dctx, "tcp", addr)
	if err != nil {
		if wireguard.IsWireLimitErr(err) {
			return "", nil, "", "", false, err
		}
		return "", nil, "", "", false, &sshDialError{err: err}
	}
	bc := wireguard.NewBoundedConn(rawConn, sshMaxReadBytes, sshMaxWriteBytes)
	stop := context.AfterFunc(dctx, func() { _ = bc.Close() })
	defer func() {
		stop()
		_ = bc.Close()
	}()
	var cfgTimeout time.Duration
	if dl, ok := dctx.Deadline(); ok {
		_ = bc.SetDeadline(dl)
		if rem := time.Until(dl); rem > 0 {
			cfgTimeout = rem
		} else {
			cfgTimeout = time.Millisecond
		}
	}

	ip := ""
	if ra := bc.RemoteAddr(); ra != nil {
		if h, _, serr := net.SplitHostPort(ra.String()); serr == nil {
			ip = h
		}
	}

	tc := &sshTrackConn{Conn: bc}
	var (
		hkMu        sync.Mutex
		capturedKey ssh.PublicKey
	)
	cfg := &ssh.ClientConfig{
		User:              "pqcmap-probe",
		ClientVersion:     clientVer,
		HostKeyAlgorithms: discoveryHostKeyAlgos,
		Config: ssh.Config{
			KeyExchanges: clientKEX,
		},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			hkMu.Lock()
			capturedKey = key
			hkMu.Unlock()
			return errHostKeyCaptured
		},
		Timeout: cfgTimeout,
	}

	c, _, _, err := ssh.NewClientConn(tc, addr, cfg)
	hybridInitSent, sniffed := tc.snapshot()
	wlErr := tc.wireLimitError()
	hkMu.Lock()
	hk := capturedKey
	hkMu.Unlock()

	if wlErr != nil {
		return "", hk, "", ip, hybridInitSent, wlErr
	}
	if wireguard.IsWireLimitErr(err) {
		return "", hk, "", ip, hybridInitSent, err
	}
	if bc.BytesRead() > sshMaxReadBytes {
		return "", hk, "", ip, hybridInitSent, wireguard.ErrReadLimitExceeded
	}
	if errors.Is(err, errHostKeyCaptured) {
		actualKEX := chosen
		var conn2HostKeys []string
		if c2Info, ok := parseSniffedKEXInit(sniffed); ok {
			if c2KEX := selectFirstCommon(clientKEX, c2Info.KEX); c2KEX != "" {
				actualKEX = c2KEX
			}
			conn2HostKeys = c2Info.HostKeys
		}
		actualHKAlgo := resolveHostKeyAlgo(hk, conn2HostKeys)
		return actualKEX, hk, actualHKAlgo, ip, hybridInitSent, nil
	}
	if err == nil {
		// Fail closed: zero-auth invariant requires HostKeyCallback termination.
		_ = c.Close()
		return "", hk, "", ip, hybridInitSent, errors.New("zero-auth invariant violated: SSH handshake did not abort in HostKeyCallback")
	}
	if parentCtx.Err() == nil && errors.Is(dctx.Err(), context.DeadlineExceeded) && !isSSHDialErr(err) {
		return "", hk, "", ip, hybridInitSent, errors.Join(context.DeadlineExceeded, err)
	}
	return "", hk, "", ip, hybridInitSent, err
}

func parseSniffedKEXInit(raw []byte) (KEXInitInfo, bool) {
	var info KEXInitInfo
	if len(raw) == 0 {
		return info, false
	}
	r := bufio.NewReader(bytes.NewReader(raw))
	banner, err := detect.ReadSSHBanner(r)
	if err != nil {
		return info, false
	}
	info.Banner = banner
	for range maxPreKexPackets + 1 {
		payload, perr := readUnencryptedPacket(r)
		if perr != nil {
			return info, false
		}
		if payload[0] == msgIgnore || payload[0] == msgDebug {
			continue
		}
		if err := parseKEXInitPayload(payload, &info); err != nil {
			return info, false
		}
		return info, true
	}
	return info, false
}

// resolveHostKeyAlgo prefers the actual capturedKey.Type() from Conn #2's HostKeyCallback
// over Conn #1 inference, refining RFC 8332 RSA-SHA2 algorithms only from Conn #2's own KEXINIT.
func resolveHostKeyAlgo(key ssh.PublicKey, conn2HostKeys []string) string {
	if key == nil {
		return ""
	}
	keyType := key.Type()
	if len(conn2HostKeys) > 0 {
		conn2Algo := selectFirstCommon(discoveryHostKeyAlgos, conn2HostKeys)
		if keyType == ssh.KeyAlgoRSA &&
			(conn2Algo == ssh.KeyAlgoRSASHA512 || conn2Algo == ssh.KeyAlgoRSASHA256) {
			return conn2Algo
		}
		if keyType == ssh.CertAlgoRSAv01 &&
			(conn2Algo == ssh.CertAlgoRSASHA512v01 || conn2Algo == ssh.CertAlgoRSASHA256v01) {
			return conn2Algo
		}
	}
	return keyType
}

func selectFirstCommon(client, server []string) string {
	for _, c := range client {
		if slices.Contains(server, c) {
			return c
		}
	}
	return ""
}

func populateSSHHostKey(sshInfo *schema.SSHInfo, hk ssh.PublicKey, negHKAlgo, targetHost string) {
	if sshInfo == nil || hk == nil {
		return
	}
	sshInfo.NegotiatedHostKeyAlgo = firstNonEmpty(negHKAlgo, hk.Type())
	sshInfo.HostKeyFingerprintSHA256 = ssh.FingerprintSHA256(hk)
	sshInfo.HostKeyBits = sshKeyBits(hk)
	if cert, ok := hk.(*ssh.Certificate); ok {
		if verifySSHHostCert(cert, targetHost, time.Now().UTC()) {
			sshInfo.HostKeyCAAlgo = resolveSSHCAAlgo(cert)
			sshInfo.HostKeyCABits = sshKeyBits(cert.SignatureKey)
			sshInfo.HostKeyCAFingerprintSHA256 = ssh.FingerprintSHA256(cert.SignatureKey)
		} else {
			sshInfo.HostKeyCAAlgo = ""
			sshInfo.HostKeyCABits = 0
			sshInfo.HostKeyCAFingerprintSHA256 = ""
		}
	}
}

func canonicalizeSSHHost(host string) string {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	h = strings.TrimSuffix(strings.TrimSpace(h), ".")
	return strings.ToLower(h)
}

// verifySSHHostCert cryptographically verifies that cert is an OpenSSH host certificate
// (not a user certificate, not signed by a nested certificate, no critical options, within
// validity window, non-empty ValidPrincipals with no empty entries matching non-empty
// targetHost) whose CA signature verifies against cert.SignatureKey using OpenSSH's exact
// wire bytesForSigning format.
func verifySSHHostCert(cert *ssh.Certificate, targetHost string, now time.Time) bool {
	if cert == nil || cert.Key == nil || cert.CertType != ssh.HostCert {
		return false
	}
	if cert.SignatureKey == nil || cert.Signature == nil {
		return false
	}
	if _, nested := cert.Key.(*ssh.Certificate); nested {
		return false
	}
	if _, nested := cert.SignatureKey.(*ssh.Certificate); nested {
		return false
	}
	if !isKnownSSHCertKeyType(cert.Key.Type()) {
		return false
	}
	if len(cert.CriticalOptions) > 0 {
		return false
	}
	unixSec := now.Unix()
	if unixSec < 0 {
		return false
	}
	nowUnix := uint64(unixSec)
	if cert.ValidAfter > nowUnix {
		return false
	}
	if cert.ValidBefore != ssh.CertTimeInfinity && nowUnix >= cert.ValidBefore {
		return false
	}
	if len(cert.ValidPrincipals) == 0 {
		return false
	}
	want := canonicalizeSSHHost(targetHost)
	if want == "" {
		return false
	}
	matched := false
	for _, p := range cert.ValidPrincipals {
		if p == "" {
			return false
		}
		if strings.ToLower(strings.TrimSuffix(p, ".")) == want {
			matched = true
		}
	}
	if !matched {
		return false
	}
	c2 := *cert
	c2.Signature = nil
	raw := c2.Marshal()
	if len(raw) < 4 {
		return false
	}
	// Strip the trailing 4-byte uint32 empty signature length prefix to match
	// golang.org/x/crypto/ssh (*Certificate).bytesForSigning().
	return cert.SignatureKey.Verify(raw[:len(raw)-4], cert.Signature) == nil
}

func isKnownSSHCertKeyType(keyType string) bool {
	switch keyType {
	case ssh.KeyAlgoRSA,
		ssh.KeyAlgoRSASHA256,
		ssh.KeyAlgoRSASHA512,
		ssh.KeyAlgoECDSA256,
		ssh.KeyAlgoECDSA384,
		ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoSKECDSA256,
		ssh.KeyAlgoED25519,
		ssh.KeyAlgoSKED25519,
		ssh.KeyAlgoMLDSA44,
		ssh.KeyAlgoMLDSA65,
		ssh.KeyAlgoMLDSA87,
		ssh.KeyAlgoMLDSA44Ed25519:
		return true
	default:
		return false
	}
}

func resolveSSHCAAlgo(cert *ssh.Certificate) string {
	if cert == nil {
		return ""
	}
	keyType := ""
	if cert.SignatureKey != nil {
		keyType = cert.SignatureKey.Type()
	}
	sigFmt := ""
	if cert.Signature != nil {
		sigFmt = cert.Signature.Format
	}
	if keyType == "" {
		return sigFmt
	}
	if sigFmt == "" || sigFmt == keyType {
		return keyType
	}
	// RFC 8332: RSA public keys carry Type()=="ssh-rsa" while Signature.Format carries
	// "rsa-sha2-256" or "rsa-sha2-512".
	if keyType == ssh.KeyAlgoRSA && (sigFmt == ssh.KeyAlgoRSASHA256 || sigFmt == ssh.KeyAlgoRSASHA512) {
		return sigFmt
	}
	return keyType + "+" + sigFmt
}

func unionStringLists(primary, secondary []string) []string {
	if len(primary) == 0 && len(secondary) == 0 {
		return nil
	}
	out := make([]string, 0, len(primary)+len(secondary))
	for _, s := range primary {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, s := range secondary {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func sshKeyBits(pub ssh.PublicKey) int {
	if pub == nil {
		return 0
	}
	if cert, ok := pub.(*ssh.Certificate); ok {
		if cert.Key == nil {
			return 0
		}
		if _, nested := cert.Key.(*ssh.Certificate); nested {
			return 0
		}
		return sshKeyBits(cert.Key)
	}
	cp, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		switch pub.Type() {
		case ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519:
			return 255
		case ssh.KeyAlgoSKECDSA256:
			return 256
		}
		return 0
	}
	switch k := cp.CryptoPublicKey().(type) {
	case *rsa.PublicKey:
		return k.N.BitLen()
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return 255
	case *mldsa.PublicKey:
		return k.Parameters().PublicKeySize() * 8
	case *ssh.CompositePublicKey:
		if k.Algorithm() == ssh.KeyAlgoMLDSA44Ed25519 {
			return (mldsa.MLDSA44().PublicKeySize() + ed25519.PublicKeySize) * 8
		}
		return 0
	default:
		return 0
	}
}

func isSSHDialErr(err error) bool {
	if err == nil {
		return false
	}
	var de *sshDialError
	if errors.As(err, &de) {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial"
}

func classifySSHErr(err error) string {
	if err == nil {
		return "ok"
	}
	if wireguard.IsWireLimitErr(err) {
		return "wire_limit_exceeded"
	}
	dial := isSSHDialErr(err)
	cls := classifySSHNetErr(err)
	if dial {
		switch cls {
		case "timeout":
			return "dial_timeout"
		case "reset":
			return "dial_reset"
		default:
			return "connect_error"
		}
	}
	return cls
}

func classifySSHNetErr(err error) string {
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
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "eof"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "reset by peer"), strings.Contains(msg, "forcibly closed"):
		return "reset"
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline exceeded"):
		return "timeout"
	case strings.Contains(msg, "eof"):
		return "eof"
	default:
		return "connect_error"
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
