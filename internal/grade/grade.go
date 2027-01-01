package grade

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/NullEgress/PQCMap/internal/nistpolicy"
	"github.com/NullEgress/PQCMap/internal/schema"
)

// KEX grade constants.
const (
	KEXCNSA20              = nistpolicy.GradeCNSA20
	KEXHybridNIST          = nistpolicy.GradeHybridNIST
	KEXHybridNonNIST       = nistpolicy.GradeHybridNonNIST
	KEXClassicalStr        = nistpolicy.GradeClassicalStrong
	KEXClassicalDeprecated = nistpolicy.GradeClassicalDeprecated
	KEXClassicalWeak       = nistpolicy.GradeClassicalWeak
	KEXUnknown             = nistpolicy.GradeUnknown
)

// Authentication grade constants (leaf and chain weakest link).
const (
	AuthCNSA20              = nistpolicy.GradeCNSA20
	AuthPQCNIST             = nistpolicy.GradePQCNIST
	AuthClassicalStr        = nistpolicy.GradeClassicalStrong
	AuthClassicalDeprecated = nistpolicy.GradeClassicalDeprecated
	AuthClassicalWeak       = nistpolicy.GradeClassicalWeak
	AuthUnknown             = nistpolicy.GradeUnknown
)

// Overall PQC readiness classifications.
const (
	ReadinessCNSA20      = "CNSA_2_0_READY"
	ReadinessHybridFull  = "HYBRID_NIST_FULL"
	ReadinessPartialKEX  = "PARTIAL_KEX_ONLY"
	ReadinessPartialAuth = "PARTIAL_AUTH_ONLY"
	ReadinessNone        = "NONE"
	ReadinessBlockedMB   = "BLOCKED_MIDDLEBOX"
	ReadinessError       = "ERROR"
)

// EvalOptions controls offline NIST transition policy and evaluation date overrides.
type EvalOptions struct {
	Policy *nistpolicy.Policy
	AsOf   time.Time
}

func resolvePolicy(opts EvalOptions) *nistpolicy.Policy {
	if opts.Policy != nil {
		return opts.Policy
	}
	return nistpolicy.Default()
}

func resolveAsOf(rec *schema.ScanRecord, opts EvalOptions) time.Time {
	if !opts.AsOf.IsZero() {
		u := opts.AsOf.UTC()
		return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	}
	if rec != nil && strings.TrimSpace(rec.ScannedAt) != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(rec.ScannedAt)); err == nil {
			u := parsed.UTC()
			return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
		}
		if parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(rec.ScannedAt)); err == nil {
			u := parsed.UTC()
			return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
		}
	}
	u := time.Now().UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

func buildNISTTransition(pol *nistpolicy.Policy, asOf time.Time, kexDec, authDec, chainDec nistpolicy.Decision) *schema.NISTTransitionResult {
	return &schema.NISTTransitionResult{
		EffectiveAsOf:          asOf.UTC().Format("2006-01-02"),
		PolicySource:           pol.Source,
		KEXStatus:              kexDec.NISTStatus,
		AuthStatus:             authDec.NISTStatus,
		ChainAuthStatus:        chainDec.NISTStatus,
		OverallStatus:          nistpolicy.WorstStatus(kexDec.NISTStatus, chainDec.NISTStatus),
		EarliestDisallowAfter:  nistpolicy.EarliestDisallow(kexDec.DisallowAfter, chainDec.DisallowAfter),
		HybridExceptionApplied: kexDec.HybridException || chainDec.HybridException,
	}
}

// Evaluate computes independent KEX, leaf-auth, chain-auth, overall readiness, CNSA 2.0 gaps,
// and NIST Cryptographic Algorithm Transition metadata using the embedded offline policy.
// Invariant: g.CNSA2Compliant == (g.PQCReadiness == ReadinessCNSA20).
func Evaluate(rec *schema.ScanRecord) schema.GradingResult {
	return EvaluateWithOptions(rec, EvalOptions{})
}

// EvaluateWithOptions evaluates a scan record under an explicit offline policy and as-of date.
func EvaluateWithOptions(rec *schema.ScanRecord, opts EvalOptions) schema.GradingResult {
	proto := strings.ToLower(strings.TrimSpace(rec.Target.Protocol))
	pol := resolvePolicy(opts)
	asOf := resolveAsOf(rec, opts)
	if schema.IsTLSBearingProtocol(proto) {
		return evaluateTLS(rec, pol, asOf)
	}
	if proto == schema.ProtocolSSH {
		return evaluateSSH(rec, pol, asOf)
	}
	return schema.GradingResult{
		KEXGrade:        KEXUnknown,
		AuthGrade:       AuthUnknown,
		ChainAuthGrade:  AuthUnknown,
		PQCReadiness:    ReadinessError,
		MiddleboxStatus: "none",
		Notes:           []string{"unsupported protocol for grading"},
	}
}

func evaluateTLS(rec *schema.ScanRecord, pol *nistpolicy.Policy, asOf time.Time) schema.GradingResult {
	g := schema.GradingResult{
		KEXGrade:        KEXUnknown,
		AuthGrade:       AuthUnknown,
		ChainAuthGrade:  AuthUnknown,
		PQCReadiness:    ReadinessError,
		MiddleboxStatus: "none",
	}

	if rec.Pass1Classical.Status != "ok" || rec.Pass1Classical.TLS == nil {
		switch rec.Pass1Classical.Status {
		case "wire_limit_exceeded":
			g.Notes = append(g.Notes, "pass 1 TLS probe aborted: peer exceeded defensive wire byte limit (wire_limit_exceeded)")
			return g
		case "starttls_unsupported":
			g.Notes = append(g.Notes, "endpoint does not advertise STARTTLS support (starttls_unsupported)")
			return g
		case "starttls_protocol_error":
			g.Notes = append(g.Notes, "STARTTLS pre-upgrade negotiation failed (starttls_protocol_error)")
			return g
		}
		if rec.Pass2PQC != nil && rec.Pass2PQC.Status != "wire_limit_exceeded" {
			g.MiddleboxStatus = resolveMiddleboxStatus(rec.Pass2PQC)
			if isMiddleboxBlocked(g.MiddleboxStatus, rec.Pass2PQC) {
				g.PQCReadiness = ReadinessBlockedMB
				g.CNSA2Gaps = append(g.CNSA2Gaps, "middlebox interference detected ("+g.MiddleboxStatus+")")
			}
		}
		g.Notes = append(g.Notes, "pass 1 classical TLS probe did not succeed")
		return g
	}

	activeVersion := rec.Pass1Classical.TLS.Version
	activeCipher := rec.Pass1Classical.TLS.CipherSuite
	activeCurve := rec.Pass1Classical.TLS.CurveID
	pass2OK := rec.Pass2PQC != nil && rec.Pass2PQC.Status == "ok" && !rec.Pass2PQC.DowngradeDetected

	if rec.Pass2PQC != nil {
		if rec.Pass2PQC.Status == "wire_limit_exceeded" {
			g.MiddleboxStatus = "none"
		} else {
			g.MiddleboxStatus = resolveMiddleboxStatus(rec.Pass2PQC)
		}
		if rec.Pass2PQC.Status == "ok" {
			if rec.Pass2PQC.NegotiatedVersion != "" {
				activeVersion = rec.Pass2PQC.NegotiatedVersion
			}
			if rec.Pass2PQC.NegotiatedCipherSuite != "" {
				activeCipher = rec.Pass2PQC.NegotiatedCipherSuite
			}
			if rec.Pass2PQC.NegotiatedCurveID != "" {
				activeCurve = rec.Pass2PQC.NegotiatedCurveID
			}
		}
	}

	kexDec := pol.EvalTLSKEX(activeVersion, activeCurve, activeCipher, asOf)
	if pass2OK && rec.Pass2PQC.CNSA2KEXSupported && activeVersion == "TLS 1.3" {
		if kexDec.Grade != KEXCNSA20 {
			kexDec = pol.EvalTLSKEX("TLS 1.3", "SecP384r1MLKEM1024", activeCipher, asOf)
		}
	}
	g.KEXGrade = kexDec.Grade

	authDec := nistpolicy.Decision{Grade: AuthUnknown, NISTStatus: nistpolicy.StatusUnknown}
	chainDec := authDec
	if len(rec.Certificates) > 0 {
		authDec = pol.EvalCert(rec.Certificates[0], asOf)
		chainDec = authDec
		for _, cert := range rec.Certificates[1:] {
			cdec := pol.EvalCert(cert, asOf)
			chainDec = nistpolicy.CombineWeakestAuthDecision(chainDec, cdec)
		}
	}
	g.AuthGrade = authDec.Grade
	g.ChainAuthGrade = chainDec.Grade
	g.NISTTransition = buildNISTTransition(pol, asOf, kexDec, authDec, chainDec)

	mbBlocked := false
	if rec.Pass2PQC == nil || rec.Pass2PQC.Status != "wire_limit_exceeded" {
		mbBlocked = isMiddleboxBlocked(g.MiddleboxStatus, rec.Pass2PQC)
	}
	var gaps []string
	if activeVersion != "TLS 1.3" {
		gaps = append(gaps, "requires TLS 1.3 (negotiated "+activeVersion+")")
	}
	if g.KEXGrade != KEXCNSA20 {
		gaps = append(gaps, "requires CNSA 2.0 KEX (SecP384r1MLKEM1024/ML-KEM-1024; observed "+activeCurve+")")
	}
	if activeCipher != "TLS_AES_256_GCM_SHA384" {
		if rec.Pass2PQC != nil && rec.Pass2PQC.AES256GCMSupported != nil {
			if *rec.Pass2PQC.AES256GCMSupported {
				gaps = append(gaps, "server supports TLS_AES_256_GCM_SHA384 but preferred "+activeCipher+" (CNSA 2.0 requires enforcing TLS_AES_256_GCM_SHA384)")
			} else {
				gaps = append(gaps, "server does not support TLS_AES_256_GCM_SHA384 (observed "+activeCipher+")")
			}
		} else {
			gaps = append(gaps, "requires TLS_AES_256_GCM_SHA384 (observed "+activeCipher+")")
		}
	}
	if g.ChainAuthGrade != AuthCNSA20 {
		gaps = append(gaps, "requires full-chain ML-DSA-87 authentication (weakest chain grade: "+g.ChainAuthGrade+")")
	}
	if !rec.Pass1Classical.TLS.ChainVerified {
		gaps = append(gaps, "certificate chain failed verification against configured trust roots")
	}
	if rec.Pass2PQC == nil {
		gaps = append(gaps, "pass 2 PQC probe not executed (--probe-pqc required)")
	} else if rec.Pass2PQC.Status != "ok" {
		gaps = append(gaps, "pass 2 PQC probe did not complete cleanly ("+rec.Pass2PQC.Status+")")
	}
	if g.MiddleboxStatus == "stateful_ips_rate_limit" {
		gaps = append(gaps, "pass 2 PQC probe rate-limited by stateful IPS (stateful_ips_rate_limit); CNSA 2.0 readiness cannot be verified")
	}
	if rec.Pass2PQC != nil && rec.Pass2PQC.DowngradeDetected {
		gaps = append(gaps, "TLS version downgraded during PQC probe")
	}
	if mbBlocked {
		gaps = append(gaps, "middlebox interference detected ("+g.MiddleboxStatus+")")
	}

	g.CNSA2Gaps = gaps
	g.CNSA2Compliant = len(gaps) == 0
	g.PQCReadiness = combineReadiness(g.KEXGrade, g.ChainAuthGrade, rec.Pass1Classical.TLS.ChainVerified, mbBlocked, g.CNSA2Compliant)

	if !rec.Pass1Classical.TLS.ChainVerified {
		g.Notes = append(g.Notes, "certificate chain did not verify against configured trust roots")
	}
	if rec.Pass2PQC == nil {
		g.Notes = append(g.Notes, "pass 2 PQC probe not executed (--probe-pqc disabled)")
	} else if rec.Pass2PQC.DowngradeDetected {
		g.Notes = append(g.Notes, "TLS version downgraded during PQC probe")
	} else if g.MiddleboxStatus == "stateful_ips_rate_limit" {
		g.Notes = append(g.Notes, "pass 2 PQC probe rate-limited by stateful IPS; Pass-1 classical readiness preserved")
	}
	return g
}

func evaluateSSH(rec *schema.ScanRecord, pol *nistpolicy.Policy, asOf time.Time) schema.GradingResult {
	g := schema.GradingResult{
		KEXGrade:        KEXUnknown,
		AuthGrade:       AuthUnknown,
		ChainAuthGrade:  AuthUnknown,
		PQCReadiness:    ReadinessError,
		MiddleboxStatus: "none",
	}

	if rec.Pass1Classical.Status != "ok" || rec.Pass1Classical.SSH == nil {
		if rec.Pass1Classical.Status == "wire_limit_exceeded" {
			g.Notes = append(g.Notes, "pass 1 SSH probe aborted: peer exceeded defensive wire byte limit (wire_limit_exceeded)")
			return g
		}
		if rec.Pass2PQC != nil && rec.Pass2PQC.Status != "wire_limit_exceeded" {
			g.MiddleboxStatus = resolveMiddleboxStatus(rec.Pass2PQC)
			if isMiddleboxBlocked(g.MiddleboxStatus, rec.Pass2PQC) {
				g.PQCReadiness = ReadinessBlockedMB
				g.CNSA2Gaps = append(g.CNSA2Gaps, "SSH middlebox interference detected ("+g.MiddleboxStatus+")")
			}
		}
		g.Notes = append(g.Notes, "pass 1 SSH discovery did not succeed")
		return g
	}
	info := rec.Pass1Classical.SSH

	activeKEX := info.NegotiatedKEX
	if rec.Pass2PQC != nil {
		if rec.Pass2PQC.Status == "wire_limit_exceeded" {
			g.MiddleboxStatus = "none"
		} else {
			g.MiddleboxStatus = resolveMiddleboxStatus(rec.Pass2PQC)
		}
		if rec.Pass2PQC.Status == "ok" && !rec.Pass2PQC.DowngradeDetected && rec.Pass2PQC.NegotiatedSSHKEX != "" {
			activeKEX = rec.Pass2PQC.NegotiatedSSHKEX
		}
	}

	kexDec := pol.EvalSSHKEX(activeKEX, asOf)
	g.KEXGrade = kexDec.Grade

	authDec := pol.EvalSSHHostKey(info.NegotiatedHostKeyAlgo, info.HostKeyBits, asOf)
	chainDec := authDec
	if info.HostKeyCAAlgo != "" {
		caDec := pol.EvalSSHCA(info.HostKeyCAAlgo, info.HostKeyCABits, asOf)
		chainDec = nistpolicy.CombineWeakestAuthDecision(authDec, caDec)
	} else if isSSHCertAlgo(info.NegotiatedHostKeyAlgo) {
		chainDec = nistpolicy.CombineWeakestAuthDecision(authDec, nistpolicy.Decision{Grade: AuthUnknown, NISTStatus: nistpolicy.StatusUnknown})
	}
	g.AuthGrade = authDec.Grade
	g.ChainAuthGrade = chainDec.Grade
	g.NISTTransition = buildNISTTransition(pol, asOf, kexDec, authDec, chainDec)

	mbBlocked := false
	if rec.Pass2PQC == nil || rec.Pass2PQC.Status != "wire_limit_exceeded" {
		mbBlocked = isMiddleboxBlocked(g.MiddleboxStatus, rec.Pass2PQC)
	}
	var gaps []string
	if g.KEXGrade != KEXCNSA20 {
		gaps = append(gaps, "SSH lacks CNSA 2.0 ML-KEM-1024 KEX (observed "+firstNonEmpty(activeKEX, "none")+")")
	}
	if cipherGap := checkSSHCNSA2Ciphers(info.ServerCiphers); cipherGap != "" {
		gaps = append(gaps, cipherGap)
	}
	if macGap := checkSSHCNSA2MACs(info.ServerCiphers, info.ServerMACs); macGap != "" {
		gaps = append(gaps, macGap)
	}
	if g.ChainAuthGrade != AuthCNSA20 {
		if info.HostKeyCAAlgo != "" && g.AuthGrade == AuthCNSA20 {
			gaps = append(gaps, "SSH host certificate CA is not CNSA 2.0 ML-DSA-87 (CA "+info.HostKeyCAAlgo+", chain grade: "+g.ChainAuthGrade+")")
		} else if isSSHCertAlgo(info.NegotiatedHostKeyAlgo) && g.AuthGrade == AuthCNSA20 {
			gaps = append(gaps, "SSH host certificate CA signature could not be verified (chain grade: "+g.ChainAuthGrade+")")
		} else {
			gaps = append(gaps, "SSH host key is not CNSA 2.0 ML-DSA-87 (observed "+firstNonEmpty(info.NegotiatedHostKeyAlgo, "none")+")")
		}
	}
	if rec.Pass2PQC == nil {
		gaps = append(gaps, "pass 2 PQC probe not executed (--probe-pqc required)")
	} else if rec.Pass2PQC.Status != "ok" {
		gaps = append(gaps, "pass 2 SSH PQC probe did not complete cleanly ("+rec.Pass2PQC.Status+")")
	}
	if g.MiddleboxStatus == "stateful_ips_rate_limit" {
		gaps = append(gaps, "pass 2 SSH PQC probe rate-limited by stateful IPS (stateful_ips_rate_limit); CNSA 2.0 readiness cannot be verified")
	}
	if rec.Pass2PQC != nil && rec.Pass2PQC.DowngradeDetected {
		gaps = append(gaps, "SSH downgrade detected during PQC probe")
	}
	if mbBlocked {
		gaps = append(gaps, "SSH middlebox interference detected ("+g.MiddleboxStatus+")")
	}
	g.CNSA2Gaps = gaps
	g.CNSA2Compliant = len(gaps) == 0
	hostKeyVerified := info.NegotiatedHostKeyAlgo != ""
	g.PQCReadiness = combineReadiness(g.KEXGrade, g.ChainAuthGrade, hostKeyVerified, mbBlocked, g.CNSA2Compliant)

	if rec.Pass2PQC == nil {
		g.Notes = append(g.Notes, "pass 2 PQC probe not executed (--probe-pqc disabled)")
	} else if rec.Pass2PQC.Status == "advertised_only" {
		g.Notes = append(g.Notes, "server advertises RFC 10042 hybrid SSH KEX not yet negotiated by Go x/crypto/ssh client; KEX grade reflects active Pass-1 KEX")
	}
	if g.KEXGrade == KEXHybridNIST {
		g.Notes = append(g.Notes, fmt.Sprintf("SSH negotiates %s (RFC 10042 NIST hybrid, acceptable under SP 800-56C/SP 800-135); ML-DSA-87 SSH host-key auth not yet standardized", activeKEX))
	}
	return g
}

func resolveMiddleboxStatus(p2 *schema.Pass2Result) string {
	if p2 == nil {
		return "none"
	}
	status := strings.TrimSpace(p2.MiddleboxVerdict)
	if status == "" {
		status = "none"
	}
	if p2.DowngradeDetected && status == "none" {
		return "downgrade_detected"
	}
	return status
}

func isBlockingMiddleboxVerdict(verdict string) bool {
	switch verdict {
	case "middlebox_mtu_intolerance",
		"pqc_codepoint_intolerance",
		"downgrade_detected",
		"pqc_rejected_tls_alert",
		"quic_udp_fragmentation_drop",
		"quic_anti_amplification_stall":
		return true
	default:
		return false
	}
}

func isMiddleboxBlocked(mbStatus string, p2 *schema.Pass2Result) bool {
	if isBlockingMiddleboxVerdict(mbStatus) {
		return true
	}
	if p2 != nil && (p2.DowngradeDetected || isBlockingMiddleboxVerdict(strings.TrimSpace(p2.MiddleboxVerdict))) {
		return true
	}
	return false
}

func gradeTLSKEX(version, curve, cipher string) string {
	return nistpolicy.Default().EvalTLSKEX(version, curve, cipher, time.Now().UTC()).Grade
}

func gradeCert(c schema.CertRecord) string {
	return nistpolicy.Default().EvalCert(c, time.Now().UTC()).Grade
}

func gradeSSHKEX(activeKEX string) string {
	return nistpolicy.Default().EvalSSHKEX(activeKEX, time.Now().UTC()).Grade
}

func gradeSSHHostKey(algo string, bits int) string {
	return nistpolicy.Default().EvalSSHHostKey(algo, bits, time.Now().UTC()).Grade
}

func isSSHCertAlgo(algo string) bool {
	return strings.HasSuffix(algo, "-cert-v01@openssh.com") ||
		strings.HasSuffix(algo, "-cert-v01@golang.org") ||
		strings.HasSuffix(algo, "-cert")
}

func gradeSSHCA(caAlgo string, caBits int) string {
	return nistpolicy.Default().EvalSSHCA(caAlgo, caBits, time.Now().UTC()).Grade
}

func isCNSA2SSHCipher(c string) bool {
	switch c {
	case "aes256-gcm@openssh.com", "AEAD_AES_256_GCM", "aes256-ctr":
		return true
	default:
		return false
	}
}

func checkSSHCNSA2Ciphers(ciphers []string) string {
	if len(ciphers) == 0 {
		return "SSH server advertised no symmetric ciphers (CNSA 2.0 requires AES-256-only ciphers)"
	}
	hasApproved := false
	var disallowed []string
	for _, raw := range ciphers {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		if isCNSA2SSHCipher(c) {
			hasApproved = true
		} else {
			disallowed = append(disallowed, c)
		}
	}
	slices.Sort(disallowed)
	disallowed = slices.Compact(disallowed)
	if !hasApproved && len(disallowed) == 0 {
		return "SSH server advertised no symmetric ciphers (CNSA 2.0 requires AES-256-only ciphers)"
	}
	if !hasApproved {
		return "SSH server does not advertise CNSA 2.0 AES-256 ciphers (observed " + strings.Join(disallowed, ", ") + ")"
	}
	if len(disallowed) > 0 {
		return "SSH server advertises non-CNSA 2.0 ciphers (" + strings.Join(disallowed, ", ") + ")"
	}
	return ""
}

func isCNSA2SSHMAC(m string) bool {
	switch m {
	case "hmac-sha2-512", "hmac-sha2-512-etm@openssh.com",
		"hmac-sha2-384", "hmac-sha2-384-etm@openssh.com":
		return true
	default:
		return false
	}
}

func checkSSHCNSA2MACs(ciphers, macs []string) string {
	offersCTR := false
	for _, raw := range ciphers {
		if strings.TrimSpace(raw) == "aes256-ctr" {
			offersCTR = true
			break
		}
	}
	if !offersCTR {
		return ""
	}
	hasApproved := false
	var disallowed []string
	for _, raw := range macs {
		m := strings.TrimSpace(raw)
		if m == "" {
			continue
		}
		if isCNSA2SSHMAC(m) {
			hasApproved = true
		} else {
			disallowed = append(disallowed, m)
		}
	}
	slices.Sort(disallowed)
	disallowed = slices.Compact(disallowed)
	if !hasApproved && len(disallowed) == 0 {
		return "SSH server offers non-AEAD aes256-ctr with no MACs advertised (CNSA 2.0 requires SHA-384/SHA-512 HMAC-only MACs)"
	}
	if !hasApproved {
		return "SSH server offers non-AEAD aes256-ctr without CNSA 2.0 SHA-384/SHA-512 MACs (observed " + strings.Join(disallowed, ", ") + ")"
	}
	if len(disallowed) > 0 {
		return "SSH server offers non-AEAD aes256-ctr with non-CNSA 2.0 MACs (" + strings.Join(disallowed, ", ") + ")"
	}
	return ""
}

func weakerAuth(a, b string) string {
	if authRank(a) <= authRank(b) {
		return a
	}
	return b
}

func authRank(g string) int {
	switch g {
	case AuthCNSA20:
		return 5
	case AuthPQCNIST:
		return 4
	case AuthClassicalStr:
		return 3
	case AuthClassicalDeprecated:
		return 2
	case AuthClassicalWeak:
		return 1
	default:
		return 0
	}
}

func isNISTPQCKEX(k string) bool {
	return k == KEXCNSA20 || k == KEXHybridNIST
}

func isPQCKEX(k string) bool {
	return k == KEXCNSA20 || k == KEXHybridNIST || k == KEXHybridNonNIST
}

func isPQCAuth(a string) bool {
	return a == AuthCNSA20 || a == AuthPQCNIST
}

func combineReadiness(kex, chainAuth string, chainVerified, mbBlocked, cnsa2Compliant bool) string {
	if mbBlocked {
		return ReadinessBlockedMB
	}
	if kex == KEXCNSA20 && chainAuth == AuthCNSA20 && chainVerified && cnsa2Compliant {
		return ReadinessCNSA20
	}
	if isNISTPQCKEX(kex) && isPQCAuth(chainAuth) && chainVerified {
		return ReadinessHybridFull
	}
	if isPQCKEX(kex) {
		return ReadinessPartialKEX
	}
	if isPQCAuth(chainAuth) && chainVerified {
		return ReadinessPartialAuth
	}
	if kex == KEXUnknown && chainAuth == AuthUnknown {
		return ReadinessError
	}
	return ReadinessNone
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
