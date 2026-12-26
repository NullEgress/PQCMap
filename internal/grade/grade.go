package grade

import (
	"slices"
	"strings"

	"github.com/shade/pqcmap/internal/detect"
	"github.com/shade/pqcmap/internal/schema"
)

// KEX grade constants.
const (
	KEXCNSA20        = "CNSA_2_0"
	KEXHybridNIST    = "HYBRID_NIST"
	KEXHybridNonNIST = "HYBRID_NON_NIST"
	KEXClassicalStr  = "CLASSICAL_STRONG"
	KEXClassicalWeak = "CLASSICAL_WEAK"
	KEXUnknown       = "UNKNOWN"
)

// Authentication grade constants (leaf and chain weakest link).
const (
	AuthCNSA20        = "CNSA_2_0"
	AuthPQCNIST       = "PQC_NIST"
	AuthClassicalStr  = "CLASSICAL_STRONG"
	AuthClassicalWeak = "CLASSICAL_WEAK"
	AuthUnknown       = "UNKNOWN"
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

// Evaluate computes independent KEX, leaf-auth, chain-auth, overall readiness, and CNSA 2.0 gaps.
// Invariant: g.CNSA2Compliant == (g.PQCReadiness == ReadinessCNSA20).
func Evaluate(rec *schema.ScanRecord) schema.GradingResult {
	switch rec.Target.Protocol {
	case detect.ProtocolTLS:
		return evaluateTLS(rec)
	case detect.ProtocolSSH:
		return evaluateSSH(rec)
	default:
		return schema.GradingResult{
			KEXGrade:        KEXUnknown,
			AuthGrade:       AuthUnknown,
			ChainAuthGrade:  AuthUnknown,
			PQCReadiness:    ReadinessError,
			MiddleboxStatus: "none",
			Notes:           []string{"unsupported protocol for grading"},
		}
	}
}

func evaluateTLS(rec *schema.ScanRecord) schema.GradingResult {
	g := schema.GradingResult{
		KEXGrade:        KEXUnknown,
		AuthGrade:       AuthUnknown,
		ChainAuthGrade:  AuthUnknown,
		PQCReadiness:    ReadinessError,
		MiddleboxStatus: "none",
	}

	if rec.Pass1Classical.Status != "ok" || rec.Pass1Classical.TLS == nil {
		if rec.Pass2PQC != nil && isMiddleboxBlocked(rec.Pass2PQC.MiddleboxVerdict, rec.Pass2PQC) {
			g.MiddleboxStatus = resolveMiddleboxStatus(rec.Pass2PQC)
			g.PQCReadiness = ReadinessBlockedMB
			g.CNSA2Gaps = append(g.CNSA2Gaps, "middlebox interference detected ("+g.MiddleboxStatus+")")
		}
		g.Notes = append(g.Notes, "pass 1 classical TLS probe did not succeed")
		return g
	}

	activeVersion := rec.Pass1Classical.TLS.Version
	activeCipher := rec.Pass1Classical.TLS.CipherSuite
	activeCurve := rec.Pass1Classical.TLS.CurveID
	pass2OK := rec.Pass2PQC != nil && rec.Pass2PQC.Status == "ok" && !rec.Pass2PQC.DowngradeDetected

	if rec.Pass2PQC != nil {
		g.MiddleboxStatus = resolveMiddleboxStatus(rec.Pass2PQC)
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

	g.KEXGrade = gradeTLSKEX(activeVersion, activeCurve, activeCipher)
	if pass2OK && rec.Pass2PQC.CNSA2KEXSupported && activeVersion == "TLS 1.3" {
		g.KEXGrade = KEXCNSA20
	}

	if len(rec.Certificates) > 0 {
		g.AuthGrade = gradeCert(rec.Certificates[0])
		g.ChainAuthGrade = g.AuthGrade
		for _, cert := range rec.Certificates[1:] {
			cg := gradeCert(cert)
			g.ChainAuthGrade = weakerAuth(g.ChainAuthGrade, cg)
		}
	}

	mbBlocked := isMiddleboxBlocked(g.MiddleboxStatus, rec.Pass2PQC)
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
	}
	return g
}

func evaluateSSH(rec *schema.ScanRecord) schema.GradingResult {
	g := schema.GradingResult{
		KEXGrade:        KEXUnknown,
		AuthGrade:       AuthUnknown,
		ChainAuthGrade:  AuthUnknown,
		PQCReadiness:    ReadinessError,
		MiddleboxStatus: "none",
	}

	if rec.Pass1Classical.Status != "ok" || rec.Pass1Classical.SSH == nil {
		if rec.Pass2PQC != nil && isMiddleboxBlocked(rec.Pass2PQC.MiddleboxVerdict, rec.Pass2PQC) {
			g.MiddleboxStatus = resolveMiddleboxStatus(rec.Pass2PQC)
			g.PQCReadiness = ReadinessBlockedMB
			g.CNSA2Gaps = append(g.CNSA2Gaps, "SSH middlebox interference detected ("+g.MiddleboxStatus+")")
		}
		g.Notes = append(g.Notes, "pass 1 SSH discovery did not succeed")
		return g
	}
	info := rec.Pass1Classical.SSH

	activeKEX := info.NegotiatedKEX
	if rec.Pass2PQC != nil {
		g.MiddleboxStatus = resolveMiddleboxStatus(rec.Pass2PQC)
		if rec.Pass2PQC.Status == "ok" && !rec.Pass2PQC.DowngradeDetected && rec.Pass2PQC.NegotiatedSSHKEX != "" {
			activeKEX = rec.Pass2PQC.NegotiatedSSHKEX
		}
	}

	g.KEXGrade = gradeSSHKEX(activeKEX)
	g.AuthGrade = gradeSSHHostKey(info.NegotiatedHostKeyAlgo, info.HostKeyBits)
	g.ChainAuthGrade = g.AuthGrade
	if info.HostKeyCAAlgo != "" {
		caAuth := gradeSSHCA(info.HostKeyCAAlgo, info.HostKeyCABits)
		g.ChainAuthGrade = weakerAuth(g.AuthGrade, caAuth)
	} else if isSSHCertAlgo(info.NegotiatedHostKeyAlgo) {
		g.ChainAuthGrade = weakerAuth(g.AuthGrade, AuthUnknown)
	}

	mbBlocked := isMiddleboxBlocked(g.MiddleboxStatus, rec.Pass2PQC)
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
	}
	if g.KEXGrade == KEXHybridNIST {
		g.Notes = append(g.Notes, "SSH negotiates mlkem768x25519-sha256 (NIST hybrid); ML-DSA-87 SSH host-key auth not yet standardized")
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

func isMiddleboxBlocked(mbStatus string, p2 *schema.Pass2Result) bool {
	if mbStatus == "middlebox_mtu_intolerance" ||
		mbStatus == "pqc_codepoint_intolerance" ||
		mbStatus == "downgrade_detected" ||
		mbStatus == "pqc_rejected_tls_alert" {
		return true
	}
	if p2 != nil && (p2.DowngradeDetected ||
		p2.MiddleboxVerdict == "middlebox_mtu_intolerance" ||
		p2.MiddleboxVerdict == "pqc_codepoint_intolerance" ||
		p2.MiddleboxVerdict == "downgrade_detected" ||
		p2.MiddleboxVerdict == "pqc_rejected_tls_alert") {
		return true
	}
	return false
}

func gradeTLSKEX(version, curve, cipher string) string {
	// Closed positive allowlist: all PQC/hybrid groups require TLS 1.3; classical strong requires >= TLS 1.2.
	if version != "TLS 1.3" && version != "TLS 1.2" {
		return KEXClassicalWeak
	}
	switch curve {
	case "SecP384r1MLKEM1024", "MLKEM1024":
		if version == "TLS 1.3" {
			return KEXCNSA20
		}
		return KEXClassicalWeak
	case "X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768":
		if version == "TLS 1.3" {
			return KEXHybridNIST
		}
		return KEXClassicalWeak
	case "X25519Kyber768Draft00", "SecP256r1Kyber768Draft00", "X25519Kyber512Draft00",
		"Kyber768", "Kyber1024", "Kyber512", "MLKEM512":
		if version == "TLS 1.3" {
			return KEXHybridNonNIST
		}
		return KEXClassicalWeak
	case "NONE", "":
		return KEXClassicalWeak
	case "X25519", "CurveP256", "CurveP384", "CurveP521",
		"secp256r1", "secp384r1", "secp521r1", "x25519", "x448":
		c := strings.TrimSpace(cipher)
		if c == "" {
			return KEXUnknown
		}
		if !isStrongTLSAEADCipher(c) {
			return KEXClassicalWeak
		}
		return KEXClassicalStr
	default:
		return KEXUnknown
	}
}

// isStrongTLSAEADCipher enforces a closed positive allowlist over modern forward-secret AEAD
// TLS 1.2 and TLS 1.3 cipher suites matching Go crypto/tls CipherSuiteName values.
func isStrongTLSAEADCipher(cipher string) bool {
	switch cipher {
	case "TLS_AES_256_GCM_SHA384",
		"TLS_AES_128_GCM_SHA256",
		"TLS_CHACHA20_POLY1305_SHA256",
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
		"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305",
		"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
		"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305",
		"TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
		"TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
		"TLS_DHE_RSA_WITH_CHACHA20_POLY1305":
		return true
	default:
		return false
	}
}

func gradeCert(c schema.CertRecord) string {
	pk := strings.ToUpper(strings.TrimSpace(c.PublicKeyAlgorithm))
	param := strings.ToUpper(strings.TrimSpace(c.PublicKeyParam))
	sigGrade := gradeSigOnly(strings.ToUpper(strings.TrimSpace(c.SignatureAlgorithm)))

	var pkGrade string
	switch pk {
	case "ML-DSA-87":
		pkGrade = AuthCNSA20
	case "ML-DSA-65", "ML-DSA-44":
		pkGrade = AuthPQCNIST
	case "RSA":
		if c.PublicKeyBits <= 0 {
			pkGrade = AuthUnknown
		} else if c.PublicKeyBits < 2048 {
			pkGrade = AuthClassicalWeak
		} else {
			pkGrade = AuthClassicalStr
		}
	case "ECDSA":
		if c.PublicKeyBits <= 0 {
			pkGrade = AuthUnknown
		} else if c.PublicKeyBits < 256 {
			pkGrade = AuthClassicalWeak
		} else {
			pkGrade = AuthClassicalStr
		}
	case "ED25519":
		pkGrade = AuthClassicalStr
	case "DSA":
		pkGrade = AuthClassicalWeak
	case "", "UNKNOWN", "UNKNOWNPUBLICKEYALGORITHM", "ML-DSA":
		switch param {
		case "ML-DSA-87":
			pkGrade = AuthCNSA20
		case "ML-DSA-65", "ML-DSA-44":
			pkGrade = AuthPQCNIST
		default:
			pkGrade = AuthUnknown
		}
	default:
		pkGrade = AuthUnknown
	}
	return weakerAuth(pkGrade, sigGrade)
}

func gradeSigOnly(sigUpper string) string {
	// Closed positive allowlist over X.509 signature algorithms.
	switch sigUpper {
	case "ML-DSA-87", "MLDSA87":
		return AuthCNSA20
	case "ML-DSA-65", "MLDSA65", "ML-DSA-44", "MLDSA44":
		return AuthPQCNIST
	case "SHA256WITHRSA", "SHA384WITHRSA", "SHA512WITHRSA",
		"SHA256-RSA", "SHA384-RSA", "SHA512-RSA",
		"SHA256WITHRSAPSS", "SHA384WITHRSAPSS", "SHA512WITHRSAPSS",
		"SHA256-RSAPSS", "SHA384-RSAPSS", "SHA512-RSAPSS",
		"ECDSAWITHSHA256", "ECDSAWITHSHA384", "ECDSAWITHSHA512",
		"ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512",
		"PUREED25519", "ED25519":
		return AuthClassicalStr
	case "MD2WITHRSA", "MD5WITHRSA", "MD2-RSA", "MD5-RSA",
		"SHA1WITHRSA", "SHA1-RSA", "SHA-1WITHRSA",
		"DSAWITHSHA1", "DSA-SHA1", "DSAWITHSHA256", "DSA-SHA256",
		"ECDSAWITHSHA1", "ECDSA-SHA1", "ECDSA-SHA-1":
		return AuthClassicalWeak
	default:
		if strings.Contains(sigUpper, "MD2") || strings.Contains(sigUpper, "MD5") ||
			strings.Contains(sigUpper, "SHA1") || strings.Contains(sigUpper, "SHA-1") {
			return AuthClassicalWeak
		}
		return AuthUnknown
	}
}

// gradeSSHKEX grades strictly negotiated SSH key exchange methods against a closed
// positive IANA/RFC allowlist (RFC 10042, RFC 9941, RFC 8731, RFC 8268, RFC 5656).
// Unnegotiated advertised KEX lists are never used to promote KEXGrade.
func gradeSSHKEX(activeKEX string) string {
	switch activeKEX {
	case "mlkem1024nistp384-sha384":
		return KEXCNSA20
	case "mlkem768x25519-sha256", "mlkem768nistp256-sha256":
		return KEXHybridNIST
	case "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com":
		return KEXHybridNonNIST
	case "curve25519-sha256", "curve25519-sha256@libssh.org",
		"curve448-sha512",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group14-sha256", "diffie-hellman-group15-sha512",
		"diffie-hellman-group16-sha512", "diffie-hellman-group17-sha512",
		"diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha256":
		return KEXClassicalStr
	case "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
		"diffie-hellman-group-exchange-sha1":
		return KEXClassicalWeak
	default:
		return KEXUnknown
	}
}

// gradeSSHHostKey grades strictly negotiated SSH host-key algorithms against a closed
// positive IANA/FIPS/OpenSSH allowlist. Unnegotiated advertised host-key lists are never
// promoted, and RSA host keys without captured modulus bit length (bits <= 0) grade UNKNOWN.
func gradeSSHHostKey(algo string, bits int) string {
	switch algo {
	case "ssh-mldsa-87", "ssh-mldsa-87-cert-v01@golang.org":
		return AuthCNSA20
	case "ssh-mldsa-65", "ssh-mldsa-65-cert-v01@golang.org",
		"ssh-mldsa-44", "ssh-mldsa-44-cert-v01@golang.org",
		"ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519-cert",
		"ssh-mldsa87-p384":
		return AuthPQCNIST
	case "ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com",
		"sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519-cert-v01@openssh.com",
		"ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256-cert-v01@openssh.com",
		"sk-ecdsa-sha2-nistp256@openssh.com", "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
		"ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384-cert-v01@openssh.com",
		"ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521-cert-v01@openssh.com":
		return AuthClassicalStr
	case "rsa-sha2-256", "rsa-sha2-256-cert-v01@openssh.com",
		"rsa-sha2-512", "rsa-sha2-512-cert-v01@openssh.com":
		if bits <= 0 {
			return AuthUnknown
		}
		if bits < 2048 {
			return AuthClassicalWeak
		}
		return AuthClassicalStr
	case "ssh-rsa", "ssh-rsa-cert-v01@openssh.com":
		if bits <= 0 {
			return AuthUnknown
		}
		return AuthClassicalWeak
	case "ssh-dss", "ssh-dss-cert-v01@openssh.com":
		return AuthClassicalWeak
	default:
		return AuthUnknown
	}
}

func isSSHCertAlgo(algo string) bool {
	return strings.HasSuffix(algo, "-cert-v01@openssh.com") ||
		strings.HasSuffix(algo, "-cert-v01@golang.org") ||
		strings.HasSuffix(algo, "-cert")
}

func gradeSSHCA(caAlgo string, caBits int) string {
	if keyPart, sigPart, hasPair := strings.Cut(caAlgo, "+"); hasPair {
		// Only RFC 8332 RSA key+signature pairs are valid composite CA descriptors;
		// mismatched non-RSA keyType+sigFmt pairs fail closed to AuthUnknown.
		if keyPart == "ssh-rsa" && (sigPart == "rsa-sha2-256" || sigPart == "rsa-sha2-512" || sigPart == "ssh-rsa") {
			return gradeSSHHostKey(sigPart, caBits)
		}
		return AuthUnknown
	}
	if isSSHCertAlgo(caAlgo) {
		return AuthUnknown
	}
	return gradeSSHHostKey(caAlgo, caBits)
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
		return 4
	case AuthPQCNIST:
		return 3
	case AuthClassicalStr:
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
