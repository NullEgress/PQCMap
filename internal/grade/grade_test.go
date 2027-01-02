package grade

import (
	"slices"
	"strings"
	"testing"

	"github.com/NullEgress/PQCMap/internal/detect"
	"github.com/NullEgress/PQCMap/internal/schema"
)

func TestEvaluateTLSMatrix(t *testing.T) {
	cases := []struct {
		name         string
		version      string
		cipher       string
		p1Curve      string
		p2           *schema.Pass2Result
		certs        []schema.CertRecord
		wantKEX      string
		wantAuth     string
		wantChain    string
		wantReady    string
		wantCNSA2    bool
	}{
		{
			name:    "cnsa2_full_ready",
			version: "TLS 1.3", cipher: "TLS_AES_256_GCM_SHA384", p1Curve: "X25519",
			p2: &schema.Pass2Result{
				Status: "ok", NegotiatedVersion: "TLS 1.3",
				NegotiatedCipherSuite: "TLS_AES_256_GCM_SHA384",
				NegotiatedCurveID:     "SecP384r1MLKEM1024",
				CNSA2KEXSupported:     true, MiddleboxVerdict: "none",
			},
			certs: []schema.CertRecord{
				{Position: 0, PublicKeyAlgorithm: "ML-DSA-87", SignatureAlgorithm: "ML-DSA-87"},
				{Position: 1, PublicKeyAlgorithm: "ML-DSA-87", SignatureAlgorithm: "ML-DSA-87"},
			},
			wantKEX: KEXCNSA20, wantAuth: AuthCNSA20, wantChain: AuthCNSA20,
			wantReady: ReadinessCNSA20, wantCNSA2: true,
		},
		{
			name:    "partial_kex_only_hybrid_with_rsa_cert",
			version: "TLS 1.3", cipher: "TLS_AES_128_GCM_SHA256", p1Curve: "X25519",
			p2: &schema.Pass2Result{
				Status: "ok", NegotiatedVersion: "TLS 1.3",
				NegotiatedCipherSuite: "TLS_AES_128_GCM_SHA256",
				NegotiatedCurveID:     "X25519MLKEM768",
				MiddleboxVerdict:      "none",
			},
			certs: []schema.CertRecord{
				{Position: 0, PublicKeyAlgorithm: "RSA", PublicKeyBits: 2048, SignatureAlgorithm: "SHA256WithRSA"},
			},
			wantKEX: KEXHybridNIST, wantAuth: AuthClassicalStr, wantChain: AuthClassicalStr,
			wantReady: ReadinessPartialKEX, wantCNSA2: false,
		},
		{
			name:    "weakest_link_chain_downgrades_mldsa_leaf",
			version: "TLS 1.3", cipher: "TLS_AES_256_GCM_SHA384", p1Curve: "X25519",
			p2: &schema.Pass2Result{
				Status: "ok", NegotiatedVersion: "TLS 1.3",
				NegotiatedCipherSuite: "TLS_AES_256_GCM_SHA384",
				NegotiatedCurveID:     "SecP384r1MLKEM1024",
				CNSA2KEXSupported:     true, MiddleboxVerdict: "none",
			},
			certs: []schema.CertRecord{
				{Position: 0, PublicKeyAlgorithm: "ML-DSA-87", SignatureAlgorithm: "ML-DSA-87"},
				{Position: 1, PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 256, SignatureAlgorithm: "ECDSAWithSHA256"},
			},
			wantKEX: KEXCNSA20, wantAuth: AuthCNSA20, wantChain: AuthClassicalDeprecated,
			wantReady: ReadinessPartialKEX, wantCNSA2: false,
		},
		{
			name:    "blocked_middlebox_mtu",
			version: "TLS 1.3", cipher: "TLS_AES_256_GCM_SHA384", p1Curve: "X25519",
			p2: &schema.Pass2Result{
				Status: "timeout", MiddleboxVerdict: "middlebox_mtu_intolerance",
			},
			certs: []schema.CertRecord{
				{Position: 0, PublicKeyAlgorithm: "ML-DSA-87", SignatureAlgorithm: "ML-DSA-87"},
			},
			wantKEX: KEXClassicalDeprecated, wantAuth: AuthCNSA20, wantChain: AuthCNSA20,
			wantReady: ReadinessBlockedMB, wantCNSA2: false,
		},
		{
			name:    "classical_tls12_none",
			version: "TLS 1.2", cipher: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", p1Curve: "CurveP256",
			certs: []schema.CertRecord{
				{Position: 0, PublicKeyAlgorithm: "RSA", PublicKeyBits: 1024, SignatureAlgorithm: "SHA1WithRSA"},
			},
			wantKEX: KEXClassicalDeprecated, wantAuth: AuthClassicalWeak, wantChain: AuthClassicalWeak,
			wantReady: ReadinessNone, wantCNSA2: false,
		},
		{
			name:    "cnsa2_kex_and_mldsa87_with_aes128_downgrades_readiness",
			version: "TLS 1.3", cipher: "TLS_AES_128_GCM_SHA256", p1Curve: "X25519",
			p2: &schema.Pass2Result{
				Status: "ok", NegotiatedVersion: "TLS 1.3",
				NegotiatedCipherSuite: "TLS_AES_128_GCM_SHA256",
				NegotiatedCurveID:     "SecP384r1MLKEM1024",
				CNSA2KEXSupported:     true, MiddleboxVerdict: "none",
			},
			certs: []schema.CertRecord{
				{Position: 0, PublicKeyAlgorithm: "ML-DSA-87", SignatureAlgorithm: "ML-DSA-87"},
			},
			wantKEX: KEXCNSA20, wantAuth: AuthCNSA20, wantChain: AuthCNSA20,
			wantReady: ReadinessHybridFull, wantCNSA2: false,
		},
		{
			name:    "hybrid_full_mldsa65",
			version: "TLS 1.3", cipher: "TLS_AES_256_GCM_SHA384", p1Curve: "X25519",
			p2: &schema.Pass2Result{
				Status: "ok", NegotiatedVersion: "TLS 1.3",
				NegotiatedCipherSuite: "TLS_AES_256_GCM_SHA384",
				NegotiatedCurveID:     "X25519MLKEM768",
				MiddleboxVerdict:      "none",
			},
			certs: []schema.CertRecord{
				{Position: 0, PublicKeyAlgorithm: "ML-DSA-65", SignatureAlgorithm: "ML-DSA-65"},
			},
			wantKEX: KEXHybridNIST, wantAuth: AuthPQCNIST, wantChain: AuthPQCNIST,
			wantReady: ReadinessHybridFull, wantCNSA2: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &schema.ScanRecord{
				Target: schema.TargetInfo{Protocol: detect.ProtocolTLS},
				Pass1Classical: schema.Pass1Result{
					Status: "ok",
					TLS: &schema.TLSInfo{
						Version: tc.version, CipherSuite: tc.cipher, CurveID: tc.p1Curve, ChainVerified: true,
					},
				},
				Pass2PQC:     tc.p2,
				Certificates: tc.certs,
			}
			got := Evaluate(rec)
			if got.KEXGrade != tc.wantKEX || got.AuthGrade != tc.wantAuth || got.ChainAuthGrade != tc.wantChain ||
				got.PQCReadiness != tc.wantReady || got.CNSA2Compliant != tc.wantCNSA2 {
				t.Fatalf("got %+v; want kex=%s auth=%s chain=%s ready=%s cnsa2=%v",
					got, tc.wantKEX, tc.wantAuth, tc.wantChain, tc.wantReady, tc.wantCNSA2)
			}
		})
	}
}

func TestEvaluateSSHGrades(t *testing.T) {
	rec := &schema.ScanRecord{
		Target: schema.TargetInfo{Protocol: detect.ProtocolSSH},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			SSH: &schema.SSHInfo{
				Banner:                "SSH-2.0-OpenSSH_10.0",
				NegotiatedKEX:         "curve25519-sha256",
				NegotiatedHostKeyAlgo: "ssh-ed25519",
				ServerKEXAdvertised:   []string{"mlkem768x25519-sha256", "curve25519-sha256"},
			},
		},
		Pass2PQC: &schema.Pass2Result{
			Status: "ok", NegotiatedSSHKEX: "mlkem768x25519-sha256", MiddleboxVerdict: "none",
		},
	}
	g := Evaluate(rec)
	if g.KEXGrade != KEXHybridNIST || g.AuthGrade != AuthClassicalDeprecated || g.PQCReadiness != ReadinessPartialKEX || g.CNSA2Compliant {
		t.Fatalf("unexpected SSH grading: %+v", g)
	}
	if g.NISTTransition == nil || g.NISTTransition.KEXStatus != "acceptable_hybrid" || !g.NISTTransition.HybridExceptionApplied || g.NISTTransition.AuthStatus != "deprecated" {
		t.Fatalf("unexpected SSH NIST transition metadata: %+v", g.NISTTransition)
	}

	// rsa-sha2-512 with 4096-bit key must grade CLASSICAL_STRONG (not weak), draft kyber non-NIST,
	// and unverified cert chain must never be cnsa2_compliant (B-04, B-05).
	rsaSSH := Evaluate(&schema.ScanRecord{
		Target: schema.TargetInfo{Protocol: detect.ProtocolSSH},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			SSH:    &schema.SSHInfo{NegotiatedKEX: "curve25519-sha256", NegotiatedHostKeyAlgo: "rsa-sha2-512", HostKeyBits: 4096},
		},
	})
	if rsaSSH.AuthGrade != AuthClassicalStr {
		t.Fatalf("expected 4096-bit rsa-sha2-512 CLASSICAL_STRONG, got %s", rsaSSH.AuthGrade)
	}

	unverified := Evaluate(&schema.ScanRecord{
		Target: schema.TargetInfo{Protocol: detect.ProtocolTLS},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			TLS:    &schema.TLSInfo{Version: "TLS 1.3", CipherSuite: "TLS_AES_256_GCM_SHA384", CurveID: "X25519", ChainVerified: false},
		},
		Pass2PQC: &schema.Pass2Result{
			Status: "ok", NegotiatedVersion: "TLS 1.3", NegotiatedCipherSuite: "TLS_AES_256_GCM_SHA384",
			NegotiatedCurveID: "SecP384r1MLKEM1024", CNSA2KEXSupported: true, MiddleboxVerdict: "none",
		},
		Certificates: []schema.CertRecord{{Position: 0, PublicKeyAlgorithm: "ML-DSA-87", SignatureAlgorithm: "ML-DSA-87"}},
	})
	if unverified.CNSA2Compliant || unverified.PQCReadiness == ReadinessCNSA20 {
		t.Fatalf("unverified chain must never be CNSA_2_0_READY: %+v", unverified)
	}

	if got := gradeTLSKEX("TLS 1.3", "X25519Kyber768Draft00", "TLS_AES_256_GCM_SHA384"); got != KEXHybridNonNIST {
		t.Fatalf("expected draft kyber HYBRID_NON_NIST, got %s", got)
	}
	if got := gradeCert(schema.CertRecord{PublicKeyAlgorithm: "RSA", PublicKeyBits: 2048, SignatureAlgorithm: "SHA-1WithRSA"}); got != AuthClassicalWeak {
		t.Fatalf("expected SHA-1WithRSA CLASSICAL_WEAK, got %s", got)
	}
	if got := gradeCert(schema.CertRecord{PublicKeyAlgorithm: "RSA", PublicKeyBits: 2048, SignatureAlgorithm: "UNKNOWN"}); got != AuthUnknown {
		t.Fatalf("expected UNKNOWN sig algorithm AuthUnknown, got %s", got)
	}
}

func TestStrictTLSAndSSHAllowlistsAndReadinessGates(t *testing.T) {
	// P1-03: HYBRID_NIST_FULL strictly requires kex in {CNSA_2_0, HYBRID_NIST} AND verified chain.
	for _, tc := range []struct {
		name          string
		kex           string
		auth          string
		chainVerified bool
		wantReady     string
	}{
		{"non_nist_kex_pqc_nist_auth", KEXHybridNonNIST, AuthPQCNIST, true, ReadinessPartialKEX},
		{"non_nist_kex_cnsa2_auth", KEXHybridNonNIST, AuthCNSA20, true, ReadinessPartialKEX},
		{"unverified_cnsa2_chain", KEXCNSA20, AuthCNSA20, false, ReadinessPartialKEX},
		{"unverified_hybrid_chain", KEXHybridNIST, AuthPQCNIST, false, ReadinessPartialKEX},
		{"verified_hybrid_full", KEXHybridNIST, AuthPQCNIST, true, ReadinessHybridFull},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := combineReadiness(tc.kex, tc.auth, tc.chainVerified, false, false)
			if got == ReadinessHybridFull && (!tc.chainVerified || tc.kex == KEXHybridNonNIST) {
				t.Fatalf("must not award HYBRID_NIST_FULL for %+v", tc)
			}
			if got != tc.wantReady {
				t.Fatalf("got %s, want %s", got, tc.wantReady)
			}
		})
	}

	// P1-03: gradeTLSKEX closed positive allowlist (no substring fallbacks; PQC requires TLS 1.3).
	for _, tc := range []struct {
		version string
		curve   string
		cipher  string
		want    string
	}{
		{"TLS 1.3", "fake-mlkem1024-weak", "TLS_AES_256_GCM_SHA384", KEXUnknown},
		{"TLS 1.3", "fake-mlkem768", "TLS_AES_256_GCM_SHA384", KEXUnknown},
		{"TLS 1.3", "evil-kyber-999", "TLS_AES_256_GCM_SHA384", KEXUnknown},
		{"TLS 1.2", "X25519Kyber768Draft00", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", KEXClassicalWeak},
		{"TLS 1.2", "fake-kyber", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", KEXUnknown},
		{"TLS 1.2", "SecP384r1MLKEM1024", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", KEXClassicalWeak},
		{"TLS 1.3", "SecP384r1MLKEM1024", "TLS_AES_256_GCM_SHA384", KEXCNSA20},
		{"TLS 1.3", "X25519MLKEM768", "TLS_AES_256_GCM_SHA384", KEXHybridNIST},
		{"TLS 1.3", "X25519Kyber768Draft00", "TLS_AES_256_GCM_SHA384", KEXHybridNonNIST},
	} {
		if got := gradeTLSKEX(tc.version, tc.curve, tc.cipher); got != tc.want {
			t.Errorf("gradeTLSKEX(%q, %q) = %s, want %s", tc.version, tc.curve, got, tc.want)
		}
	}

	// P1-02: SSH closed positive allowlist, no unnegotiated promotion, and RSA bits==0 -> UNKNOWN.
	spoofedSSH := Evaluate(&schema.ScanRecord{
		Target: schema.TargetInfo{Protocol: detect.ProtocolSSH},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			SSH: &schema.SSHInfo{
				ServerKEXAdvertised: []string{"mlkem768x25519-sha256"},
				ServerHostKeyAlgos:  []string{"mldsa87-spoof", "ssh-mldsa-87"},
			},
		},
	})
	if spoofedSSH.KEXGrade != KEXUnknown || spoofedSSH.AuthGrade != AuthUnknown || spoofedSSH.PQCReadiness == ReadinessHybridFull {
		t.Fatalf("unnegotiated SSH must not promote grades/readiness: %+v", spoofedSSH)
	}

	for _, tc := range []struct {
		algo string
		bits int
		want string
	}{
		{"mldsa87-spoof", 0, AuthUnknown},
		{"ssh-mldsa-87", 0, AuthCNSA20},
		{"ssh-mldsa-65", 0, AuthPQCNIST},
		{"ssh-rsa", 0, AuthUnknown},
		{"rsa-sha2-256", 0, AuthUnknown},
		{"rsa-sha2-512", 0, AuthUnknown},
		{"ssh-rsa", 2048, AuthClassicalWeak},
		{"rsa-sha2-256", 1024, AuthClassicalWeak},
		{"rsa-sha2-512", 2048, AuthClassicalStr},
		{"ecdsa-sha2-nistp384", 384, AuthClassicalStr},
		{"ssh-ed25519-cert-v01@openssh.com", 255, AuthClassicalDeprecated},
		{"sk-ssh-ed25519@openssh.com", 255, AuthClassicalDeprecated},
		{"sk-ecdsa-sha2-nistp256@openssh.com", 256, AuthClassicalDeprecated},
	} {
		if got := gradeSSHHostKey(tc.algo, tc.bits); got != tc.want {
			t.Errorf("gradeSSHHostKey(%q, %d) = %s, want %s", tc.algo, tc.bits, got, tc.want)
		}
	}

	for _, tc := range []struct {
		kex  string
		want string
	}{
		{"mlkem1024nistp384-sha384", KEXCNSA20},
		{"mlkem768x25519-sha256", KEXHybridNIST},
		{"mlkem768nistp256-sha256", KEXHybridNIST},
		{"sntrup761x25519-sha512", KEXHybridNonNIST},
		{"sntrup761x25519-sha512@openssh.com", KEXHybridNonNIST},
		{"fake-mlkem1024-spoof", KEXUnknown},
		{"sntrup761x25519-spoof", KEXUnknown},
	} {
		if got := gradeSSHKEX(tc.kex); got != tc.want {
			t.Errorf("gradeSSHKEX(%q) = %s, want %s", tc.kex, got, tc.want)
		}
	}

	// P1-04: explicit cnsa2_gaps distinguishing dual-cipher vs AES-256-incapable servers.
	tr, fl := true, false
	dualCipher := Evaluate(&schema.ScanRecord{
		Target: schema.TargetInfo{Protocol: detect.ProtocolTLS},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			TLS:    &schema.TLSInfo{Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256", CurveID: "X25519", ChainVerified: true},
		},
		Pass2PQC: &schema.Pass2Result{
			Status: "ok", NegotiatedVersion: "TLS 1.3", NegotiatedCipherSuite: "TLS_AES_128_GCM_SHA256",
			NegotiatedCurveID: "SecP384r1MLKEM1024", CNSA2KEXSupported: true, AES256GCMSupported: &tr, MiddleboxVerdict: "none",
		},
		Certificates: []schema.CertRecord{{Position: 0, PublicKeyAlgorithm: "ML-DSA-87", SignatureAlgorithm: "ML-DSA-87"}},
	})
	if dualCipher.CNSA2Compliant || dualCipher.PQCReadiness != ReadinessHybridFull {
		t.Fatalf("dual-cipher server must stay HYBRID_NIST_FULL / non-CNSA2: %+v", dualCipher)
	}
	if !strings.Contains(strings.Join(dualCipher.CNSA2Gaps, ";"), "supports TLS_AES_256_GCM_SHA384 but preferred TLS_AES_128_GCM_SHA256") {
		t.Fatalf("expected dual-cipher gap explanation, got %v", dualCipher.CNSA2Gaps)
	}

	noAES256 := Evaluate(&schema.ScanRecord{
		Target: schema.TargetInfo{Protocol: detect.ProtocolTLS},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			TLS:    &schema.TLSInfo{Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256", CurveID: "X25519", ChainVerified: true},
		},
		Pass2PQC: &schema.Pass2Result{
			Status: "ok", NegotiatedVersion: "TLS 1.3", NegotiatedCipherSuite: "TLS_AES_128_GCM_SHA256",
			NegotiatedCurveID: "SecP384r1MLKEM1024", CNSA2KEXSupported: true, AES256GCMSupported: &fl, MiddleboxVerdict: "none",
		},
		Certificates: []schema.CertRecord{{Position: 0, PublicKeyAlgorithm: "ML-DSA-87", SignatureAlgorithm: "ML-DSA-87"}},
	})
	if !strings.Contains(strings.Join(noAES256.CNSA2Gaps, ";"), "does not support TLS_AES_256_GCM_SHA384") {
		t.Fatalf("expected AES-256-incapable gap explanation, got %v", noAES256.CNSA2Gaps)
	}
}

func TestEvaluatePass1FailurePropagatesPass2Middlebox(t *testing.T) {
	// R3-P1-05: PQC-only TLS 1.3 endpoint behind MTU/DPI middlebox fails Pass 1 with tls_alert,
	// while Pass 2 proves middlebox interference -> must grade BLOCKED_MIDDLEBOX, never ERROR.
	for _, verdict := range []string{
		"middlebox_mtu_intolerance",
		"pqc_codepoint_intolerance",
		"downgrade_detected",
		"pqc_rejected_tls_alert",
	} {
		t.Run(verdict, func(t *testing.T) {
			rec := &schema.ScanRecord{
				Target:         schema.TargetInfo{Protocol: detect.ProtocolTLS},
				Pass1Classical: schema.Pass1Result{Status: "tls_alert", Error: "remote error: tls: handshake failure"},
				Pass2PQC: &schema.Pass2Result{
					Status:           "timeout",
					MiddleboxVerdict: verdict,
				},
			}
			g := Evaluate(rec)
			if g.MiddleboxStatus != verdict {
				t.Fatalf("expected MiddleboxStatus == %q, got %q (%+v)", verdict, g.MiddleboxStatus, g)
			}
			if g.PQCReadiness != ReadinessBlockedMB {
				t.Fatalf("expected PQCReadiness == %q, got %q (%+v)", ReadinessBlockedMB, g.PQCReadiness, g)
			}
			if g.CNSA2Compliant {
				t.Fatalf("blocked middlebox must not be CNSA2Compliant: %+v", g)
			}
		})
	}

	// Non-middlebox Pass 1 failure must remain ERROR with middlebox_status=="none".
	errRec := &schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: detect.ProtocolTLS},
		Pass1Classical: schema.Pass1Result{Status: "tls_alert", Error: "remote error: tls: handshake failure"},
		Pass2PQC:       &schema.Pass2Result{Status: "tls_alert", MiddleboxVerdict: "none"},
	}
	eg := Evaluate(errRec)
	if eg.PQCReadiness != ReadinessError || eg.MiddleboxStatus != "none" {
		t.Fatalf("expected ERROR / none for non-middlebox Pass 1 failure, got %+v", eg)
	}
}

func TestEvaluateSSHCNSA2CipherAndCertCAWeakestLink(t *testing.T) {
	// R3-P2-05: Full CNSA 2.0 SSH requires AES-256-only ciphers, ML-KEM-1024 KEX, and ML-DSA-87 chain.
	fullCNSA2 := Evaluate(&schema.ScanRecord{
		Target: schema.TargetInfo{Protocol: detect.ProtocolSSH},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			SSH: &schema.SSHInfo{
				NegotiatedKEX:         "mlkem1024nistp384-sha384",
				NegotiatedHostKeyAlgo: "ssh-mldsa-87",
				ServerCiphers:         []string{"aes256-gcm@openssh.com", "aes256-ctr"},
				ServerMACs:            []string{"hmac-sha2-512-etm@openssh.com", "hmac-sha2-384-etm@openssh.com"},
			},
		},
		Pass2PQC: &schema.Pass2Result{
			Status: "ok", NegotiatedSSHKEX: "mlkem1024nistp384-sha384", MiddleboxVerdict: "none",
		},
	})
	if !fullCNSA2.CNSA2Compliant || fullCNSA2.PQCReadiness != ReadinessCNSA20 || len(fullCNSA2.CNSA2Gaps) != 0 {
		t.Fatalf("expected full CNSA 2.0 SSH compliant, got %+v", fullCNSA2)
	}

	// AES-128-only SSH cipher must fail CNSA 2.0 compliance with explicit cipher gap.
	aes128Only := Evaluate(&schema.ScanRecord{
		Target: schema.TargetInfo{Protocol: detect.ProtocolSSH},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			SSH: &schema.SSHInfo{
				NegotiatedKEX:         "mlkem1024nistp384-sha384",
				NegotiatedHostKeyAlgo: "ssh-mldsa-87",
				ServerCiphers:         []string{"aes128-gcm@openssh.com"},
			},
		},
		Pass2PQC: &schema.Pass2Result{
			Status: "ok", NegotiatedSSHKEX: "mlkem1024nistp384-sha384", MiddleboxVerdict: "none",
		},
	})
	if aes128Only.CNSA2Compliant || aes128Only.PQCReadiness != ReadinessHybridFull {
		t.Fatalf("AES-128-only SSH must not be CNSA 2.0 compliant: %+v", aes128Only)
	}
	if !strings.Contains(strings.Join(aes128Only.CNSA2Gaps, ";"), "AES-256") {
		t.Fatalf("expected explicit AES-256 cipher gap, got %v", aes128Only.CNSA2Gaps)
	}

	// Mixed AES-256 + non-CNSA2 (AES-128 / 3DES / ChaCha20) must also fail CNSA 2.0 compliance.
	mixedCiphers := Evaluate(&schema.ScanRecord{
		Target: schema.TargetInfo{Protocol: detect.ProtocolSSH},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			SSH: &schema.SSHInfo{
				NegotiatedKEX:         "mlkem1024nistp384-sha384",
				NegotiatedHostKeyAlgo: "ssh-mldsa-87",
				ServerCiphers:         []string{"aes256-gcm@openssh.com", "aes128-gcm@openssh.com", "chacha20-poly1305@openssh.com", "3des-cbc"},
			},
		},
		Pass2PQC: &schema.Pass2Result{
			Status: "ok", NegotiatedSSHKEX: "mlkem1024nistp384-sha384", MiddleboxVerdict: "none",
		},
	})
	if mixedCiphers.CNSA2Compliant || mixedCiphers.PQCReadiness != ReadinessHybridFull {
		t.Fatalf("mixed non-CNSA2 SSH ciphers must fail CNSA 2.0 compliance: %+v", mixedCiphers)
	}
	if !strings.Contains(strings.Join(mixedCiphers.CNSA2Gaps, ";"), "non-CNSA 2.0 ciphers") {
		t.Fatalf("expected explicit non-CNSA2 cipher gap, got %v", mixedCiphers.CNSA2Gaps)
	}

	// Empty ServerCiphers must fail closed for CNSA 2.0 compliance.
	noCiphers := Evaluate(&schema.ScanRecord{
		Target: schema.TargetInfo{Protocol: detect.ProtocolSSH},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			SSH: &schema.SSHInfo{
				NegotiatedKEX:         "mlkem1024nistp384-sha384",
				NegotiatedHostKeyAlgo: "ssh-mldsa-87",
			},
		},
		Pass2PQC: &schema.Pass2Result{
			Status: "ok", NegotiatedSSHKEX: "mlkem1024nistp384-sha384", MiddleboxVerdict: "none",
		},
	})
	if noCiphers.CNSA2Compliant {
		t.Fatalf("SSH with empty ServerCiphers must not be CNSA 2.0 compliant: %+v", noCiphers)
	}

	// OpenSSH host certificate signed by RSA-1024 CA must downgrade ChainAuthGrade to CLASSICAL_WEAK.
	weakCA := Evaluate(&schema.ScanRecord{
		Target: schema.TargetInfo{Protocol: detect.ProtocolSSH},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			SSH: &schema.SSHInfo{
				NegotiatedKEX:         "curve25519-sha256",
				NegotiatedHostKeyAlgo: "ssh-ed25519-cert-v01@openssh.com",
				HostKeyBits:           255,
				HostKeyCAAlgo:         "rsa-sha2-512",
				HostKeyCABits:         1024,
				ServerCiphers:         []string{"aes256-gcm@openssh.com"},
			},
		},
	})
	if weakCA.AuthGrade != AuthClassicalDeprecated || weakCA.ChainAuthGrade != AuthClassicalWeak {
		t.Fatalf("expected AuthGrade=CLASSICAL_DEPRECATED and ChainAuthGrade=CLASSICAL_WEAK for RSA-1024 CA, got %+v", weakCA)
	}

	// ML-DSA-87 host cert signed by classical Ed25519 CA must downgrade ChainAuthGrade to CLASSICAL_DEPRECATED.
	classicalCAOnPQCLeaf := Evaluate(&schema.ScanRecord{
		Target: schema.TargetInfo{Protocol: detect.ProtocolSSH},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			SSH: &schema.SSHInfo{
				NegotiatedKEX:         "mlkem1024nistp384-sha384",
				NegotiatedHostKeyAlgo: "ssh-mldsa-87-cert-v01@golang.org",
				HostKeyBits:           20736,
				HostKeyCAAlgo:         "ssh-ed25519",
				HostKeyCABits:         255,
				ServerCiphers:         []string{"aes256-gcm@openssh.com"},
			},
		},
		Pass2PQC: &schema.Pass2Result{
			Status: "ok", NegotiatedSSHKEX: "mlkem1024nistp384-sha384", MiddleboxVerdict: "none",
		},
	})
	if classicalCAOnPQCLeaf.AuthGrade != AuthCNSA20 || classicalCAOnPQCLeaf.ChainAuthGrade != AuthClassicalDeprecated || classicalCAOnPQCLeaf.CNSA2Compliant {
		t.Fatalf("classical CA must downgrade ML-DSA-87 host cert ChainAuthGrade and fail CNSA2: %+v", classicalCAOnPQCLeaf)
	}
}

func TestEvaluateDowngradeBackfillsMiddleboxStatus(t *testing.T) {
	// R4-P2-03: DowngradeDetected with MiddleboxVerdict "none" or "" must backfill
	// MiddleboxStatus == "downgrade_detected" and never emit "(none)" gaps.
	for _, mbVerdict := range []string{"none", ""} {
		t.Run("tls_pass1_ok_verdict_"+mbVerdict, func(t *testing.T) {
			g := Evaluate(&schema.ScanRecord{
				Target: schema.TargetInfo{Protocol: detect.ProtocolTLS},
				Pass1Classical: schema.Pass1Result{
					Status: "ok",
					TLS:    &schema.TLSInfo{Version: "TLS 1.3", CipherSuite: "TLS_AES_256_GCM_SHA384", CurveID: "X25519", ChainVerified: true},
				},
				Pass2PQC: &schema.Pass2Result{
					Status:            "ok",
					DowngradeDetected: true,
					MiddleboxVerdict:  mbVerdict,
				},
				Certificates: []schema.CertRecord{{Position: 0, PublicKeyAlgorithm: "ML-DSA-87", SignatureAlgorithm: "ML-DSA-87"}},
			})
			if g.MiddleboxStatus != "downgrade_detected" || g.PQCReadiness != ReadinessBlockedMB || g.CNSA2Compliant {
				t.Fatalf("expected downgrade_detected / BLOCKED_MIDDLEBOX, got %+v", g)
			}
			joined := strings.Join(g.CNSA2Gaps, ";")
			if strings.Contains(joined, "(none)") {
				t.Fatalf("must never emit (none) middlebox gap: %v", g.CNSA2Gaps)
			}
			if !strings.Contains(joined, "middlebox interference detected (downgrade_detected)") {
				t.Fatalf("expected downgrade_detected gap, got %v", g.CNSA2Gaps)
			}
		})

		t.Run("tls_pass1_failed_verdict_"+mbVerdict, func(t *testing.T) {
			g := Evaluate(&schema.ScanRecord{
				Target:         schema.TargetInfo{Protocol: detect.ProtocolTLS},
				Pass1Classical: schema.Pass1Result{Status: "tls_alert"},
				Pass2PQC: &schema.Pass2Result{
					Status:            "ok",
					DowngradeDetected: true,
					MiddleboxVerdict:  mbVerdict,
				},
			})
			if g.MiddleboxStatus != "downgrade_detected" || g.PQCReadiness != ReadinessBlockedMB {
				t.Fatalf("expected downgrade_detected / BLOCKED_MIDDLEBOX on Pass1 fail, got %+v", g)
			}
			if strings.Contains(strings.Join(g.CNSA2Gaps, ";"), "(none)") {
				t.Fatalf("must never emit (none) middlebox gap: %v", g.CNSA2Gaps)
			}
		})

		t.Run("ssh_pass1_ok_verdict_"+mbVerdict, func(t *testing.T) {
			g := Evaluate(&schema.ScanRecord{
				Target: schema.TargetInfo{Protocol: detect.ProtocolSSH},
				Pass1Classical: schema.Pass1Result{
					Status: "ok",
					SSH: &schema.SSHInfo{
						NegotiatedKEX:         "curve25519-sha256",
						NegotiatedHostKeyAlgo: "ssh-ed25519",
						ServerCiphers:         []string{"aes256-gcm@openssh.com"},
					},
				},
				Pass2PQC: &schema.Pass2Result{
					Status:            "ok",
					DowngradeDetected: true,
					MiddleboxVerdict:  mbVerdict,
				},
			})
			if g.MiddleboxStatus != "downgrade_detected" || g.PQCReadiness != ReadinessBlockedMB {
				t.Fatalf("expected SSH downgrade_detected / BLOCKED_MIDDLEBOX, got %+v", g)
			}
			if strings.Contains(strings.Join(g.CNSA2Gaps, ";"), "(none)") {
				t.Fatalf("must never emit (none) SSH middlebox gap: %v", g.CNSA2Gaps)
			}
		})

		t.Run("ssh_pass1_failed_verdict_"+mbVerdict, func(t *testing.T) {
			g := Evaluate(&schema.ScanRecord{
				Target:         schema.TargetInfo{Protocol: detect.ProtocolSSH},
				Pass1Classical: schema.Pass1Result{Status: "reset"},
				Pass2PQC: &schema.Pass2Result{
					Status:            "ok",
					DowngradeDetected: true,
					MiddleboxVerdict:  mbVerdict,
				},
			})
			if g.MiddleboxStatus != "downgrade_detected" || g.PQCReadiness != ReadinessBlockedMB {
				t.Fatalf("expected SSH downgrade_detected / BLOCKED_MIDDLEBOX on Pass1 fail, got %+v", g)
			}
			if strings.Contains(strings.Join(g.CNSA2Gaps, ";"), "(none)") {
				t.Fatalf("must never emit (none) SSH middlebox gap: %v", g.CNSA2Gaps)
			}
		})
	}
}

func TestGradeSSHCAMismatchedPairsFailClosed(t *testing.T) {
	// R4-P2-01: Mismatched non-RSA keyType+sigFmt CA descriptors and nested cert algos fail closed to AuthUnknown.
	for _, tc := range []struct {
		caAlgo string
		caBits int
		want   string
	}{
		{"ssh-ed25519+ssh-mldsa-87", 255, AuthUnknown},
		{"ssh-mldsa-87+ssh-ed25519", 20736, AuthUnknown},
		{"ecdsa-sha2-nistp256+ssh-ed25519", 256, AuthUnknown},
		{"ssh-rsa+ssh-ed25519", 2048, AuthUnknown},
		{"ssh-rsa+rsa-sha2-512+extra", 2048, AuthUnknown},
		{"ssh-ed25519-cert-v01@openssh.com", 255, AuthUnknown},
		{"ssh-rsa+rsa-sha2-512", 2048, AuthClassicalStr},
		{"ssh-rsa+rsa-sha2-256", 1024, AuthClassicalWeak},
		{"ssh-rsa+ssh-rsa", 2048, AuthClassicalWeak},
	} {
		if got := gradeSSHCA(tc.caAlgo, tc.caBits); got != tc.want {
			t.Errorf("gradeSSHCA(%q, %d) = %s, want %s", tc.caAlgo, tc.caBits, got, tc.want)
		}
	}

	// Unverified ML-DSA-87 host cert (empty HostKeyCAAlgo) must fail closed on ChainAuthGrade.
	unverifiedCert := Evaluate(&schema.ScanRecord{
		Target: schema.TargetInfo{Protocol: detect.ProtocolSSH},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			SSH: &schema.SSHInfo{
				NegotiatedKEX:         "mlkem1024nistp384-sha384",
				NegotiatedHostKeyAlgo: "ssh-mldsa-87-cert-v01@golang.org",
				HostKeyBits:           20736,
				ServerCiphers:         []string{"aes256-gcm@openssh.com"},
			},
		},
		Pass2PQC: &schema.Pass2Result{
			Status: "ok", NegotiatedSSHKEX: "mlkem1024nistp384-sha384", MiddleboxVerdict: "none",
		},
	})
	if unverifiedCert.AuthGrade != AuthCNSA20 || unverifiedCert.ChainAuthGrade != AuthUnknown || unverifiedCert.CNSA2Compliant {
		t.Fatalf("unverified ML-DSA-87 host cert must fail closed to ChainAuthGrade==UNKNOWN: %+v", unverifiedCert)
	}
}

func TestEvaluateSSHCNSA2MACPolicy(t *testing.T) {
	// R5A-P1-02: non-AEAD aes256-ctr requires non-empty SHA-384/SHA-512-only ServerMACs;
	// AEAD-only aes256-gcm@openssh.com passes without requiring ServerMACs.
	evalWith := func(ciphers, macs []string) schema.GradingResult {
		return Evaluate(&schema.ScanRecord{
			Target: schema.TargetInfo{Protocol: detect.ProtocolSSH},
			Pass1Classical: schema.Pass1Result{
				Status: "ok",
				SSH: &schema.SSHInfo{
					NegotiatedKEX:         "mlkem1024nistp384-sha384",
					NegotiatedHostKeyAlgo: "ssh-mldsa-87",
					ServerCiphers:         ciphers,
					ServerMACs:            macs,
				},
			},
			Pass2PQC: &schema.Pass2Result{
				Status: "ok", NegotiatedSSHKEX: "mlkem1024nistp384-sha384", MiddleboxVerdict: "none",
			},
		})
	}

	failCases := []struct {
		name    string
		ciphers []string
		macs    []string
	}{
		{"ctr_hmac_sha1", []string{"aes256-ctr"}, []string{"hmac-sha1"}},
		{"ctr_hmac_md5", []string{"aes256-ctr"}, []string{"hmac-md5"}},
		{"ctr_hmac_sha2_256", []string{"aes256-ctr"}, []string{"hmac-sha2-256"}},
		{"ctr_empty_macs", []string{"aes256-ctr"}, nil},
		{"ctr_mixed_sha512_and_sha256", []string{"aes256-ctr"}, []string{"hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com"}},
		{"gcm_and_ctr_with_weak_mac", []string{"aes256-gcm@openssh.com", "aes256-ctr"}, []string{"hmac-sha1"}},
		{"gcm_and_ctr_with_empty_macs", []string{"aes256-gcm@openssh.com", "aes256-ctr"}, nil},
	}
	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			g := evalWith(tc.ciphers, tc.macs)
			if g.CNSA2Compliant {
				t.Fatalf("%s: expected CNSA2Compliant=false, got %+v", tc.name, g)
			}
			if g.PQCReadiness == ReadinessCNSA20 {
				t.Fatalf("%s: PQCReadiness must not be CNSA_2_0_READY: %+v", tc.name, g)
			}
			if !strings.Contains(strings.Join(g.CNSA2Gaps, ";"), "MAC") {
				t.Fatalf("%s: expected explicit MAC gap, got %v", tc.name, g.CNSA2Gaps)
			}
		})
	}

	passCases := []struct {
		name    string
		ciphers []string
		macs    []string
	}{
		{"aead_gcm_only_empty_macs", []string{"aes256-gcm@openssh.com"}, nil},
		{"aead_rfc5647_only_empty_macs", []string{"AEAD_AES_256_GCM"}, nil},
		{"aead_gcm_only_ignores_legacy_macs", []string{"aes256-gcm@openssh.com"}, []string{"hmac-sha1"}},
		{"ctr_sha512_and_sha384_only", []string{"aes256-ctr"}, []string{
			"hmac-sha2-512", "hmac-sha2-512-etm@openssh.com",
			"hmac-sha2-384", "hmac-sha2-384-etm@openssh.com",
		}},
		{"gcm_and_ctr_sha512_only", []string{"aes256-gcm@openssh.com", "aes256-ctr"}, []string{"hmac-sha2-512-etm@openssh.com"}},
	}
	for _, tc := range passCases {
		t.Run(tc.name, func(t *testing.T) {
			g := evalWith(tc.ciphers, tc.macs)
			if !g.CNSA2Compliant || g.PQCReadiness != ReadinessCNSA20 || len(g.CNSA2Gaps) != 0 {
				t.Fatalf("%s: expected CNSA_2_0_READY, got %+v", tc.name, g)
			}
		})
	}
}

func TestGradeTLSKEXClosedAEADAllowlistAndCertPKPriority(t *testing.T) {
	// R5A-P2-04 Part 1: closed positive AEAD allowlist in gradeTLSKEX.
	for _, tc := range []struct {
		version string
		curve   string
		cipher  string
		want    string
	}{
		{"TLS 1.3", "X25519", "TLS_AES_256_GCM_SHA384", KEXClassicalDeprecated},
		{"TLS 1.3", "X25519", "TLS_AES_128_GCM_SHA256", KEXClassicalDeprecated},
		{"TLS 1.3", "X25519", "TLS_CHACHA20_POLY1305_SHA256", KEXClassicalDeprecated},
		{"TLS 1.2", "CurveP256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", KEXClassicalDeprecated},
		{"TLS 1.2", "CurveP256", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", KEXClassicalDeprecated},
		{"TLS 1.2", "CurveP256", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", KEXClassicalDeprecated},
		{"TLS 1.2", "CurveP256", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", KEXClassicalDeprecated},
		{"TLS 1.2", "CurveP256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", KEXClassicalDeprecated},
		{"TLS 1.2", "CurveP256", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", KEXClassicalDeprecated},
		{"TLS 1.2", "CurveP384", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", KEXClassicalStr},
		{"TLS 1.2", "CurveP384", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", KEXClassicalStr},
		{"TLS 1.2", "CurveP384", "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", KEXClassicalStr},
		{"TLS 1.2", "X25519", "", KEXUnknown},
		{"TLS 1.3", "X25519", "   ", KEXUnknown},
		{"TLS 1.2", "CurveP256", "TLS_ECDHE_RSA_WITH_NULL_SHA", KEXClassicalWeak},
		{"TLS 1.2", "CurveP256", "TLS_ECDHE_ECDSA_WITH_NULL_SHA", KEXClassicalWeak},
		{"TLS 1.2", "CurveP256", "TLS_NULL_WITH_NULL_NULL", KEXClassicalWeak},
		{"TLS 1.2", "CurveP256", "TLS_UNKNOWN_CIPHER", KEXClassicalWeak},
		{"TLS 1.2", "CurveP256", "0xDEAD", KEXClassicalWeak},
		{"TLS 1.2", "CurveP256", "TLS_RSA_WITH_AES_256_GCM_SHA384", KEXClassicalWeak},
		{"TLS 1.2", "CurveP256", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", KEXClassicalWeak},
		{"TLS 1.2", "CurveP256", "TLS_ECDHE_RSA_WITH_RC4_128_SHA", KEXClassicalWeak},
		{"TLS 1.2", "CurveP256", "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", KEXClassicalWeak},
	} {
		if got := gradeTLSKEX(tc.version, tc.curve, tc.cipher); got != tc.want {
			t.Errorf("gradeTLSKEX(%q, %q, %q) = %s, want %s", tc.version, tc.curve, tc.cipher, got, tc.want)
		}
	}

	// R5A-P2-04 Part 2: gradeCert must evaluate PublicKeyAlgorithm before PublicKeyParam.
	for _, tc := range []struct {
		name string
		cert schema.CertRecord
		want string
	}{
		{
			name: "rsa1024_with_spoofed_mldsa87_param",
			cert: schema.CertRecord{
				PublicKeyAlgorithm: "RSA",
				PublicKeyBits:      1024,
				PublicKeyParam:     "ML-DSA-87",
				SignatureAlgorithm: "ML-DSA-87",
			},
			want: AuthClassicalWeak,
		},
		{
			name: "ecdsa192_with_spoofed_mldsa87_param",
			cert: schema.CertRecord{
				PublicKeyAlgorithm: "ECDSA",
				PublicKeyBits:      192,
				PublicKeyParam:     "ML-DSA-87",
				SignatureAlgorithm: "ML-DSA-87",
			},
			want: AuthClassicalWeak,
		},
		{
			name: "dsa_with_spoofed_mldsa87_param",
			cert: schema.CertRecord{
				PublicKeyAlgorithm: "DSA",
				PublicKeyParam:     "ML-DSA-87",
				SignatureAlgorithm: "ML-DSA-87",
			},
			want: AuthClassicalWeak,
		},
		{
			name: "ed25519_with_spoofed_mldsa87_param",
			cert: schema.CertRecord{
				PublicKeyAlgorithm: "Ed25519",
				PublicKeyParam:     "ML-DSA-87",
				SignatureAlgorithm: "ML-DSA-87",
			},
			want: AuthClassicalDeprecated,
		},
		{
			name: "empty_pk_with_mldsa87_param",
			cert: schema.CertRecord{
				PublicKeyAlgorithm: "",
				PublicKeyParam:     "ML-DSA-87",
				SignatureAlgorithm: "ML-DSA-87",
			},
			want: AuthCNSA20,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := gradeCert(tc.cert); got != tc.want {
				t.Fatalf("gradeCert(%s) = %s, want %s", tc.name, got, tc.want)
			}
		})
	}
}

func TestPartialAuthOnlyRequiresVerifiedChain(t *testing.T) {
	// R8A-P1-01: TLS with classical KEX + PQC cert must grade ReadinessNone when
	// ChainVerified == false, and ReadinessPartialAuth only when ChainVerified == true.
	for _, tc := range []struct {
		name          string
		certAlg       string
		chainVerified bool
		wantAuth      string
		wantReady     string
	}{
		{"tls_mldsa87_unverified", "ML-DSA-87", false, AuthCNSA20, ReadinessNone},
		{"tls_mldsa65_unverified", "ML-DSA-65", false, AuthPQCNIST, ReadinessNone},
		{"tls_mldsa87_verified", "ML-DSA-87", true, AuthCNSA20, ReadinessPartialAuth},
		{"tls_mldsa65_verified", "ML-DSA-65", true, AuthPQCNIST, ReadinessPartialAuth},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := Evaluate(&schema.ScanRecord{
				Target: schema.TargetInfo{Protocol: detect.ProtocolTLS},
				Pass1Classical: schema.Pass1Result{
					Status: "ok",
					TLS: &schema.TLSInfo{
						Version:       "TLS 1.3",
						CipherSuite:   "TLS_AES_256_GCM_SHA384",
						CurveID:       "X25519",
						ChainVerified: tc.chainVerified,
					},
				},
				Certificates: []schema.CertRecord{
					{Position: 0, PublicKeyAlgorithm: tc.certAlg, SignatureAlgorithm: tc.certAlg},
				},
			})
			if g.KEXGrade != KEXClassicalDeprecated || g.AuthGrade != tc.wantAuth || g.ChainAuthGrade != tc.wantAuth {
				t.Fatalf("unexpected component grades: %+v", g)
			}
			if g.PQCReadiness != tc.wantReady || g.CNSA2Compliant {
				t.Fatalf("got PQCReadiness=%s CNSA2Compliant=%v, want %s / false (%+v)",
					g.PQCReadiness, g.CNSA2Compliant, tc.wantReady, g)
			}
		})
	}

	// SSH with negotiated PQC host key + classical KEX yields ReadinessPartialAuth.
	sshVerifiedPQCKey := Evaluate(&schema.ScanRecord{
		Target: schema.TargetInfo{Protocol: detect.ProtocolSSH},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			SSH: &schema.SSHInfo{
				NegotiatedKEX:         "curve25519-sha256",
				NegotiatedHostKeyAlgo: "ssh-mldsa-87",
				ServerCiphers:         []string{"aes256-gcm@openssh.com"},
			},
		},
	})
	if sshVerifiedPQCKey.PQCReadiness != ReadinessPartialAuth || sshVerifiedPQCKey.ChainAuthGrade != AuthCNSA20 {
		t.Fatalf("expected SSH with negotiated ssh-mldsa-87 host key to grade PARTIAL_AUTH_ONLY, got %+v", sshVerifiedPQCKey)
	}

	// SSH with unverified PQC host certificate (empty HostKeyCAAlgo) + classical KEX yields ReadinessNone.
	sshUnverifiedPQCCert := Evaluate(&schema.ScanRecord{
		Target: schema.TargetInfo{Protocol: detect.ProtocolSSH},
		Pass1Classical: schema.Pass1Result{
			Status: "ok",
			SSH: &schema.SSHInfo{
				NegotiatedKEX:         "curve25519-sha256",
				NegotiatedHostKeyAlgo: "ssh-mldsa-87-cert-v01@golang.org",
				HostKeyBits:           20736,
				ServerCiphers:         []string{"aes256-gcm@openssh.com"},
			},
		},
	})
	if sshUnverifiedPQCCert.ChainAuthGrade != AuthUnknown || sshUnverifiedPQCCert.PQCReadiness != ReadinessNone {
		t.Fatalf("expected unverified SSH PQC host cert with classical KEX to grade NONE, got %+v", sshUnverifiedPQCCert)
	}
}
func TestP0EvaluateAllTLSBearingProtocols(t *testing.T) {
	// Invariant 1: schema.IsTLSBearingProtocol protocols (tls, quic, smtp, imap, ldap, postgres)
	// MUST all be graded via TLS evaluation (never unsupported error).
	tlsBearingProtos := []string{"tls", "quic", "smtp", "imap", "ldap", "postgres"}
	for _, proto := range tlsBearingProtos {
		t.Run(proto, func(t *testing.T) {
			rec := &schema.ScanRecord{
				Target: schema.TargetInfo{Protocol: proto},
				Pass1Classical: schema.Pass1Result{
					Status: "ok",
					TLS: &schema.TLSInfo{
						Version:       "TLS 1.3",
						CipherSuite:   "TLS_AES_256_GCM_SHA384",
						CurveID:       "SecP384r1MLKEM1024",
						ChainVerified: true,
					},
				},
				Pass2PQC: &schema.Pass2Result{
					Status:              "ok",
					NegotiatedVersion:   "TLS 1.3",
					NegotiatedCipherSuite: "TLS_AES_256_GCM_SHA384",
					NegotiatedCurveID:     "SecP384r1MLKEM1024",
					CNSA2KEXSupported:     true,
					MiddleboxVerdict:      "none",
				},
				Certificates: []schema.CertRecord{
					{Position: 0, PublicKeyAlgorithm: "ML-DSA-87", SignatureAlgorithm: "ML-DSA-87"},
				},
			}
			g := Evaluate(rec)
			if g.PQCReadiness == ReadinessError {
				t.Fatalf("protocol %s graded as ERROR (unsupported), expected TLS path grading: %+v", proto, g)
			}
			if g.MiddleboxStatus != "none" {
				t.Fatalf("protocol %s MiddleboxStatus=%q, want 'none'", proto, g.MiddleboxStatus)
			}
		})
	}
}

func TestP0MiddleboxVerdictBlockingVsNonBlocking(t *testing.T) {
	// Invariant 2: All 6 blocking middlebox verdicts MUST grade BLOCKED_MIDDLEBOX and CNSA2Compliant==false.
	blockingVerdicts := []string{
		"middlebox_mtu_intolerance",
		"pqc_codepoint_intolerance",
		"downgrade_detected",
		"pqc_rejected_tls_alert",
		"quic_udp_fragmentation_drop",
		"quic_anti_amplification_stall",
	}
	for _, verdict := range blockingVerdicts {
		t.Run("blocking_"+verdict, func(t *testing.T) {
			rec := &schema.ScanRecord{
				Target: schema.TargetInfo{Protocol: "tls"},
				Pass1Classical: schema.Pass1Result{
					Status: "ok",
					TLS: &schema.TLSInfo{
						Version:       "TLS 1.3",
						CipherSuite:   "TLS_AES_256_GCM_SHA384",
						CurveID:       "SecP384r1MLKEM1024",
						ChainVerified: true,
					},
				},
				Pass2PQC: &schema.Pass2Result{
					Status:         "timeout",
					MiddleboxVerdict: verdict,
				},
				Certificates: []schema.CertRecord{
					{Position: 0, PublicKeyAlgorithm: "ML-DSA-87", SignatureAlgorithm: "ML-DSA-87"},
				},
			}
			g := Evaluate(rec)
			if g.PQCReadiness != ReadinessBlockedMB {
				t.Fatalf("verdict %q: PQCReadiness=%q, want %q", verdict, g.PQCReadiness, ReadinessBlockedMB)
			}
			if g.CNSA2Compliant {
				t.Fatalf("verdict %q: CNSA2Compliant=%v, want false", verdict, g.CNSA2Compliant)
			}
			if !slices.Contains(g.CNSA2Gaps, "middlebox interference detected ("+g.MiddleboxStatus+")") {
				t.Fatalf("verdict %q: missing middlebox gap in CNSA2Gaps: %v", verdict, g.CNSA2Gaps)
			}
		})
	}

	// Invariant 3: Non-blocking verdicts (none, inconclusive, unknown_interference, stateful_ips_rate_limit)
	// MUST NOT grade BLOCKED_MIDDLEBOX; stateful_ips_rate_limit MUST preserve Pass-1 classical readiness
	// and add a CNSA2Gaps entry preventing CNSA_2_0_READY.
	nonBlockingVerdicts := []string{"none", "inconclusive", "unknown_interference", "stateful_ips_rate_limit"}
	for _, verdict := range nonBlockingVerdicts {
		t.Run("nonblocking_"+verdict, func(t *testing.T) {
			rec := &schema.ScanRecord{
				Target: schema.TargetInfo{Protocol: "tls"},
				Pass1Classical: schema.Pass1Result{
					Status: "ok",
					TLS: &schema.TLSInfo{
						Version:       "TLS 1.2",
						CipherSuite:   "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
						CurveID:       "X25519",
						ChainVerified: true,
					},
				},
				Pass2PQC: &schema.Pass2Result{
					Status:         "ok",
					MiddleboxVerdict: verdict,
				},
				Certificates: []schema.CertRecord{
					{Position: 0, PublicKeyAlgorithm: "RSA", PublicKeyBits: 2048, SignatureAlgorithm: "SHA256WithRSA"},
				},
			}
			g := Evaluate(rec)
			if g.PQCReadiness == ReadinessBlockedMB {
				t.Fatalf("verdict %q: PQCReadiness=%q, want NOT %q", verdict, g.PQCReadiness, ReadinessBlockedMB)
			}
			if g.CNSA2Compliant {
				t.Fatalf("verdict %q: CNSA2Compliant=%v, want false", verdict, g.CNSA2Compliant)
			}
			if verdict == "stateful_ips_rate_limit" {
				if g.PQCReadiness != ReadinessNone {
					t.Fatalf("verdict %q: PQCReadiness=%q, want %q (preserved Pass-1 classical readiness)", verdict, g.PQCReadiness, ReadinessNone)
				}
				foundRateLimitGap := false
				for _, gap := range g.CNSA2Gaps {
					if strings.Contains(gap, "stateful_ips_rate_limit") {
						foundRateLimitGap = true
						break
					}
				}
				if !foundRateLimitGap {
					t.Fatalf("verdict %q: missing stateful_ips_rate_limit gap in CNSA2Gaps: %v", verdict, g.CNSA2Gaps)
				}
			}
		})
	}
}

func TestP0WireLimitAndSTARTTLSErrorsNeverMisgraded(t *testing.T) {
	// Invariant 4: Pass1.Status of wire_limit_exceeded, starttls_unsupported, starttls_protocol_error
	// MUST grade ReadinessError with MiddleboxStatus=='none' (never BLOCKED_MIDDLEBOX or PQC);
	// Pass2.Status=='wire_limit_exceeded' MUST force MiddleboxStatus=='none' and NOT BLOCKED_MIDDLEBOX.

	// Test Pass1 errors for TLS protocol.
	pass1ErrorStatuses := []string{"wire_limit_exceeded", "starttls_unsupported", "starttls_protocol_error"}
	for _, status := range pass1ErrorStatuses {
		t.Run("tls_pass1_"+status, func(t *testing.T) {
			rec := &schema.ScanRecord{
				Target: schema.TargetInfo{Protocol: "tls"},
				Pass1Classical: schema.Pass1Result{
					Status: status,
				},
			}
			g := Evaluate(rec)
			if g.PQCReadiness != ReadinessError {
				t.Fatalf("TLS Pass1 status %q: PQCReadiness=%q, want %q", status, g.PQCReadiness, ReadinessError)
			}
			if g.MiddleboxStatus != "none" {
				t.Fatalf("TLS Pass1 status %q: MiddleboxStatus=%q, want 'none'", status, g.MiddleboxStatus)
			}
			if g.CNSA2Compliant {
				t.Fatalf("TLS Pass1 status %q: CNSA2Compliant=%v, want false", status, g.CNSA2Compliant)
			}
			if g.PQCReadiness == ReadinessBlockedMB {
				t.Fatalf("TLS Pass1 status %q: PQCReadiness=%q, must NOT be BLOCKED_MIDDLEBOX", status, g.PQCReadiness)
			}
		})
	}

	// Test Pass1 errors for SMTP protocol (STARTTLS).
	for _, status := range pass1ErrorStatuses {
		t.Run("smtp_pass1_"+status, func(t *testing.T) {
			rec := &schema.ScanRecord{
				Target: schema.TargetInfo{Protocol: "smtp"},
				Pass1Classical: schema.Pass1Result{
					Status: status,
				},
			}
			g := Evaluate(rec)
			if g.PQCReadiness != ReadinessError {
				t.Fatalf("SMTP Pass1 status %q: PQCReadiness=%q, want %q", status, g.PQCReadiness, ReadinessError)
			}
			if g.MiddleboxStatus != "none" {
				t.Fatalf("SMTP Pass1 status %q: MiddleboxStatus=%q, want 'none'", status, g.MiddleboxStatus)
			}
			if g.CNSA2Compliant {
				t.Fatalf("SMTP Pass1 status %q: CNSA2Compliant=%v, want false", status, g.CNSA2Compliant)
			}
		})
	}

	// Test Pass1 errors for SSH protocol.
	t.Run("ssh_pass1_wire_limit_exceeded", func(t *testing.T) {
		rec := &schema.ScanRecord{
			Target: schema.TargetInfo{Protocol: "ssh"},
			Pass1Classical: schema.Pass1Result{
				Status: "wire_limit_exceeded",
			},
		}
		g := Evaluate(rec)
		if g.PQCReadiness != ReadinessError {
			t.Fatalf("SSH Pass1 status wire_limit_exceeded: PQCReadiness=%q, want %q", g.PQCReadiness, ReadinessError)
		}
		if g.MiddleboxStatus != "none" {
			t.Fatalf("SSH Pass1 status wire_limit_exceeded: MiddleboxStatus=%q, want 'none'", g.MiddleboxStatus)
		}
		if g.CNSA2Compliant {
			t.Fatalf("SSH Pass1 status wire_limit_exceeded: CNSA2Compliant=%v, want false", g.CNSA2Compliant)
		}
	})

	// Test Pass2.Status=='wire_limit_exceeded' (even with polluted MiddleboxVerdict).
	t.Run("pass2_wire_limit_exceeded_polluted", func(t *testing.T) {
		rec := &schema.ScanRecord{
			Target: schema.TargetInfo{Protocol: "tls"},
			Pass1Classical: schema.Pass1Result{
				Status: "ok",
				TLS: &schema.TLSInfo{
					Version:       "TLS 1.3",
					CipherSuite:   "TLS_AES_256_GCM_SHA384",
					CurveID:       "SecP384r1MLKEM1024",
					ChainVerified: true,
				},
			},
			Pass2PQC: &schema.Pass2Result{
				Status:         "wire_limit_exceeded",
				MiddleboxVerdict: "middlebox_mtu_intolerance", // Polluted verdict
			},
			Certificates: []schema.CertRecord{
				{Position: 0, PublicKeyAlgorithm: "ML-DSA-87", SignatureAlgorithm: "ML-DSA-87"},
			},
		}
		g := Evaluate(rec)
		if g.MiddleboxStatus != "none" {
			t.Fatalf("Pass2 wire_limit_exceeded: MiddleboxStatus=%q, want 'none'", g.MiddleboxStatus)
		}
		if g.PQCReadiness == ReadinessBlockedMB {
			t.Fatalf("Pass2 wire_limit_exceeded: PQCReadiness=%q, must NOT be BLOCKED_MIDDLEBOX", g.PQCReadiness)
		}
		if g.CNSA2Compliant {
			t.Fatalf("Pass2 wire_limit_exceeded: CNSA2Compliant=%v, want false", g.CNSA2Compliant)
		}
	})
}

func TestEvaluatePass1FailurePreservesNonBlockingMiddleboxVerdicts(t *testing.T) {
	// B-02: When Pass 1 fails (e.g., tls_alert or connect_error) and Pass 2 reports a
	// non-blocking middlebox verdict (stateful_ips_rate_limit or inconclusive), Grading
	// MUST preserve MiddleboxStatus == Pass2.MiddleboxVerdict while keeping PQCReadiness == ERROR
	// (never promoting to BLOCKED_MIDDLEBOX).
	for _, proto := range []string{detect.ProtocolTLS, detect.ProtocolSSH} {
		for _, verdict := range []string{"stateful_ips_rate_limit", "inconclusive"} {
			t.Run(proto+"_"+verdict, func(t *testing.T) {
				p1Status := "tls_alert"
				if proto == detect.ProtocolSSH {
					p1Status = "connect_error"
				}
				rec := &schema.ScanRecord{
					Target: schema.TargetInfo{Protocol: proto},
					Pass1Classical: schema.Pass1Result{
						Status: p1Status,
					},
					Pass2PQC: &schema.Pass2Result{
						Status:           "timeout",
						MiddleboxVerdict: verdict,
					},
				}
				g := Evaluate(rec)
				if g.MiddleboxStatus != verdict {
					t.Fatalf("%s/%s: MiddleboxStatus = %q, want %q", proto, verdict, g.MiddleboxStatus, verdict)
				}
				if g.PQCReadiness != ReadinessError {
					t.Fatalf("%s/%s: PQCReadiness = %q, want %q", proto, verdict, g.PQCReadiness, ReadinessError)
				}
				if g.CNSA2Compliant {
					t.Fatalf("%s/%s: expected CNSA2Compliant=false", proto, verdict)
				}
			})
		}
	}
}

func TestP0GradeCertDelegatesToX509Diag(t *testing.T) {
	// Invariant 5: gradeCert delegates to x509diag.CertRecordStrengthRank.
	// ML-DSA-87->CNSA_2_0, ML-DSA-65/44->PQC_NIST, RSA-2048/ECDSA-256/Ed25519->CLASSICAL_STRONG,
	// RSA-1024/SHA1->CLASSICAL_WEAK, unknown->UNKNOWN.
	cases := []struct {
		name string
		cert schema.CertRecord
		want string
	}{
		{
			name: "mldsa87_cnsa20",
			cert: schema.CertRecord{
				PublicKeyAlgorithm: "ML-DSA-87",
				SignatureAlgorithm: "ML-DSA-87",
			},
			want: AuthCNSA20,
		},
		{
			name: "mldsa65_pqcnist",
			cert: schema.CertRecord{
				PublicKeyAlgorithm: "ML-DSA-65",
				SignatureAlgorithm: "ML-DSA-65",
			},
			want: AuthPQCNIST,
		},
		{
			name: "mldsa44_pqcnist",
			cert: schema.CertRecord{
				PublicKeyAlgorithm: "ML-DSA-44",
				SignatureAlgorithm: "ML-DSA-44",
			},
			want: AuthPQCNIST,
		},
		{
			name: "rsa2048_classical_strong",
			cert: schema.CertRecord{
				PublicKeyAlgorithm: "RSA",
				PublicKeyBits:      2048,
				SignatureAlgorithm: "SHA256WithRSA",
			},
			want: AuthClassicalStr,
		},
		{
			name: "ecdsa256_classical_deprecated",
			cert: schema.CertRecord{
				PublicKeyAlgorithm: "ECDSA",
				PublicKeyBits:      256,
				SignatureAlgorithm: "ECDSAWithSHA256",
			},
			want: AuthClassicalDeprecated,
		},
		{
			name: "ecdsa384_classical_strong",
			cert: schema.CertRecord{
				PublicKeyAlgorithm: "ECDSA",
				PublicKeyBits:      384,
				SignatureAlgorithm: "ECDSAWithSHA384",
			},
			want: AuthClassicalStr,
		},
		{
			name: "ed25519_classical_deprecated",
			cert: schema.CertRecord{
				PublicKeyAlgorithm: "Ed25519",
				SignatureAlgorithm: "PUREED25519",
			},
			want: AuthClassicalDeprecated,
		},
		{
			name: "rsa1024_classical_weak",
			cert: schema.CertRecord{
				PublicKeyAlgorithm: "RSA",
				PublicKeyBits:      1024,
				SignatureAlgorithm: "SHA1WithRSA",
			},
			want: AuthClassicalWeak,
		},
		{
			name: "unknown_classical_weak_sha1",
			cert: schema.CertRecord{
				PublicKeyAlgorithm: "RSA",
				PublicKeyBits:      1024,
				SignatureAlgorithm: "SHA1WithRSA",
			},
			want: AuthClassicalWeak,
		},
		{
			name: "unknown_pk",
			cert: schema.CertRecord{
				PublicKeyAlgorithm: "UNKNOWN",
				SignatureAlgorithm: "UNKNOWN",
			},
			want: AuthUnknown,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := gradeCert(tc.cert)
			if got != tc.want {
				t.Fatalf("gradeCert(%s) = %q, want %q", tc.name, got, tc.want)
			}
		})
	}
}
