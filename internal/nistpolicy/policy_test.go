package nistpolicy

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NullEgress/PQCMap/internal/schema"
)

func mustDate(t *testing.T, s string) time.Time {
	t.Helper()
	d, err := ParseAsOf(s)
	if err != nil {
		t.Fatalf("ParseAsOf(%q): %v", s, err)
	}
	return d
}

func TestDefaultPolicyAndMirroredJSONParity(t *testing.T) {
	pol := Default()
	if pol.Source != PolicySourceEmbedded {
		t.Fatalf("Source=%q; want %q", pol.Source, PolicySourceEmbedded)
	}
	if pol.ECCSub384.DeprecatedAfter != "2026-12-31" || pol.ECCSub384.DisallowAfter != "2027-12-31" {
		t.Fatalf("unexpected ecc_sub384 cutoffs: %+v", pol.ECCSub384)
	}
	if pol.ClassicalTransitional.DeprecatedAfter != "2028-12-31" || pol.ClassicalTransitional.DisallowAfter != "2032-12-31" {
		t.Fatalf("unexpected classical_transitional cutoffs: %+v", pol.ClassicalTransitional)
	}
	if !pol.HybridExceptionOn {
		t.Fatal("expected HybridExceptionOn=true")
	}

	// Verify 3-way byte-identical mirror parity across repo.
	repoRoot := filepath.Join("..", "..")
	canonical, err := os.ReadFile(filepath.Join(repoRoot, "packaging", "nist-transition-policy.json"))
	if err != nil {
		t.Fatalf("read packaging policy: %v", err)
	}
	pyCopy, err := os.ReadFile(filepath.Join(repoRoot, "analyzer", "src", "pqcmap_cbom", "policies", "nist-transition-policy.json"))
	if err != nil {
		t.Fatalf("read python policy: %v", err)
	}
	if !bytes.Equal(embeddedPolicyJSON, canonical) {
		t.Fatal("embeddedPolicyJSON drifted from packaging/nist-transition-policy.json")
	}
	if !bytes.Equal(embeddedPolicyJSON, pyCopy) {
		t.Fatal("analyzer policies/nist-transition-policy.json drifted from packaging/nist-transition-policy.json")
	}
}

func TestParseAsOfValidation(t *testing.T) {
	valid := []string{"2026-12-31", "2027-01-01", "2028-02-29", "2033-01-01"}
	for _, s := range valid {
		d, err := ParseAsOf(s)
		if err != nil || FormatDate(d) != s {
			t.Fatalf("ParseAsOf(%q) = (%v, %v)", s, d, err)
		}
	}
	invalid := []string{"", "2027-1-1", "2027/01/01", "2027-02-29", "2027-01-01T00:00:00Z", "not-a-date"}
	for _, s := range invalid {
		if _, err := ParseAsOf(s); err == nil {
			t.Fatalf("ParseAsOf(%q) unexpectedly succeeded", s)
		}
	}
}

func TestLoadFileCustomOverrideAndAdversarialRejection(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "custom.json")
	custom := `{
  "schema_version": "pqcmap.nist-policy.v1",
  "policy_source": "ignored_user_label",
  "effective_publication": "Custom test",
  "cutoffs": {
    "ecc_sub384": {"deprecated_after": "2026-06-30", "disallow_after": "2027-06-30"},
    "classical_transitional": {"deprecated_after": "2028-12-31", "disallow_after": "2030-12-31"}
  },
  "hybrid_exception": {
    "enabled": false,
    "standards": ["RFC 10042"],
    "tls_curves": ["X25519MLKEM768"],
    "ssh_kex": ["mlkem768x25519-sha256"]
  }
}`
	if err := os.WriteFile(validPath, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := LoadFile(validPath)
	if err != nil {
		t.Fatalf("LoadFile valid failed: %v", err)
	}
	if pol.Source != PolicySourceCustom {
		t.Fatalf("Source=%q; want %q (must never emit path or untrusted label)", pol.Source, PolicySourceCustom)
	}
	if strings.Contains(pol.Source, validPath) {
		t.Fatalf("Source leaked path: %q", pol.Source)
	}
	// With hybrid_exception.enabled=false, X25519MLKEM768 inherits ecc_sub384 disallowed status after 2027-06-30.
	d := pol.EvalTLSKEX("TLS 1.3", "X25519MLKEM768", "TLS_AES_256_GCM_SHA384", mustDate(t, "2027-07-01"))
	if d.Grade != GradeHybridNIST || d.NISTStatus != StatusDisallowed || d.HybridException {
		t.Fatalf("hybrid_exception=false got %+v", d)
	}

	// Adversarial rejections.
	badCases := map[string][]byte{
		"unknown_field":    []byte(`{"schema_version":"pqcmap.nist-policy.v1","extra":1}`),
		"bad_schema":       []byte(`{"schema_version":"v99","cutoffs":{"ecc_sub384":{"deprecated_after":"2026-12-31","disallow_after":"2027-12-31"},"classical_transitional":{"deprecated_after":"2028-12-31","disallow_after":"2032-12-31"}},"hybrid_exception":{"enabled":true}}`),
		"reversed_dates":   []byte(`{"schema_version":"pqcmap.nist-policy.v1","cutoffs":{"ecc_sub384":{"deprecated_after":"2028-01-01","disallow_after":"2027-12-31"},"classical_transitional":{"deprecated_after":"2028-12-31","disallow_after":"2032-12-31"}},"hybrid_exception":{"enabled":true}}`),
		"bad_hybrid_curve": []byte(`{"schema_version":"pqcmap.nist-policy.v1","cutoffs":{"ecc_sub384":{"deprecated_after":"2026-12-31","disallow_after":"2027-12-31"},"classical_transitional":{"deprecated_after":"2028-12-31","disallow_after":"2032-12-31"}},"hybrid_exception":{"enabled":true,"tls_curves":["EvilCurve"]}}`),
		"bad_hybrid_ssh":   []byte(`{"schema_version":"pqcmap.nist-policy.v1","cutoffs":{"ecc_sub384":{"deprecated_after":"2026-12-31","disallow_after":"2027-12-31"},"classical_transitional":{"deprecated_after":"2028-12-31","disallow_after":"2032-12-31"}},"hybrid_exception":{"enabled":true,"ssh_kex":["evil-kex"]}}`),
		"trailing_garbage": append([]byte(custom), []byte(`{"trailing":true}`)...),
		"oversized":        bytes.Repeat([]byte(" "), MaxPolicyFileBytes+16),
	}
	for name, content := range badCases {
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadFile(p); err == nil {
			t.Errorf("LoadFile(%s) unexpectedly succeeded", name)
		}
	}
	if _, err := LoadFile(""); err == nil {
		t.Error("LoadFile empty path unexpectedly succeeded")
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "link.json")
		if err := os.Symlink(validPath, link); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadFile(link); err == nil {
			t.Error("LoadFile symlink unexpectedly succeeded")
		}
	}
}

func TestBoundaryDatesAcrossAllAlgorithms(t *testing.T) {
	pol := Default()
	dates := []struct {
		d            string
		sub384Grade  string
		sub384Status string
		sub384HybExc bool
		transGrade   string
		transStatus  string
		transHybExc  bool
	}{
		{"2026-12-31", GradeClassicalStrong, StatusAcceptable, false, GradeClassicalStrong, StatusAcceptable, false},
		{"2027-01-01", GradeClassicalDeprecated, StatusDeprecated, true, GradeClassicalStrong, StatusAcceptable, false},
		{"2027-12-31", GradeClassicalDeprecated, StatusDeprecated, true, GradeClassicalStrong, StatusAcceptable, false},
		{"2028-01-01", GradeClassicalDeprecated, StatusDisallowed, true, GradeClassicalStrong, StatusAcceptable, false},
		{"2028-12-31", GradeClassicalDeprecated, StatusDisallowed, true, GradeClassicalStrong, StatusAcceptable, false},
		{"2029-01-01", GradeClassicalDeprecated, StatusDisallowed, true, GradeClassicalDeprecated, StatusDeprecated, true},
		{"2032-12-31", GradeClassicalDeprecated, StatusDisallowed, true, GradeClassicalDeprecated, StatusDeprecated, true},
		{"2033-01-01", GradeClassicalDeprecated, StatusDisallowed, true, GradeClassicalDeprecated, StatusDisallowed, true},
	}

	for _, tc := range dates {
		asOf := mustDate(t, tc.d)

		// Standalone sub-384 TLS KEX (X25519, P-256)
		for _, curve := range []string{"X25519", "CurveP256", "secp256r1"} {
			got := pol.EvalTLSKEX("TLS 1.3", curve, "TLS_AES_256_GCM_SHA384", asOf)
			if got.Grade != tc.sub384Grade || got.NISTStatus != tc.sub384Status || got.DisallowAfter != "2027-12-31" {
				t.Errorf("%s TLS %s = %+v; want grade=%s status=%s", tc.d, curve, got, tc.sub384Grade, tc.sub384Status)
			}
		}
		// Standalone >=384 TLS KEX (P-384, P-521, X448)
		for _, curve := range []string{"CurveP384", "CurveP521", "x448"} {
			got := pol.EvalTLSKEX("TLS 1.3", curve, "TLS_AES_256_GCM_SHA384", asOf)
			if got.Grade != tc.transGrade || got.NISTStatus != tc.transStatus || got.DisallowAfter != "2032-12-31" {
				t.Errorf("%s TLS %s = %+v; want grade=%s status=%s", tc.d, curve, got, tc.transGrade, tc.transStatus)
			}
		}
		// Approved ML-KEM hybrids stay acceptable past 2027-12-31 under SP 800-56C/135 & RFC 10042.
		for _, curve := range []string{"X25519MLKEM768", "SecP256r1MLKEM768"} {
			got := pol.EvalTLSKEX("TLS 1.3", curve, "TLS_AES_256_GCM_SHA384", asOf)
			if got.Grade != GradeHybridNIST || got.NISTStatus != StatusAcceptableHybrid || got.HybridException != tc.sub384HybExc {
				t.Errorf("%s TLS hybrid %s = %+v; want hybridExc=%v", tc.d, curve, got, tc.sub384HybExc)
			}
		}
		cnsaTLS := pol.EvalTLSKEX("TLS 1.3", "SecP384r1MLKEM1024", "TLS_AES_256_GCM_SHA384", asOf)
		if cnsaTLS.Grade != GradeCNSA20 || cnsaTLS.NISTStatus != StatusAcceptableHybrid || cnsaTLS.HybridException != tc.transHybExc {
			t.Errorf("%s SecP384r1MLKEM1024 = %+v", tc.d, cnsaTLS)
		}

		// SSH RFC 10042 hybrids vs standalone KEX vs host keys.
		for _, kex := range []string{"mlkem768x25519-sha256", "mlkem768nistp256-sha256"} {
			got := pol.EvalSSHKEX(kex, asOf)
			if got.Grade != GradeHybridNIST || got.NISTStatus != StatusAcceptableHybrid || got.HybridException != tc.sub384HybExc {
				t.Errorf("%s SSH hybrid %s = %+v", tc.d, kex, got)
			}
		}
		cnsaSSH := pol.EvalSSHKEX("mlkem1024nistp384-sha384", asOf)
		if cnsaSSH.Grade != GradeCNSA20 || cnsaSSH.NISTStatus != StatusAcceptableHybrid || cnsaSSH.HybridException != tc.transHybExc {
			t.Errorf("%s mlkem1024nistp384-sha384 = %+v", tc.d, cnsaSSH)
		}
		for _, kex := range []string{"curve25519-sha256", "ecdh-sha2-nistp256"} {
			got := pol.EvalSSHKEX(kex, asOf)
			if got.Grade != tc.sub384Grade || got.NISTStatus != tc.sub384Status {
				t.Errorf("%s SSH %s = %+v", tc.d, kex, got)
			}
		}
		for _, hk := range []string{"ssh-ed25519", "ecdsa-sha2-nistp256"} {
			got := pol.EvalSSHHostKey(hk, 256, asOf)
			if got.Grade != tc.sub384Grade || got.NISTStatus != tc.sub384Status {
				t.Errorf("%s SSH hostkey %s = %+v", tc.d, hk, got)
			}
		}
		// X.509 certs: P-256 & Ed25519 deprecated; P-384 signed with ECDSAWithSHA256 stays acceptable through 2028; P-224 stays CLASSICAL_WEAK!
		p256Cert := pol.EvalCert(schema.CertRecord{PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 256, SignatureAlgorithm: "ECDSA-SHA256"}, asOf)
		if p256Cert.Grade != tc.sub384Grade || p256Cert.NISTStatus != tc.sub384Status {
			t.Errorf("%s P-256 cert = %+v", tc.d, p256Cert)
		}
		ed25519Cert := pol.EvalCert(schema.CertRecord{PublicKeyAlgorithm: "Ed25519", PublicKeyBits: 255, SignatureAlgorithm: "PureEd25519"}, asOf)
		if ed25519Cert.Grade != tc.sub384Grade || ed25519Cert.NISTStatus != tc.sub384Status {
			t.Errorf("%s Ed25519 cert = %+v", tc.d, ed25519Cert)
		}
		p384Sha256Cert := pol.EvalCert(schema.CertRecord{PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 384, SignatureAlgorithm: "ECDSA-SHA256"}, asOf)
		if p384Sha256Cert.Grade != tc.transGrade || p384Sha256Cert.NISTStatus != tc.transStatus {
			t.Errorf("%s P-384+ECDSA-SHA256 cert = %+v (must not blindly demote SHA-256 hash)", tc.d, p384Sha256Cert)
		}
		p224Cert := pol.EvalCert(schema.CertRecord{PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 224, SignatureAlgorithm: "ECDSA-SHA256"}, asOf)
		if p224Cert.Grade != GradeClassicalWeak || p224Cert.NISTStatus != StatusDisallowed {
			t.Errorf("%s P-224 cert = %+v (must never promote <256-bit ECDSA)", tc.d, p224Cert)
		}
	}
}

// TestEmitOracleVectors supports optional cross-language Go<->Python parity verification
// when PQCMAP_DUMP_NIST_ORACLE=1 is set by analyzer/tests/test_nist_policy.py.
func TestEmitOracleVectors(t *testing.T) {
	if os.Getenv("PQCMAP_DUMP_NIST_ORACLE") != "1" {
		return
	}
	pol := Default()
	dates := []string{"2026-12-31", "2027-01-01", "2027-12-31", "2028-01-01", "2028-12-31", "2029-01-01", "2032-12-31", "2033-01-01"}
	type row struct {
		Kind   string   `json:"kind"`
		Input  []string `json:"input"`
		AsOf   string   `json:"as_of"`
		Result Decision `json:"result"`
	}
	var rows []row
	for _, ds := range dates {
		d := mustDate(t, ds)
		for _, c := range []string{"SecP384r1MLKEM1024", "MLKEM1024", "X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768", "X25519Kyber768Draft00", "X25519", "CurveP256", "CurveP384", "CurveP521", "x448", "NONE"} {
			rows = append(rows, row{Kind: "tls_kex", Input: []string{"TLS 1.3", c, "TLS_AES_256_GCM_SHA384"}, AsOf: ds, Result: pol.EvalTLSKEX("TLS 1.3", c, "TLS_AES_256_GCM_SHA384", d)})
		}
		for _, k := range []string{"mlkem1024nistp384-sha384", "mlkem768x25519-sha256", "mlkem768nistp256-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1"} {
			rows = append(rows, row{Kind: "ssh_kex", Input: []string{k}, AsOf: ds, Result: pol.EvalSSHKEX(k, d)})
		}
		for _, hk := range []string{"ssh-mldsa-87", "ssh-mldsa-65", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "rsa-sha2-256", "ssh-rsa", "ssh-dss"} {
			rows = append(rows, row{Kind: "ssh_hk", Input: []string{hk, "2048"}, AsOf: ds, Result: pol.EvalSSHHostKey(hk, 2048, d)})
		}
		certs := []schema.CertRecord{
			{PublicKeyAlgorithm: "ML-DSA-87", SignatureAlgorithm: "ML-DSA-87"},
			{PublicKeyAlgorithm: "ML-DSA-65", SignatureAlgorithm: "ML-DSA-65"},
			{PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 256, SignatureAlgorithm: "ECDSA-SHA256"},
			{PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 384, SignatureAlgorithm: "ECDSA-SHA256"},
			{PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 224, SignatureAlgorithm: "ECDSA-SHA256"},
			{PublicKeyAlgorithm: "Ed25519", PublicKeyBits: 255, SignatureAlgorithm: "PureEd25519"},
			{PublicKeyAlgorithm: "RSA", PublicKeyBits: 2048, SignatureAlgorithm: "SHA256-RSA"},
			{PublicKeyAlgorithm: "RSA", PublicKeyBits: 1024, SignatureAlgorithm: "SHA256-RSA"},
		}
		for _, c := range certs {
			rows = append(rows, row{
				Kind:   "cert",
				Input:  []string{c.PublicKeyAlgorithm, c.SignatureAlgorithm},
				AsOf:   ds,
				Result: pol.EvalCert(c, d),
			})
		}
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	outPath := os.Getenv("PQCMAP_ORACLE_OUT")
	if outPath != "" {
		if err := os.WriteFile(outPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestParsePolicyTrimsCutoffDatesAndRejectsWrongTypes(t *testing.T) {
	dir := t.TempDir()

	// Whitespace-padded cutoff dates must be stored in canonical YYYY-MM-DD form so
	// EarliestDisallow lexicographic comparisons and report date checks remain sound.
	padded := `{
		"schema_version": "pqcmap.nist-policy.v1",
		"policy_source": "custom_override",
		"effective_publication": "2026-12-31",
		"cutoffs": {
			"ecc_sub384": {"deprecated_after": " 2026-12-31 ", "disallow_after": " 2027-12-31 "},
			"classical_transitional": {"deprecated_after": " 2028-12-31 ", "disallow_after": " 2032-12-31 "}
		},
		"hybrid_exception": {
			"enabled": true,
			"standards": ["SP 800-56C"],
			"tls_curves": ["X25519MLKEM768"],
			"ssh_kex": ["mlkem768x25519-sha256"]
		}
	}`
	paddedPath := filepath.Join(dir, "padded.json")
	if err := os.WriteFile(paddedPath, []byte(padded), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := LoadFile(paddedPath)
	if err != nil {
		t.Fatalf("LoadFile(padded) unexpected error: %v", err)
	}
	if pol.ECCSub384.DeprecatedAfter != "2026-12-31" || pol.ECCSub384.DisallowAfter != "2027-12-31" {
		t.Fatalf("cutoff dates not canonicalized: %+v", pol.ECCSub384)
	}
	if got := EarliestDisallow(pol.ECCSub384.DisallowAfter, "2026-01-01"); got != "2026-01-01" {
		t.Fatalf("EarliestDisallow inverted: got %q, want 2026-01-01", got)
	}

	// Wrong-type fields must fail closed identically to Python.
	badCases := map[string]string{
		"tls_curves_false":  `{"schema_version":"pqcmap.nist-policy.v1","cutoffs":{"ecc_sub384":{"deprecated_after":"2026-12-31","disallow_after":"2027-12-31"},"classical_transitional":{"deprecated_after":"2028-12-31","disallow_after":"2032-12-31"}},"hybrid_exception":{"enabled":true,"tls_curves":false}}`,
		"ssh_kex_zero":      `{"schema_version":"pqcmap.nist-policy.v1","cutoffs":{"ecc_sub384":{"deprecated_after":"2026-12-31","disallow_after":"2027-12-31"},"classical_transitional":{"deprecated_after":"2028-12-31","disallow_after":"2032-12-31"}},"hybrid_exception":{"enabled":true,"ssh_kex":0}}`,
		"policy_source_int": `{"schema_version":"pqcmap.nist-policy.v1","policy_source":123,"cutoffs":{"ecc_sub384":{"deprecated_after":"2026-12-31","disallow_after":"2027-12-31"},"classical_transitional":{"deprecated_after":"2028-12-31","disallow_after":"2032-12-31"}},"hybrid_exception":{"enabled":true}}`,
	}
	for name, body := range badCases {
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadFile(p); err == nil {
			t.Fatalf("expected error for malformed policy %s", name)
		}
	}
}
