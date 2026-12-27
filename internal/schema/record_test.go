package schema

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestPass2AES256GCMSupportedJSON(t *testing.T) {
	// nil must be omitted; true and false must both serialize explicitly.
	bNil, err := json.Marshal(Pass2Result{Status: "ok", MiddleboxVerdict: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(bNil), "aes256_gcm_supported") {
		t.Fatalf("expected nil aes256_gcm_supported omitted, got %s", bNil)
	}

	tr, fl := true, false
	bTrue, err := json.Marshal(Pass2Result{Status: "ok", MiddleboxVerdict: "none", AES256GCMSupported: &tr})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bTrue), `"aes256_gcm_supported":true`) {
		t.Fatalf("expected aes256_gcm_supported:true, got %s", bTrue)
	}

	bFalse, err := json.Marshal(Pass2Result{Status: "ok", MiddleboxVerdict: "none", AES256GCMSupported: &fl})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bFalse), `"aes256_gcm_supported":false`) {
		t.Fatalf("expected aes256_gcm_supported:false, got %s", bFalse)
	}
}

func TestNormalizeDeterministicSortAndDedup(t *testing.T) {
	rec := ScanRecord{
		Pass1Classical: Pass1Result{
			Status: "ok",
			SSH: &SSHInfo{
				ServerKEXAdvertised: []string{" curve25519-sha256 ", "mlkem768x25519-sha256", "curve25519-sha256", ""},
				ServerHostKeyAlgos:  []string{"ssh-ed25519", "rsa-sha2-512", "ssh-ed25519"},
				ServerCiphers:       []string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"},
				ServerMACs:          []string{"hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com"},
			},
		},
		Certificates: []CertRecord{
			{Position: 0, DERBytes: 1234, SANs: []string{"b.example", "a.example", "b.example", " "}},
		},
		Grading: GradingResult{
			CNSA2Gaps: []string{"gap-b", "gap-a", "gap-b"},
			Notes:     []string{"note-2", "note-1", ""},
		},
	}

	rec.Normalize()
	if rec.SchemaVersion != SchemaVersion {
		t.Fatalf("expected schema_version %q, got %q", SchemaVersion, rec.SchemaVersion)
	}
	if want := []string{"curve25519-sha256", "mlkem768x25519-sha256"}; !reflect.DeepEqual(rec.Pass1Classical.SSH.ServerKEXAdvertised, want) {
		t.Fatalf("unexpected KEX list: %v", rec.Pass1Classical.SSH.ServerKEXAdvertised)
	}
	if want := []string{"a.example", "b.example"}; !reflect.DeepEqual(rec.Certificates[0].SANs, want) {
		t.Fatalf("unexpected SANs: %v", rec.Certificates[0].SANs)
	}
	if want := []string{"gap-a", "gap-b"}; !reflect.DeepEqual(rec.Grading.CNSA2Gaps, want) {
		t.Fatalf("unexpected CNSA2Gaps: %v", rec.Grading.CNSA2Gaps)
	}
	if want := []string{"note-1", "note-2"}; !reflect.DeepEqual(rec.Grading.Notes, want) {
		t.Fatalf("unexpected Notes: %v", rec.Grading.Notes)
	}
}

func TestSSHInfoCAFieldsJSON(t *testing.T) {
	plain, err := json.Marshal(SSHInfo{
		NegotiatedHostKeyAlgo: "ssh-ed25519",
		HostKeyBits:           255,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain), "host_key_ca_algo") || strings.Contains(string(plain), "host_key_ca_bits") {
		t.Fatalf("expected empty CA fields omitted for plain host key, got %s", plain)
	}

	certInfo, err := json.Marshal(SSHInfo{
		NegotiatedHostKeyAlgo: "ssh-ed25519-cert-v01@openssh.com",
		HostKeyBits:           255,
		HostKeyCAAlgo:         "rsa-sha2-512",
		HostKeyCABits:         1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(certInfo), `"host_key_ca_algo":"rsa-sha2-512"`) ||
		!strings.Contains(string(certInfo), `"host_key_ca_bits":1024`) {
		t.Fatalf("expected CA fields serialized for SSH host cert, got %s", certInfo)
	}
}

func TestProtocolPredicatesAndTransport(t *testing.T) {
	tlsBearing := []string{
		ProtocolTLS, ProtocolQUIC, "h3", "H3", " h3 ",
		ProtocolSMTP, ProtocolIMAP, ProtocolLDAP, ProtocolPostgres, "postgresql", "POSTGRESQL",
		"TLS", " quic ",
	}
	for _, p := range tlsBearing {
		if !IsTLSBearingProtocol(p) {
			t.Errorf("IsTLSBearingProtocol(%q) = false, want true", p)
		}
	}
	for _, p := range []string{ProtocolSSH, "", "http", "auto"} {
		if IsTLSBearingProtocol(p) {
			t.Errorf("IsTLSBearingProtocol(%q) = true, want false", p)
		}
	}

	starttls := []string{ProtocolSMTP, ProtocolIMAP, ProtocolLDAP, ProtocolPostgres, "postgresql", " POSTGRESQL ", "SMTP"}
	for _, p := range starttls {
		if !IsSTARTTLSProtocol(p) {
			t.Errorf("IsSTARTTLSProtocol(%q) = false, want true", p)
		}
	}
	for _, p := range []string{ProtocolTLS, ProtocolQUIC, "h3", ProtocolSSH, ""} {
		if IsSTARTTLSProtocol(p) {
			t.Errorf("IsSTARTTLSProtocol(%q) = true, want false", p)
		}
	}

	for _, p := range []string{ProtocolQUIC, "QUIC", "h3", "H3", " h3 "} {
		if got := ProtocolTransport(p); got != "udp" {
			t.Fatalf("ProtocolTransport(%q) = %q, want udp", p, got)
		}
	}
	for _, p := range []string{ProtocolTLS, ProtocolSSH, ProtocolSMTP, ProtocolIMAP, ProtocolLDAP, ProtocolPostgres, "postgresql", ""} {
		if got := ProtocolTransport(p); got != "tcp" {
			t.Errorf("ProtocolTransport(%q) = %q, want tcp", p, got)
		}
	}
}

func TestAdditiveV020FieldsOmitEmptyAndNormalize(t *testing.T) {
	// Zero-value additive fields must be omitted for v0.1.0 backward compatibility.
	minimal := ScanRecord{
		SchemaVersion: SchemaVersion,
		Pass1Classical: Pass1Result{
			Status: "ok",
			TLS:    &TLSInfo{Version: "TLS 1.3"},
		},
		Pass2PQC:     &Pass2Result{Status: "ok", MiddleboxVerdict: "none"},
		Certificates: []CertRecord{{Position: 0}},
	}
	raw, err := json.Marshal(minimal)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, key := range []string{
		`"redacted"`, `"chain_diagnostics"`, `"key_usage"`, `"ext_key_usage"`,
		`"reverse_order_verified"`, `"control_probe_first"`,
		`"quic_initial_datagrams"`, `"quic_initial_bytes"`, `"quic_retry_count"`,
		`"host_key_ca_fingerprint_sha256"`,
	} {
		if strings.Contains(s, key) {
			t.Fatalf("expected additive field %s omitted on zero value, got %s", key, s)
		}
	}

	// Populated additive fields serialize and Normalize() sorts/deduplicates slices.
	rec := ScanRecord{
		Redacted: true,
		Pass1Classical: Pass1Result{
			Status: "ok",
			TLS: &TLSInfo{
				ChainDiagnostics: []string{"weak_leaf_signature", "expired", "expired", " "},
			},
			SSH: &SSHInfo{
				HostKeyCAFingerprintSHA256: "SHA256:abc",
			},
		},
		Pass2PQC: &Pass2Result{
			Status:               "ok",
			MiddleboxVerdict:     "none",
			ReverseOrderVerified: true,
			ControlProbeFirst:    true,
			QUICInitialDatagrams: 2,
			QUICInitialBytes:     2400,
			QUICRetryCount:       1,
		},
		Certificates: []CertRecord{
			{
				KeyUsage:    []string{"keyEncipherment", "digitalSignature", "digitalSignature", ""},
				ExtKeyUsage: []string{"serverAuth", "clientAuth", "serverAuth"},
			},
		},
	}
	rec.Normalize()
	if want := []string{"expired", "weak_leaf_signature"}; !reflect.DeepEqual(rec.Pass1Classical.TLS.ChainDiagnostics, want) {
		t.Fatalf("ChainDiagnostics = %v, want %v", rec.Pass1Classical.TLS.ChainDiagnostics, want)
	}
	if want := []string{"digitalSignature", "keyEncipherment"}; !reflect.DeepEqual(rec.Certificates[0].KeyUsage, want) {
		t.Fatalf("KeyUsage = %v, want %v", rec.Certificates[0].KeyUsage, want)
	}
	if want := []string{"clientAuth", "serverAuth"}; !reflect.DeepEqual(rec.Certificates[0].ExtKeyUsage, want) {
		t.Fatalf("ExtKeyUsage = %v, want %v", rec.Certificates[0].ExtKeyUsage, want)
	}
	fullJSON, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	fs := string(fullJSON)
	for _, wantSub := range []string{
		`"redacted":true`,
		`"chain_diagnostics":["expired","weak_leaf_signature"]`,
		`"key_usage":["digitalSignature","keyEncipherment"]`,
		`"ext_key_usage":["clientAuth","serverAuth"]`,
		`"reverse_order_verified":true`,
		`"control_probe_first":true`,
		`"quic_initial_datagrams":2`,
		`"quic_initial_bytes":2400`,
		`"quic_retry_count":1`,
		`"host_key_ca_fingerprint_sha256":"SHA256:abc"`,
	} {
		if !strings.Contains(fs, wantSub) {
			t.Fatalf("missing %s in marshaled JSON: %s", wantSub, fs)
		}
	}
}
