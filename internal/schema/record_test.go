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
