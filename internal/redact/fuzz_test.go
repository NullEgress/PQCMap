package redact

import (
	"testing"
	"unicode/utf8"
)

func FuzzRedactorText(f *testing.F) {
	f.Add("")
	f.Add("tls://api.internal.example:443 -> 10.20.30.40")
	f.Add("connect [fd00:1234::56%eth0]:8443 failed: x509 cert CN=vault.corp.local")
	f.Add("https://user:pass@192.168.1.5:8443/path?token=abc&host=db.internal")
	f.Add("fe80::1%eth0_1:2001:4860:4860::8888:443")

	r, err := New("0123456789abcdef0123456789abcdef")
	if err != nil {
		f.Fatalf("New redactor: %v", err)
	}

	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 4096 {
			input = input[:4096]
		}
		once := r.Text(input)
		repeat := r.Text(input)
		if once != repeat {
			t.Fatalf("Redactor.Text not deterministic:\ninput=%q\nonce=%q\nrepeat=%q", input, once, repeat)
		}
		if utf8.ValidString(input) && !utf8.ValidString(once) {
			t.Fatalf("Redactor.Text produced invalid UTF-8 from valid input %q -> %q", input, once)
		}
		// Ensure already-redacted pass never panics or explodes output size.
		twice := r.redactText(once, true)
		if len(twice) > len(once)*4+256 {
			t.Fatalf("unexpected redaction amplification: once=%d twice=%d", len(once), len(twice))
		}
	})
}
