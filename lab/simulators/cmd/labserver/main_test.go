package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func generateTestCertKeyPEM(t *testing.T) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "labserver.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestLoadX509KeyPairSafeHardening(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM := generateTestCertKeyPEM(t)

	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := loadX509KeyPairSafe(certPath, keyPath); err != nil {
		t.Fatalf("expected valid regular cert/key pair accepted, got %v", err)
	}

	// Setup victim, work/link, and work/real for ancestor-symlink and physical ".." checks.
	victimSub := filepath.Join(dir, "victim", "sub")
	if err := os.MkdirAll(victimSub, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Join(dir, "victim"), victimSub} {
		if err := os.WriteFile(filepath.Join(d, "cert.pem"), certPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "key.pem"), keyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	workDir := filepath.Join(dir, "work")
	if err := os.MkdirAll(filepath.Join(workDir, "real"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "sibling-cert.pem"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "sibling-key.pem"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "victim"), filepath.Join(workDir, "link")); err != nil {
		t.Fatal(err)
	}
	leafCertLink := filepath.Join(workDir, "cert-link.pem")
	if err := os.Symlink(certPath, leafCertLink); err != nil {
		t.Fatal(err)
	}
	leafKeyLink := filepath.Join(workDir, "key-link.pem")
	if err := os.Symlink(keyPath, leafKeyLink); err != nil {
		t.Fatal(err)
	}

	sep := string(os.PathSeparator)
	for _, tc := range []struct {
		name string
		cert string
		key  string
	}{
		{"leaf_cert_symlink", leafCertLink, keyPath},
		{"leaf_key_symlink", certPath, leafKeyLink},
		{"cert_trailing_slash", certPath + sep, keyPath},
		{"key_trailing_slash", certPath, keyPath + sep},
		{"cert_directory", workDir, keyPath},
		{"ancestor_link_cert", workDir + sep + "link" + sep + "cert.pem", keyPath},
		{"ancestor_link_sub_cert", workDir + sep + "link" + sep + "sub" + sep + "cert.pem", keyPath},
		{"ancestor_link_dotdot_cert", workDir + sep + "link" + sep + ".." + sep + "sibling-cert.pem", keyPath},
		{"ancestor_link_key", certPath, workDir + sep + "link" + sep + "key.pem"},
		{"ancestor_link_sub_key", certPath, workDir + sep + "link" + sep + "sub" + sep + "key.pem"},
		{"ancestor_link_dotdot_key", certPath, workDir + sep + "link" + sep + ".." + sep + "sibling-key.pem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadX509KeyPairSafe(tc.cert, tc.key); err == nil {
				t.Fatalf("expected loadX509KeyPairSafe(%q, %q) rejected, got nil", tc.cert, tc.key)
			}
		})
	}

	// Real physical work/real/../sibling-{cert,key}.pem must succeed.
	if _, err := loadX509KeyPairSafe(
		workDir+sep+"real"+sep+".."+sep+"sibling-cert.pem",
		workDir+sep+"real"+sep+".."+sep+"sibling-key.pem",
	); err != nil {
		t.Fatalf("expected physical work/real/../sibling cert/key accepted, got %v", err)
	}

	// Oversized (> maxKeyPairFileBytes) file must be rejected cleanly.
	hugeCert := filepath.Join(dir, "huge-cert.pem")
	padded := append(bytes.Repeat([]byte("# comment\n"), (maxKeyPairFileBytes/10)+16), certPEM...)
	if err := os.WriteFile(hugeCert, padded, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadX509KeyPairSafe(hugeCert, keyPath); err == nil {
		t.Fatal("expected oversized cert file (>1 MiB) rejected")
	}

	// FIFO (named pipe) with no writer must reject immediately (<500ms) without blocking.
	if runtime.GOOS != "windows" {
		fifoPath := filepath.Join(dir, "cert.fifo")
		if out, merr := exec.Command("mkfifo", fifoPath).CombinedOutput(); merr != nil {
			t.Fatalf("mkfifo failed: %v (%s)", merr, string(out))
		}
		for _, pair := range [][2]string{{fifoPath, keyPath}, {certPath, fifoPath}} {
			done := make(chan error, 1)
			start := time.Now()
			go func(c, k string) {
				_, lerr := loadX509KeyPairSafe(c, k)
				done <- lerr
			}(pair[0], pair[1])
			select {
			case lerr := <-done:
				if lerr == nil {
					t.Fatalf("expected FIFO rejected for pair %v", pair)
				}
				if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
					t.Fatalf("expected FIFO rejection in <500ms, took %v", elapsed)
				}
			case <-time.After(500 * time.Millisecond):
				t.Fatalf("loadX509KeyPairSafe(%q, %q) blocked on FIFO (>=500ms)", pair[0], pair[1])
			}
		}
	}
}
