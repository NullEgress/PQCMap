package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestRun_SubdirectoryLayoutAndPermissions(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	if err := run(dir); err != nil {
		t.Fatalf("run(%q) unexpected error: %v", dir, err)
	}

	checkDirPerm := func(path string, expectedPerm os.FileMode) {
		t.Helper()
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("lstat %q: %v", path, err)
		}
		if !info.IsDir() {
			t.Fatalf("expected %q to be a real directory, mode=%v", path, info.Mode())
		}
		got := info.Mode().Perm()
		if got != expectedPerm {
			t.Fatalf("perm mismatch for %q: got 0%o, want 0%o", path, got, expectedPerm)
		}
	}

	checkFilePerm := func(path string, expectedPerm os.FileMode) {
		t.Helper()
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("lstat %q: %v", path, err)
		}
		if !info.Mode().IsRegular() {
			t.Fatalf("expected %q to be a regular file, mode=%v", path, info.Mode())
		}
		got := info.Mode().Perm()
		if got != expectedPerm {
			t.Fatalf("perm mismatch for %q: got 0%o, want 0%o", path, got, expectedPerm)
		}
	}

	checkDirPerm(filepath.Join(dir, "certs"), 0o750)
	checkDirPerm(filepath.Join(dir, "certs", "dormant"), 0o750)
	checkDirPerm(filepath.Join(dir, "private"), 0o700)
	checkDirPerm(filepath.Join(dir, "ssh"), 0o700)

	checkFilePerm(filepath.Join(dir, "private", "mldsa87-server-key.pem"), 0o600)
	checkFilePerm(filepath.Join(dir, "private", "rsa-server-key.pem"), 0o600)
	checkFilePerm(filepath.Join(dir, "ssh", "openssh-pqc-ed25519.key"), 0o600)
	checkFilePerm(filepath.Join(dir, "ssh", "openssh-legacy-ed25519.key"), 0o600)
	checkFilePerm(filepath.Join(dir, "ssh", "openssh-pqc-ed25519.key.pub"), 0o644)
	checkFilePerm(filepath.Join(dir, "ssh", "openssh-legacy-ed25519.key.pub"), 0o644)
}

func TestRun_StrictCertPrivateSeparation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	if err := run(dir); err != nil {
		t.Fatalf("run(%q) unexpected error: %v", dir, err)
	}

	expectedCertFiles := map[string]bool{
		"mldsa87-root.pem":            false,
		"mldsa87-intermediate.pem":    false,
		"mldsa87-server-leaf.pem":     false,
		"mldsa87-server-chain.pem":    false,
		"rsa-root.pem":                false,
		"rsa-server-chain.pem":        false,
		"lab-ca-bundle.pem":           false,
		"dormant/legacy-root-ca.pem":  false,
		"dormant/legacy-rsa-1024.pem": false,
	}

	certsDir := filepath.Join(dir, "certs")
	if err := filepath.Walk(certsDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(certsDir, path)
		if rerr != nil {
			return rerr
		}
		relSlash := filepath.ToSlash(rel)
		if _, ok := expectedCertFiles[relSlash]; !ok {
			t.Errorf("unexpected file under certs/: %q", relSlash)
		} else {
			expectedCertFiles[relSlash] = true
		}
		if info.Mode().Perm() != 0o644 {
			t.Errorf("file %q has perm 0%o, expected 0644", path, info.Mode().Perm())
		}
		if strings.HasSuffix(path, ".key") || strings.HasSuffix(path, ".pub") || strings.Contains(relSlash, "-key") {
			t.Errorf("private or SSH key artifact %q must never exist under certs/", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		blocks := 0
		for {
			block, rest := pem.Decode(data)
			if block == nil {
				if len(bytes.TrimSpace(rest)) != 0 {
					t.Errorf("non-PEM trailing bytes in %q", path)
				}
				break
			}
			blocks++
			if block.Type != "CERTIFICATE" {
				t.Errorf("file %q contains PEM block type %q, expected strictly CERTIFICATE", path, block.Type)
			}
			data = rest
		}
		if blocks == 0 {
			t.Errorf("file %q contained 0 CERTIFICATE PEM blocks", path)
		}
		return nil
	}); err != nil {
		t.Fatalf("walk certs/: %v", err)
	}

	for rel, seen := range expectedCertFiles {
		if !seen {
			t.Fatalf("missing expected public certificate certs/%s", rel)
		}
	}

	checkPrivateKey := func(path string) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %q: %v", path, err)
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
			t.Fatalf("expected single PRIVATE KEY PEM block in %q", path)
		}
		priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			t.Fatalf("parse PKCS8 private key from %q: %v", path, err)
		}
		if priv == nil {
			t.Fatalf("parsed private key from %q is nil", path)
		}
	}

	checkPrivateKey(filepath.Join(dir, "private", "mldsa87-server-key.pem"))
	checkPrivateKey(filepath.Join(dir, "private", "rsa-server-key.pem"))
}

func TestRun_CryptographicChainVerification(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	if err := run(dir); err != nil {
		t.Fatalf("run(%q) unexpected error: %v", dir, err)
	}

	bundlePath := filepath.Join(dir, "certs", "lab-ca-bundle.pem")
	bundleData, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(bundleData) {
		t.Fatal("failed to append certs from lab-ca-bundle.pem")
	}

	// Verify 3-tier ML-DSA-87 chain (Root -> Intermediate -> Leaf).
	leafData, err := os.ReadFile(filepath.Join(dir, "certs", "mldsa87-server-leaf.pem"))
	if err != nil {
		t.Fatalf("read leaf: %v", err)
	}
	leafBlock, _ := pem.Decode(leafData)
	if leafBlock == nil {
		t.Fatal("no PEM block in mldsa87-server-leaf.pem")
	}
	leafCert, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	if leafCert.SignatureAlgorithm != x509.MLDSA87 {
		t.Fatalf("leaf cert signature algorithm is %v, expected MLDSA87", leafCert.SignatureAlgorithm)
	}

	intData, err := os.ReadFile(filepath.Join(dir, "certs", "mldsa87-intermediate.pem"))
	if err != nil {
		t.Fatalf("read intermediate: %v", err)
	}
	intBlock, _ := pem.Decode(intData)
	if intBlock == nil {
		t.Fatal("no PEM block in mldsa87-intermediate.pem")
	}
	intCert, err := x509.ParseCertificate(intBlock.Bytes)
	if err != nil {
		t.Fatalf("parse intermediate cert: %v", err)
	}
	if intCert.SignatureAlgorithm != x509.MLDSA87 {
		t.Fatalf("intermediate cert signature algorithm is %v, expected MLDSA87", intCert.SignatureAlgorithm)
	}

	intPool := x509.NewCertPool()
	intPool.AddCert(intCert)

	for _, name := range []string{"pqc-cnsa2-proxy", "middlebox-mtu-sim", "middlebox-dpi-sim", "localhost", "127.0.0.1"} {
		if _, err := leafCert.Verify(x509.VerifyOptions{
			DNSName:       name,
			Intermediates: intPool,
			Roots:         pool,
		}); err != nil {
			t.Fatalf("verify ML-DSA-87 leaf cert for %q: %v", name, err)
		}
	}

	chainData, err := os.ReadFile(filepath.Join(dir, "certs", "mldsa87-server-chain.pem"))
	if err != nil {
		t.Fatalf("read mldsa87 chain: %v", err)
	}
	keyData, err := os.ReadFile(filepath.Join(dir, "private", "mldsa87-server-key.pem"))
	if err != nil {
		t.Fatalf("read mldsa87 key: %v", err)
	}
	if _, err := tls.X509KeyPair(chainData, keyData); err != nil {
		t.Fatalf("tls.X509KeyPair for ML-DSA-87 failed: %v", err)
	}

	// Verify RSA-2048 chain against lab-ca-bundle.pem.
	rsaChainData, err := os.ReadFile(filepath.Join(dir, "certs", "rsa-server-chain.pem"))
	if err != nil {
		t.Fatalf("read rsa chain: %v", err)
	}
	rsaKeyData, err := os.ReadFile(filepath.Join(dir, "private", "rsa-server-key.pem"))
	if err != nil {
		t.Fatalf("read rsa key: %v", err)
	}
	if _, err := tls.X509KeyPair(rsaChainData, rsaKeyData); err != nil {
		t.Fatalf("tls.X509KeyPair for RSA-2048 failed: %v", err)
	}

	rsaBlock, _ := pem.Decode(rsaChainData)
	if rsaBlock == nil {
		t.Fatal("no PEM block in rsa-server-chain.pem")
	}
	rsaLeafCert, err := x509.ParseCertificate(rsaBlock.Bytes)
	if err != nil {
		t.Fatalf("parse rsa leaf cert: %v", err)
	}
	for _, name := range []string{"hybrid-partial-proxy", "legacy-tls-server", "localhost", "127.0.0.1"} {
		if _, err := rsaLeafCert.Verify(x509.VerifyOptions{
			DNSName: name,
			Roots:   pool,
		}); err != nil {
			t.Fatalf("verify RSA-2048 leaf cert for %q: %v", name, err)
		}
	}

	// Verify dormant RSA-1024 cert.
	dormantData, err := os.ReadFile(filepath.Join(dir, "certs", "dormant", "legacy-rsa-1024.pem"))
	if err != nil {
		t.Fatalf("read dormant cert: %v", err)
	}
	dormantBlock, _ := pem.Decode(dormantData)
	if dormantBlock == nil {
		t.Fatal("no PEM block in dormant cert")
	}
	dormantCert, err := x509.ParseCertificate(dormantBlock.Bytes)
	if err != nil {
		t.Fatalf("parse dormant cert: %v", err)
	}
	if dormantCert.Subject.CommonName != "dormant-legacy.internal.lab" {
		t.Fatalf("dormant cert CN is %q, want %q", dormantCert.Subject.CommonName, "dormant-legacy.internal.lab")
	}
	rsaPub, ok := dormantCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatal("dormant cert public key is not *rsa.PublicKey")
	}
	if rsaPub.N.BitLen() != 1024 {
		t.Fatalf("dormant cert RSA key size is %d, want 1024", rsaPub.N.BitLen())
	}
	now := time.Now().UTC()
	if now.Before(dormantCert.NotBefore) || now.After(dormantCert.NotAfter) {
		t.Fatalf("dormant cert validity window [%v, %v] does not cover now (%v)", dormantCert.NotBefore, dormantCert.NotAfter, now)
	}
	if err := dormantCert.VerifyHostname("dormant-legacy.internal.lab"); err != nil {
		t.Fatalf("dormant cert hostname check failed: %v", err)
	}
	tbsDigest := sha256.Sum256(dormantCert.RawTBSCertificate)
	if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, tbsDigest[:], dormantCert.Signature); err != nil {
		t.Fatalf("dormant RSA-1024 self-signature verification failed: %v", err)
	}
}

func TestRun_EphemeralOpenSSHEd25519HostKeys(t *testing.T) {
	t.Parallel()
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	if err := run(dir1); err != nil {
		t.Fatalf("run(%q) unexpected error: %v", dir1, err)
	}
	if err := run(dir2); err != nil {
		t.Fatalf("run(%q) unexpected error: %v", dir2, err)
	}

	checkSSHKeyPair := func(dir, keyName string) ([]byte, []byte) {
		t.Helper()
		keyPath := filepath.Join(dir, "ssh", keyName+".key")
		pubPath := filepath.Join(dir, "ssh", keyName+".key.pub")

		keyData, err := os.ReadFile(keyPath)
		if err != nil {
			t.Fatalf("read key %s: %v", keyPath, err)
		}
		pubData, err := os.ReadFile(pubPath)
		if err != nil {
			t.Fatalf("read pub %s: %v", pubPath, err)
		}

		block, _ := pem.Decode(keyData)
		if block == nil || block.Type != "OPENSSH PRIVATE KEY" {
			t.Fatalf("expected OPENSSH PRIVATE KEY PEM block in %s", keyPath)
		}

		rawPriv, err := ssh.ParseRawPrivateKey(keyData)
		if err != nil {
			t.Fatalf("parse raw private key %s: %v", keyPath, err)
		}
		var edPriv ed25519.PrivateKey
		switch k := rawPriv.(type) {
		case *ed25519.PrivateKey:
			edPriv = *k
		case ed25519.PrivateKey:
			edPriv = k
		default:
			t.Fatalf("unexpected SSH private key type %T in %s", rawPriv, keyPath)
		}
		derivedPub, err := ssh.NewPublicKey(edPriv.Public())
		if err != nil {
			t.Fatalf("build public key from %s: %v", keyPath, err)
		}

		parsedPub, _, _, _, err := ssh.ParseAuthorizedKey(pubData)
		if err != nil {
			t.Fatalf("parse authorized key %s: %v", pubPath, err)
		}
		if !bytes.Equal(derivedPub.Marshal(), parsedPub.Marshal()) {
			t.Fatalf("public key from %s does not match private key %s", pubPath, keyPath)
		}
		return keyData, parsedPub.Marshal()
	}

	pqcKey1, pqcPub1 := checkSSHKeyPair(dir1, "openssh-pqc-ed25519")
	legKey1, legPub1 := checkSSHKeyPair(dir1, "openssh-legacy-ed25519")
	pqcKey2, pqcPub2 := checkSSHKeyPair(dir2, "openssh-pqc-ed25519")
	legKey2, legPub2 := checkSSHKeyPair(dir2, "openssh-legacy-ed25519")

	if bytes.Equal(pqcKey1, legKey1) || bytes.Equal(pqcPub1, legPub1) {
		t.Fatal("openssh-pqc and openssh-legacy keys must be distinct within the same run")
	}
	if bytes.Equal(pqcKey1, pqcKey2) || bytes.Equal(pqcPub1, pqcPub2) {
		t.Fatal("openssh-pqc-ed25519 keys must be ephemeral and distinct across consecutive runs")
	}
	if bytes.Equal(legKey1, legKey2) || bytes.Equal(legPub1, legPub2) {
		t.Fatal("openssh-legacy-ed25519 keys must be ephemeral and distinct across consecutive runs")
	}
}

func TestRun_NegativeAndSymlinkHardening(t *testing.T) {
	t.Parallel()

	t.Run("empty_and_whitespace_outdir", func(t *testing.T) {
		if err := run(""); err == nil {
			t.Fatal("expected error for empty outDir")
		}
		if err := run("   \t\n "); err == nil {
			t.Fatal("expected error for whitespace outDir")
		}
	})

	t.Run("dotdot_traversal_rejected", func(t *testing.T) {
		base := t.TempDir()
		if err := os.MkdirAll(filepath.Join(base, "sub"), 0o750); err != nil {
			t.Fatal(err)
		}
		sep := string(os.PathSeparator)
		rawDotDot := base + sep + "sub" + sep + ".." + sep + "escaped"
		if err := run(rawDotDot); err == nil {
			t.Fatalf("expected MkdirAllNoFollow to reject '..' traversal path %q", rawDotDot)
		}
	})

	t.Run("symlink_outdir_rejected", func(t *testing.T) {
		tmpDir := t.TempDir()
		victimDir := filepath.Join(tmpDir, "victim")
		if err := os.MkdirAll(victimDir, 0o750); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(tmpDir, "link_out")
		if err := os.Symlink(victimDir, linkPath); err != nil {
			t.Fatal(err)
		}
		if err := run(linkPath); err == nil {
			t.Fatal("expected error for symlink outDir")
		}
		entries, err := os.ReadDir(victimDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("victim dir must remain untouched, got %d entries", len(entries))
		}
	})

	t.Run("symlink_parent_component_rejected", func(t *testing.T) {
		tmpDir := t.TempDir()
		victimBase := filepath.Join(tmpDir, "victim_base")
		if err := os.MkdirAll(victimBase, 0o750); err != nil {
			t.Fatal(err)
		}
		linkBase := filepath.Join(tmpDir, "link_base")
		if err := os.Symlink(victimBase, linkBase); err != nil {
			t.Fatal(err)
		}
		if err := run(filepath.Join(linkBase, "nested_out")); err == nil {
			t.Fatal("expected error for symlink parent component")
		}
		entries, err := os.ReadDir(victimBase)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("victim_base dir must remain untouched, got %d entries", len(entries))
		}
	})

	t.Run("preplanted_symlink_subdir_and_leaf_rejected", func(t *testing.T) {
		for _, sub := range []string{"private", "ssh", "certs"} {
			tmpDir := t.TempDir()
			victimDir := filepath.Join(tmpDir, "victim_"+sub)
			if err := os.MkdirAll(victimDir, 0o750); err != nil {
				t.Fatal(err)
			}
			outDir := filepath.Join(tmpDir, "out")
			if err := os.MkdirAll(outDir, 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victimDir, filepath.Join(outDir, sub)); err != nil {
				t.Fatal(err)
			}
			if err := run(outDir); err == nil {
				t.Fatalf("expected error for pre-planted symlink subdir %q", sub)
			}
			entries, err := os.ReadDir(victimDir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("victim_%s dir must remain untouched, got %d entries", sub, len(entries))
			}
		}

		tmpDir := t.TempDir()
		victimFile := filepath.Join(tmpDir, "victim.pem")
		outDir := filepath.Join(tmpDir, "out_leaf")
		if err := os.MkdirAll(filepath.Join(outDir, "certs"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victimFile, filepath.Join(outDir, "certs", "mldsa87-root.pem")); err != nil {
			t.Fatal(err)
		}
		if err := run(outDir); err == nil {
			t.Fatal("expected error for pre-planted leaf symlink certs/mldsa87-root.pem")
		}
		if _, err := os.Lstat(victimFile); !os.IsNotExist(err) {
			t.Fatalf("victim leaf target must not be created, got err=%v", err)
		}
	})
}
func TestRun_Expanded14EndpointSANs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	if err := run(dir); err != nil {
		t.Fatalf("run(%q) unexpected error: %v", dir, err)
	}

	mldsaLeafPath := filepath.Join(dir, "certs", "mldsa87-server-leaf.pem")
	mldsaLeafBytes, err := os.ReadFile(mldsaLeafPath)
	if err != nil {
		t.Fatalf("read mldsa87-server-leaf.pem: %v", err)
	}
	mldsaBlock, _ := pem.Decode(mldsaLeafBytes)
	if mldsaBlock == nil || mldsaBlock.Type != "CERTIFICATE" {
		t.Fatal("mldsa87-server-leaf.pem must contain a CERTIFICATE PEM block")
	}
	mldsaCert, err := x509.ParseCertificate(mldsaBlock.Bytes)
	if err != nil {
		t.Fatalf("parse mldsa87-server-leaf.pem: %v", err)
	}

	wantMldsaSANs := []string{
		"pqc-cnsa2-proxy",
		"middlebox-mtu-sim",
		"middlebox-dpi-sim",
		"quic-pqc-proxy",
		"h3-udp-mb-sim",
		"localhost",
	}
	if len(mldsaCert.DNSNames) != len(wantMldsaSANs) {
		t.Fatalf("mldsa87-server-leaf SAN count: got %d, want %d", len(mldsaCert.DNSNames), len(wantMldsaSANs))
	}
	for _, want := range wantMldsaSANs {
		found := false
		for _, got := range mldsaCert.DNSNames {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("mldsa87-server-leaf missing SAN %q", want)
		}
	}

	rsaLeafPath := filepath.Join(dir, "certs", "rsa-server-chain.pem")
	rsaLeafBytes, err := os.ReadFile(rsaLeafPath)
	if err != nil {
		t.Fatalf("read rsa-server-chain.pem: %v", err)
	}

	rsaBlock, _ := pem.Decode(rsaLeafBytes)
	if rsaBlock == nil || rsaBlock.Type != "CERTIFICATE" {
		t.Fatal("rsa-server-chain.pem must start with leaf CERTIFICATE block")
	}
	rsaLeafCert, err := x509.ParseCertificate(rsaBlock.Bytes)
	if err != nil {
		t.Fatalf("parse RSA leaf cert block: %v", err)
	}

	wantRsaSANs := []string{
		"hybrid-partial-proxy",
		"legacy-tls-server",
		"middlebox-ips-sim",
		"starttls-smtp",
		"starttls-imap",
		"starttls-ldap",
		"starttls-postgres",
		"localhost",
	}
	if len(rsaLeafCert.DNSNames) != len(wantRsaSANs) {
		t.Fatalf("rsa-server-chain leaf SAN count: got %d, want %d", len(rsaLeafCert.DNSNames), len(wantRsaSANs))
	}
	for _, want := range wantRsaSANs {
		found := false
		for _, got := range rsaLeafCert.DNSNames {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("rsa-server-chain leaf missing SAN %q", want)
		}
	}

	bundlePath := filepath.Join(dir, "certs", "lab-ca-bundle.pem")
	bundleBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatalf("read lab-ca-bundle.pem: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(bundleBytes) {
		t.Fatal("append lab-ca-bundle.pem to root pool failed")
	}

	mldsaIntPath := filepath.Join(dir, "certs", "mldsa87-intermediate.pem")
	mldsaIntBytes, err := os.ReadFile(mldsaIntPath)
	if err != nil {
		t.Fatalf("read mldsa87-intermediate.pem: %v", err)
	}
	intermediates := x509.NewCertPool()
	if !intermediates.AppendCertsFromPEM(mldsaIntBytes) {
		t.Fatal("append mldsa87-intermediate.pem to intermediate pool failed")
	}

	for _, san := range wantMldsaSANs {
		if _, err := mldsaCert.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			DNSName:       san,
		}); err != nil {
			t.Errorf("mldsa87-server-leaf verify SAN %q: %v", san, err)
		}
	}

	for _, san := range wantRsaSANs {
		if _, err := rsaLeafCert.Verify(x509.VerifyOptions{
			Roots:   roots,
			DNSName: san,
		}); err != nil {
			t.Errorf("rsa-server-chain leaf verify SAN %q: %v", san, err)
		}
	}
}

func TestRun_UnmatchedLegacyRootCA(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	if err := run(dir); err != nil {
		t.Fatalf("run(%q) unexpected error: %v", dir, err)
	}

	legacyPath := filepath.Join(dir, "certs", "dormant", "legacy-root-ca.pem")
	info, err := os.Lstat(legacyPath)
	if err != nil {
		t.Fatalf("lstat legacy-root-ca.pem: %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("legacy-root-ca.pem perm: got 0%o, want 0644", info.Mode().Perm())
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("legacy-root-ca.pem must be a regular file, mode=%v", info.Mode())
	}

	legacyBytes, err := os.ReadFile(legacyPath)
	if err != nil {
		t.Fatalf("read legacy-root-ca.pem: %v", err)
	}
	legacyBlock, rest := pem.Decode(legacyBytes)
	if legacyBlock == nil || legacyBlock.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("legacy-root-ca.pem must contain exactly one CERTIFICATE PEM block")
	}

	legacyCert, err := x509.ParseCertificate(legacyBlock.Bytes)
	if err != nil {
		t.Fatalf("parse legacy-root-ca.pem: %v", err)
	}

	if legacyCert.SerialNumber.Cmp(big.NewInt(98)) != 0 {
		t.Errorf("legacy-root-ca SerialNumber: got %v, want 98", legacyCert.SerialNumber)
	}
	if legacyCert.Subject.CommonName != "PQCMap Lab Legacy Root CA" {
		t.Errorf("legacy-root-ca Subject CN: got %q, want %q", legacyCert.Subject.CommonName, "PQCMap Lab Legacy Root CA")
	}
	if !legacyCert.IsCA {
		t.Error("legacy-root-ca must have IsCA==true")
	}
	if !legacyCert.BasicConstraintsValid {
		t.Error("legacy-root-ca must have BasicConstraintsValid==true")
	}
	wantKeyUsage := x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	if legacyCert.KeyUsage != wantKeyUsage {
		t.Errorf("legacy-root-ca KeyUsage: got %v, want %v", legacyCert.KeyUsage, wantKeyUsage)
	}

	rsaPub, ok := legacyCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatal("legacy-root-ca public key must be *rsa.PublicKey")
	}
	if rsaPub.N.BitLen() != 2048 {
		t.Errorf("legacy-root-ca RSA key size: got %d bits, want 2048", rsaPub.N.BitLen())
	}

	if legacyCert.Subject.String() != legacyCert.Issuer.String() {
		t.Errorf("legacy-root-ca must be self-signed: Subject=%q, Issuer=%q", legacyCert.Subject.String(), legacyCert.Issuer.String())
	}
	if err := legacyCert.CheckSignatureFrom(legacyCert); err != nil {
		t.Errorf("legacy-root-ca CheckSignatureFrom: %v", err)
	}
	tbsDigest := sha256.Sum256(legacyCert.RawTBSCertificate)
	if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, tbsDigest[:], legacyCert.Signature); err != nil {
		t.Errorf("legacy-root-ca rsa.VerifyPKCS1v15: %v", err)
	}

	bundlePath := filepath.Join(dir, "certs", "lab-ca-bundle.pem")
	bundleBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatalf("read lab-ca-bundle.pem: %v", err)
	}
	for len(bundleBytes) > 0 {
		b, r := pem.Decode(bundleBytes)
		if b == nil {
			break
		}
		if bytes.Equal(b.Bytes, legacyBlock.Bytes) {
			t.Error("legacy-root-ca.pem must NOT be present in lab-ca-bundle.pem")
		}
		bundleBytes = r
	}

	outDir := dir
	var foundPrivateKey bool
	if err := filepath.Walk(outDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if strings.HasSuffix(path, "-key.pem") || strings.HasSuffix(path, ".key") {
			if strings.Contains(path, "legacy-root-ca") {
				foundPrivateKey = true
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("walk outDir: %v", err)
	}
	if foundPrivateKey {
		t.Error("no legacy-root-ca private key file must exist under outDir")
	}

	privateDir := filepath.Join(outDir, "private")
	privateEntries, err := os.ReadDir(privateDir)
	if err != nil {
		t.Fatalf("read private dir: %v", err)
	}
	expectedPrivateFiles := map[string]bool{
		"mldsa87-server-key.pem": false,
		"rsa-server-key.pem":     false,
	}
	for _, entry := range privateEntries {
		if _, ok := expectedPrivateFiles[entry.Name()]; !ok {
			t.Errorf("unexpected file in private/: %q", entry.Name())
		} else {
			expectedPrivateFiles[entry.Name()] = true
		}
	}
	for name, found := range expectedPrivateFiles {
		if !found {
			t.Errorf("expected private file %q not found", name)
		}
	}
}

func TestRun_SupplementalMTLSClientCBOM(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	if err := run(dir); err != nil {
		t.Fatalf("run(%q) unexpected error: %v", dir, err)
	}

	cbomDir := filepath.Join(dir, "cbom")
	cbomInfo, err := os.Lstat(cbomDir)
	if err != nil {
		t.Fatalf("lstat cbom dir: %v", err)
	}
	if !cbomInfo.IsDir() {
		t.Fatalf("cbom must be a directory, mode=%v", cbomInfo.Mode())
	}
	if cbomInfo.Mode().Perm() != 0o750 {
		t.Fatalf("cbom perm: got 0%o, want 0750", cbomInfo.Mode().Perm())
	}

	cbomPath := filepath.Join(cbomDir, "lab-mtls.cdx.json")
	cbomInfo, err = os.Lstat(cbomPath)
	if err != nil {
		t.Fatalf("lstat lab-mtls.cdx.json: %v", err)
	}
	if !cbomInfo.Mode().IsRegular() {
		t.Fatalf("lab-mtls.cdx.json must be a regular file, mode=%v", cbomInfo.Mode())
	}
	if cbomInfo.Mode().Perm() != 0o644 {
		t.Fatalf("lab-mtls.cdx.json perm: got 0%o, want 0644", cbomInfo.Mode().Perm())
	}

	cbomBytes, err := os.ReadFile(cbomPath)
	if err != nil {
		t.Fatalf("read lab-mtls.cdx.json: %v", err)
	}

	var cdxBOM cdxBOM
	if err := json.Unmarshal(cbomBytes, &cdxBOM); err != nil {
		t.Fatalf("unmarshal cdxBOM: %v", err)
	}

	var genericMap map[string]json.RawMessage
	if err := json.Unmarshal(cbomBytes, &genericMap); err != nil {
		t.Fatalf("unmarshal generic map: %v", err)
	}

	requiredFields := []string{"bomFormat", "specVersion", "serialNumber", "version", "metadata", "components", "dependencies"}
	for _, field := range requiredFields {
		if _, ok := genericMap[field]; !ok {
			t.Errorf("missing required field %q in CBOM", field)
		}
	}

	if cdxBOM.BOMFormat != "CycloneDX" {
		t.Errorf("bomFormat: got %q, want %q", cdxBOM.BOMFormat, "CycloneDX")
	}
	if cdxBOM.SpecVersion != "1.7" {
		t.Errorf("specVersion: got %q, want %q", cdxBOM.SpecVersion, "1.7")
	}
	if cdxBOM.Version != 1 {
		t.Errorf("version: got %d, want 1", cdxBOM.Version)
	}

	uuidRe := regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !uuidRe.MatchString(cdxBOM.SerialNumber) {
		t.Errorf("serialNumber must match UUIDv4 URN pattern, got %q", cdxBOM.SerialNumber)
	}

	if _, err := time.Parse(time.RFC3339, cdxBOM.Metadata.Timestamp); err != nil {
		t.Errorf("metadata.timestamp must be RFC3339, got %q: %v", cdxBOM.Metadata.Timestamp, err)
	}

	if len(cdxBOM.Components) != 3 {
		t.Fatalf("components count: got %d, want 3", len(cdxBOM.Components))
	}

	var algComp, keyComp, certComp *cdxComponent
	for i := range cdxBOM.Components {
		switch cdxBOM.Components[i].BOMRef {
		case "alg-rsa-2048-mtls":
			algComp = &cdxBOM.Components[i]
		case "key-mtls-client-pub":
			keyComp = &cdxBOM.Components[i]
		case "cert-mtls-client-auth":
			certComp = &cdxBOM.Components[i]
		}
	}

	if algComp == nil {
		t.Fatal("missing component alg-rsa-2048-mtls")
	}
	if keyComp == nil {
		t.Fatal("missing component key-mtls-client-pub")
	}
	if certComp == nil {
		t.Fatal("missing component cert-mtls-client-auth")
	}

	if algComp.Name != "RSA-2048" || algComp.CryptoProperties.AssetType != "algorithm" || algComp.CryptoProperties.OID != "1.2.840.113549.1.1.1" {
		t.Errorf("unexpected alg component metadata: %+v", algComp)
	}
	if algComp.CryptoProperties.AlgorithmProperties == nil ||
		algComp.CryptoProperties.AlgorithmProperties.Primitive != "signature" ||
		algComp.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier != "2048" {
		t.Errorf("unexpected alg component algorithmProperties: %+v", algComp.CryptoProperties.AlgorithmProperties)
	}

	if keyComp.Name != "mtls-workload-client-spki" || strings.HasSuffix(keyComp.Name, ".pub") {
		t.Errorf("key component name: got %q, want mtls-workload-client-spki (no .pub suffix)", keyComp.Name)
	}
	if keyComp.CryptoProperties.AssetType != "related-crypto-material" {
		t.Errorf("key component assetType: got %q, want related-crypto-material", keyComp.CryptoProperties.AssetType)
	}
	if keyComp.CryptoProperties.RelatedCryptoMaterialProperties == nil {
		t.Fatal("key component must have relatedCryptoMaterialProperties")
	}
	rcmp := keyComp.CryptoProperties.RelatedCryptoMaterialProperties
	if rcmp.Type != "public-key" || rcmp.Format != "SPKI" || rcmp.Size != 2048 {
		t.Errorf("unexpected key relatedCryptoMaterialProperties: %+v", rcmp)
	}
	if len(rcmp.RelatedCryptographicAssets) != 1 ||
		rcmp.RelatedCryptographicAssets[0].Type != "algorithm" ||
		rcmp.RelatedCryptographicAssets[0].Ref != "alg-rsa-2048-mtls" {
		t.Errorf("unexpected key relatedCryptographicAssets: %+v", rcmp.RelatedCryptographicAssets)
	}

	spkiBytes, err := base64.StdEncoding.DecodeString(keyComp.CryptoProperties.RelatedCryptoMaterialProperties.Value)
	if err != nil {
		t.Fatalf("decode key SPKI base64: %v", err)
	}
	pubKey, err := x509.ParsePKIXPublicKey(spkiBytes)
	if err != nil {
		t.Fatalf("parse key SPKI: %v", err)
	}
	rsaPub, ok := pubKey.(*rsa.PublicKey)
	if !ok {
		t.Fatal("key SPKI must be *rsa.PublicKey")
	}
	if rsaPub.N.BitLen() != 2048 {
		t.Errorf("key SPKI RSA size: got %d bits, want 2048", rsaPub.N.BitLen())
	}

	if len(certComp.Hashes) != 1 {
		t.Fatalf("cert component hashes count: got %d, want 1", len(certComp.Hashes))
	}
	if certComp.Hashes[0].Alg != "SHA-256" {
		t.Errorf("cert hash alg: got %q, want SHA-256", certComp.Hashes[0].Alg)
	}
	hashBytes, err := hex.DecodeString(certComp.Hashes[0].Content)
	if err != nil {
		t.Fatalf("decode cert hash hex: %v", err)
	}
	if len(hashBytes) != 32 {
		t.Errorf("cert hash length: got %d, want 32", len(hashBytes))
	}
	if len(certComp.Hashes[0].Content) != 64 {
		t.Errorf("cert hash hex length: got %d, want 64", len(certComp.Hashes[0].Content))
	}
	for _, c := range certComp.Hashes[0].Content {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			t.Errorf("cert hash must be lowercase hex, got char %q", c)
		}
	}

	if len(certComp.Properties) != 1 {
		t.Fatalf("cert component properties count: got %d, want 1", len(certComp.Properties))
	}
	if certComp.Properties[0].Name != "eku" || certComp.Properties[0].Value != "clientAuth" {
		t.Errorf("cert eku property: got name=%q, value=%q, want name=eku, value=clientAuth", certComp.Properties[0].Name, certComp.Properties[0].Value)
	}

	if certComp.CryptoProperties.CertificateProperties == nil {
		t.Fatal("cert component must have certificateProperties")
	}
	cp := certComp.CryptoProperties.CertificateProperties
	if cp.SerialNumber != "64" {
		t.Errorf("cert serialNumber: got %q, want 64", cp.SerialNumber)
	}
	if cp.SubjectName != "CN=mtls-workload-client.internal.lab,O=PQCMap Lab" {
		t.Errorf("cert subjectName: got %q, want CN=mtls-workload-client.internal.lab,O=PQCMap Lab", cp.SubjectName)
	}
	if cp.CertificateFormat != "X.509" {
		t.Errorf("cert certificateFormat: got %q, want X.509", cp.CertificateFormat)
	}
	if cp.CertificateFileExtension != "pem" {
		t.Errorf("cert certificateFileExtension: got %q, want pem", cp.CertificateFileExtension)
	}
	wantExts := map[string]string{
		"basicConstraints": "CA:FALSE",
		"keyUsage":         "digitalSignature",
		"extendedKeyUsage": "clientAuth",
	}
	if len(cp.CertificateExtensions) != len(wantExts) {
		t.Fatalf("cert certificateExtensions count: got %d, want %d (%+v)", len(cp.CertificateExtensions), len(wantExts), cp.CertificateExtensions)
	}
	for _, ext := range cp.CertificateExtensions {
		wantVal, ok := wantExts[ext.CommonExtensionName]
		if !ok || ext.CommonExtensionValue != wantVal {
			t.Errorf("unexpected certificateExtension entry: %+v", ext)
		}
	}
	wantCertRel := map[string]string{
		"publicKey":          "key-mtls-client-pub",
		"signatureAlgorithm": "alg-rsa-2048-mtls",
	}
	if len(cp.RelatedCryptographicAssets) != len(wantCertRel) {
		t.Fatalf("cert relatedCryptographicAssets count: got %d, want %d (%+v)", len(cp.RelatedCryptographicAssets), len(wantCertRel), cp.RelatedCryptographicAssets)
	}
	for _, rel := range cp.RelatedCryptographicAssets {
		if wantRef, ok := wantCertRel[rel.Type]; !ok || rel.Ref != wantRef {
			t.Errorf("unexpected cert relatedCryptographicAsset entry: %+v", rel)
		}
	}
	for _, deprecatedKey := range []string{`"certificateExtension"`, `"signatureAlgorithmRef"`, `"subjectPublicKeyRef"`, `"algorithmRef"`} {
		if bytes.Contains(cbomBytes, []byte(deprecatedKey)) {
			t.Errorf("CDX 1.7 CBOM must not emit deprecated field %s", deprecatedKey)
		}
	}

	rsaRootPath := filepath.Join(dir, "certs", "rsa-root.pem")
	rsaRootBytes, err := os.ReadFile(rsaRootPath)
	if err != nil {
		t.Fatalf("read rsa-root.pem: %v", err)
	}
	var rsaRootCert *x509.Certificate
	for len(rsaRootBytes) > 0 {
		block, rest := pem.Decode(rsaRootBytes)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			rsaRootCert, _ = x509.ParseCertificate(block.Bytes)
		}
		rsaRootBytes = rest
	}
	if rsaRootCert == nil {
		t.Fatal("rsa-root.pem must contain a CERTIFICATE block")
	}
	if cp.IssuerName != rsaRootCert.Subject.String() {
		t.Errorf("cert issuerName: got %q, want %q", cp.IssuerName, rsaRootCert.Subject.String())
	}

	if _, err := time.Parse(time.RFC3339, cp.NotValidBefore); err != nil {
		t.Errorf("notValidBefore must be RFC3339: %v", err)
	}
	if _, err := time.Parse(time.RFC3339, cp.NotValidAfter); err != nil {
		t.Errorf("notValidAfter must be RFC3339: %v", err)
	}

	nvb, _ := time.Parse(time.RFC3339, cp.NotValidBefore)
	nva, _ := time.Parse(time.RFC3339, cp.NotValidAfter)
	if !nvb.Before(nva) {
		t.Error("notValidBefore must be before notValidAfter")
	}

	if certComp.Evidence == nil || len(certComp.Evidence.Occurrences) != 1 {
		t.Fatal("cert evidence must have exactly one occurrence")
	}
	if certComp.Evidence.Occurrences[0].Location != "/etc/pqcmap-lab/mtls/mtls-workload-client.pem" {
		t.Errorf("cert occurrence location: got %q, want /etc/pqcmap-lab/mtls/mtls-workload-client.pem", certComp.Evidence.Occurrences[0].Location)
	}

	if len(cdxBOM.Dependencies) != 3 {
		t.Fatalf("dependencies count: got %d, want 3", len(cdxBOM.Dependencies))
	}

	certDep := cdxBOM.Dependencies[0]
	if certDep.Ref != "cert-mtls-client-auth" {
		t.Errorf("dependency ref: got %q, want cert-mtls-client-auth", certDep.Ref)
	}
	if len(certDep.DependsOn) != 2 || certDep.DependsOn[0] != "key-mtls-client-pub" || certDep.DependsOn[1] != "alg-rsa-2048-mtls" {
		t.Fatalf("cert dependency dependsOn: got %v, want [key-mtls-client-pub alg-rsa-2048-mtls]", certDep.DependsOn)
	}

	keyDep := cdxBOM.Dependencies[1]
	if keyDep.Ref != "key-mtls-client-pub" {
		t.Errorf("dependency ref: got %q, want key-mtls-client-pub", keyDep.Ref)
	}
	if len(keyDep.DependsOn) != 1 || keyDep.DependsOn[0] != "alg-rsa-2048-mtls" {
		t.Errorf("key dependency dependsOn: got %v, want [alg-rsa-2048-mtls]", keyDep.DependsOn)
	}

	algDep := cdxBOM.Dependencies[2]
	if algDep.Ref != "alg-rsa-2048-mtls" {
		t.Errorf("dependency ref: got %q, want alg-rsa-2048-mtls", algDep.Ref)
	}
	if algDep.DependsOn == nil || len(algDep.DependsOn) != 0 {
		t.Errorf("alg dependency dependsOn must be empty non-nil slice, got %#v", algDep.DependsOn)
	}

	var foundMTLSFile bool
	walkDirs := []string{filepath.Join(dir, "certs"), filepath.Join(dir, "private")}
	for _, wd := range walkDirs {
		if err := filepath.Walk(wd, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() {
				return nil
			}
			if strings.Contains(path, "mtls") {
				foundMTLSFile = true
			}
			return nil
		}); err != nil {
			t.Fatalf("walk %s: %v", wd, err)
		}
	}
	if foundMTLSFile {
		t.Error("zero mtls files must exist in certs/ or private/")
	}
}

func TestRun_CBOMAndDormantSymlinkAndConcurrencyHardening(t *testing.T) {
	t.Parallel()

	t.Run("adversarial_symlink_fail_closed", func(t *testing.T) {
		t.Run("cbom_symlink", func(t *testing.T) {
			tmpDir := t.TempDir()
			victimDir := filepath.Join(tmpDir, "victim_cbom")
			if err := os.MkdirAll(victimDir, 0o750); err != nil {
				t.Fatal(err)
			}
			outDir := filepath.Join(tmpDir, "out")
			if err := os.MkdirAll(outDir, 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victimDir, filepath.Join(outDir, "cbom")); err != nil {
				t.Fatal(err)
			}
			if err := run(outDir); err == nil {
				t.Fatal("expected error for cbom symlink")
			}
			entries, err := os.ReadDir(victimDir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("victim cbom dir must remain untouched, got %d entries", len(entries))
			}
		})

		t.Run("cbom_file_symlink", func(t *testing.T) {
			tmpDir := t.TempDir()
			victimFile := filepath.Join(tmpDir, "victim.json")
			if err := os.WriteFile(victimFile, []byte("{}"), 0o644); err != nil {
				t.Fatal(err)
			}
			outDir := filepath.Join(tmpDir, "out")
			cbomDir := filepath.Join(outDir, "cbom")
			if err := os.MkdirAll(cbomDir, 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victimFile, filepath.Join(cbomDir, "lab-mtls.cdx.json")); err != nil {
				t.Fatal(err)
			}
			if err := run(outDir); err == nil {
				t.Fatal("expected error for cbom file symlink")
			}
			content, err := os.ReadFile(victimFile)
			if err != nil {
				t.Fatalf("read victim file: %v", err)
			}
			if string(content) != "{}" {
				t.Errorf("victim file must remain unchanged, got %q", string(content))
			}
		})

		t.Run("dormant_dir_symlink", func(t *testing.T) {
			tmpDir := t.TempDir()
			victimDir := filepath.Join(tmpDir, "victim_dormant")
			if err := os.MkdirAll(victimDir, 0o750); err != nil {
				t.Fatal(err)
			}
			outDir := filepath.Join(tmpDir, "out")
			certsDir := filepath.Join(outDir, "certs")
			if err := os.MkdirAll(certsDir, 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victimDir, filepath.Join(certsDir, "dormant")); err != nil {
				t.Fatal(err)
			}
			if err := run(outDir); err == nil {
				t.Fatal("expected error for dormant dir symlink")
			}
			entries, err := os.ReadDir(victimDir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("victim dormant dir must remain untouched, got %d entries", len(entries))
			}
		})

		t.Run("dormant_file_symlink", func(t *testing.T) {
			tmpDir := t.TempDir()
			victimFile := filepath.Join(tmpDir, "victim.pem")
			if err := os.WriteFile(victimFile, []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"), 0o644); err != nil {
				t.Fatal(err)
			}
			outDir := filepath.Join(tmpDir, "out")
			dormantDir := filepath.Join(outDir, "certs", "dormant")
			if err := os.MkdirAll(dormantDir, 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victimFile, filepath.Join(dormantDir, "legacy-root-ca.pem")); err != nil {
				t.Fatal(err)
			}
			if err := run(outDir); err == nil {
				t.Fatal("expected error for dormant file symlink")
			}
			content, err := os.ReadFile(victimFile)
			if err != nil {
				t.Fatalf("read victim file: %v", err)
			}
			if string(content) != "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----" {
				t.Errorf("victim file must remain unchanged, got %q", string(content))
			}
		})
	})

	t.Run("concurrency_ephemeral_distinctness", func(t *testing.T) {
		t.Parallel()
		dirs := []string{t.TempDir(), t.TempDir(), t.TempDir()}
		var wg sync.WaitGroup
		results := make([]struct {
			serialNumber  string
			mtlsCertHash  string
			mtlsSPKI      string
			legacyModulus string
		}, len(dirs))

		for i, tmpDir := range dirs {
			wg.Add(1)
			go func(idx int, outDir string) {
				defer wg.Done()
				if err := run(outDir); err != nil {
					t.Errorf("run in goroutine %d: %v", idx, err)
					return
				}

				cbomPath := filepath.Join(outDir, "cbom", "lab-mtls.cdx.json")
				cbomBytes, err := os.ReadFile(cbomPath)
				if err != nil {
					t.Errorf("read cbom in goroutine %d: %v", idx, err)
					return
				}
				var cdxBOM cdxBOM
				if err := json.Unmarshal(cbomBytes, &cdxBOM); err != nil {
					t.Errorf("unmarshal cbom in goroutine %d: %v", idx, err)
					return
				}

				var keyComp, certComp *cdxComponent
				for i := range cdxBOM.Components {
					switch cdxBOM.Components[i].BOMRef {
					case "key-mtls-client-pub":
						keyComp = &cdxBOM.Components[i]
					case "cert-mtls-client-auth":
						certComp = &cdxBOM.Components[i]
					}
				}
				if keyComp == nil || certComp == nil || len(certComp.Hashes) == 0 {
					t.Error("missing key or cert component in goroutine")
					return
				}

				legacyPath := filepath.Join(outDir, "certs", "dormant", "legacy-root-ca.pem")
				legacyBytes, err := os.ReadFile(legacyPath)
				if err != nil {
					t.Errorf("read legacy in goroutine %d: %v", idx, err)
					return
				}
				legacyBlock, _ := pem.Decode(legacyBytes)
				if legacyBlock == nil {
					t.Error("legacy must have PEM block in goroutine")
					return
				}
				legacyCert, err := x509.ParseCertificate(legacyBlock.Bytes)
				if err != nil {
					t.Errorf("parse legacy in goroutine %d: %v", idx, err)
					return
				}
				rsaPub, ok := legacyCert.PublicKey.(*rsa.PublicKey)
				if !ok {
					t.Error("legacy must be RSA in goroutine")
					return
				}

				results[idx] = struct {
					serialNumber  string
					mtlsCertHash  string
					mtlsSPKI      string
					legacyModulus string
				}{
					serialNumber:  cdxBOM.SerialNumber,
					mtlsCertHash:  certComp.Hashes[0].Content,
					mtlsSPKI:      keyComp.CryptoProperties.RelatedCryptoMaterialProperties.Value,
					legacyModulus: rsaPub.N.String(),
				}
			}(i, tmpDir)
		}
		wg.Wait()

		for i := 0; i < len(results); i++ {
			for j := i + 1; j < len(results); j++ {
				if results[i].serialNumber == results[j].serialNumber {
					t.Errorf("serialNumber not distinct: goroutine %d == goroutine %d", i, j)
				}
				if results[i].mtlsCertHash == results[j].mtlsCertHash {
					t.Errorf("mtlsCertHash not distinct: goroutine %d == goroutine %d", i, j)
				}
				if results[i].mtlsSPKI == results[j].mtlsSPKI {
					t.Errorf("mtlsSPKI not distinct: goroutine %d == goroutine %d", i, j)
				}
				if results[i].legacyModulus == results[j].legacyModulus {
					t.Errorf("legacyModulus not distinct: goroutine %d == goroutine %d", i, j)
				}
			}
		}
	})
}

func TestRun_ExactModeTighteningAndUmask0077(t *testing.T) {
	t.Parallel()

	t.Run("tightens_preexisting_0755_subdirs", func(t *testing.T) {
		t.Parallel()
		outDir := t.TempDir()

		subdirs := []string{
			"certs",
			filepath.Join("certs", "dormant"),
			"cbom",
			"private",
			"ssh",
		}
		for _, sub := range subdirs {
			path := filepath.Join(outDir, sub)
			if err := os.MkdirAll(path, 0o755); err != nil {
				t.Fatalf("MkdirAll %q: %v", path, err)
			}
			if err := os.Chmod(path, 0o755); err != nil {
				t.Fatalf("Chmod %q to 0755: %v", path, err)
			}
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatalf("Lstat %q: %v", path, err)
			}
			if info.Mode().Perm() != 0o755 {
				t.Fatalf("pre-condition: %q perm is 0%o, want 0755", path, info.Mode().Perm())
			}
		}

		if err := run(outDir); err != nil {
			t.Fatalf("run(%q) unexpected error: %v", outDir, err)
		}

		checkDirPerm := func(path string, expectedPerm os.FileMode) {
			t.Helper()
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatalf("lstat %q: %v", path, err)
			}
			if !info.IsDir() {
				t.Fatalf("expected %q to be a real directory, mode=%v", path, info.Mode())
			}
			got := info.Mode().Perm()
			if got != expectedPerm {
				t.Fatalf("perm mismatch for %q: got 0%o, want 0%o", path, got, expectedPerm)
			}
		}

		checkDirPerm(filepath.Join(outDir, "certs"), 0o750)
		checkDirPerm(filepath.Join(outDir, "certs", "dormant"), 0o750)
		checkDirPerm(filepath.Join(outDir, "cbom"), 0o750)
		checkDirPerm(filepath.Join(outDir, "private"), 0o700)
		checkDirPerm(filepath.Join(outDir, "ssh"), 0o700)
	})

	t.Run("preplanted_symlinks_fail_closed_with_eloop_and_preserve_target_mode", func(t *testing.T) {
		t.Parallel()

		subdirs := []string{
			"certs",
			filepath.Join("certs", "dormant"),
			"cbom",
			"private",
			"ssh",
		}

		for _, sub := range subdirs {
			outDir := t.TempDir()
			victimDir := t.TempDir()
			if err := os.Chmod(victimDir, 0o755); err != nil {
				t.Fatalf("Chmod victimDir %q to 0755: %v", victimDir, err)
			}

			linkPath := filepath.Join(outDir, sub)
			parentDir := filepath.Dir(linkPath)
			if err := os.MkdirAll(parentDir, 0o750); err != nil {
				t.Fatalf("MkdirAll parent %q: %v", parentDir, err)
			}
			if err := os.Symlink(victimDir, linkPath); err != nil {
				t.Fatalf("Symlink %q -> %q: %v", linkPath, victimDir, err)
			}

			err := run(outDir)
			if err == nil {
				t.Fatalf("expected run(%q) to fail on pre-planted symlink %q", outDir, sub)
			}
			// Linux openat(O_DIRECTORY|O_NOFOLLOW) on a symlink returns ENOTDIR; *BSD/Darwin returns ELOOP.
			if !errors.Is(err, syscall.ELOOP) && !errors.Is(err, syscall.ENOTDIR) {
				t.Fatalf("subdir %q: expected ELOOP or ENOTDIR from O_DIRECTORY|O_NOFOLLOW, got: %v", sub, err)
			}

			linkInfo, err := os.Lstat(linkPath)
			if err != nil {
				t.Fatalf("Lstat symlink %q: %v", linkPath, err)
			}
			if linkInfo.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("expected %q to remain a symlink, mode=%v", linkPath, linkInfo.Mode())
			}

			targetInfo, err := os.Stat(victimDir)
			if err != nil {
				t.Fatalf("Stat target %q: %v", victimDir, err)
			}
			if targetInfo.Mode().Perm() != 0o755 {
				t.Fatalf("subdir %q: target perm mutated to 0%o, want untouched 0755", sub, targetInfo.Mode().Perm())
			}
			entries, err := os.ReadDir(victimDir)
			if err != nil {
				t.Fatalf("ReadDir target %q: %v", victimDir, err)
			}
			if len(entries) != 0 {
				t.Fatalf("subdir %q: target %q has %d entries, expected 0", sub, victimDir, len(entries))
			}
		}
	})

	t.Run("binary_under_umask_0077_enforces_exact_modes", func(t *testing.T) {
		t.Parallel()
		goBin := os.Getenv("GO_BIN")
		if goBin == "" {
			candidate := filepath.Join(runtime.GOROOT(), "bin", "go")
			if _, err := os.Stat(candidate); err == nil {
				goBin = candidate
			} else {
				goBin = "go"
			}
		}

		buildDir := t.TempDir()
		binOut := filepath.Join(buildDir, "labpki")
		buildCmd := exec.Command(goBin, "build", "-o", binOut, ".")
		buildCmd.Env = append(os.Environ(), "GOTOOLCHAIN=local")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("go build labpki: %v\n%s", err, out)
		}

		umaskOutDir := filepath.Join(t.TempDir(), "umask_out")
		cmd := exec.Command("sh", "-c", `umask 0077 && exec "$1" --out "$2"`, "_", binOut, umaskOutDir)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("run binary under umask 0077: %v\n%s", err, out)
		}

		checkDirPerm := func(path string, expectedPerm os.FileMode) {
			t.Helper()
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatalf("lstat %q: %v", path, err)
			}
			if !info.IsDir() {
				t.Fatalf("expected %q to be a real directory, mode=%v", path, info.Mode())
			}
			got := info.Mode().Perm()
			if got != expectedPerm {
				t.Fatalf("perm mismatch for %q: got 0%o, want 0%o", path, got, expectedPerm)
			}
		}

		checkDirPerm(filepath.Join(umaskOutDir, "certs"), 0o750)
		checkDirPerm(filepath.Join(umaskOutDir, "certs", "dormant"), 0o750)
		checkDirPerm(filepath.Join(umaskOutDir, "cbom"), 0o750)
		checkDirPerm(filepath.Join(umaskOutDir, "private"), 0o700)
		checkDirPerm(filepath.Join(umaskOutDir, "ssh"), 0o700)
	})
}
