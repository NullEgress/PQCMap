package x509diag

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NullEgress/PQCMap/internal/schema"
)

type testCertPair struct {
	cert *x509.Certificate
	key  crypto.Signer
	pem  []byte
}

func makeTestCert(
	t *testing.T,
	tmpl *x509.Certificate,
	parent *testCertPair,
	key crypto.Signer,
) testCertPair {
	t.Helper()
	var (
		parentCert *x509.Certificate
		parentKey  crypto.Signer
	)
	if parent == nil {
		parentCert = tmpl
		parentKey = key
	} else {
		parentCert = parent.cert
		parentKey = parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, key.Public(), parentKey)
	if err != nil {
		t.Fatalf("CreateCertificate(%s): %v", tmpl.Subject.CommonName, err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate(%s): %v", tmpl.Subject.CommonName, err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return testCertPair{cert: parsed, key: key, pem: pemBytes}
}

func mustECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustRSAKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestLoadCABundles(t *testing.T) {
	now := time.Now().UTC()
	rootKey := mustECDSAKey(t)
	root := makeTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, nil, rootKey)

	leafKey := mustECDSAKey(t)
	leaf := makeTestCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "svc.example.com"},
		DNSNames:     []string{"svc.example.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &root, leafKey)

	t.Run("EmptyPathsReturnsNilPool", func(t *testing.T) {
		for _, inc := range []bool{false, true} {
			pool, err := LoadCABundles(nil, inc)
			if err != nil || pool != nil {
				t.Fatalf("includeSystemRoots=%v: got (%v, %v), want (nil, nil)", inc, pool, err)
			}
		}
	})

	t.Run("IncludeSystemRootsErrorFailsClosed", func(t *testing.T) {
		orig := loadSystemCertPool
		defer func() { loadSystemCertPool = orig }()
		sentinel := errors.New("injected system root failure")
		loadSystemCertPool = func() (*x509.CertPool, error) {
			return nil, sentinel
		}
		dir := t.TempDir()
		p := filepath.Join(dir, "root.pem")
		if err := os.WriteFile(p, root.pem, 0o600); err != nil {
			t.Fatal(err)
		}
		pool, err := LoadCABundles([]string{p}, true)
		if !errors.Is(err, sentinel) || pool != nil {
			t.Fatalf("expected sentinel fail-closed error, got pool=%v err=%v", pool, err)
		}

		// Also fail closed if hook returns (nil, nil).
		loadSystemCertPool = func() (*x509.CertPool, error) {
			return nil, nil
		}
		if pool, err := LoadCABundles([]string{p}, true); err == nil || pool != nil {
			t.Fatalf("expected nil pool rejected, got pool=%v err=%v", pool, err)
		}
	})

	t.Run("SingleFileAndDirectoryMixedWithIgnoredNonCert", func(t *testing.T) {
		dir := t.TempDir()
		filePath := filepath.Join(dir, "root1.pem")
		if err := os.WriteFile(filePath, root.pem, 0o600); err != nil {
			t.Fatal(err)
		}
		caDir := filepath.Join(dir, "cadir")
		if err := os.Mkdir(caDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(caDir, "ca.CRT"), root.pem, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(caDir, "ca2.cer"), root.pem, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(caDir, "README.txt"), []byte("not a cert"), 0o600); err != nil {
			t.Fatal(err)
		}

		pool, err := LoadCABundles([]string{filePath, caDir}, false)
		if err != nil {
			t.Fatalf("LoadCABundles failed: %v", err)
		}
		verified, vErr, diags, _ := VerifyAndDiagnose([]*x509.Certificate{leaf.cert}, "svc.example.com", pool, now)
		if !verified || vErr != "" || len(diags) != 0 {
			t.Fatalf("expected clean verification, got verified=%v err=%q diags=%v", verified, vErr, diags)
		}
	})

	t.Run("FailClosedOnMalformedEmptyNonCertAndSymlinks", func(t *testing.T) {
		dir := t.TempDir()
		write := func(name string, data []byte) string {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, data, 0o600); err != nil {
				t.Fatal(err)
			}
			return p
		}
		validPath := write("valid.pem", root.pem)
		emptyPath := write("empty.pem", nil)
		nonPEMPath := write("garbage.pem", []byte("not a pem file"))
		truncPath := write("trunc.pem", append(append([]byte{}, root.pem...), []byte("\n-----BEGIN CERTIFICATE-----\nAAAA")...))
		privKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}})
		wrongBlockPath := write("wrong.pem", privKeyPEM)
		badDERPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x01, 0xff}})
		badDERPath := write("badder.pem", badDERPEM)

		emptyDir := filepath.Join(dir, "emptydir")
		if err := os.Mkdir(emptyDir, 0o750); err != nil {
			t.Fatal(err)
		}
		linkFile := filepath.Join(dir, "link.pem")
		if err := os.Symlink(validPath, linkFile); err != nil {
			t.Fatal(err)
		}
		realCADir := filepath.Join(dir, "realcadir")
		if err := os.Mkdir(realCADir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(realCADir, "ok.pem"), root.pem, 0o600); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(dir, "linkdir")
		if err := os.Symlink(realCADir, linkDir); err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name string
			path string
		}{
			{"blank_path", "   "},
			{"missing", filepath.Join(dir, "nope.pem")},
			{"empty_file", emptyPath},
			{"non_pem", nonPEMPath},
			{"truncated_pem", truncPath},
			{"wrong_pem_type", wrongBlockPath},
			{"invalid_der", badDERPath},
			{"empty_dir", emptyDir},
			{"symlink_file", linkFile},
			{"symlink_dir", linkDir},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := LoadCABundles([]string{tc.path}, false); err == nil {
					t.Fatalf("expected LoadCABundles(%q) to fail closed", tc.path)
				}
			})
		}
	})

	t.Run("CumulativeFileAndByteLimitsEnforcedAcrossPaths", func(t *testing.T) {
		dir := t.TempDir()
		caDir := filepath.Join(dir, "many")
		if err := os.Mkdir(caDir, 0o750); err != nil {
			t.Fatal(err)
		}
		// Write MaxCABundleFiles regular files in caDir + 1 extra standalone file -> exceeds 256.
		for i := range MaxCABundleFiles {
			p := filepath.Join(caDir, fmt.Sprintf("c%03d.pem", i))
			if err := os.WriteFile(p, root.pem, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		extraFile := filepath.Join(dir, "extra.pem")
		if err := os.WriteFile(extraFile, root.pem, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadCABundles([]string{caDir, extraFile}, false); err == nil {
			t.Fatal("expected cumulative MaxCABundleFiles exceeded to fail closed")
		}

		// Oversized cumulative bytes across two files (> 16 MiB).
		halfPlus := make([]byte, MaxCABundleBytes/2+1024)
		copy(halfPlus, root.pem)
		for i := len(root.pem); i < len(halfPlus); i++ {
			halfPlus[i] = ' '
		}
		big1 := filepath.Join(dir, "big1.pem")
		big2 := filepath.Join(dir, "big2.pem")
		if err := os.WriteFile(big1, halfPlus, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(big2, halfPlus, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadCABundles([]string{big1, big2}, false); err == nil {
			t.Fatal("expected cumulative MaxCABundleBytes exceeded across files to fail closed")
		}
	})
}

func TestVerifyAndDiagnoseMultiPredicate(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	// Build a clean 3-tier PKI: Root -> Intermediate -> Leaf.
	rootKey := mustECDSAKey(t)
	root := makeTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Trusted Root"},
		SubjectKeyId:          []byte{1, 2, 3, 4},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, nil, rootKey)
	trustedPool := x509.NewCertPool()
	trustedPool.AddCert(root.cert)

	interKey := mustECDSAKey(t)
	inter := makeTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: "Trusted Intermediate"},
		SubjectKeyId:          []byte{5, 6, 7, 8},
		AuthorityKeyId:        []byte{1, 2, 3, 4},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, &root, interKey)

	leafKey := mustECDSAKey(t)
	validLeaf := makeTestCert(t, &x509.Certificate{
		SerialNumber:   big.NewInt(102),
		Subject:        pkix.Name{CommonName: "app.example.com"},
		DNSNames:       []string{"app.example.com"},
		AuthorityKeyId: []byte{5, 6, 7, 8},
		NotBefore:      now.Add(-12 * time.Hour),
		NotAfter:       now.Add(12 * time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &inter, leafKey)

	t.Run("EmptyCerts", func(t *testing.T) {
		ok, verr, diags, chain := VerifyAndDiagnose(nil, "app.example.com", trustedPool, now)
		if ok || verr == "" || diags != nil || chain != nil {
			t.Fatalf("unexpected empty result: ok=%v err=%q diags=%v chain=%v", ok, verr, diags, chain)
		}
	})

	t.Run("ValidChainZeroDiagnostics", func(t *testing.T) {
		ok, verr, diags, chain := VerifyAndDiagnose([]*x509.Certificate{validLeaf.cert, inter.cert}, "app.example.com", trustedPool, now)
		if !ok || verr != "" || len(diags) != 0 || len(chain) != 3 {
			t.Fatalf("got ok=%v err=%q diags=%v chainLen=%d", ok, verr, diags, len(chain))
		}
	})

	t.Run("MissingIntermediateVsUntrustedRoot", func(t *testing.T) {
		// Peer sends ONLY leaf without intermediate -> missing_intermediate.
		ok, _, diags, _ := VerifyAndDiagnose([]*x509.Certificate{validLeaf.cert}, "app.example.com", trustedPool, now)
		if ok || !slices.Contains(diags, DiagMissingIntermediate) || slices.Contains(diags, DiagUntrustedRoot) {
			t.Fatalf("expected missing_intermediate only, got ok=%v diags=%v", ok, diags)
		}

		// Peer sends full chain terminating in untrusted self-signed root -> untrusted_root.
		untrustedRootKey := mustECDSAKey(t)
		untrustedRoot := makeTestCert(t, &x509.Certificate{
			SerialNumber:          big.NewInt(200),
			Subject:               pkix.Name{CommonName: "Untrusted Root"},
			NotBefore:             now.Add(-24 * time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}, nil, untrustedRootKey)
		untrustedLeaf := makeTestCert(t, &x509.Certificate{
			SerialNumber: big.NewInt(201),
			Subject:      pkix.Name{CommonName: "app.example.com"},
			DNSNames:     []string{"app.example.com"},
			NotBefore:    now.Add(-12 * time.Hour),
			NotAfter:     now.Add(12 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, &untrustedRoot, mustECDSAKey(t))

		ok, _, diags, _ = VerifyAndDiagnose([]*x509.Certificate{untrustedLeaf.cert, untrustedRoot.cert}, "app.example.com", trustedPool, now)
		if ok || !slices.Contains(diags, DiagUntrustedRoot) || slices.Contains(diags, DiagMissingIntermediate) {
			t.Fatalf("expected untrusted_root only, got ok=%v diags=%v", ok, diags)
		}
	})

	t.Run("SelfSignedLeafAndUntrustedRoot", func(t *testing.T) {
		selfLeaf := makeTestCert(t, &x509.Certificate{
			SerialNumber: big.NewInt(300),
			Subject:      pkix.Name{CommonName: "self.example.com"},
			DNSNames:     []string{"self.example.com"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, nil, mustECDSAKey(t))

		ok, _, diags, _ := VerifyAndDiagnose([]*x509.Certificate{selfLeaf.cert}, "self.example.com", trustedPool, now)
		if ok {
			t.Fatal("expected unverified self-signed leaf")
		}
		if !slices.Contains(diags, DiagSelfSigned) || !slices.Contains(diags, DiagUntrustedRoot) {
			t.Fatalf("expected [self_signed untrusted_root], got %v", diags)
		}
	})

	t.Run("MultiPredicateCoOccurringDefectsNeverStopAtFirstError", func(t *testing.T) {
		// Expired + wrong hostname + RSA-1024 weak leaf + clientAuth-only EKU under trusted root.
		weakRSA := mustRSAKey(t, 1024)
		badLeaf := makeTestCert(t, &x509.Certificate{
			SerialNumber:   big.NewInt(400),
			Subject:        pkix.Name{CommonName: "wrong.example.com"},
			DNSNames:       []string{"wrong.example.com"},
			AuthorityKeyId: []byte{5, 6, 7, 8},
			NotBefore:      now.Add(-10 * time.Hour),
			NotAfter:       now.Add(-1 * time.Hour), // expired
			KeyUsage:       x509.KeyUsageDigitalSignature,
			ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, // wrong EKU
		}, &inter, weakRSA)

		ok, _, diags, _ := VerifyAndDiagnose([]*x509.Certificate{badLeaf.cert, inter.cert}, "app.example.com", trustedPool, now)
		if ok {
			t.Fatal("expected badLeaf verification to fail")
		}
		want := []string{DiagExpired, DiagHostnameMismatch, DiagPolicyOrEKUMismatch, DiagWeakLeafSig}
		if !reflect.DeepEqual(diags, want) {
			t.Fatalf("diagnostics = %v, want %v", diags, want)
		}
	})

	t.Run("NotYetValidDetected", func(t *testing.T) {
		futureLeaf := makeTestCert(t, &x509.Certificate{
			SerialNumber:   big.NewInt(401),
			Subject:        pkix.Name{CommonName: "app.example.com"},
			DNSNames:       []string{"app.example.com"},
			AuthorityKeyId: []byte{5, 6, 7, 8},
			NotBefore:      now.Add(2 * time.Hour),
			NotAfter:       now.Add(10 * time.Hour),
			KeyUsage:       x509.KeyUsageDigitalSignature,
			ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, &inter, mustECDSAKey(t))

		ok, _, diags, _ := VerifyAndDiagnose([]*x509.Certificate{futureLeaf.cert, inter.cert}, "app.example.com", trustedPool, now)
		if ok || !slices.Contains(diags, DiagNotYetValid) {
			t.Fatalf("expected not_yet_valid, got ok=%v diags=%v", ok, diags)
		}
	})

	t.Run("WeakIntermediateAndWeakRootSignatures", func(t *testing.T) {
		// SHA-1 root + RSA-1024 intermediate + strong leaf.
		weakRootKey := mustRSAKey(t, 2048)
		weakRoot := makeTestCert(t, &x509.Certificate{
			SerialNumber:          big.NewInt(500),
			Subject:               pkix.Name{CommonName: "SHA1 Root"},
			NotBefore:             now.Add(-48 * time.Hour),
			NotAfter:              now.Add(48 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			SignatureAlgorithm:    x509.SHA1WithRSA,
		}, nil, weakRootKey)

		weakInterKey := mustRSAKey(t, 1024)
		weakInter := makeTestCert(t, &x509.Certificate{
			SerialNumber:          big.NewInt(501),
			Subject:               pkix.Name{CommonName: "RSA1024 Inter"},
			NotBefore:             now.Add(-24 * time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}, &weakRoot, weakInterKey)

		strongLeaf := makeTestCert(t, &x509.Certificate{
			SerialNumber: big.NewInt(502),
			Subject:      pkix.Name{CommonName: "app.example.com"},
			DNSNames:     []string{"app.example.com"},
			NotBefore:    now.Add(-12 * time.Hour),
			NotAfter:     now.Add(12 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, &weakInter, mustECDSAKey(t))

		pool := x509.NewCertPool()
		pool.AddCert(weakRoot.cert)

		_, _, diags, _ := VerifyAndDiagnose([]*x509.Certificate{strongLeaf.cert, weakInter.cert, weakRoot.cert}, "app.example.com", pool, now)
		if !slices.Contains(diags, DiagWeakIntermediateSig) || !slices.Contains(diags, DiagWeakRootSig) {
			t.Fatalf("expected weak_intermediate_signature and weak_root_signature, got %v", diags)
		}
		if slices.Contains(diags, DiagWeakLeafSig) {
			t.Fatalf("strong ECDSA leaf must not trigger weak_leaf_signature: %v", diags)
		}
	})

	t.Run("ExpiredTrustedRootNotMaskedByHostnameMismatch", func(t *testing.T) {
		expRootKey := mustECDSAKey(t)
		expRoot := makeTestCert(t, &x509.Certificate{
			SerialNumber:          big.NewInt(600),
			Subject:               pkix.Name{CommonName: "Expired Trusted Root"},
			SubjectKeyId:          []byte{9, 8, 7, 6},
			NotBefore:             now.Add(-48 * time.Hour),
			NotAfter:              now.Add(-1 * time.Hour), // expired root
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}, nil, expRootKey)
		expPool := x509.NewCertPool()
		expPool.AddCert(expRoot.cert)

		wrongHostLeaf := makeTestCert(t, &x509.Certificate{
			SerialNumber:   big.NewInt(601),
			Subject:        pkix.Name{CommonName: "other.example.com"},
			DNSNames:       []string{"other.example.com"},
			AuthorityKeyId: []byte{9, 8, 7, 6},
			NotBefore:      now.Add(-12 * time.Hour),
			NotAfter:       now.Add(12 * time.Hour), // leaf itself is currently valid
			KeyUsage:       x509.KeyUsageDigitalSignature,
			ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, &expRoot, mustECDSAKey(t))

		ok, _, diags, _ := VerifyAndDiagnose([]*x509.Certificate{wrongHostLeaf.cert}, "app.example.com", expPool, now)
		if ok {
			t.Fatal("expected verification failure for expired root + wrong hostname")
		}
		want := []string{DiagExpired, DiagHostnameMismatch}
		if !reflect.DeepEqual(diags, want) {
			t.Fatalf("diagnostics = %v, want %v", diags, want)
		}

		// Also verify disjoint validity windows (root expired before leaf NotBefore).
		disjointRoot := makeTestCert(t, &x509.Certificate{
			SerialNumber:          big.NewInt(602),
			Subject:               pkix.Name{CommonName: "Disjoint Expired Root"},
			SubjectKeyId:          []byte{9, 8, 7, 5},
			NotBefore:             now.Add(-100 * time.Hour),
			NotAfter:              now.Add(-50 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}, nil, expRootKey)
		disjointPool := x509.NewCertPool()
		disjointPool.AddCert(disjointRoot.cert)
		disjointLeaf := makeTestCert(t, &x509.Certificate{
			SerialNumber:   big.NewInt(603),
			Subject:        pkix.Name{CommonName: "other.example.com"},
			DNSNames:       []string{"other.example.com"},
			AuthorityKeyId: []byte{9, 8, 7, 5},
			NotBefore:      now.Add(-12 * time.Hour),
			NotAfter:       now.Add(12 * time.Hour),
			KeyUsage:       x509.KeyUsageDigitalSignature,
			ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, &disjointRoot, mustECDSAKey(t))

		ok, _, diags, _ = VerifyAndDiagnose([]*x509.Certificate{disjointLeaf.cert}, "app.example.com", disjointPool, now)
		if ok {
			t.Fatal("expected verification failure for disjoint expired root + wrong hostname")
		}
		if !reflect.DeepEqual(diags, want) {
			t.Fatalf("disjoint diagnostics = %v, want %v", diags, want)
		}
	})

	t.Run("SHA1LeafSignedByTrustedRootNoFalseUntrustedOrMissingIntermediate", func(t *testing.T) {
		rsaRootKey := mustRSAKey(t, 2048)
		rsaRoot := makeTestCert(t, &x509.Certificate{
			SerialNumber:          big.NewInt(610),
			Subject:               pkix.Name{CommonName: "Trusted RSA Root"},
			SubjectKeyId:          []byte{4, 3, 2, 1},
			NotBefore:             now.Add(-48 * time.Hour),
			NotAfter:              now.Add(48 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}, nil, rsaRootKey)
		rsaPool := x509.NewCertPool()
		rsaPool.AddCert(rsaRoot.cert)

		sha1Leaf := makeTestCert(t, &x509.Certificate{
			SerialNumber:       big.NewInt(611),
			Subject:            pkix.Name{CommonName: "sha1.example.com"},
			DNSNames:           []string{"sha1.example.com"},
			AuthorityKeyId:     []byte{4, 3, 2, 1},
			NotBefore:          now.Add(-12 * time.Hour),
			NotAfter:           now.Add(12 * time.Hour),
			KeyUsage:           x509.KeyUsageDigitalSignature,
			ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			SignatureAlgorithm: x509.SHA1WithRSA,
		}, &rsaRoot, mustECDSAKey(t))

		ok, _, diags, _ := VerifyAndDiagnose([]*x509.Certificate{sha1Leaf.cert}, "sha1.example.com", rsaPool, now)
		if ok {
			t.Fatal("expected SHA-1 leaf verification to fail under Go x509")
		}
		want := []string{DiagWeakLeafSig}
		if !reflect.DeepEqual(diags, want) {
			t.Fatalf("SHA-1 trusted leaf diagnostics = %v, want %v (no false missing_intermediate/untrusted_root)", diags, want)
		}

		// Untrusted SHA-1 leaf (distinct unknown CA) MUST still emit missing_intermediate + weak_leaf_signature.
		evilRootKey := mustRSAKey(t, 2048)
		evilRoot := makeTestCert(t, &x509.Certificate{
			SerialNumber:          big.NewInt(612),
			Subject:               pkix.Name{CommonName: "Untrusted Evil Root"},
			NotBefore:             now.Add(-48 * time.Hour),
			NotAfter:              now.Add(48 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}, nil, evilRootKey)
		untrustedSHA1Leaf := makeTestCert(t, &x509.Certificate{
			SerialNumber:       big.NewInt(613),
			Subject:            pkix.Name{CommonName: "sha1.example.com"},
			DNSNames:           []string{"sha1.example.com"},
			NotBefore:          now.Add(-12 * time.Hour),
			NotAfter:           now.Add(12 * time.Hour),
			KeyUsage:           x509.KeyUsageDigitalSignature,
			ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			SignatureAlgorithm: x509.SHA1WithRSA,
		}, &evilRoot, mustECDSAKey(t))

		ok, _, diags, _ = VerifyAndDiagnose([]*x509.Certificate{untrustedSHA1Leaf.cert}, "sha1.example.com", rsaPool, now)
		if ok {
			t.Fatal("expected untrusted SHA-1 leaf verification to fail")
		}
		if !slices.Contains(diags, DiagWeakLeafSig) || !slices.Contains(diags, DiagMissingIntermediate) {
			t.Fatalf("untrusted SHA-1 leaf diagnostics = %v, want weak_leaf_signature + missing_intermediate", diags)
		}
	})
}

func TestSelectVerifiedChainExtractAndInspect(t *testing.T) {
	now := time.Now().UTC()

	// Create ML-DSA-87 root & leaf (rank 4) vs RSA-1024 root (rank 1) + Ed25519 + ECDSA.
	mlRootKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	mlRoot := makeTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(700),
		Subject:               pkix.Name{CommonName: "ML-DSA-87 Root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, nil, mlRootKey)

	mlLeafKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse("https://id.example.com/svc")
	mlLeaf := makeTestCert(t, &x509.Certificate{
		SerialNumber:       big.NewInt(0x1a2b),
		Subject:            pkix.Name{CommonName: "pqc.example.com"},
		DNSNames:           []string{"pqc.example.com"},
		EmailAddresses:     []string{"ops@example.com"},
		IPAddresses:        []net.IP{net.ParseIP("192.0.2.10")},
		URIs:               []*url.URL{uri},
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageOCSPSigning},
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 99999, 1}},
	}, &mlRoot, mlLeafKey)

	weakRoot := makeTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(701),
		Subject:               pkix.Name{CommonName: "Weak RSA Root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, nil, mustRSAKey(t, 1024))

	// SelectVerifiedChain picks weaker chain deterministically.
	strongChain := []*x509.Certificate{mlLeaf.cert, mlRoot.cert}
	weakChain := []*x509.Certificate{mlLeaf.cert, weakRoot.cert}
	if got := SelectVerifiedChain([][]*x509.Certificate{strongChain, weakChain}); !bytes.Equal(got[1].Raw, weakRoot.cert.Raw) {
		t.Fatal("SelectVerifiedChain must select weaker verified chain")
	}
	if CertStrengthRank(mlLeaf.cert) != StrengthCNSA20 || CertStrengthRank(weakRoot.cert) != StrengthClassicalWeak {
		t.Fatalf("unexpected CertStrengthRank: ml=%d weak=%d", CertStrengthRank(mlLeaf.cert), CertStrengthRank(weakRoot.cert))
	}

	// InspectPublicKey & InspectSignatureAlgo across ML-DSA-87, Ed25519, ECDSA, RSA.
	pkAlgo, pkBits, pkParam, pkOID := InspectPublicKey(mlLeaf.cert)
	sigAlgo, sigOID := InspectSignatureAlgo(mlLeaf.cert)
	if pkAlgo != "ML-DSA-87" || pkParam != "ML-DSA-87" || pkBits <= 0 || pkOID != "2.16.840.1.101.3.4.3.19" {
		t.Fatalf("unexpected ML-DSA-87 pubkey inspection: algo=%q bits=%d param=%q oid=%q", pkAlgo, pkBits, pkParam, pkOID)
	}
	if sigAlgo != "ML-DSA-87" || sigOID != "2.16.840.1.101.3.4.3.19" {
		t.Fatalf("unexpected ML-DSA-87 sig inspection: algo=%q oid=%q", sigAlgo, sigOID)
	}

	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edCert := makeTestCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(702),
		Subject:      pkix.Name{CommonName: "ed.example.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}, nil, edPriv)
	if a, b, p, _ := InspectPublicKey(edCert.cert); a != "Ed25519" || b != 255 || p != "Curve25519" {
		t.Fatalf("unexpected Ed25519 inspection: %q %d %q", a, b, p)
	}

	ecCert := makeTestCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(703),
		Subject:      pkix.Name{CommonName: "ec.example.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}, nil, mustECDSAKey(t))
	if a, b, p, _ := InspectPublicKey(ecCert.cert); a != "ECDSA" || b != 256 || p != "P-256" {
		t.Fatalf("unexpected ECDSA inspection: %q %d %q", a, b, p)
	}

	// ExtractCerts verifies SANs (including EmailAddresses), KeyUsage, ExtKeyUsage, and PEM.
	recs := ExtractCerts(strongChain, true)
	if len(recs) != 2 {
		t.Fatalf("expected 2 CertRecords, got %d", len(recs))
	}
	leafRec := recs[0]
	for _, wantSAN := range []string{"pqc.example.com", "ops@example.com", "192.0.2.10", "https://id.example.com/svc"} {
		if !slices.Contains(leafRec.SANs, wantSAN) {
			t.Errorf("missing SAN %q in %v", wantSAN, leafRec.SANs)
		}
	}
	if wantKU := []string{"digitalSignature", "keyEncipherment"}; !reflect.DeepEqual(leafRec.KeyUsage, wantKU) {
		t.Errorf("KeyUsage = %v, want %v", leafRec.KeyUsage, wantKU)
	}
	// BL-04(a): CA root KeyUsage uses exact RFC 5280 names "cRLSign" and "keyCertSign".
	if wantRootKU := []string{"cRLSign", "keyCertSign"}; !reflect.DeepEqual(recs[1].KeyUsage, wantRootKU) {
		t.Errorf("root KeyUsage = %v, want %v", recs[1].KeyUsage, wantRootKU)
	}
	if wantEKU := []string{"1.3.6.1.4.1.99999.1", "ocspSigning", "serverAuth"}; !reflect.DeepEqual(leafRec.ExtKeyUsage, wantEKU) {
		t.Errorf("ExtKeyUsage = %v, want %v", leafRec.ExtKeyUsage, wantEKU)
	}
	if !strings.HasPrefix(leafRec.PEM, "-----BEGIN CERTIFICATE-----") {
		t.Errorf("expected PEM populated when includePEM=true")
	}
	if leafRec.SerialHex != "1a2b" || !strings.HasPrefix(leafRec.SHA256, "sha256:") || !strings.HasPrefix(leafRec.SPKISHA256, "sha256:") {
		t.Errorf("unexpected leaf metadata: serial=%q sha=%q spki=%q", leafRec.SerialHex, leafRec.SHA256, leafRec.SPKISHA256)
	}
	if recs[1].IsSelfSigned != true || recs[0].IsSelfSigned != false {
		t.Errorf("unexpected IsSelfSigned flags: leaf=%v root=%v", recs[0].IsSelfSigned, recs[1].IsSelfSigned)
	}
	noPEM := ExtractCerts(strongChain, false)
	if noPEM[0].PEM != "" {
		t.Errorf("expected empty PEM when includePEM=false")
	}
}

func TestSigAndCertRecordStrengthRank(t *testing.T) {
	sigCases := []struct {
		sig  string
		want int
	}{
		{"ML-DSA-87", StrengthCNSA20},
		{"MLDSA87", StrengthCNSA20},
		{"ML-DSA-65", StrengthPQCNIST},
		{"ML-DSA-44", StrengthPQCNIST},
		{"SHA256-RSA", StrengthClassicalStrong},
		{"ECDSA-SHA256", StrengthClassicalStrong},
		{"ECDSA-SHA384", StrengthClassicalStrong},
		{"PureEd25519", StrengthClassicalDeprecated},
		{"SHA1-RSA", StrengthClassicalWeak},
		{"MD5WithRSA", StrengthClassicalWeak},
		{"DSAWithSHA256", StrengthClassicalWeak},
		{"ECDSA-SHA-1", StrengthClassicalWeak},
		{"CUSTOM-UNKNOWN-SIG", StrengthUnknown},
		{"", StrengthUnknown},
	}
	for _, tc := range sigCases {
		if got := SigStrengthRank(tc.sig); got != tc.want {
			t.Errorf("SigStrengthRank(%q) = %d, want %d", tc.sig, got, tc.want)
		}
	}

	certCases := []struct {
		name string
		rec  schema.CertRecord
		want int
	}{
		{"mldsa87_full", schema.CertRecord{PublicKeyAlgorithm: "ML-DSA-87", SignatureAlgorithm: "ML-DSA-87"}, StrengthCNSA20},
		{"mldsa87_classical_sig", schema.CertRecord{PublicKeyAlgorithm: "ML-DSA-87", SignatureAlgorithm: "SHA256-RSA"}, StrengthClassicalStrong},
		{"mldsa65_param_fallback", schema.CertRecord{PublicKeyAlgorithm: "UNKNOWN", PublicKeyParam: "ML-DSA-65", SignatureAlgorithm: "ML-DSA-87"}, StrengthPQCNIST},
		{"rsa_2048_sha256", schema.CertRecord{PublicKeyAlgorithm: "RSA", PublicKeyBits: 2048, SignatureAlgorithm: "SHA256WithRSA"}, StrengthClassicalStrong},
		{"rsa_1024_sha256", schema.CertRecord{PublicKeyAlgorithm: "RSA", PublicKeyBits: 1024, SignatureAlgorithm: "SHA256WithRSA"}, StrengthClassicalWeak},
		{"rsa_0bits_unknown", schema.CertRecord{PublicKeyAlgorithm: "RSA", PublicKeyBits: 0, SignatureAlgorithm: "SHA256WithRSA"}, StrengthUnknown},
		{"ecdsa_256_sha256", schema.CertRecord{PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 256, SignatureAlgorithm: "ECDSA-SHA256"}, StrengthClassicalDeprecated},
		{"ecdsa_384_sha384", schema.CertRecord{PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 384, SignatureAlgorithm: "ECDSA-SHA384"}, StrengthClassicalStrong},
		{"ecdsa_224_weak", schema.CertRecord{PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 224, SignatureAlgorithm: "ECDSA-SHA256"}, StrengthClassicalWeak},
		{"ed25519_deprecated", schema.CertRecord{PublicKeyAlgorithm: "Ed25519", SignatureAlgorithm: "PureEd25519"}, StrengthClassicalDeprecated},
		{"dsa_weak", schema.CertRecord{PublicKeyAlgorithm: "DSA", SignatureAlgorithm: "SHA256-RSA"}, StrengthClassicalWeak},
		{"unknown_pk", schema.CertRecord{PublicKeyAlgorithm: "MYSTERY", SignatureAlgorithm: "ML-DSA-87"}, StrengthUnknown},
	}
	for _, tc := range certCases {
		if got := CertRecordStrengthRank(tc.rec); got != tc.want {
			t.Errorf("%s: CertRecordStrengthRank = %d, want %d", tc.name, got, tc.want)
		}
	}
}
