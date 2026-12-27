package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/NullEgress/PQCMap/internal/safefile"
)

func main() {
	outDir := flag.String("out", "/certs", "Output directory for generated lab PKI and dormant certs")
	flag.Parse()

	if err := safefile.MkdirAllNoFollow(*outDir, 0o750); err != nil {
		fatalf("mkdir %s: %v", *outDir, err)
	}
	if err := safefile.MkdirAllNoFollow(filepath.Join(*outDir, "dormant"), 0o750); err != nil {
		fatalf("mkdir dormant: %v", err)
	}

	now := time.Now().UTC()

	// 1. CNSA 2.0 ML-DSA-87 3-tier PKI: Root CA -> Intermediate CA -> Server Leaf
	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		fatalf("ML-DSA-87 root key: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "PQCMap Lab ML-DSA-87 Root CA", Organization: []string{"PQCMap Lab"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SignatureAlgorithm:    x509.MLDSA87,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.PublicKey(), rootKey)
	if err != nil {
		fatalf("ML-DSA-87 root cert: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		fatalf("parse root cert: %v", err)
	}

	intKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		fatalf("ML-DSA-87 intermediate key: %v", err)
	}
	intTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "PQCMap Lab ML-DSA-87 Intermediate CA", Organization: []string{"PQCMap Lab"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(180 * 24 * time.Hour),
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SignatureAlgorithm:    x509.MLDSA87,
	}
	intDER, err := x509.CreateCertificate(rand.Reader, intTmpl, rootCert, intKey.PublicKey(), rootKey)
	if err != nil {
		fatalf("ML-DSA-87 int cert: %v", err)
	}
	intCert, err := x509.ParseCertificate(intDER)
	if err != nil {
		fatalf("parse int cert: %v", err)
	}

	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		fatalf("ML-DSA-87 leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(3),
		Subject:            pkix.Name{CommonName: "pqc-cnsa2-proxy", Organization: []string{"PQCMap Lab"}},
		DNSNames:           []string{"pqc-cnsa2-proxy", "middlebox-mtu-sim", "middlebox-dpi-sim", "localhost"},
		IPAddresses:        []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(90 * 24 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: x509.MLDSA87,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, intCert, leafKey.PublicKey(), intKey)
	if err != nil {
		fatalf("ML-DSA-87 leaf cert: %v", err)
	}

	writePEM(filepath.Join(*outDir, "mldsa87-root.pem"), "CERTIFICATE", rootDER, 0o644)
	writePEM(filepath.Join(*outDir, "mldsa87-intermediate.pem"), "CERTIFICATE", intDER, 0o644)
	writePEM(filepath.Join(*outDir, "mldsa87-server-leaf.pem"), "CERTIFICATE", leafDER, 0o644)
	writePEMChain(filepath.Join(*outDir, "mldsa87-server-chain.pem"), [][]byte{leafDER, intDER, rootDER})
	leafPKCS8, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		fatalf("marshal ML-DSA-87 leaf key: %v", err)
	}
	writePEM(filepath.Join(*outDir, "mldsa87-server-key.pem"), "PRIVATE KEY", leafPKCS8, 0o600)

	// 2. Classical RSA-2048 CA -> RSA-2048 Leaf (for hybrid-partial & legacy TLS 1.2 servers)
	rsaCAKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fatalf("RSA CA key: %v", err)
	}
	rsaCATmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "PQCMap Lab Classical RSA Root CA", Organization: []string{"PQCMap Lab"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rsaCADER, err := x509.CreateCertificate(rand.Reader, rsaCATmpl, rsaCATmpl, &rsaCAKey.PublicKey, rsaCAKey)
	if err != nil {
		fatalf("RSA CA cert: %v", err)
	}
	rsaCACert, err := x509.ParseCertificate(rsaCADER)
	if err != nil {
		fatalf("parse RSA CA: %v", err)
	}

	rsaLeafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fatalf("RSA leaf key: %v", err)
	}
	rsaLeafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: "hybrid-partial-proxy", Organization: []string{"PQCMap Lab"}},
		DNSNames:     []string{"hybrid-partial-proxy", "legacy-tls-server", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	rsaLeafDER, err := x509.CreateCertificate(rand.Reader, rsaLeafTmpl, rsaCACert, &rsaLeafKey.PublicKey, rsaCAKey)
	if err != nil {
		fatalf("RSA leaf cert: %v", err)
	}
	writePEM(filepath.Join(*outDir, "rsa-root.pem"), "CERTIFICATE", rsaCADER, 0o644)
	writePEMChain(filepath.Join(*outDir, "rsa-server-chain.pem"), [][]byte{rsaLeafDER, rsaCADER})
	rsaPKCS8, err := x509.MarshalPKCS8PrivateKey(rsaLeafKey)
	if err != nil {
		fatalf("marshal RSA leaf key: %v", err)
	}
	writePEM(filepath.Join(*outDir, "rsa-server-key.pem"), "PRIVATE KEY", rsaPKCS8, 0o600)

	// Combined CA bundle so pqcmap verifies both ML-DSA-87 and RSA chains.
	combined := append(
		pem.EncodeToMemory(&pem.Block{Type: blockTypeCert, Bytes: rootDER}),
		pem.EncodeToMemory(&pem.Block{Type: blockTypeCert, Bytes: rsaCADER})...,
	)
	if err := writeAtomicFile(filepath.Join(*outDir, "lab-ca-bundle.pem"), combined, 0o644); err != nil {
		fatalf("write combined CA bundle: %v", err)
	}

	// 3. Dormant legacy RSA-1024 cert (scanned by cbomkit-theia, never served on wire).
	dormantKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		fatalf("dormant RSA-1024 key: %v", err)
	}
	dormantTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: "dormant-legacy.internal.lab", Organization: []string{"PQCMap Lab"}},
		DNSNames:     []string{"dormant-legacy.internal.lab"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	dormantDER, err := x509.CreateCertificate(rand.Reader, dormantTmpl, dormantTmpl, &dormantKey.PublicKey, dormantKey)
	if err != nil {
		fatalf("dormant RSA-1024 cert: %v", err)
	}
	writePEM(filepath.Join(*outDir, "dormant", "legacy-rsa-1024.pem"), "CERTIFICATE", dormantDER, 0o644)
	fmt.Println("labpki: generated ML-DSA-87 3-tier chain, RSA-2048 chain, and dormant RSA-1024 cert")
}

func writePEM(path, blockType string, der []byte, mode os.FileMode) {
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if err := writeAtomicFile(path, data, mode); err != nil {
		fatalf("%v", err)
	}
}

func writePEMChain(path string, ders [][]byte) {
	var buf []byte
	for _, der := range ders {
		buf = append(buf, pem.EncodeToMemory(&pem.Block{Type: blockTypeCert, Bytes: der})...)
	}
	if err := writeAtomicFile(path, buf, 0o644); err != nil {
		fatalf("%v", err)
	}
}

const blockTypeCert = "CERTIFICATE"

func writeAtomicFile(path string, data []byte, mode os.FileMode) error {
	return safefile.WriteAtomicFile(path, mode, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "labpki error: "+format+"\n", args...)
	os.Exit(1)
}
