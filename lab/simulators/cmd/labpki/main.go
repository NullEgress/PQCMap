package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/NullEgress/PQCMap/internal/safefile"
)

const (
	blockTypeCert       = "CERTIFICATE"
	blockTypePrivateKey = "PRIVATE KEY"
)

func main() {
	outDir := flag.String("out", "/certs", "Base output directory for generated lab PKI (creates certs/, cbom/, private/, and ssh/)")
	flag.Parse()

	if err := run(*outDir); err != nil {
		fatalf("%v", err)
	}
}

func run(outDir string) error {
	if strings.TrimSpace(outDir) == "" {
		return errors.New("output directory must not be empty")
	}

	certsDir := filepath.Join(outDir, "certs")
	dormantDir := filepath.Join(certsDir, "dormant")
	cbomDir := filepath.Join(outDir, "cbom")
	privateDir := filepath.Join(outDir, "private")
	sshDir := filepath.Join(outDir, "ssh")

	if err := safefile.MkdirAllNoFollow(outDir, 0o750); err != nil {
		return fmt.Errorf("mkdir %s: %w", outDir, err)
	}
	if err := safefile.MkdirAllNoFollowExactMode(certsDir, 0o750); err != nil {
		return fmt.Errorf("mkdir %s: %w", certsDir, err)
	}
	if err := safefile.MkdirAllNoFollowExactMode(dormantDir, 0o750); err != nil {
		return fmt.Errorf("mkdir %s: %w", dormantDir, err)
	}
	if err := safefile.MkdirAllNoFollowExactMode(cbomDir, 0o750); err != nil {
		return fmt.Errorf("mkdir %s: %w", cbomDir, err)
	}
	if err := safefile.MkdirAllNoFollowExactMode(privateDir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", privateDir, err)
	}
	if err := safefile.MkdirAllNoFollowExactMode(sshDir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", sshDir, err)
	}

	now := time.Now().UTC()

	// 1. CNSA 2.0 ML-DSA-87 3-tier PKI: Root CA -> Intermediate CA -> Server Leaf
	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return fmt.Errorf("ML-DSA-87 root key: %w", err)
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
		return fmt.Errorf("ML-DSA-87 root cert: %w", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return fmt.Errorf("parse root cert: %w", err)
	}

	intKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return fmt.Errorf("ML-DSA-87 intermediate key: %w", err)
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
		return fmt.Errorf("ML-DSA-87 int cert: %w", err)
	}
	intCert, err := x509.ParseCertificate(intDER)
	if err != nil {
		return fmt.Errorf("parse int cert: %w", err)
	}

	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return fmt.Errorf("ML-DSA-87 leaf key: %w", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "pqc-cnsa2-proxy", Organization: []string{"PQCMap Lab"}},
		DNSNames: []string{
			"pqc-cnsa2-proxy",
			"middlebox-mtu-sim",
			"middlebox-dpi-sim",
			"quic-pqc-proxy",
			"h3-udp-mb-sim",
			"localhost",
		},
		IPAddresses:        []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(90 * 24 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: x509.MLDSA87,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, intCert, leafKey.PublicKey(), intKey)
	if err != nil {
		return fmt.Errorf("ML-DSA-87 leaf cert: %w", err)
	}

	if err := writePEM(filepath.Join(certsDir, "mldsa87-root.pem"), blockTypeCert, rootDER, 0o644); err != nil {
		return err
	}
	if err := writePEM(filepath.Join(certsDir, "mldsa87-intermediate.pem"), blockTypeCert, intDER, 0o644); err != nil {
		return err
	}
	if err := writePEM(filepath.Join(certsDir, "mldsa87-server-leaf.pem"), blockTypeCert, leafDER, 0o644); err != nil {
		return err
	}
	if err := writePEMChain(filepath.Join(certsDir, "mldsa87-server-chain.pem"), [][]byte{leafDER, intDER, rootDER}); err != nil {
		return err
	}

	leafPKCS8, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return fmt.Errorf("marshal ML-DSA-87 leaf key: %w", err)
	}
	defer clear(leafPKCS8)
	if err := writePrivatePEM(filepath.Join(privateDir, "mldsa87-server-key.pem"), blockTypePrivateKey, leafPKCS8); err != nil {
		return err
	}

	// 2. Classical RSA-2048 CA -> RSA-2048 Leaf (for hybrid-partial & legacy TLS 1.2 servers)
	rsaCAKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("RSA CA key: %w", err)
	}
	defer wipeRSAPrivateKey(rsaCAKey)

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
		return fmt.Errorf("RSA CA cert: %w", err)
	}
	rsaCACert, err := x509.ParseCertificate(rsaCADER)
	if err != nil {
		return fmt.Errorf("parse RSA CA: %w", err)
	}

	rsaLeafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("RSA leaf key: %w", err)
	}
	defer wipeRSAPrivateKey(rsaLeafKey)

	rsaLeafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: "hybrid-partial-proxy", Organization: []string{"PQCMap Lab"}},
		DNSNames: []string{
			"hybrid-partial-proxy",
			"legacy-tls-server",
			"middlebox-ips-sim",
			"starttls-smtp",
			"starttls-imap",
			"starttls-ldap",
			"starttls-postgres",
			"localhost",
		},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(90 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	rsaLeafDER, err := x509.CreateCertificate(rand.Reader, rsaLeafTmpl, rsaCACert, &rsaLeafKey.PublicKey, rsaCAKey)
	if err != nil {
		return fmt.Errorf("RSA leaf cert: %w", err)
	}
	if err := writePEM(filepath.Join(certsDir, "rsa-root.pem"), blockTypeCert, rsaCADER, 0o644); err != nil {
		return err
	}
	if err := writePEMChain(filepath.Join(certsDir, "rsa-server-chain.pem"), [][]byte{rsaLeafDER, rsaCADER}); err != nil {
		return err
	}

	rsaPKCS8, err := x509.MarshalPKCS8PrivateKey(rsaLeafKey)
	if err != nil {
		return fmt.Errorf("marshal RSA leaf key: %w", err)
	}
	defer clear(rsaPKCS8)
	if err := writePrivatePEM(filepath.Join(privateDir, "rsa-server-key.pem"), blockTypePrivateKey, rsaPKCS8); err != nil {
		return err
	}

	// Combined CA bundle so pqcmap verifies both ML-DSA-87 and RSA chains.
	combined := append(
		pem.EncodeToMemory(&pem.Block{Type: blockTypeCert, Bytes: rootDER}),
		pem.EncodeToMemory(&pem.Block{Type: blockTypeCert, Bytes: rsaCADER})...,
	)
	if err := writeAtomicFile(filepath.Join(certsDir, "lab-ca-bundle.pem"), combined, 0o644); err != nil {
		return fmt.Errorf("write combined CA bundle: %w", err)
	}

	// 3. Unmatched Legacy Root CA (scanned by cbomkit-theia under certs/dormant/, excluded_ca_cert).
	legacyRootCAKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("legacy RSA-2048 root CA key: %w", err)
	}
	defer wipeRSAPrivateKey(legacyRootCAKey)

	legacyRootCATmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(98),
		Subject:               pkix.Name{CommonName: "PQCMap Lab Legacy Root CA", Organization: []string{"PQCMap Lab"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	legacyRootCADER, err := x509.CreateCertificate(rand.Reader, legacyRootCATmpl, legacyRootCATmpl, &legacyRootCAKey.PublicKey, legacyRootCAKey)
	if err != nil {
		return fmt.Errorf("legacy RSA-2048 root CA cert: %w", err)
	}
	if err := writePEM(filepath.Join(dormantDir, "legacy-root-ca.pem"), blockTypeCert, legacyRootCADER, 0o644); err != nil {
		return err
	}

	// 4. Dormant legacy RSA-1024 cert (scanned by cbomkit-theia under certs/, never served on wire).
	dormantKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return fmt.Errorf("dormant RSA-1024 key: %w", err)
	}
	defer wipeRSAPrivateKey(dormantKey)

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
		return fmt.Errorf("dormant RSA-1024 cert: %w", err)
	}
	if err := writePEM(filepath.Join(dormantDir, "legacy-rsa-1024.pem"), blockTypeCert, dormantDER, 0o644); err != nil {
		return err
	}

	// 5. Supplemental CycloneDX 1.7 mTLS clientAuth manifest in <outDir>/cbom/lab-mtls.cdx.json (excluded_non_server_eku).
	if err := generateAndWriteMTLSClientCBOM(filepath.Join(cbomDir, "lab-mtls.cdx.json"), rsaCACert, rsaCAKey, now); err != nil {
		return err
	}

	// 6. Unique ephemeral per-run Ed25519 OpenSSH host keys in <outDir>/ssh (excluded from certs/ CBOM scan).
	if err := generateAndWriteOpenSSHEd25519Key(
		filepath.Join(sshDir, "openssh-pqc-ed25519.key"),
		filepath.Join(sshDir, "openssh-pqc-ed25519.key.pub"),
		"openssh-pqc@pqcmap.lab",
	); err != nil {
		return err
	}
	if err := generateAndWriteOpenSSHEd25519Key(
		filepath.Join(sshDir, "openssh-legacy-ed25519.key"),
		filepath.Join(sshDir, "openssh-legacy-ed25519.key.pub"),
		"openssh-legacy@pqcmap.lab",
	); err != nil {
		return err
	}

	fmt.Println("labpki: generated ML-DSA-87 3-tier chain, RSA-2048 chain, legacy root CA, dormant RSA-1024 cert, CycloneDX 1.7 mTLS CBOM, and ephemeral OpenSSH Ed25519 host keys")
	return nil
}

type cdxBOM struct {
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     cdxMetadata     `json:"metadata"`
	Components   []cdxComponent  `json:"components"`
	Dependencies []cdxDependency `json:"dependencies"`
}

type cdxMetadata struct {
	Timestamp string `json:"timestamp"`
}

type cdxComponent struct {
	Type             string              `json:"type"`
	BOMRef           string              `json:"bom-ref"`
	Name             string              `json:"name"`
	Hashes           []cdxHash           `json:"hashes,omitempty"`
	Properties       []cdxProperty       `json:"properties,omitempty"`
	Evidence         *cdxEvidence        `json:"evidence,omitempty"`
	CryptoProperties cdxCryptoProperties `json:"cryptoProperties"`
}

type cdxHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxEvidence struct {
	Occurrences []cdxOccurrence `json:"occurrences,omitempty"`
}

type cdxOccurrence struct {
	Location string `json:"location"`
}

type cdxCryptoProperties struct {
	AssetType                       string                              `json:"assetType"`
	OID                             string                              `json:"oid,omitempty"`
	AlgorithmProperties             *cdxAlgorithmProperties             `json:"algorithmProperties,omitempty"`
	CertificateProperties           *cdxCertificateProperties           `json:"certificateProperties,omitempty"`
	RelatedCryptoMaterialProperties *cdxRelatedCryptoMaterialProperties `json:"relatedCryptoMaterialProperties,omitempty"`
}

type cdxAlgorithmProperties struct {
	Primitive              string `json:"primitive"`
	ParameterSetIdentifier string `json:"parameterSetIdentifier"`
}

type cdxCertificateExtension struct {
	CommonExtensionName  string `json:"commonExtensionName"`
	CommonExtensionValue string `json:"commonExtensionValue"`
}

type cdxRelatedCryptographicAsset struct {
	Type string `json:"type"`
	Ref  string `json:"ref"`
}

type cdxCertificateProperties struct {
	SerialNumber               string                         `json:"serialNumber"`
	SubjectName                string                         `json:"subjectName"`
	IssuerName                 string                         `json:"issuerName"`
	NotValidBefore             string                         `json:"notValidBefore"`
	NotValidAfter              string                         `json:"notValidAfter"`
	CertificateFormat          string                         `json:"certificateFormat"`
	CertificateFileExtension   string                         `json:"certificateFileExtension"`
	CertificateExtensions      []cdxCertificateExtension      `json:"certificateExtensions,omitempty"`
	RelatedCryptographicAssets []cdxRelatedCryptographicAsset `json:"relatedCryptographicAssets,omitempty"`
}

type cdxRelatedCryptoMaterialProperties struct {
	Type                       string                         `json:"type"`
	Format                     string                         `json:"format,omitempty"`
	Size                       int                            `json:"size,omitempty"`
	Value                      string                         `json:"value"`
	RelatedCryptographicAssets []cdxRelatedCryptographicAsset `json:"relatedCryptographicAssets,omitempty"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

func newUUIDv4URN() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", fmt.Errorf("generate BOM UUIDv4: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf(
		"urn:uuid:%08x-%04x-%04x-%04x-%012x",
		b[0:4],
		b[4:6],
		b[6:8],
		b[8:10],
		b[10:16],
	), nil
}

func generateAndWriteMTLSClientCBOM(cbomPath string, rsaCACert *x509.Certificate, rsaCAKey *rsa.PrivateKey, now time.Time) error {
	mtlsKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("mTLS RSA-2048 client key: %w", err)
	}
	defer wipeRSAPrivateKey(mtlsKey)

	mtlsTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "mtls-workload-client.internal.lab", Organization: []string{"PQCMap Lab"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		IsCA:                  false,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	// Ephemeral client cert DER is used solely to populate real digests/SPKI in CycloneDX 1.7;
	// its PEM is intentionally never written to <outDir>/certs/ so cbomkit-theia produces no EKU-less duplicate.
	mtlsDER, err := x509.CreateCertificate(rand.Reader, mtlsTmpl, rsaCACert, &mtlsKey.PublicKey, rsaCAKey)
	if err != nil {
		return fmt.Errorf("mTLS RSA-2048 client cert: %w", err)
	}
	mtlsCert, err := x509.ParseCertificate(mtlsDER)
	if err != nil {
		return fmt.Errorf("parse mTLS client cert: %w", err)
	}

	certDigest := sha256.Sum256(mtlsDER)
	certSHA256Hex := hex.EncodeToString(certDigest[:])
	spkiBase64 := base64.StdEncoding.EncodeToString(mtlsCert.RawSubjectPublicKeyInfo)
	serialHex := strings.ToLower(mtlsCert.SerialNumber.Text(16))

	serialURN, err := newUUIDv4URN()
	if err != nil {
		return err
	}

	bom := cdxBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.7",
		SerialNumber: serialURN,
		Version:      1,
		Metadata: cdxMetadata{
			Timestamp: now.UTC().Format(time.RFC3339),
		},
		Components: []cdxComponent{
			{
				Type:   "cryptographic-asset",
				BOMRef: "alg-rsa-2048-mtls",
				Name:   "RSA-2048",
				CryptoProperties: cdxCryptoProperties{
					AssetType: "algorithm",
					OID:       "1.2.840.113549.1.1.1",
					AlgorithmProperties: &cdxAlgorithmProperties{
						Primitive:              "signature",
						ParameterSetIdentifier: "2048",
					},
				},
			},
			{
				Type:   "cryptographic-asset",
				BOMRef: "key-mtls-client-pub",
				Name:   "mtls-workload-client-spki",
				CryptoProperties: cdxCryptoProperties{
					AssetType: "related-crypto-material",
					RelatedCryptoMaterialProperties: &cdxRelatedCryptoMaterialProperties{
						Type:   "public-key",
						Format: "SPKI",
						Size:   2048,
						Value:  spkiBase64,
						RelatedCryptographicAssets: []cdxRelatedCryptographicAsset{
							{
								Type: "algorithm",
								Ref:  "alg-rsa-2048-mtls",
							},
						},
					},
				},
			},
			{
				Type:   "cryptographic-asset",
				BOMRef: "cert-mtls-client-auth",
				Name:   "mtls-workload-client.pem",
				Hashes: []cdxHash{
					{
						Alg:     "SHA-256",
						Content: certSHA256Hex,
					},
				},
				Properties: []cdxProperty{
					{
						Name:  "eku",
						Value: "clientAuth",
					},
				},
				Evidence: &cdxEvidence{
					Occurrences: []cdxOccurrence{
						{
							Location: "/etc/pqcmap-lab/mtls/mtls-workload-client.pem",
						},
					},
				},
				CryptoProperties: cdxCryptoProperties{
					AssetType: "certificate",
					CertificateProperties: &cdxCertificateProperties{
						SerialNumber:             serialHex,
						SubjectName:              mtlsCert.Subject.String(),
						IssuerName:               mtlsCert.Issuer.String(),
						NotValidBefore:           mtlsCert.NotBefore.UTC().Format(time.RFC3339),
						NotValidAfter:            mtlsCert.NotAfter.UTC().Format(time.RFC3339),
						CertificateFormat:        "X.509",
						CertificateFileExtension: "pem",
						CertificateExtensions: []cdxCertificateExtension{
							{
								CommonExtensionName:  "basicConstraints",
								CommonExtensionValue: "CA:FALSE",
							},
							{
								CommonExtensionName:  "keyUsage",
								CommonExtensionValue: "digitalSignature",
							},
							{
								CommonExtensionName:  "extendedKeyUsage",
								CommonExtensionValue: "clientAuth",
							},
						},
						RelatedCryptographicAssets: []cdxRelatedCryptographicAsset{
							{
								Type: "publicKey",
								Ref:  "key-mtls-client-pub",
							},
							{
								Type: "signatureAlgorithm",
								Ref:  "alg-rsa-2048-mtls",
							},
						},
					},
				},
			},
		},
		Dependencies: []cdxDependency{
			{
				Ref:       "cert-mtls-client-auth",
				DependsOn: []string{"key-mtls-client-pub", "alg-rsa-2048-mtls"},
			},
			{
				Ref:       "key-mtls-client-pub",
				DependsOn: []string{"alg-rsa-2048-mtls"},
			},
			{
				Ref:       "alg-rsa-2048-mtls",
				DependsOn: []string{},
			},
		},
	}

	rawJSON, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal CycloneDX 1.7 mTLS CBOM: %w", err)
	}
	rawJSON = append(rawJSON, '\n')
	if err := writeAtomicFile(cbomPath, rawJSON, 0o644); err != nil {
		return fmt.Errorf("write CycloneDX 1.7 mTLS CBOM %s: %w", cbomPath, err)
	}
	return nil
}

func generateAndWriteOpenSSHEd25519Key(keyPath, pubPath, comment string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate Ed25519 key (%s): %w", comment, err)
	}
	defer clear(priv)

	privBlock, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return fmt.Errorf("marshal OpenSSH private key (%s): %w", comment, err)
	}
	defer clear(privBlock.Bytes)

	privPEM := pem.EncodeToMemory(privBlock)
	defer clear(privPEM)
	if err := writeAtomicFile(keyPath, privPEM, 0o600); err != nil {
		return fmt.Errorf("write OpenSSH private key %s: %w", keyPath, err)
	}

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return fmt.Errorf("build OpenSSH public key (%s): %w", comment, err)
	}
	pubAuthorized := ssh.MarshalAuthorizedKey(sshPub)
	if err := writeAtomicFile(pubPath, pubAuthorized, 0o644); err != nil {
		return fmt.Errorf("write OpenSSH public key %s: %w", pubPath, err)
	}
	return nil
}

func wipeRSAPrivateKey(k *rsa.PrivateKey) {
	if k == nil {
		return
	}
	if k.D != nil {
		clear(k.D.Bits())
	}
	for _, p := range k.Primes {
		if p != nil {
			clear(p.Bits())
		}
	}
	if k.Precomputed.Dp != nil {
		clear(k.Precomputed.Dp.Bits())
	}
	if k.Precomputed.Dq != nil {
		clear(k.Precomputed.Dq.Bits())
	}
	if k.Precomputed.Qinv != nil {
		clear(k.Precomputed.Qinv.Bits())
	}
}

func writePEM(path, blockType string, der []byte, mode os.FileMode) error {
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	return writeAtomicFile(path, data, mode)
}

func writePrivatePEM(path, blockType string, der []byte) error {
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	defer clear(data)
	return writeAtomicFile(path, data, 0o600)
}

func writePEMChain(path string, ders [][]byte) error {
	var buf []byte
	for _, der := range ders {
		buf = append(buf, pem.EncodeToMemory(&pem.Block{Type: blockTypeCert, Bytes: der})...)
	}
	return writeAtomicFile(path, buf, 0o644)
}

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
