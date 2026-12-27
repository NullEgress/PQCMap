// Package x509diag provides canonical X.509 trust bundle loading, multi-predicate chain
// verification diagnostics, weakest-chain selection, and certificate metadata extraction
// shared across TLS, QUIC, STARTTLS, and grading packages.
package x509diag

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/NullEgress/PQCMap/internal/safefile"
	"github.com/NullEgress/PQCMap/internal/schema"
)

const (
	// MaxCABundleBytes caps cumulative bytes loaded across all --ca-bundle files and directories.
	MaxCABundleBytes = 16 * 1024 * 1024
	// MaxCABundleFiles caps cumulative regular files loaded across all --ca-bundle inputs.
	MaxCABundleFiles = 256
)

// Closed-enum X.509 chain verification diagnostic codes.
const (
	DiagExpired             = "expired"
	DiagNotYetValid         = "not_yet_valid"
	DiagUntrustedRoot       = "untrusted_root"
	DiagMissingIntermediate = "missing_intermediate"
	DiagHostnameMismatch    = "hostname_mismatch"
	DiagSelfSigned          = "self_signed"
	DiagWeakLeafSig         = "weak_leaf_signature"
	DiagWeakIntermediateSig = "weak_intermediate_signature"
	DiagWeakRootSig         = "weak_root_signature"
	DiagPolicyOrEKUMismatch = "policy_or_eku_mismatch"
)

var caBundleDirExts = []string{".pem", ".crt", ".cer"}

// loadSystemCertPool is a package-private hook enabling fail-closed unit testing when
// x509.SystemCertPool returns an error.
var loadSystemCertPool = x509.SystemCertPool

// LoadCABundles loads custom PEM root CA files and/or directories into a single CertPool
// with cumulative byte (MaxCABundleBytes) and file (MaxCABundleFiles) caps across all paths.
// When paths is empty, returns (nil, nil) so callers use default OS trust roots.
// When includeSystemRoots is true, system roots are loaded first and any failure fails closed.
func LoadCABundles(paths []string, includeSystemRoots bool) (*x509.CertPool, error) {
	if len(paths) == 0 {
		return nil, nil
	}

	var pool *x509.CertPool
	if includeSystemRoots {
		var err error
		pool, err = loadSystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("load system root CA pool: %w", err)
		}
		if pool == nil {
			return nil, errors.New("load system root CA pool: returned nil pool")
		}
	} else {
		pool = x509.NewCertPool()
	}

	var (
		totalBytes int64
		totalFiles int
	)

	for _, rawPath := range paths {
		p := strings.TrimSpace(rawPath)
		if p == "" {
			return nil, errors.New("CA bundle path must not be empty")
		}
		if totalFiles >= MaxCABundleFiles {
			return nil, fmt.Errorf("CA bundles exceed maximum file limit (%d)", MaxCABundleFiles)
		}
		remainingBytes := MaxCABundleBytes - totalBytes
		if remainingBytes <= 0 {
			return nil, fmt.Errorf("CA bundles exceed %d-byte cumulative limit", MaxCABundleBytes)
		}

		// Try opening as a regular file first (O_NOFOLLOW|O_NONBLOCK + fstat S_IFREG).
		f, fileErr := safefile.OpenRegularReadOnly(p)
		if fileErr == nil {
			data, rerr := io.ReadAll(io.LimitReader(f, remainingBytes+1))
			cerr := f.Close()
			if rerr != nil {
				return nil, fmt.Errorf("read CA bundle %q: %w", p, rerr)
			}
			if cerr != nil {
				return nil, fmt.Errorf("close CA bundle %q: %w", p, cerr)
			}
			if int64(len(data)) > remainingBytes {
				return nil, fmt.Errorf("CA bundles exceed %d-byte cumulative limit", MaxCABundleBytes)
			}
			certs, perr := parseStrictPEMCerts(data, p)
			if perr != nil {
				return nil, perr
			}
			for _, cert := range certs {
				pool.AddCert(cert)
			}
			totalFiles++
			totalBytes += int64(len(data))
			continue
		}

		// Not a regular file; attempt safe no-follow directory traversal (.pem/.crt/.cer).
		// Symlinks, FIFOs, and nonexistent paths are rejected by both calls.
		remainingFiles := MaxCABundleFiles - totalFiles
		dirFiles, dirErr := safefile.ReadRegularDirFiles(p, caBundleDirExts, remainingFiles, remainingBytes)
		if dirErr != nil {
			low := strings.ToLower(dirErr.Error())
			if strings.Contains(low, "not a directory") || strings.Contains(low, "must be a directory") {
				return nil, fmt.Errorf("open CA bundle %q: %w", p, fileErr)
			}
			return nil, fmt.Errorf("load CA bundle dir %q: %w", p, dirErr)
		}
		if len(dirFiles) == 0 {
			return nil, fmt.Errorf("CA bundle directory %q contains no .pem/.crt/.cer certificate files", p)
		}

		dirCertCount := 0
		for _, nf := range dirFiles {
			totalFiles++
			if totalFiles > MaxCABundleFiles {
				return nil, fmt.Errorf("CA bundles exceed maximum file limit (%d)", MaxCABundleFiles)
			}
			totalBytes += int64(len(nf.Data))
			if totalBytes > MaxCABundleBytes {
				return nil, fmt.Errorf("CA bundles exceed %d-byte cumulative limit", MaxCABundleBytes)
			}
			certs, perr := parseStrictPEMCerts(nf.Data, p+"/"+nf.Name)
			if perr != nil {
				return nil, perr
			}
			for _, cert := range certs {
				pool.AddCert(cert)
				dirCertCount++
			}
		}
		if dirCertCount == 0 {
			return nil, fmt.Errorf("no valid PEM certificates found in CA bundle directory %q", p)
		}
	}

	return pool, nil
}

// parseStrictPEMCerts decodes all PEM CERTIFICATE blocks in data and fails closed on zero
// certificates, non-CERTIFICATE PEM blocks, truncated/corrupted PEM headers, or invalid DER.
func parseStrictPEMCerts(data []byte, source string) ([]*x509.Certificate, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("CA bundle %q is empty", source)
	}
	var certs []*x509.Certificate
	rest := data
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			if len(certs) == 0 {
				return nil, fmt.Errorf("no valid PEM certificates found in CA bundle %q", source)
			}
			if bytes.Contains(rest, []byte("-----BEGIN ")) {
				return nil, fmt.Errorf("malformed or truncated PEM block in CA bundle %q", source)
			}
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block type %q in CA bundle %q (expected CERTIFICATE)", block.Type, source)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid X.509 certificate in CA bundle %q: %w", source, err)
		}
		certs = append(certs, cert)
		rest = next
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no valid PEM certificates found in CA bundle %q", source)
	}
	return certs, nil
}

// VerifyAndDiagnose verifies certs against roots and verifyHost at now, selects the
// weakest verified chain when valid, and performs independent multi-predicate diagnostic
// inspection so all co-occurring chain defects are reported deterministically.
func VerifyAndDiagnose(
	certs []*x509.Certificate,
	verifyHost string,
	roots *x509.CertPool,
	now time.Time,
) (bool, string, []string, []*x509.Certificate) {
	if len(certs) == 0 {
		return false, "no peer certificates presented", nil, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		if c != nil {
			intermediates.AddCert(c)
		}
	}
	dnsName := strings.Trim(strings.TrimSpace(verifyHost), "[]")

	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		DNSName:       dnsName,
		CurrentTime:   now,
	}
	chains, vErr := certs[0].Verify(opts)

	var (
		verified    bool
		verifyErr   string
		activeChain []*x509.Certificate
	)
	if vErr == nil && len(chains) > 0 {
		verified = true
		activeChain = SelectVerifiedChain(chains)
	} else {
		verified = false
		if vErr != nil {
			verifyErr = vErr.Error()
		} else {
			verifyErr = "no verified certificate chains returned"
		}
		activeChain = certs
	}

	diagSet := make(map[string]struct{})
	addDiag := func(code string) {
		diagSet[code] = struct{}{}
	}

	addValidityDiagFromCert := func(c *x509.Certificate) {
		if c == nil {
			return
		}
		if now.After(c.NotAfter) {
			addDiag(DiagExpired)
		}
		if now.Before(c.NotBefore) {
			addDiag(DiagNotYetValid)
		}
	}
	addValidityDiagFromErr := func(err error) {
		var invTimeErr x509.CertificateInvalidError
		if errors.As(err, &invTimeErr) && invTimeErr.Reason == x509.Expired && invTimeErr.Cert != nil {
			addValidityDiagFromCert(invTimeErr.Cert)
		}
	}

	// 1. Validity window checks across leaf + chain certs (independent of Verify's first error).
	for _, c := range activeChain {
		addValidityDiagFromCert(c)
	}
	addValidityDiagFromErr(vErr)

	// 2. Hostname verification check (independent of expiry/trust errors).
	if dnsName != "" {
		if herr := certs[0].VerifyHostname(dnsName); herr != nil {
			addDiag(DiagHostnameMismatch)
		}
	}
	var hostErr x509.HostnameError
	if errors.As(vErr, &hostErr) {
		addDiag(DiagHostnameMismatch)
	}

	// 3. Self-signed leaf detection (including weak-algorithm self-signed certs).
	leafSelfSigned := isSelfSignedCert(certs[0])
	if leafSelfSigned {
		addDiag(DiagSelfSigned)
	}

	// 4. Trust-chain diagnosis (untrusted_root vs missing_intermediate), independent of
	// expiry, hostname, or EKU errors. Also inspects resolved trust-chain certs and
	// trust probe errors so expired/not-yet-valid roots are never masked by HostnameError,
	// and avoids false missing_intermediate/untrusted_root when a trusted CA rejects a
	// peer certificate solely on x509.InsecureAlgorithmError (e.g., SHA-1).
	walkedChain := walkPeerChain(certs)
	var trustVerifiedChain []*x509.Certificate
	if verified {
		trustVerifiedChain = activeChain
	} else {
		trustChains, trustErr, initialTrustErr := probeTrustOnly(certs[0], walkedChain, intermediates, roots, now)
		addValidityDiagFromErr(initialTrustErr)
		addValidityDiagFromErr(trustErr)
		if trustErr == nil && len(trustChains) > 0 {
			trustVerifiedChain = SelectVerifiedChain(trustChains)
			for _, c := range trustVerifiedChain {
				addValidityDiagFromCert(c)
			}
		} else {
			var unkAuth x509.UnknownAuthorityError
			if errors.As(vErr, &unkAuth) || errors.As(trustErr, &unkAuth) {
				top := walkedChain[len(walkedChain)-1]
				suppressedByWeakSig := false
				if len(certs) == 1 {
					suppressedByWeakSig = isUnknownAuthCausedByInsecureAlgo(trustErr, top) ||
						isUnknownAuthCausedByInsecureAlgo(vErr, top)
				} else {
					topChains, topErr, topInitialErr := probeTrustOnly(top, []*x509.Certificate{top}, nil, roots, now)
					addValidityDiagFromErr(topInitialErr)
					addValidityDiagFromErr(topErr)
					if topErr == nil && len(topChains) > 0 {
						topVerified := SelectVerifiedChain(topChains)
						for _, c := range topVerified {
							addValidityDiagFromCert(c)
						}
						if (isInsecureAlgorithmHint(trustErr) || isInsecureAlgorithmHint(vErr)) &&
							anyInsecureSignatureAlgo(walkedChain[:len(walkedChain)-1]) {
							suppressedByWeakSig = true
							trustVerifiedChain = append(append([]*x509.Certificate(nil), walkedChain...), topVerified[1:]...)
						}
					} else if isUnknownAuthCausedByInsecureAlgo(topErr, top) {
						suppressedByWeakSig = true
					}
				}
				if !suppressedByWeakSig {
					if !isSelfSignedCert(top) {
						addDiag(DiagMissingIntermediate)
					} else {
						addDiag(DiagUntrustedRoot)
					}
				}
			}
		}
	}

	// 5. Weak signature algorithm / weak RSA (<2048-bit) checks across leaf, intermediates, root.
	inspectChain := activeChain
	if len(trustVerifiedChain) > 0 {
		inspectChain = trustVerifiedChain
		for i, c := range inspectChain {
			if !isWeakCertSignatureOrKey(c) {
				continue
			}
			switch {
			case i == 0:
				addDiag(DiagWeakLeafSig)
			case i == len(inspectChain)-1 && i > 0:
				addDiag(DiagWeakRootSig)
			default:
				addDiag(DiagWeakIntermediateSig)
			}
		}
	} else {
		if isWeakCertSignatureOrKey(certs[0]) {
			addDiag(DiagWeakLeafSig)
		}
		for _, c := range certs[1:] {
			if !isWeakCertSignatureOrKey(c) {
				continue
			}
			if isSelfSignedCert(c) {
				addDiag(DiagWeakRootSig)
			} else {
				addDiag(DiagWeakIntermediateSig)
			}
		}
	}

	// 6. Policy, EKU, CA-constraint, and unhandled critical extension checks.
	if vErr != nil {
		var invErr x509.CertificateInvalidError
		if errors.As(vErr, &invErr) {
			switch invErr.Reason {
			case x509.IncompatibleUsage,
				x509.NotAuthorizedToSign,
				x509.TooManyIntermediates,
				x509.CANotAuthorizedForThisName,
				x509.CANotAuthorizedForExtKeyUsage,
				x509.NameConstraintsWithoutSANs,
				x509.UnconstrainedName,
				x509.TooManyConstraints,
				x509.NoValidChains:
				addDiag(DiagPolicyOrEKUMismatch)
			}
		}
		var critErr x509.UnhandledCriticalExtension
		if errors.As(vErr, &critErr) {
			addDiag(DiagPolicyOrEKUMismatch)
		}
		var constraintErr x509.ConstraintViolationError
		if errors.As(vErr, &constraintErr) {
			addDiag(DiagPolicyOrEKUMismatch)
		}
	}
	if hasServerAuthEKUMismatch(certs[0]) {
		addDiag(DiagPolicyOrEKUMismatch)
	}
	for _, inter := range walkedChain[1:] {
		if inter != nil && !inter.IsCA {
			addDiag(DiagPolicyOrEKUMismatch)
			break
		}
	}

	if len(diagSet) == 0 {
		return verified, verifyErr, nil, activeChain
	}
	diags := make([]string, 0, len(diagSet))
	for code := range diagSet {
		diags = append(diags, code)
	}
	slices.Sort(diags)
	return verified, verifyErr, diags, activeChain
}

func probeTrustOnly(
	leaf *x509.Certificate,
	walked []*x509.Certificate,
	intermediates *x509.CertPool,
	roots *x509.CertPool,
	now time.Time,
) ([][]*x509.Certificate, error, error) {
	probeAt := func(ts time.Time) ([][]*x509.Certificate, error) {
		return leaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			DNSName:       "",
			CurrentTime:   ts,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		})
	}
	chains, initialErr := probeAt(now)
	if initialErr == nil {
		return chains, nil, nil
	}
	var invErr x509.CertificateInvalidError
	if !errors.As(initialErr, &invErr) || invErr.Reason != x509.Expired {
		return chains, initialErr, initialErr
	}

	// Retry inside the overlapping validity window of walked peer certs (and any expired/
	// not-yet-valid CA reported in invErr.Cert) so expiry never masks underlying trust,
	// root-expiry, or weak-root defects.
	winStart := leaf.NotBefore
	winEnd := leaf.NotAfter
	narrow := func(c *x509.Certificate) {
		if c == nil {
			return
		}
		if c.NotBefore.After(winStart) {
			winStart = c.NotBefore
		}
		if c.NotAfter.Before(winEnd) {
			winEnd = c.NotAfter
		}
	}
	for _, c := range walked[1:] {
		narrow(c)
	}

	curErr := initialErr
	for range 3 {
		var curInv x509.CertificateInvalidError
		if !errors.As(curErr, &curInv) || curInv.Reason != x509.Expired {
			return chains, curErr, initialErr
		}
		narrow(curInv.Cert)
		if winEnd.Before(winStart) {
			break
		}
		mid := winStart.Add(winEnd.Sub(winStart) / 2)
		chains, curErr = probeAt(mid)
		if curErr == nil {
			return chains, nil, initialErr
		}
	}

	// Fall back to peer-only overlap or leaf midpoint when root & leaf windows are disjoint.
	peerStart, peerEnd := leaf.NotBefore, leaf.NotAfter
	for _, c := range walked[1:] {
		if c == nil {
			continue
		}
		if c.NotBefore.After(peerStart) {
			peerStart = c.NotBefore
		}
		if c.NotAfter.Before(peerEnd) {
			peerEnd = c.NotAfter
		}
	}
	if !peerEnd.Before(peerStart) {
		mid := peerStart.Add(peerEnd.Sub(peerStart) / 2)
		chains, curErr = probeAt(mid)
		return chains, curErr, initialErr
	}
	if !leaf.NotAfter.Before(leaf.NotBefore) {
		mid := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)
		chains, curErr = probeAt(mid)
		return chains, curErr, initialErr
	}
	return chains, curErr, initialErr
}

func isInsecureAlgorithmHint(err error) bool {
	if err == nil {
		return false
	}
	var insecErr x509.InsecureAlgorithmError
	if errors.As(err, &insecErr) {
		return true
	}
	var unkAuth x509.UnknownAuthorityError
	if errors.As(err, &unkAuth) {
		return strings.Contains(unkAuth.Error(), "x509: cannot verify signature: insecure algorithm")
	}
	return false
}

func hasInsecureSignatureAlgo(c *x509.Certificate) bool {
	if c == nil {
		return false
	}
	switch c.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	_, sigOID := InspectSignatureAlgo(c)
	_, weakOID := weakSignatureOIDs[sigOID]
	return weakOID
}

func anyInsecureSignatureAlgo(certs []*x509.Certificate) bool {
	for _, c := range certs {
		if hasInsecureSignatureAlgo(c) {
			return true
		}
	}
	return false
}

func isUnknownAuthCausedByInsecureAlgo(err error, cert *x509.Certificate) bool {
	return hasInsecureSignatureAlgo(cert) && isInsecureAlgorithmHint(err)
}

func walkPeerChain(certs []*x509.Certificate) []*x509.Certificate {
	if len(certs) == 0 {
		return nil
	}
	walked := []*x509.Certificate{certs[0]}
	visited := map[int]bool{0: true}
	cur := certs[0]
	for len(walked) < len(certs) {
		if cur == nil || isSelfSignedCert(cur) {
			break
		}
		parentIdx := findPeerParent(cur, certs, visited)
		if parentIdx < 0 {
			break
		}
		visited[parentIdx] = true
		cur = certs[parentIdx]
		walked = append(walked, cur)
	}
	return walked
}

func findPeerParent(child *x509.Certificate, certs []*x509.Certificate, visited map[int]bool) int {
	fallbackIdx := -1
	for i, cand := range certs {
		if visited[i] || cand == nil {
			continue
		}
		if !bytes.Equal(child.RawIssuer, cand.RawSubject) {
			continue
		}
		akiMatch := len(child.AuthorityKeyId) > 0 && len(cand.SubjectKeyId) > 0 &&
			bytes.Equal(child.AuthorityKeyId, cand.SubjectKeyId)
		if len(child.AuthorityKeyId) > 0 && len(cand.SubjectKeyId) > 0 && !akiMatch {
			continue
		}
		if !signatureMatchesOrWeak(child, cand) {
			continue
		}
		if akiMatch {
			return i
		}
		if fallbackIdx < 0 {
			fallbackIdx = i
		}
	}
	return fallbackIdx
}

func signatureMatchesOrWeak(child, parent *x509.Certificate) bool {
	if child == nil || parent == nil {
		return false
	}
	// Use parent.CheckSignature directly rather than child.CheckSignatureFrom(parent)
	// so self-signed end-entity leaves (IsCA=false, no KeyUsageCertSign) and misconfigured
	// non-CA intermediates still match cryptographically during chain walking/diagnosis.
	err := parent.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature)
	if err == nil {
		return true
	}
	var insecure x509.InsecureAlgorithmError
	return errors.As(err, &insecure)
}

func isSelfSignedCert(c *x509.Certificate) bool {
	if c == nil || !bytes.Equal(c.RawIssuer, c.RawSubject) {
		return false
	}
	if len(c.AuthorityKeyId) > 0 && len(c.SubjectKeyId) > 0 && !bytes.Equal(c.AuthorityKeyId, c.SubjectKeyId) {
		return false
	}
	return signatureMatchesOrWeak(c, c)
}

func hasServerAuthEKUMismatch(leaf *x509.Certificate) bool {
	if leaf == nil {
		return false
	}
	if len(leaf.ExtKeyUsage) == 0 && len(leaf.UnknownExtKeyUsage) == 0 {
		return false
	}
	if slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) ||
		slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return false
	}
	return true
}

var weakSignatureOIDs = map[string]struct{}{
	"1.2.840.113549.1.1.2": {}, // md2WithRSAEncryption
	"1.2.840.113549.1.1.4": {}, // md5WithRSAEncryption
	"1.2.840.113549.1.1.5": {}, // sha1WithRSAEncryption
	"1.3.14.3.2.29":        {}, // sha1WithRSA (OIW)
	"1.2.840.10040.4.3":    {}, // dsaWithSha1
	"1.2.840.10045.4.1":    {}, // ecdsaWithSHA1
}

func isWeakCertSignatureOrKey(c *x509.Certificate) bool {
	if c == nil {
		return false
	}
	switch c.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	sigAlgo, sigOID := InspectSignatureAlgo(c)
	if _, weakOID := weakSignatureOIDs[sigOID]; weakOID {
		return true
	}
	su := strings.ToUpper(sigAlgo)
	if strings.Contains(su, "MD2") || strings.Contains(su, "MD5") ||
		strings.Contains(su, "SHA1") || strings.Contains(su, "SHA-1") ||
		strings.HasPrefix(su, "DSA") {
		return true
	}
	if pub, ok := c.PublicKey.(*rsa.PublicKey); ok && pub.N != nil && pub.N.BitLen() < 2048 {
		return true
	}
	return false
}

// SelectVerifiedChain deterministically chooses the weakest verified chain (tie-broken by
// canonical SHA-256 chain tuple) so CNSA 2.0 / PQC grading reflects the weakest verified path.
func SelectVerifiedChain(chains [][]*x509.Certificate) []*x509.Certificate {
	if len(chains) == 0 {
		return nil
	}
	if len(chains) == 1 {
		return chains[0]
	}
	best := chains[0]
	bestRank := ChainStrengthRank(best)
	bestTuple := CertChainTuple(best)
	for _, ch := range chains[1:] {
		rank := ChainStrengthRank(ch)
		tuple := CertChainTuple(ch)
		if rank < bestRank || (rank == bestRank && tuple < bestTuple) {
			best = ch
			bestRank = rank
			bestTuple = tuple
		}
	}
	return best
}

// Canonical certificate authentication strength rank levels shared across x509diag,
// tlsprobe/quicprobe chain selection, and internal/grade.
const (
	StrengthUnknown         = 0
	StrengthClassicalWeak   = 1
	StrengthClassicalStrong = 2
	StrengthPQCNIST         = 3
	StrengthCNSA20          = 4
)

// ChainStrengthRank returns the minimum CertStrengthRank across all certificates in chain.
func ChainStrengthRank(chain []*x509.Certificate) int {
	if len(chain) == 0 {
		return StrengthUnknown
	}
	weakest := StrengthCNSA20
	for _, c := range chain {
		r := CertStrengthRank(c)
		if r < weakest {
			weakest = r
		}
	}
	return weakest
}

// SigStrengthRank scores an X.509 signature algorithm name against a closed positive
// allowlist from StrengthUnknown (0) to StrengthCNSA20 (4).
func SigStrengthRank(sig string) int {
	sigUpper := strings.ToUpper(strings.TrimSpace(sig))
	switch sigUpper {
	case "ML-DSA-87", "MLDSA87":
		return StrengthCNSA20
	case "ML-DSA-65", "MLDSA65", "ML-DSA-44", "MLDSA44":
		return StrengthPQCNIST
	case "SHA256WITHRSA", "SHA384WITHRSA", "SHA512WITHRSA",
		"SHA256-RSA", "SHA384-RSA", "SHA512-RSA",
		"SHA256WITHRSAPSS", "SHA384WITHRSAPSS", "SHA512WITHRSAPSS",
		"SHA256-RSAPSS", "SHA384-RSAPSS", "SHA512-RSAPSS",
		"ECDSAWITHSHA256", "ECDSAWITHSHA384", "ECDSAWITHSHA512",
		"ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512",
		"PUREED25519", "ED25519":
		return StrengthClassicalStrong
	case "MD2WITHRSA", "MD5WITHRSA", "MD2-RSA", "MD5-RSA",
		"SHA1WITHRSA", "SHA1-RSA", "SHA-1WITHRSA",
		"DSAWITHSHA1", "DSA-SHA1", "DSAWITHSHA256", "DSA-SHA256",
		"ECDSAWITHSHA1", "ECDSA-SHA1", "ECDSA-SHA-1":
		return StrengthClassicalWeak
	default:
		if strings.Contains(sigUpper, "MD2") || strings.Contains(sigUpper, "MD5") ||
			strings.Contains(sigUpper, "SHA1") || strings.Contains(sigUpper, "SHA-1") ||
			strings.HasPrefix(sigUpper, "DSA") {
			return StrengthClassicalWeak
		}
		return StrengthUnknown
	}
}

// CertRecordStrengthRank scores one schema.CertRecord as min(publicKeyRank, signatureRank)
// using a closed positive allowlist from StrengthUnknown (0) to StrengthCNSA20 (4).
func CertRecordStrengthRank(c schema.CertRecord) int {
	pk := strings.ToUpper(strings.TrimSpace(c.PublicKeyAlgorithm))
	param := strings.ToUpper(strings.TrimSpace(c.PublicKeyParam))
	sigRank := SigStrengthRank(c.SignatureAlgorithm)

	pkRank := StrengthUnknown
	switch pk {
	case "ML-DSA-87":
		pkRank = StrengthCNSA20
	case "ML-DSA-65", "ML-DSA-44":
		pkRank = StrengthPQCNIST
	case "RSA":
		if c.PublicKeyBits <= 0 {
			pkRank = StrengthUnknown
		} else if c.PublicKeyBits < 2048 {
			pkRank = StrengthClassicalWeak
		} else {
			pkRank = StrengthClassicalStrong
		}
	case "ECDSA":
		if c.PublicKeyBits <= 0 {
			pkRank = StrengthUnknown
		} else if c.PublicKeyBits < 256 {
			pkRank = StrengthClassicalWeak
		} else {
			pkRank = StrengthClassicalStrong
		}
	case "ED25519":
		pkRank = StrengthClassicalStrong
	case "DSA":
		pkRank = StrengthClassicalWeak
	case "", "UNKNOWN", "UNKNOWNPUBLICKEYALGORITHM", "ML-DSA":
		switch param {
		case "ML-DSA-87":
			pkRank = StrengthCNSA20
		case "ML-DSA-65", "ML-DSA-44":
			pkRank = StrengthPQCNIST
		default:
			pkRank = StrengthUnknown
		}
	default:
		pkRank = StrengthUnknown
	}
	return min(pkRank, sigRank)
}

// CertStrengthRank scores one parsed *x509.Certificate from StrengthUnknown (0) to
// StrengthCNSA20 (4) by delegating through CertRecordStrengthRank.
func CertStrengthRank(c *x509.Certificate) int {
	if c == nil {
		return StrengthUnknown
	}
	pkAlgo, pkBits, pkParam, _ := InspectPublicKey(c)
	sigAlgo, _ := InspectSignatureAlgo(c)
	return CertRecordStrengthRank(schema.CertRecord{
		PublicKeyAlgorithm: pkAlgo,
		PublicKeyBits:      pkBits,
		PublicKeyParam:     pkParam,
		SignatureAlgorithm: sigAlgo,
	})
}

// CertChainTuple builds a canonical comma-separated SHA-256 fingerprint tuple for chain.
func CertChainTuple(certs []*x509.Certificate) string {
	if len(certs) == 0 {
		return ""
	}
	var b strings.Builder
	for i, c := range certs {
		if i > 0 {
			b.WriteByte(',')
		}
		if c == nil {
			continue
		}
		sum := sha256.Sum256(c.Raw)
		b.WriteString("sha256:")
		b.WriteString(hex.EncodeToString(sum[:]))
	}
	return b.String()
}

// ExtractCerts converts an X.509 certificate chain into deterministic schema.CertRecord
// slices, including DNS/Email/IP/URI SANs, RFC 5280 KeyUsage, ExtKeyUsage, and optional PEM.
func ExtractCerts(chain []*x509.Certificate, includePEM bool) []schema.CertRecord {
	if len(chain) == 0 {
		return nil
	}
	out := make([]schema.CertRecord, 0, len(chain))
	for i, c := range chain {
		if c == nil {
			continue
		}
		rawSum := sha256.Sum256(c.Raw)
		spkiSum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
		pkAlgo, pkBits, pkParam, pkOID := InspectPublicKey(c)
		sigAlgo, sigOID := InspectSignatureAlgo(c)

		sans := make([]string, 0, len(c.DNSNames)+len(c.EmailAddresses)+len(c.IPAddresses)+len(c.URIs))
		sans = append(sans, c.DNSNames...)
		sans = append(sans, c.EmailAddresses...)
		for _, ip := range c.IPAddresses {
			sans = append(sans, ip.String())
		}
		for _, u := range c.URIs {
			sans = append(sans, u.String())
		}

		serialHex := ""
		if c.SerialNumber != nil {
			serialHex = strings.ToLower(c.SerialNumber.Text(16))
		}

		rec := schema.CertRecord{
			Position:           i,
			DERBytes:           len(c.Raw),
			SHA256:             "sha256:" + hex.EncodeToString(rawSum[:]),
			SPKISHA256:         "sha256:" + hex.EncodeToString(spkiSum[:]),
			Subject:            c.Subject.String(),
			Issuer:             c.Issuer.String(),
			SANs:               sans,
			SerialHex:          serialHex,
			NotBefore:          c.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:           c.NotAfter.UTC().Format(time.RFC3339),
			PublicKeyAlgorithm: pkAlgo,
			PublicKeyBits:      pkBits,
			PublicKeyParam:     pkParam,
			PublicKeyOID:       pkOID,
			SignatureAlgorithm: sigAlgo,
			SignatureOID:       sigOID,
			KeyUsage:           extractKeyUsages(c.KeyUsage),
			ExtKeyUsage:        extractExtKeyUsages(c.ExtKeyUsage, c.UnknownExtKeyUsage),
			IsCA:               c.IsCA,
			IsSelfSigned:       isSelfSignedCert(c),
		}
		if includePEM {
			rec.PEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
		}
		out = append(out, rec)
	}
	return out
}

func extractKeyUsages(ku x509.KeyUsage) []string {
	if ku == 0 {
		return nil
	}
	type kuEntry struct {
		bit  x509.KeyUsage
		name string
	}
	table := []kuEntry{
		{x509.KeyUsageDigitalSignature, "digitalSignature"},
		{x509.KeyUsageContentCommitment, "contentCommitment"},
		{x509.KeyUsageKeyEncipherment, "keyEncipherment"},
		{x509.KeyUsageDataEncipherment, "dataEncipherment"},
		{x509.KeyUsageKeyAgreement, "keyAgreement"},
		{x509.KeyUsageCertSign, "keyCertSign"},
		{x509.KeyUsageCRLSign, "cRLSign"},
		{x509.KeyUsageEncipherOnly, "encipherOnly"},
		{x509.KeyUsageDecipherOnly, "decipherOnly"},
	}
	out := make([]string, 0, 4)
	for _, entry := range table {
		if ku&entry.bit != 0 {
			out = append(out, entry.name)
		}
	}
	slices.Sort(out)
	return out
}

func extractExtKeyUsages(ekus []x509.ExtKeyUsage, unknown []asn1.ObjectIdentifier) []string {
	if len(ekus) == 0 && len(unknown) == 0 {
		return nil
	}
	out := make([]string, 0, len(ekus)+len(unknown))
	for _, eku := range ekus {
		out = append(out, extKeyUsageName(eku))
	}
	for _, oid := range unknown {
		if s := oid.String(); s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func extKeyUsageName(eku x509.ExtKeyUsage) string {
	switch eku {
	case x509.ExtKeyUsageAny:
		return "anyExtendedKeyUsage"
	case x509.ExtKeyUsageServerAuth:
		return "serverAuth"
	case x509.ExtKeyUsageClientAuth:
		return "clientAuth"
	case x509.ExtKeyUsageCodeSigning:
		return "codeSigning"
	case x509.ExtKeyUsageEmailProtection:
		return "emailProtection"
	case x509.ExtKeyUsageIPSECEndSystem:
		return "ipsecEndSystem"
	case x509.ExtKeyUsageIPSECTunnel:
		return "ipsecTunnel"
	case x509.ExtKeyUsageIPSECUser:
		return "ipsecUser"
	case x509.ExtKeyUsageTimeStamping:
		return "timeStamping"
	case x509.ExtKeyUsageOCSPSigning:
		return "ocspSigning"
	case x509.ExtKeyUsageMicrosoftServerGatedCrypto:
		return "msSGC"
	case x509.ExtKeyUsageNetscapeServerGatedCrypto:
		return "nsSGC"
	case x509.ExtKeyUsageMicrosoftCommercialCodeSigning:
		return "msCodeCom"
	case x509.ExtKeyUsageMicrosoftKernelCodeSigning:
		return "msCodeInd"
	default:
		if oid := eku.OID(); oid.String() != "" {
			return oid.String()
		}
		return eku.String()
	}
}

type algorithmIdentifierASN1 struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type spkiASN1 struct {
	Algorithm algorithmIdentifierASN1
	BitString asn1.BitString
}

type tbsCertPrefixASN1 struct {
	Version      int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber asn1.RawValue
	Signature    algorithmIdentifierASN1
}

var oidNameMap = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.4.1":  "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3":  "ML-KEM-1024",
	"1.2.840.113549.1.1.1":    "RSA",
	"1.2.840.10045.2.1":       "ECDSA",
	"1.3.101.112":             "Ed25519",
	"1.3.101.113":             "Ed448",
}

// InspectPublicKey extracts canonical public-key algorithm name, bit strength, parameter
// name, and SPKI AlgorithmIdentifier OID (supporting RSA, ECDSA, Ed25519, and ML-DSA).
func InspectPublicKey(c *x509.Certificate) (algo string, bits int, param string, oid string) {
	if c == nil {
		return "UNKNOWN", 0, "", ""
	}
	var parsed spkiASN1
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &parsed); err == nil {
		oid = parsed.Algorithm.Algorithm.String()
	}
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		if pub.N != nil {
			return "RSA", pub.N.BitLen(), "", oid
		}
		return "RSA", 0, "", oid
	case *ecdsa.PublicKey:
		if pub.Curve != nil {
			return "ECDSA", pub.Curve.Params().BitSize, pub.Curve.Params().Name, oid
		}
		return "ECDSA", 0, "", oid
	case ed25519.PublicKey:
		return "Ed25519", 255, "Curve25519", oid
	case *mldsa.PublicKey:
		p := pub.Parameters()
		return p.String(), p.PublicKeySize() * 8, p.String(), oid
	default:
		if mapped, ok := oidNameMap[oid]; ok {
			return mapped, 0, mapped, oid
		}
		return c.PublicKeyAlgorithm.String(), 0, "", oid
	}
}

// InspectSignatureAlgo extracts the canonical signature algorithm name and TBSCertificate
// signature AlgorithmIdentifier OID (supporting ML-DSA-44/65/87 and classical algorithms).
func InspectSignatureAlgo(c *x509.Certificate) (algo string, oid string) {
	if c == nil {
		return "UNKNOWN", ""
	}
	var tbs tbsCertPrefixASN1
	if _, err := asn1.Unmarshal(c.RawTBSCertificate, &tbs); err == nil {
		oid = tbs.Signature.Algorithm.String()
	}
	switch c.SignatureAlgorithm {
	case x509.MLDSA44:
		return "ML-DSA-44", oid
	case x509.MLDSA65:
		return "ML-DSA-65", oid
	case x509.MLDSA87:
		return "ML-DSA-87", oid
	case x509.UnknownSignatureAlgorithm:
		if mapped, ok := oidNameMap[oid]; ok {
			return mapped, oid
		}
		return "UNKNOWN", oid
	default:
		return c.SignatureAlgorithm.String(), oid
	}
}
