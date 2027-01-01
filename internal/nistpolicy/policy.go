// Package nistpolicy implements the canonical offline NIST Cryptographic Algorithm
// Transition Timelines evaluator shared across TLS, QUIC, STARTTLS, SSH, and X.509 grading.
// It mirrors analyzer/src/pqcmap_cbom/nist_policy.py byte-for-byte with zero network I/O.
package nistpolicy

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/NullEgress/PQCMap/internal/safefile"
	"github.com/NullEgress/PQCMap/internal/schema"
)

//go:embed nist-transition-policy.json
var embeddedPolicyJSON []byte

// MaxPolicyFileBytes caps external --nist-policy file reads.
const MaxPolicyFileBytes = 256 * 1024

// SchemaVersion is the closed schema identifier for offline NIST policy JSON files.
const SchemaVersion = "pqcmap.nist-policy.v1"

// Closed policy source identifiers (never emits raw local filesystem paths).
const (
	PolicySourceEmbedded = "embedded_nist_csrc_2026_12"
	PolicySourceCustom   = "custom_override"
)

// Closed NIST transition status enum values.
const (
	StatusAcceptable       = "acceptable"
	StatusAcceptableHybrid = "acceptable_hybrid"
	StatusDeprecated       = "deprecated"
	StatusDisallowed       = "disallowed"
	StatusNonNISTHybrid    = "non_nist_hybrid"
	StatusUnknown          = "unknown"
)

// DisallowImmediate marks algorithms already disallowed with no grace window.
const DisallowImmediate = "immediate"

// Canonical grade constants emitted by policy evaluators.
const (
	GradeCNSA20              = "CNSA_2_0"
	GradeHybridNIST          = "HYBRID_NIST"
	GradePQCNIST             = "PQC_NIST"
	GradeHybridNonNIST       = "HYBRID_NON_NIST"
	GradeClassicalStrong     = "CLASSICAL_STRONG"
	GradeClassicalDeprecated = "CLASSICAL_DEPRECATED"
	GradeClassicalWeak       = "CLASSICAL_WEAK"
	GradeUnknown             = "UNKNOWN"
)

var (
	allowedHybridTLSCurves = []string{"X25519MLKEM768", "SecP256r1MLKEM768"}
	allowedHybridSSHKEX    = []string{"mlkem768x25519-sha256", "mlkem768nistp256-sha256"}
)

type rawCutoff struct {
	DeprecatedAfter string `json:"deprecated_after"`
	DisallowAfter   string `json:"disallow_after"`
}

type rawCutoffs struct {
	ECCSub384             *rawCutoff `json:"ecc_sub384"`
	ClassicalTransitional *rawCutoff `json:"classical_transitional"`
}

type rawHybridException struct {
	Enabled   *bool    `json:"enabled"`
	Standards []string `json:"standards"`
	TLSCurves []string `json:"tls_curves"`
	SSHKEX    []string `json:"ssh_kex"`
}

type rawPolicy struct {
	SchemaVersion        string              `json:"schema_version"`
	PolicySource         string              `json:"policy_source"`
	EffectivePublication string              `json:"effective_publication"`
	Cutoffs              *rawCutoffs         `json:"cutoffs"`
	HybridException      *rawHybridException `json:"hybrid_exception"`
}

// CutoffWindow represents validated inclusive UTC YYYY-MM-DD deprecation and disallowance dates.
type CutoffWindow struct {
	DeprecatedAfter     string
	DisallowAfter       string
	deprecatedAfterDate time.Time
	disallowAfterDate   time.Time
}

// Policy holds a validated, immutable NIST cryptographic algorithm transition schedule.
type Policy struct {
	Source                string
	EffectivePublication  string
	ECCSub384             CutoffWindow
	ClassicalTransitional CutoffWindow
	HybridExceptionOn     bool
	HybridTLSCurves       map[string]bool
	HybridSSHKEX          map[string]bool
}

// Decision captures the deterministic policy evaluation for one KEX or authentication algorithm.
type Decision struct {
	Grade           string
	NISTStatus      string
	DeprecatedAfter string
	DisallowAfter   string
	HybridException bool
}

var (
	defaultOnce   sync.Once
	defaultPolicy *Policy
	defaultErr    error
)

// Default returns the immutable embedded NIST CSRC transition policy.
func Default() *Policy {
	defaultOnce.Do(func() {
		defaultPolicy, defaultErr = parsePolicyBytes(embeddedPolicyJSON, PolicySourceEmbedded)
	})
	if defaultErr != nil {
		panic("invalid embedded nist-transition-policy.json: " + defaultErr.Error())
	}
	return defaultPolicy
}

// LoadFile reads and validates an offline --nist-policy JSON file using O_NOFOLLOW and a
// 256 KiB cap. The returned Policy always carries PolicySourceCustom (never the file path).
func LoadFile(path string) (*Policy, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, errors.New("nist policy path must not be empty")
	}
	data, err := safefile.ReadRegularFileBounded(trimmed, MaxPolicyFileBytes)
	if err != nil {
		return nil, fmt.Errorf("read nist policy: %w", err)
	}
	return parsePolicyBytes(data, PolicySourceCustom)
}

// ParseAsOf strictly parses an ISO-8601 UTC date (YYYY-MM-DD).
func ParseAsOf(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if len(s) != 10 {
		return time.Time{}, fmt.Errorf("invalid --as-of date %q (expected YYYY-MM-DD)", raw)
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil || t.Format("2006-01-02") != s {
		return time.Time{}, fmt.Errorf("invalid --as-of date %q (expected YYYY-MM-DD)", raw)
	}
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC), nil
}

// NormalizeAsOf truncates t to a UTC calendar date (falling back to current UTC date if zero).
func NormalizeAsOf(t time.Time) time.Time {
	if t.IsZero() {
		now := time.Now().UTC()
		return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	}
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

// FormatDate formats t as YYYY-MM-DD in UTC.
func FormatDate(t time.Time) string {
	return NormalizeAsOf(t).Format("2006-01-02")
}

func parsePolicyBytes(data []byte, canonicalSource string) (*Policy, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var rp rawPolicy
	if err := dec.Decode(&rp); err != nil {
		return nil, fmt.Errorf("parse nist policy JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("parse nist policy JSON: trailing data after JSON object")
	}
	if rp.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("unsupported nist policy schema_version %q (want %q)", rp.SchemaVersion, SchemaVersion)
	}
	if rp.Cutoffs == nil || rp.Cutoffs.ECCSub384 == nil || rp.Cutoffs.ClassicalTransitional == nil {
		return nil, errors.New("nist policy missing required cutoffs.ecc_sub384 or cutoffs.classical_transitional")
	}
	if rp.HybridException == nil || rp.HybridException.Enabled == nil {
		return nil, errors.New("nist policy missing required hybrid_exception.enabled")
	}

	sub384, err := parseCutoffWindow("cutoffs.ecc_sub384", rp.Cutoffs.ECCSub384)
	if err != nil {
		return nil, err
	}
	trans, err := parseCutoffWindow("cutoffs.classical_transitional", rp.Cutoffs.ClassicalTransitional)
	if err != nil {
		return nil, err
	}

	tlsSet := make(map[string]bool, len(rp.HybridException.TLSCurves))
	for _, c := range rp.HybridException.TLSCurves {
		if !slices.Contains(allowedHybridTLSCurves, c) {
			return nil, fmt.Errorf("unsupported hybrid_exception.tls_curves entry %q", c)
		}
		tlsSet[c] = true
	}
	sshSet := make(map[string]bool, len(rp.HybridException.SSHKEX))
	for _, k := range rp.HybridException.SSHKEX {
		if !slices.Contains(allowedHybridSSHKEX, k) {
			return nil, fmt.Errorf("unsupported hybrid_exception.ssh_kex entry %q", k)
		}
		sshSet[k] = true
	}

	return &Policy{
		Source:                canonicalSource,
		EffectivePublication:  strings.TrimSpace(rp.EffectivePublication),
		ECCSub384:             sub384,
		ClassicalTransitional: trans,
		HybridExceptionOn:     *rp.HybridException.Enabled,
		HybridTLSCurves:       tlsSet,
		HybridSSHKEX:          sshSet,
	}, nil
}

func parseCutoffWindow(name string, rc *rawCutoff) (CutoffWindow, error) {
	dep, err := ParseAsOf(rc.DeprecatedAfter)
	if err != nil {
		return CutoffWindow{}, fmt.Errorf("%s.deprecated_after: %w", name, err)
	}
	dis, err := ParseAsOf(rc.DisallowAfter)
	if err != nil {
		return CutoffWindow{}, fmt.Errorf("%s.disallow_after: %w", name, err)
	}
	depCanon := dep.Format("2006-01-02")
	disCanon := dis.Format("2006-01-02")
	if dis.Before(dep) {
		return CutoffWindow{}, fmt.Errorf("%s: disallow_after (%s) precedes deprecated_after (%s)", name, disCanon, depCanon)
	}
	return CutoffWindow{
		DeprecatedAfter:     depCanon,
		DisallowAfter:       disCanon,
		deprecatedAfterDate: dep,
		disallowAfterDate:   dis,
	}, nil
}

func evalWindow(w CutoffWindow, asOf time.Time) Decision {
	d := NormalizeAsOf(asOf)
	if d.After(w.disallowAfterDate) {
		return Decision{
			Grade:           GradeClassicalDeprecated,
			NISTStatus:      StatusDisallowed,
			DeprecatedAfter: w.DeprecatedAfter,
			DisallowAfter:   w.DisallowAfter,
		}
	}
	if d.After(w.deprecatedAfterDate) {
		return Decision{
			Grade:           GradeClassicalDeprecated,
			NISTStatus:      StatusDeprecated,
			DeprecatedAfter: w.DeprecatedAfter,
			DisallowAfter:   w.DisallowAfter,
		}
	}
	return Decision{
		Grade:           GradeClassicalStrong,
		NISTStatus:      StatusAcceptable,
		DeprecatedAfter: w.DeprecatedAfter,
		DisallowAfter:   w.DisallowAfter,
	}
}

// IsStrongTLSAEADCipher enforces a closed positive allowlist over modern forward-secret AEAD
// TLS 1.2 and TLS 1.3 cipher suites matching Go crypto/tls CipherSuiteName values.
func IsStrongTLSAEADCipher(cipher string) bool {
	switch cipher {
	case "TLS_AES_256_GCM_SHA384",
		"TLS_AES_128_GCM_SHA256",
		"TLS_CHACHA20_POLY1305_SHA256",
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
		"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305",
		"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
		"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305",
		"TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
		"TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
		"TLS_DHE_RSA_WITH_CHACHA20_POLY1305":
		return true
	default:
		return false
	}
}

// EvalTLSKEX evaluates a negotiated TLS/QUIC/STARTTLS KEX curve, protocol version, and cipher.
func (p *Policy) EvalTLSKEX(version, curve, cipher string, asOf time.Time) Decision {
	if p == nil {
		p = Default()
	}
	if version != "TLS 1.3" && version != "TLS 1.2" {
		return Decision{
			Grade:         GradeClassicalWeak,
			NISTStatus:    StatusDisallowed,
			DisallowAfter: DisallowImmediate,
		}
	}
	switch curve {
	case "MLKEM1024":
		if version == "TLS 1.3" {
			return Decision{Grade: GradeCNSA20, NISTStatus: StatusAcceptable}
		}
		return Decision{Grade: GradeClassicalWeak, NISTStatus: StatusDisallowed, DisallowAfter: DisallowImmediate}
	case "SecP384r1MLKEM1024":
		if version != "TLS 1.3" {
			return Decision{Grade: GradeClassicalWeak, NISTStatus: StatusDisallowed, DisallowAfter: DisallowImmediate}
		}
		classicalDec := evalWindow(p.ClassicalTransitional, asOf)
		return Decision{
			Grade:           GradeCNSA20,
			NISTStatus:      StatusAcceptableHybrid,
			HybridException: p.HybridExceptionOn && classicalDec.NISTStatus != StatusAcceptable,
		}
	case "MLKEM768":
		if version == "TLS 1.3" {
			return Decision{Grade: GradeHybridNIST, NISTStatus: StatusAcceptable}
		}
		return Decision{Grade: GradeClassicalWeak, NISTStatus: StatusDisallowed, DisallowAfter: DisallowImmediate}
	case "X25519MLKEM768", "SecP256r1MLKEM768":
		if version != "TLS 1.3" {
			return Decision{Grade: GradeClassicalWeak, NISTStatus: StatusDisallowed, DisallowAfter: DisallowImmediate}
		}
		classicalDec := evalWindow(p.ECCSub384, asOf)
		if p.HybridExceptionOn && p.HybridTLSCurves[curve] {
			return Decision{
				Grade:           GradeHybridNIST,
				NISTStatus:      StatusAcceptableHybrid,
				HybridException: classicalDec.NISTStatus != StatusAcceptable,
			}
		}
		// Custom policy explicitly disabled hybrid exception for sub-384 curves.
		return Decision{
			Grade:           GradeHybridNIST,
			NISTStatus:      classicalDec.NISTStatus,
			DeprecatedAfter: classicalDec.DeprecatedAfter,
			DisallowAfter:   classicalDec.DisallowAfter,
		}
	case "X25519Kyber768Draft00", "SecP256r1Kyber768Draft00", "X25519Kyber512Draft00",
		"Kyber768", "Kyber1024", "Kyber512", "MLKEM512":
		if version == "TLS 1.3" {
			return Decision{Grade: GradeHybridNonNIST, NISTStatus: StatusNonNISTHybrid}
		}
		return Decision{Grade: GradeClassicalWeak, NISTStatus: StatusDisallowed, DisallowAfter: DisallowImmediate}
	case "NONE", "":
		return Decision{Grade: GradeClassicalWeak, NISTStatus: StatusDisallowed, DisallowAfter: DisallowImmediate}
	case "X25519", "x25519", "CurveP256", "secp256r1":
		c := strings.TrimSpace(cipher)
		if c == "" {
			return Decision{Grade: GradeUnknown, NISTStatus: StatusUnknown}
		}
		if !IsStrongTLSAEADCipher(c) {
			return Decision{Grade: GradeClassicalWeak, NISTStatus: StatusDisallowed, DisallowAfter: DisallowImmediate}
		}
		return evalWindow(p.ECCSub384, asOf)
	case "CurveP384", "secp384r1", "CurveP521", "secp521r1", "x448", "X448":
		c := strings.TrimSpace(cipher)
		if c == "" {
			return Decision{Grade: GradeUnknown, NISTStatus: StatusUnknown}
		}
		if !IsStrongTLSAEADCipher(c) {
			return Decision{Grade: GradeClassicalWeak, NISTStatus: StatusDisallowed, DisallowAfter: DisallowImmediate}
		}
		return evalWindow(p.ClassicalTransitional, asOf)
	default:
		return Decision{Grade: GradeUnknown, NISTStatus: StatusUnknown}
	}
}

// EvalSSHKEX evaluates a strictly negotiated SSH key exchange algorithm against RFC 10042,
// SP 800-56C / SP 800-135, and NIST transition cutoffs.
func (p *Policy) EvalSSHKEX(activeKEX string, asOf time.Time) Decision {
	if p == nil {
		p = Default()
	}
	switch activeKEX {
	case "mlkem1024nistp384-sha384":
		classicalDec := evalWindow(p.ClassicalTransitional, asOf)
		return Decision{
			Grade:           GradeCNSA20,
			NISTStatus:      StatusAcceptableHybrid,
			HybridException: p.HybridExceptionOn && classicalDec.NISTStatus != StatusAcceptable,
		}
	case "mlkem768x25519-sha256", "mlkem768nistp256-sha256":
		classicalDec := evalWindow(p.ECCSub384, asOf)
		if p.HybridExceptionOn && p.HybridSSHKEX[activeKEX] {
			return Decision{
				Grade:           GradeHybridNIST,
				NISTStatus:      StatusAcceptableHybrid,
				HybridException: classicalDec.NISTStatus != StatusAcceptable,
			}
		}
		return Decision{
			Grade:           GradeHybridNIST,
			NISTStatus:      classicalDec.NISTStatus,
			DeprecatedAfter: classicalDec.DeprecatedAfter,
			DisallowAfter:   classicalDec.DisallowAfter,
		}
	case "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com":
		return Decision{Grade: GradeHybridNonNIST, NISTStatus: StatusNonNISTHybrid}
	case "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256":
		return evalWindow(p.ECCSub384, asOf)
	case "curve448-sha512", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group14-sha256", "diffie-hellman-group15-sha512",
		"diffie-hellman-group16-sha512", "diffie-hellman-group17-sha512",
		"diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha256":
		return evalWindow(p.ClassicalTransitional, asOf)
	case "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
		"diffie-hellman-group-exchange-sha1":
		return Decision{Grade: GradeClassicalWeak, NISTStatus: StatusDisallowed, DisallowAfter: DisallowImmediate}
	default:
		return Decision{Grade: GradeUnknown, NISTStatus: StatusUnknown}
	}
}

// EvalSigAlgo evaluates an X.509 certificate signature algorithm.
// Note: ECDSAWithSHA256 is NOT blindly demoted because SHA-256 remains acceptable and a P-384
// issuer CA can sign with SHA-256; PureEd25519/Ed25519 intrinsically binds Curve25519 (<384 bits).
func (p *Policy) EvalSigAlgo(sig string, asOf time.Time) Decision {
	if p == nil {
		p = Default()
	}
	sigUpper := strings.ToUpper(strings.TrimSpace(sig))
	switch sigUpper {
	case "ML-DSA-87", "MLDSA87":
		return Decision{Grade: GradeCNSA20, NISTStatus: StatusAcceptable}
	case "ML-DSA-65", "MLDSA65", "ML-DSA-44", "MLDSA44":
		return Decision{Grade: GradePQCNIST, NISTStatus: StatusAcceptable}
	case "PUREED25519", "ED25519":
		return evalWindow(p.ECCSub384, asOf)
	case "SHA256WITHRSA", "SHA384WITHRSA", "SHA512WITHRSA",
		"SHA256-RSA", "SHA384-RSA", "SHA512-RSA",
		"SHA256WITHRSAPSS", "SHA384WITHRSAPSS", "SHA512WITHRSAPSS",
		"SHA256-RSAPSS", "SHA384-RSAPSS", "SHA512-RSAPSS",
		"ECDSAWITHSHA256", "ECDSAWITHSHA384", "ECDSAWITHSHA512",
		"ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512",
		"PUREED448", "ED448":
		return evalWindow(p.ClassicalTransitional, asOf)
	case "MD2WITHRSA", "MD5WITHRSA", "MD2-RSA", "MD5-RSA",
		"SHA1WITHRSA", "SHA1-RSA", "SHA-1WITHRSA",
		"DSAWITHSHA1", "DSA-SHA1", "DSAWITHSHA256", "DSA-SHA256",
		"ECDSAWITHSHA1", "ECDSA-SHA1", "ECDSA-SHA-1":
		return Decision{Grade: GradeClassicalWeak, NISTStatus: StatusDisallowed, DisallowAfter: DisallowImmediate}
	default:
		if strings.Contains(sigUpper, "MD2") || strings.Contains(sigUpper, "MD5") ||
			strings.Contains(sigUpper, "SHA1") || strings.Contains(sigUpper, "SHA-1") ||
			strings.HasPrefix(sigUpper, "DSA") {
			return Decision{Grade: GradeClassicalWeak, NISTStatus: StatusDisallowed, DisallowAfter: DisallowImmediate}
		}
		return Decision{Grade: GradeUnknown, NISTStatus: StatusUnknown}
	}
}

// EvalCert evaluates a single X.509 certificate as the weaker of its public key and signature.
func (p *Policy) EvalCert(c schema.CertRecord, asOf time.Time) Decision {
	if p == nil {
		p = Default()
	}
	pk := strings.ToUpper(strings.TrimSpace(c.PublicKeyAlgorithm))
	param := strings.ToUpper(strings.TrimSpace(c.PublicKeyParam))
	sigDec := p.EvalSigAlgo(c.SignatureAlgorithm, asOf)

	var pkDec Decision
	switch pk {
	case "ML-DSA-87":
		pkDec = Decision{Grade: GradeCNSA20, NISTStatus: StatusAcceptable}
	case "ML-DSA-65", "ML-DSA-44":
		pkDec = Decision{Grade: GradePQCNIST, NISTStatus: StatusAcceptable}
	case "RSA":
		if c.PublicKeyBits <= 0 {
			pkDec = Decision{Grade: GradeUnknown, NISTStatus: StatusUnknown}
		} else if c.PublicKeyBits < 2048 {
			pkDec = Decision{Grade: GradeClassicalWeak, NISTStatus: StatusDisallowed, DisallowAfter: DisallowImmediate}
		} else {
			pkDec = evalWindow(p.ClassicalTransitional, asOf)
		}
	case "ECDSA":
		switch {
		case c.PublicKeyBits <= 0:
			pkDec = Decision{Grade: GradeUnknown, NISTStatus: StatusUnknown}
		case c.PublicKeyBits < 256:
			pkDec = Decision{Grade: GradeClassicalWeak, NISTStatus: StatusDisallowed, DisallowAfter: DisallowImmediate}
		case c.PublicKeyBits < 384:
			pkDec = evalWindow(p.ECCSub384, asOf)
		default:
			pkDec = evalWindow(p.ClassicalTransitional, asOf)
		}
	case "ED25519":
		pkDec = evalWindow(p.ECCSub384, asOf)
	case "ED448":
		pkDec = evalWindow(p.ClassicalTransitional, asOf)
	case "DSA":
		pkDec = Decision{Grade: GradeClassicalWeak, NISTStatus: StatusDisallowed, DisallowAfter: DisallowImmediate}
	case "", "UNKNOWN", "UNKNOWNPUBLICKEYALGORITHM", "ML-DSA":
		switch param {
		case "ML-DSA-87":
			pkDec = Decision{Grade: GradeCNSA20, NISTStatus: StatusAcceptable}
		case "ML-DSA-65", "ML-DSA-44":
			pkDec = Decision{Grade: GradePQCNIST, NISTStatus: StatusAcceptable}
		default:
			pkDec = Decision{Grade: GradeUnknown, NISTStatus: StatusUnknown}
		}
	default:
		pkDec = Decision{Grade: GradeUnknown, NISTStatus: StatusUnknown}
	}

	return CombineWeakestAuthDecision(pkDec, sigDec)
}

// EvalSSHHostKey evaluates a strictly negotiated SSH host key or CA algorithm.
func (p *Policy) EvalSSHHostKey(algo string, bits int, asOf time.Time) Decision {
	if p == nil {
		p = Default()
	}
	switch algo {
	case "ssh-mldsa-87", "ssh-mldsa-87-cert-v01@golang.org":
		return Decision{Grade: GradeCNSA20, NISTStatus: StatusAcceptable}
	case "ssh-mldsa-65", "ssh-mldsa-65-cert-v01@golang.org",
		"ssh-mldsa-44", "ssh-mldsa-44-cert-v01@golang.org",
		"ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519-cert",
		"ssh-mldsa87-p384":
		return Decision{Grade: GradePQCNIST, NISTStatus: StatusAcceptable}
	case "ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com",
		"sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519-cert-v01@openssh.com",
		"ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256-cert-v01@openssh.com",
		"sk-ecdsa-sha2-nistp256@openssh.com", "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com":
		return evalWindow(p.ECCSub384, asOf)
	case "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384-cert-v01@openssh.com",
		"ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521-cert-v01@openssh.com":
		return evalWindow(p.ClassicalTransitional, asOf)
	case "rsa-sha2-256", "rsa-sha2-256-cert-v01@openssh.com",
		"rsa-sha2-512", "rsa-sha2-512-cert-v01@openssh.com":
		if bits <= 0 {
			return Decision{Grade: GradeUnknown, NISTStatus: StatusUnknown}
		}
		if bits < 2048 {
			return Decision{Grade: GradeClassicalWeak, NISTStatus: StatusDisallowed, DisallowAfter: DisallowImmediate}
		}
		return evalWindow(p.ClassicalTransitional, asOf)
	case "ssh-rsa", "ssh-rsa-cert-v01@openssh.com":
		if bits <= 0 {
			return Decision{Grade: GradeUnknown, NISTStatus: StatusUnknown}
		}
		return Decision{Grade: GradeClassicalWeak, NISTStatus: StatusDisallowed, DisallowAfter: DisallowImmediate}
	case "ssh-dss", "ssh-dss-cert-v01@openssh.com":
		return Decision{Grade: GradeClassicalWeak, NISTStatus: StatusDisallowed, DisallowAfter: DisallowImmediate}
	default:
		return Decision{Grade: GradeUnknown, NISTStatus: StatusUnknown}
	}
}

// EvalSSHCA evaluates a strictly negotiated SSH host-certificate CA algorithm descriptor.
func (p *Policy) EvalSSHCA(caAlgo string, caBits int, asOf time.Time) Decision {
	a := strings.TrimSpace(caAlgo)
	if keyPart, sigPart, hasPair := strings.Cut(a, "+"); hasPair {
		if keyPart == "ssh-rsa" && (sigPart == "rsa-sha2-256" || sigPart == "rsa-sha2-512" || sigPart == "ssh-rsa") {
			return p.EvalSSHHostKey(sigPart, caBits, asOf)
		}
		return Decision{Grade: GradeUnknown, NISTStatus: StatusUnknown}
	}
	if strings.HasSuffix(a, "-cert-v01@openssh.com") ||
		strings.HasSuffix(a, "-cert-v01@golang.org") ||
		strings.HasSuffix(a, "-cert") {
		return Decision{Grade: GradeUnknown, NISTStatus: StatusUnknown}
	}
	return p.EvalSSHHostKey(a, caBits, asOf)
}

// AuthGradeRank orders auth grades monotonically from UNKNOWN (0) to CNSA_2_0 (5).
func AuthGradeRank(g string) int {
	switch g {
	case GradeCNSA20:
		return 5
	case GradePQCNIST:
		return 4
	case GradeClassicalStrong:
		return 3
	case GradeClassicalDeprecated:
		return 2
	case GradeClassicalWeak:
		return 1
	default:
		return 0
	}
}

// StatusSeverityRank orders NIST transition statuses from least severe (acceptable=0) to most severe (disallowed=5).
func StatusSeverityRank(s string) int {
	switch s {
	case StatusAcceptable:
		return 0
	case StatusAcceptableHybrid:
		return 1
	case StatusNonNISTHybrid:
		return 2
	case StatusUnknown:
		return 3
	case StatusDeprecated:
		return 4
	case StatusDisallowed:
		return 5
	default:
		return 3
	}
}

// WorstStatus returns the more severe of two NIST transition statuses.
func WorstStatus(a, b string) string {
	if StatusSeverityRank(a) >= StatusSeverityRank(b) {
		return a
	}
	return b
}

// EarliestDisallow returns the earliest non-empty disallowance deadline ("immediate" < YYYY-MM-DD < "").
func EarliestDisallow(a, b string) string {
	if a == DisallowImmediate || b == DisallowImmediate {
		return DisallowImmediate
	}
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	if a <= b {
		return a
	}
	return b
}

// CombineWeakestAuthDecision merges two auth decisions keeping weakest grade, worst NIST status,
// and earliest disallowance deadline.
func CombineWeakestAuthDecision(a, b Decision) Decision {
	grade := a.Grade
	if AuthGradeRank(b.Grade) < AuthGradeRank(a.Grade) {
		grade = b.Grade
	}
	return Decision{
		Grade:           grade,
		NISTStatus:      WorstStatus(a.NISTStatus, b.NISTStatus),
		DeprecatedAfter: EarliestDisallow(a.DeprecatedAfter, b.DeprecatedAfter),
		DisallowAfter:   EarliestDisallow(a.DisallowAfter, b.DisallowAfter),
		HybridException: a.HybridException || b.HybridException,
	}
}
