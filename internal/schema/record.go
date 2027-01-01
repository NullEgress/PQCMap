package schema

import (
	"slices"
	"strings"
)

// SchemaVersion identifies the NDJSON record schema emitted by pqcmap.
const SchemaVersion = "pqcmap.scan.v1"

// Canonical protocol identifiers across CLI, probes, grading, and redaction.
const (
	ProtocolTLS      = "tls"
	ProtocolSSH      = "ssh"
	ProtocolQUIC     = "quic"
	ProtocolSMTP     = "smtp"
	ProtocolIMAP     = "imap"
	ProtocolLDAP     = "ldap"
	ProtocolPostgres = "postgres"
)

// IsTLSBearingProtocol reports whether proto establishes a TLS 1.x/QUIC-TLS handshake
// (directly or via STARTTLS upgrade).
func IsTLSBearingProtocol(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case ProtocolTLS, ProtocolQUIC, "h3", ProtocolSMTP, ProtocolIMAP, ProtocolLDAP, ProtocolPostgres, "postgresql":
		return true
	default:
		return false
	}
}

// IsSTARTTLSProtocol reports whether proto upgrades a plaintext session via STARTTLS/SSLRequest.
func IsSTARTTLSProtocol(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case ProtocolSMTP, ProtocolIMAP, ProtocolLDAP, ProtocolPostgres, "postgresql":
		return true
	default:
		return false
	}
}

// ProtocolTransport returns the canonical transport ("udp" for QUIC/h3, "tcp" for all others).
func ProtocolTransport(proto string) string {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case ProtocolQUIC, "h3":
		return "udp"
	default:
		return "tcp"
	}
}

// ScanRecord is the canonical, deterministic NDJSON output record for one endpoint scan.
type ScanRecord struct {
	SchemaVersion  string          `json:"schema_version"`
	ScanID         string          `json:"scan_id"`
	ScannedAt      string          `json:"scanned_at"`
	ScannerVersion string          `json:"scanner_version"`
	Redacted       bool            `json:"redacted,omitempty"`
	EndpointKey    string          `json:"endpoint_key"`
	Target         TargetInfo      `json:"target"`
	Pass1Classical Pass1Result     `json:"pass1_classical"`
	Pass2PQC       *Pass2Result    `json:"pass2_pqc,omitempty"`
	Certificates   []CertRecord    `json:"certificates,omitempty"`
	Grading        GradingResult   `json:"grading"`
}

// TargetInfo identifies the scanned network endpoint and detected protocol.
type TargetInfo struct {
	Host               string `json:"host"`
	ResolvedIP         string `json:"resolved_ip,omitempty"`
	Port               int    `json:"port"`
	SNI                string `json:"sni,omitempty"`
	Protocol           string `json:"protocol"`
	ProtocolDetectedBy string `json:"protocol_detected_by"`
}

// Pass1Result captures the classical TLS or SSH discovery pass.
type Pass1Result struct {
	Status     string     `json:"status"`
	DurationMS int64      `json:"duration_ms"`
	Error      string     `json:"error,omitempty"`
	TLS        *TLSInfo   `json:"tls,omitempty"`
	SSH        *SSHInfo   `json:"ssh,omitempty"`
}

// TLSInfo stores negotiated classical TLS handshake attributes.
type TLSInfo struct {
	Version          string   `json:"version,omitempty"`
	CipherSuite      string   `json:"cipher_suite,omitempty"`
	CurveID          string   `json:"curve_id,omitempty"`
	ALPN             string   `json:"alpn,omitempty"`
	ChainVerified    bool     `json:"chain_verified"`
	VerifyError      string   `json:"verify_error,omitempty"`
	ChainDiagnostics []string `json:"chain_diagnostics,omitempty"`
	PeerCertCount    int      `json:"peer_cert_count"`
}

// SSHInfo stores RFC 4253 SSH KEXINIT capabilities and captured host-key metadata.
type SSHInfo struct {
	Banner                     string   `json:"banner,omitempty"`
	NegotiatedKEX              string   `json:"negotiated_kex,omitempty"`
	NegotiatedHostKeyAlgo      string   `json:"negotiated_host_key_algo,omitempty"`
	ServerKEXAdvertised        []string `json:"server_kex_advertised,omitempty"`
	ServerHostKeyAlgos         []string `json:"server_host_key_algos,omitempty"`
	ServerCiphers              []string `json:"server_ciphers,omitempty"`
	ServerMACs                 []string `json:"server_macs,omitempty"`
	HostKeyFingerprintSHA256   string   `json:"host_key_fingerprint_sha256,omitempty"`
	HostKeyBits                int      `json:"host_key_bits,omitempty"`
	HostKeyCAAlgo              string   `json:"host_key_ca_algo,omitempty"`
	HostKeyCABits              int      `json:"host_key_ca_bits,omitempty"`
	HostKeyCAFingerprintSHA256 string   `json:"host_key_ca_fingerprint_sha256,omitempty"`
}

// Pass2Result captures the active hybrid PQC probe and optional RFC 7685 control probe.
type Pass2Result struct {
	Status                string            `json:"status"`
	DurationMS            int64             `json:"duration_ms"`
	Error                 string            `json:"error,omitempty"`
	TLSAlertCode          *uint8            `json:"tls_alert_code,omitempty"`
	ClientHelloBytes      int               `json:"client_hello_bytes,omitempty"`
	NegotiatedVersion     string            `json:"negotiated_version,omitempty"`
	NegotiatedCipherSuite string            `json:"negotiated_cipher_suite,omitempty"`
	NegotiatedCurveID     string            `json:"negotiated_curve_id,omitempty"`
	CNSA2KEXProbeCurveID  string            `json:"cnsa2_kex_probe_curve_id,omitempty"`
	CNSA2KEXSupported     bool              `json:"cnsa2_kex_supported"`
	AES256GCMSupported    *bool             `json:"aes256_gcm_supported,omitempty"`
	NegotiatedSSHKEX      string            `json:"negotiated_ssh_kex,omitempty"`
	ControlProbe          *ControlProbeInfo `json:"control_probe,omitempty"`
	MiddleboxVerdict      string            `json:"middlebox_verdict"`
	DowngradeDetected     bool              `json:"downgrade_detected"`
	ReverseOrderVerified  bool              `json:"reverse_order_verified,omitempty"`
	ControlProbeFirst     bool              `json:"control_probe_first,omitempty"`
	QUICInitialDatagrams  int               `json:"quic_initial_datagrams,omitempty"`
	QUICInitialBytes      int               `json:"quic_initial_bytes,omitempty"`
	QUICRetryCount        int               `json:"quic_retry_count,omitempty"`
}

// ControlProbeInfo records the RFC 7685 padded classical TLS 1.3 ClientHello probe.
type ControlProbeInfo struct {
	Executed     bool   `json:"executed"`
	PaddedBytes  int    `json:"padded_bytes,omitempty"`
	Status       string `json:"status,omitempty"`
	DurationMS   int64  `json:"duration_ms,omitempty"`
	Error        string `json:"error,omitempty"`
	TLSAlertCode *uint8 `json:"tls_alert_code,omitempty"`
}

// CertRecord summarizes one X.509 certificate in the peer chain (0 = leaf).
type CertRecord struct {
	Position           int      `json:"position"`
	DERBytes           int      `json:"der_bytes,omitempty"`
	SHA256             string   `json:"sha256"`
	SPKISHA256         string   `json:"spki_sha256"`
	Subject            string   `json:"subject"`
	Issuer             string   `json:"issuer"`
	SANs               []string `json:"sans,omitempty"`
	SerialHex          string   `json:"serial_hex"`
	NotBefore          string   `json:"not_before"`
	NotAfter           string   `json:"not_after"`
	PublicKeyAlgorithm string   `json:"public_key_algorithm"`
	PublicKeyBits      int      `json:"public_key_bits,omitempty"`
	PublicKeyParam     string   `json:"public_key_param,omitempty"`
	PublicKeyOID       string   `json:"public_key_oid,omitempty"`
	SignatureAlgorithm string   `json:"signature_algorithm"`
	SignatureOID       string   `json:"signature_oid,omitempty"`
	KeyUsage           []string `json:"key_usage,omitempty"`
	ExtKeyUsage        []string `json:"ext_key_usage,omitempty"`
	IsCA               bool     `json:"is_ca"`
	IsSelfSigned       bool     `json:"is_self_signed"`
	PEM                string   `json:"pem,omitempty"`
}

// NISTTransitionResult captures offline date-aware NIST Cryptographic Algorithm Transition
// Timelines posture (csrc.nist.gov, SP 800-56C / SP 800-135, RFC 10042) with closed enums.
type NISTTransitionResult struct {
	EffectiveAsOf          string `json:"effective_as_of"`
	PolicySource           string `json:"policy_source"`
	KEXStatus              string `json:"kex_status"`
	AuthStatus             string `json:"auth_status"`
	ChainAuthStatus        string `json:"chain_auth_status"`
	OverallStatus          string `json:"overall_status"`
	EarliestDisallowAfter  string `json:"earliest_disallow_after,omitempty"`
	HybridExceptionApplied bool   `json:"hybrid_exception_applied,omitempty"`
}

// GradingResult holds independent KEX vs. authentication readiness grades and CNSA 2.0 gaps.
type GradingResult struct {
	KEXGrade        string                `json:"kex_grade"`
	AuthGrade       string                `json:"auth_grade"`
	ChainAuthGrade  string                `json:"chain_auth_grade"`
	PQCReadiness    string                `json:"pqc_readiness"`
	CNSA2Compliant  bool                  `json:"cnsa2_compliant"`
	CNSA2Gaps       []string              `json:"cnsa2_gaps,omitempty"`
	MiddleboxStatus string                `json:"middlebox_status"`
	Notes           []string              `json:"notes,omitempty"`
	NISTTransition  *NISTTransitionResult `json:"nist_transition,omitempty"`
}

// Normalize sorts and deduplicates list fields for deterministic NDJSON output.
func (r *ScanRecord) Normalize() {
	if r.SchemaVersion == "" {
		r.SchemaVersion = SchemaVersion
	}
	if r.Pass1Classical.TLS != nil {
		r.Pass1Classical.TLS.ChainDiagnostics = normalizeList(r.Pass1Classical.TLS.ChainDiagnostics)
	}
	if r.Pass1Classical.SSH != nil {
		s := r.Pass1Classical.SSH
		s.ServerKEXAdvertised = normalizeList(s.ServerKEXAdvertised)
		s.ServerHostKeyAlgos = normalizeList(s.ServerHostKeyAlgos)
		s.ServerCiphers = normalizeList(s.ServerCiphers)
		s.ServerMACs = normalizeList(s.ServerMACs)
	}
	for i := range r.Certificates {
		r.Certificates[i].SANs = normalizeList(r.Certificates[i].SANs)
		r.Certificates[i].KeyUsage = normalizeList(r.Certificates[i].KeyUsage)
		r.Certificates[i].ExtKeyUsage = normalizeList(r.Certificates[i].ExtKeyUsage)
	}
	r.Grading.CNSA2Gaps = normalizeList(r.Grading.CNSA2Gaps)
	r.Grading.Notes = normalizeList(r.Grading.Notes)
}

func normalizeList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, v := range in {
		trimmed := strings.TrimSpace(v)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}
