package target

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/NullEgress/PQCMap/internal/safefile"
	"github.com/NullEgress/PQCMap/internal/schema"
)

// DefaultMaxTargets caps expanded target count to protect sensitive/OT segments.
const DefaultMaxTargets = 4096

// MaxInputLines and MaxInputBytes bound file/stdin reads before target expansion.
const (
	MaxInputLines = 65536
	MaxInputBytes = 8 * 1024 * 1024
)

// DefaultPorts expands bare hosts/IPs when no explicit port or scheme is supplied.
var DefaultPorts = []int{443, 22}

// Spec represents a canonical, deduplicated scan target.
type Spec struct {
	Scheme string // "", "tls", "ssh", "quic", "h3", "smtp", "imap", "ldap", or "postgres"
	Host   string // DNS name or canonical IP string
	Port   int
	SNI    string // Explicit SNI override (allowed on all non-SSH schemes)
}

// Transport returns the canonical network transport ("udp" for quic/h3, "tcp" for all others).
func (s Spec) Transport() string {
	switch strings.ToLower(strings.TrimSpace(s.Scheme)) {
	case schema.ProtocolQUIC, "h3":
		return "udp"
	default:
		return schema.ProtocolTransport(s.Scheme)
	}
}

// EndpointKey returns the canonical identifier used across NDJSON, DuckDB, and reports.
func (s Spec) EndpointKey() string {
	proto := s.Scheme
	if proto == "" {
		proto = "auto"
	}
	host := s.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	base := fmt.Sprintf("%s://%s:%d", proto, host, s.Port)
	if s.SNI != "" && !strings.EqualFold(strings.TrimSuffix(s.SNI, "."), strings.TrimSuffix(s.Host, ".")) {
		return base + "?sni=" + s.SNI
	}
	return base
}

// Exclusions compiles IP, CIDR, and host exclusion matchers shared between target expansion
// and post-DNS dial-time enforcement.
type Exclusions struct {
	prefixes []netip.Prefix
	hosts    map[string]struct{}
}

// CompileExclusions validates and normalizes repeatable --exclude entries.
func CompileExclusions(items []string) (Exclusions, error) {
	ex := Exclusions{hosts: make(map[string]struct{})}
	for _, raw := range items {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		if err := rejectUnsafeInput(t); err != nil {
			return ex, fmt.Errorf("invalid exclude entry: %w", err)
		}
		if strings.Contains(t, "/") {
			pfx, err := netip.ParsePrefix(t)
			if err != nil {
				return ex, fmt.Errorf("invalid exclude CIDR %q: %w", t, err)
			}
			ex.prefixes = append(ex.prefixes, normalizePrefix(pfx))
			continue
		}
		if addr, err := netip.ParseAddr(t); err == nil {
			if addr.Zone() != "" {
				return ex, fmt.Errorf("invalid exclude IP %q: IPv6 zone identifiers are not supported", t)
			}
			a := addr.Unmap()
			ex.prefixes = append(ex.prefixes, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		h, err := validateHost(t)
		if err != nil {
			return ex, fmt.Errorf("invalid exclude host %q: %w", t, err)
		}
		ex.hosts[h] = struct{}{}
	}
	return ex, nil
}

// MatchesHost reports whether host or IP literal is excluded.
func (e Exclusions) MatchesHost(host string) bool {
	if len(e.hosts) == 0 && len(e.prefixes) == 0 {
		return false
	}
	trimmed := strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if _, ok := e.hosts[trimmed]; ok {
		return true
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return e.MatchesAddr(addr)
	}
	return false
}

// MatchesAddr reports whether a resolved IP address falls inside any excluded prefix.
// For IPv4-mapped IPv6 addresses (::ffff:a.b.c.d), both the unmapped IPv4 form and the
// raw 128-bit IPv6 form (stripped of zone) are checked so broad IPv6 exclusions (e.g.,
// ::/0, ::/64, ::ffff:0:0/95) cannot be bypassed via 4-in-6 records while pure IPv4
// addresses remain unaffected by IPv6-only exclusions.
func (e Exclusions) MatchesAddr(addr netip.Addr) bool {
	if !addr.IsValid() || len(e.prefixes) == 0 {
		return false
	}
	u := addr.Unmap().WithZone("")
	var raw4In6 netip.Addr
	has4In6 := addr.Is4In6()
	if has4In6 {
		raw4In6 = addr.WithZone("")
	}
	for _, pfx := range e.prefixes {
		if pfx.Contains(u) || (has4In6 && pfx.Contains(raw4In6)) {
			return true
		}
	}
	return false
}

func (e Exclusions) coversPrefix(candidate netip.Prefix) bool {
	c := normalizePrefix(candidate)
	if c.Addr().Is4() != true && !c.Addr().Is6() {
		return false
	}
	for _, pfx := range e.prefixes {
		if pfx.Addr().Is4() == c.Addr().Is4() && pfx.Bits() <= c.Bits() && pfx.Contains(c.Addr()) {
			return true
		}
	}
	return false
}

func normalizePrefix(pfx netip.Prefix) netip.Prefix {
	a := pfx.Addr()
	if a.Is4In6() && pfx.Bits() >= 96 {
		return netip.PrefixFrom(a.Unmap(), pfx.Bits()-96).Masked()
	}
	return pfx.Masked()
}

// Options controls target parsing, CIDR expansion, exclusions, and hard safety caps.
type Options struct {
	Ports      []int
	Exclude    []string
	MaxTargets int
}

// Parse builds validated exclusion matchers, expands targets, and deduplicates across auto/explicit schemes.
func Parse(inputs []string, opts Options) ([]Spec, error) {
	ports := opts.Ports
	if len(ports) == 0 {
		ports = DefaultPorts
	}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %d: must be in 1..65535", p)
		}
	}
	if opts.MaxTargets < 0 {
		return nil, fmt.Errorf("invalid --max-targets=%d: must be >= 1", opts.MaxTargets)
	}
	maxTargets := opts.MaxTargets
	if maxTargets == 0 {
		maxTargets = DefaultMaxTargets
	}

	excl, err := CompileExclusions(opts.Exclude)
	if err != nil {
		return nil, err
	}

	// Deduplicate by (transport, host, port, sni) preferring explicit scheme over auto,
	// while keeping TCP and UDP endpoints on the same host:port distinct (SEC-11).
	type tupleKey struct {
		transport string
		host      string
		port      int
		sni       string
	}
	byTuple := make(map[tupleKey]Spec)
	// Track exact explicit-scheme tuples so distinct explicit schemes (e.g., tls:// and ssh://,
	// or quic:// and h3://) remain distinct if both are explicitly requested.
	seenExact := make(map[string]struct{})
	out := make([]Spec, 0, len(inputs))

	add := func(sp Spec) error {
		if sp.SNI != "" && strings.EqualFold(strings.TrimSuffix(sp.SNI, "."), strings.TrimSuffix(sp.Host, ".")) {
			sp.SNI = ""
		}
		if excl.MatchesHost(sp.Host) {
			return nil
		}
		exactKey := sp.EndpointKey()
		if _, ok := seenExact[exactKey]; ok {
			return nil
		}
		tk := tupleKey{transport: sp.Transport(), host: sp.Host, port: sp.Port, sni: sp.SNI}
		if prev, exists := byTuple[tk]; exists {
			if prev.Scheme == "" && sp.Scheme != "" {
				// Upgrade auto target on the same transport to explicit scheme without duplicating.
				for i := range out {
					if out[i].Transport() == sp.Transport() &&
						out[i].Host == sp.Host && out[i].Port == sp.Port && out[i].SNI == sp.SNI && out[i].Scheme == "" {
						out[i] = sp
						break
					}
				}
				byTuple[tk] = sp
				seenExact[exactKey] = struct{}{}
				return nil
			}
			if prev.Scheme != "" && sp.Scheme == "" {
				seenExact[exactKey] = struct{}{}
				return nil
			}
		}
		if len(out) >= maxTargets {
			return fmt.Errorf("expanded target count exceeds --max-targets=%d", maxTargets)
		}
		seenExact[exactKey] = struct{}{}
		byTuple[tk] = sp
		out = append(out, sp)
		return nil
	}

	iterBudget := max(maxTargets*16, 65536)
	iterUsed := 0

	for _, raw := range inputs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if err := rejectUnsafeInput(trimmed); err != nil {
			return nil, err
		}

		// CIDR expansion check (only when no scheme or @sni suffix).
		if !strings.Contains(trimmed, "://") && !strings.Contains(trimmed, "@") && strings.Contains(trimmed, "/") {
			prefix, perr := netip.ParsePrefix(trimmed)
			if perr != nil {
				return nil, fmt.Errorf("invalid CIDR target %q: %w", trimmed, perr)
			}
			prefix = normalizePrefix(prefix)
			if err := expandCIDR(prefix, ports, maxTargets, excl, &iterUsed, iterBudget, add); err != nil {
				return nil, err
			}
			continue
		}

		specs, err := parseSingle(trimmed, ports)
		if err != nil {
			return nil, err
		}
		for _, sp := range specs {
			if err := add(sp); err != nil {
				return nil, err
			}
		}
	}

	slices.SortFunc(out, func(a, b Spec) int {
		return strings.Compare(a.EndpointKey(), b.EndpointKey())
	})
	return out, nil
}

// ReadLines reads bounded non-empty, non-comment target lines from a reader.
func ReadLines(r io.Reader) ([]string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 64*1024)
	var lines []string
	totalBytes := 0
	for sc.Scan() {
		raw := sc.Text()
		totalBytes += len(raw) + 1
		if totalBytes > MaxInputBytes {
			return nil, fmt.Errorf("targets input exceeds maximum size of %d bytes", MaxInputBytes)
		}
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(lines) >= MaxInputLines {
			return nil, fmt.Errorf("targets input exceeds maximum of %d lines", MaxInputLines)
		}
		lines = append(lines, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading targets: %w", err)
	}
	return lines, nil
}

// ReadFile reads target entries from a regular file on disk (or stdin for "-"),
// refusing symlinks, directories, and FIFOs without blocking.
func ReadFile(path string) ([]string, error) {
	if path == "-" {
		return ReadLines(os.Stdin)
	}
	f, err := safefile.OpenRegularReadOnly(path)
	if err != nil {
		return nil, fmt.Errorf("opening targets file %q: %w", path, err)
	}
	defer f.Close()
	return ReadLines(f)
}

func ParsePorts(spec string) ([]int, error) {
	if strings.TrimSpace(spec) == "" {
		return slices.Clone(DefaultPorts), nil
	}
	parts := strings.Split(spec, ",")
	seen := make(map[int]struct{}, len(parts))
	var ports []int
	for _, part := range parts {
		pStr := strings.TrimSpace(part)
		if pStr == "" {
			return nil, fmt.Errorf("invalid empty port entry in %q", spec)
		}
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q: must be an integer in 1..65535", pStr)
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			ports = append(ports, p)
		}
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("no valid ports specified in %q", spec)
	}
	return ports, nil
}

func rejectUnsafeInput(s string) error {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			return fmt.Errorf("target %q contains forbidden control or whitespace character", s)
		}
	}
	return nil
}

func isAllDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isHexLiteral(s string) bool {
	if len(s) <= 2 || s[0] != '0' || (s[1] != 'x' && s[1] != 'X') {
		return false
	}
	for i := 2; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isNumericIPLabel(s string) bool {
	return isAllDigits(s) || isHexLiteral(s)
}

// isDisallowedDNSName enforces a closed positive DNS rule rejecting any hostname whose
// final label is all-numeric or 0x-hex, and any 1..4-label name where every label is
// decimal, octal, or hexadecimal numeric (preventing inet_aton non-canonical IP bypasses).
func isDisallowedDNSName(labels []string) bool {
	if len(labels) == 0 {
		return true
	}
	last := labels[len(labels)-1]
	if isAllDigits(last) || isHexLiteral(last) {
		return true
	}
	if len(labels) <= 4 {
		allNum := true
		for _, lbl := range labels {
			if !isNumericIPLabel(lbl) {
				allNum = false
				break
			}
		}
		if allNum {
			return true
		}
	}
	return false
}

func validateHost(host string) (string, error) {
	if host == "" {
		return "", fmt.Errorf("target host cannot be empty")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return "", fmt.Errorf("IPv6 zone identifiers are not supported: %q", host)
		}
		return addr.Unmap().String(), nil
	}
	if len(host) > 253 {
		return "", fmt.Errorf("hostname too long: %q", host)
	}
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "" {
		return "", fmt.Errorf("invalid hostname %q", host)
	}
	labels := strings.Split(h, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", fmt.Errorf("invalid hostname label in %q", host)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", fmt.Errorf("invalid hostname label boundary in %q", host)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return "", fmt.Errorf("invalid character %q in hostname %q", c, host)
			}
		}
	}
	if isDisallowedDNSName(labels) {
		return "", fmt.Errorf("non-canonical numeric IP hostname rejected: %q", host)
	}
	return h, nil
}

func validateSNI(sni string) (string, error) {
	if sni == "" {
		return "", nil
	}
	if _, err := netip.ParseAddr(sni); err == nil {
		return "", fmt.Errorf("SNI must be a DNS hostname, not an IP literal: %q", sni)
	}
	return validateHost(sni)
}

func parseSingle(raw string, defaultPorts []int) ([]Spec, error) {
	rest := raw
	scheme := ""
	if idx := strings.Index(rest, "://"); idx >= 0 {
		s := strings.ToLower(rest[:idx])
		switch s {
		case schema.ProtocolTLS, schema.ProtocolSSH, schema.ProtocolQUIC, "h3",
			schema.ProtocolSMTP, schema.ProtocolIMAP, schema.ProtocolLDAP, schema.ProtocolPostgres:
			scheme = s
		case "postgresql":
			scheme = schema.ProtocolPostgres
		default:
			return nil, fmt.Errorf("unsupported scheme %q in target %q (allowed: tls, ssh, quic, h3, smtp, imap, ldap, postgres, postgresql)", s, raw)
		}
		rest = rest[idx+3:]
	}
	if strings.ContainsAny(rest, "/?#\\") {
		return nil, fmt.Errorf("target %q must not contain URL path, query, or fragment", raw)
	}

	sni := ""
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		if scheme == schema.ProtocolSSH {
			return nil, fmt.Errorf("SNI override (@sni) is not permitted for ssh:// target %q", raw)
		}
		sniRaw := rest[at+1:]
		if sniRaw == "" {
			return nil, fmt.Errorf("empty SNI override in target %q", raw)
		}
		validated, err := validateSNI(sniRaw)
		if err != nil {
			return nil, err
		}
		sni = validated
		rest = rest[:at]
	}

	// Bracketed IPv6 with optional port: [::1] or [::1]:443
	if strings.HasPrefix(rest, "[") {
		if strings.Contains(rest, "]:") {
			hostStr, portStr, err := net.SplitHostPort(rest)
			if err != nil {
				return nil, fmt.Errorf("invalid IPv6 target %q: %w", raw, err)
			}
			host, err := validateHost(hostStr)
			if err != nil {
				return nil, err
			}
			p, err := strconv.Atoi(portStr)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port %q in target %q", portStr, raw)
			}
			return []Spec{{Scheme: scheme, Host: host, Port: p, SNI: sni}}, nil
		}
		if !strings.HasSuffix(rest, "]") {
			return nil, fmt.Errorf("unclosed IPv6 bracket in target %q", raw)
		}
		host, err := validateHost(rest[1 : len(rest)-1])
		if err != nil {
			return nil, err
		}
		return expandHostPorts(scheme, host, sni, defaultPorts), nil
	}

	// Bare IPv6 address (two or more colons).
	if strings.Count(rest, ":") >= 2 {
		host, err := validateHost(rest)
		if err != nil {
			return nil, err
		}
		return expandHostPorts(scheme, host, sni, defaultPorts), nil
	}

	// host:port
	if strings.Count(rest, ":") == 1 {
		hostStr, portStr, err := net.SplitHostPort(rest)
		if err != nil {
			return nil, fmt.Errorf("invalid host:port target %q: %w", raw, err)
		}
		host, err := validateHost(hostStr)
		if err != nil {
			return nil, err
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q in target %q", portStr, raw)
		}
		return []Spec{{Scheme: scheme, Host: host, Port: p, SNI: sni}}, nil
	}

	host, err := validateHost(rest)
	if err != nil {
		return nil, err
	}
	return expandHostPorts(scheme, host, sni, defaultPorts), nil
}

func defaultPortForScheme(scheme string) (int, bool) {
	switch scheme {
	case schema.ProtocolTLS, schema.ProtocolQUIC, "h3":
		return 443, true
	case schema.ProtocolSSH:
		return 22, true
	case schema.ProtocolSMTP:
		return 25, true
	case schema.ProtocolIMAP:
		return 143, true
	case schema.ProtocolLDAP:
		return 389, true
	case schema.ProtocolPostgres:
		return 5432, true
	default:
		return 0, false
	}
}

func expandHostPorts(scheme, host, sni string, defaultPorts []int) []Spec {
	if port, ok := defaultPortForScheme(scheme); ok {
		return []Spec{{Scheme: scheme, Host: host, Port: port, SNI: sni}}
	}
	out := make([]Spec, 0, len(defaultPorts))
	for _, p := range defaultPorts {
		out = append(out, Spec{Scheme: scheme, Host: host, Port: p, SNI: sni})
	}
	return out
}

func expandCIDR(
	prefix netip.Prefix,
	ports []int,
	maxTargets int,
	excl Exclusions,
	iterUsed *int,
	iterBudget int,
	add func(Spec) error,
) error {
	// Short-circuit immediately when an exclusion prefix completely covers this CIDR.
	if excl.coversPrefix(prefix) {
		return nil
	}

	addr := prefix.Addr()
	bits := prefix.Bits()
	totalBits := 32
	if addr.Is6() {
		totalBits = 128
	}
	hostBits := totalBits - bits
	if hostBits > 24 || hostBits < 0 {
		return fmt.Errorf("CIDR prefix %s is too large (exceeds --max-targets=%d)", prefix, maxTargets)
	}

	first := addr
	for cur := first; prefix.Contains(cur); cur = cur.Next() {
		*iterUsed++
		if *iterUsed > iterBudget {
			return fmt.Errorf("CIDR expansion exceeded iteration budget (%d) for %s", iterBudget, prefix)
		}
		if cur.Is4() && hostBits >= 2 {
			if cur == first {
				continue
			}
			if !prefix.Contains(cur.Next()) {
				break
			}
		}
		if excl.MatchesAddr(cur) {
			continue
		}
		hostStr := cur.String()
		for _, p := range ports {
			if err := add(Spec{Host: hostStr, Port: p}); err != nil {
				return err
			}
		}
		if !cur.Next().IsValid() {
			break
		}
	}
	return nil
}
