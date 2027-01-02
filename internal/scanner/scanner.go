package scanner

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/NullEgress/PQCMap/internal/detect"
	"github.com/NullEgress/PQCMap/internal/grade"
	"github.com/NullEgress/PQCMap/internal/nistpolicy"
	"github.com/NullEgress/PQCMap/internal/quicprobe"
	"github.com/NullEgress/PQCMap/internal/ratelimit"
	"github.com/NullEgress/PQCMap/internal/redact"
	"github.com/NullEgress/PQCMap/internal/safefile"
	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/sshprobe"
	"github.com/NullEgress/PQCMap/internal/starttls"
	"github.com/NullEgress/PQCMap/internal/target"
	"github.com/NullEgress/PQCMap/internal/tlsprobe"
	"github.com/NullEgress/PQCMap/internal/wireguard"
	"github.com/NullEgress/PQCMap/internal/x509diag"
)

// MaxCABundleBytes caps PEM root CA bundle reads.
const MaxCABundleBytes = x509diag.MaxCABundleBytes

// Config controls concurrent execution, rate limits, probing depth, and output format.
type Config struct {
	ScanID             string
	ScannerVersion     string
	UserAgent          string
	ProbePQC           bool
	IncludePEM         bool
	Rate               float64
	Concurrency        int
	PerHostConcurrency int
	TimeoutMin         time.Duration
	TimeoutMax         time.Duration
	TargetTimeout      time.Duration
	ReverseOrderProbe  bool
	VerifyCooldown     time.Duration
	Redactor           *redact.Redactor
	CABundles          []string
	IncludeSystemRoots bool
	RootCAs            *x509.CertPool
	Exclusions         target.Exclusions
	AsOf               time.Time
	NISTPolicy         *nistpolicy.Policy
}

// DefaultUserAgent returns the canonical "pqcmap-<version>" identifier for a scanner version.
func DefaultUserAgent(scannerVersion string) string {
	v := strings.TrimSpace(scannerVersion)
	if v == "" {
		return "pqcmap-dev"
	}
	return "pqcmap-" + v
}

// Summary counts scan outcomes for CI policy gating.
type Summary struct {
	Total            int
	Errors           int
	BlockedMiddlebox int
	NonCNSA2         int
	PartialOrNone    int
	CNSA2Ready       int
	HybridNISTFull   int
	PartialKEXOnly   int
	PartialAuthOnly  int
	None             int
	NISTDeprecated   int
	NISTDisallowed   int
}

// LoadCABundle parses a size-bounded regular PEM root CA bundle file (or directory),
// refusing symlinks and FIFOs, by delegating to internal/x509diag.
func LoadCABundle(path string) (*x509.CertPool, error) {
	return x509diag.LoadCABundles([]string{path}, false)
}

func newScanDialer(exclusions target.Exclusions) *net.Dialer {
	return &net.Dialer{
		KeepAlive: -1,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("invalid dial address %q: %w", address, err)
			}
			addr, aerr := netip.ParseAddr(host)
			if aerr != nil {
				return fmt.Errorf("invalid dial IP %q: %w", host, aerr)
			}
			if exclusions.MatchesAddr(addr) {
				return fmt.Errorf("target IP %s excluded by --exclude", addr.Unmap().WithZone(""))
			}
			if addr.Zone() != "" {
				return fmt.Errorf("IPv6 zone identifier not permitted in dial address %q", address)
			}
			return nil
		},
	}
}

// normalizeHostKey canonicalizes host keys for per-host concurrency gating and adaptive timeouts.
func normalizeHostKey(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
}

// selectPinnedIP enforces exclusions across ALL resolved valid addresses first (including zoned
// IPv6 addresses before rejecting zones) so dual-stack/multi-homed excluded hosts always fail
// closed, then deterministically selects the canonical minimum valid non-zoned address
// (IPv4-first on dual-stack A+AAAA, lowest IPv6 on IPv6-only) without mutating addrs.
func selectPinnedIP(host string, addrs []netip.Addr, exclusions target.Exclusions) (netip.Addr, error) {
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		if exclusions.MatchesAddr(a) {
			return netip.Addr{}, fmt.Errorf("target IP %s excluded by --exclude", a.Unmap().WithZone(""))
		}
	}
	var (
		best     netip.Addr
		hasBest  bool
		sawZoned bool
	)
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		if a.Zone() != "" {
			sawZoned = true
			continue
		}
		u := a.Unmap()
		if !hasBest || u.Compare(best) < 0 {
			best = u
			hasBest = true
		}
	}
	if hasBest {
		return best, nil
	}
	if sawZoned {
		return netip.Addr{}, fmt.Errorf("resolved IPv6 address with zone identifier rejected for %q", host)
	}
	return netip.Addr{}, fmt.Errorf("no valid IP addresses resolved for host %q", host)
}

// resolveTargetIP resolves host once with a bounded timeout and enforces exclusions before probing.
func resolveTargetIP(ctx context.Context, host string, exclusions target.Exclusions, timeout time.Duration) (netip.Addr, error) {
	trimmed := strings.Trim(host, "[]")
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		if exclusions.MatchesAddr(addr) {
			return netip.Addr{}, fmt.Errorf("target IP %s excluded by --exclude", addr.Unmap().WithZone(""))
		}
		if addr.Zone() != "" {
			return netip.Addr{}, fmt.Errorf("IPv6 zone identifier not permitted in target %q", host)
		}
		return addr.Unmap(), nil
	}
	if exclusions.MatchesHost(host) {
		return netip.Addr{}, fmt.Errorf("target host %s excluded by --exclude", host)
	}

	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(rctx, "ip", trimmed)
	if err != nil {
		return netip.Addr{}, err
	}
	return selectPinnedIP(host, addrs, exclusions)
}

// Run executes scans across targets with bounded worker concurrency, global per-dial rate pacing,
// unified per-IP/host concurrency limits, pinned single-resolution post-DNS exclusion enforcement,
// and deterministic serialized NDJSON output.
func Run(ctx context.Context, targets []target.Spec, cfg Config, out io.Writer) (Summary, error) {
	if math.IsNaN(cfg.Rate) || math.IsInf(cfg.Rate, 0) || cfg.Rate < 0 {
		return Summary{}, errors.New("invalid rate: must be finite and >= 0")
	}
	if cfg.TargetTimeout < 0 {
		return Summary{}, errors.New("invalid target-timeout: must be >= 0")
	}
	if cfg.VerifyCooldown < 0 {
		return Summary{}, errors.New("invalid verify-cooldown: must be >= 0")
	}
	if cfg.Redactor != nil && cfg.IncludePEM {
		return Summary{}, errors.New("invalid config: --redact and --include-pem are mutually exclusive")
	}
	if cfg.RootCAs == nil && len(cfg.CABundles) > 0 {
		roots, err := x509diag.LoadCABundles(cfg.CABundles, cfg.IncludeSystemRoots)
		if err != nil {
			return Summary{}, fmt.Errorf("loading CA bundles: %w", err)
		}
		cfg.RootCAs = roots
	}
	if cfg.Concurrency < 1 {
		cfg.Concurrency = 16
	}
	if cfg.PerHostConcurrency < 1 {
		cfg.PerHostConcurrency = 1
	}
	if cfg.TimeoutMin <= 0 {
		cfg.TimeoutMin = 2 * time.Second
	}
	if cfg.TimeoutMax < cfg.TimeoutMin {
		cfg.TimeoutMax = cfg.TimeoutMin
	}
	effectiveTargetTimeout := cfg.TargetTimeout
	if effectiveTargetTimeout <= 0 {
		if cfg.ProbePQC {
			effectiveTargetTimeout = 3 * cfg.TimeoutMax
		} else {
			effectiveTargetTimeout = 2 * cfg.TimeoutMax
		}
	}
	burst := cfg.Concurrency
	if cfg.Rate > 0 && cfg.Rate < float64(cfg.Concurrency) {
		burst = max(1, int(math.Ceil(cfg.Rate)))
	}
	limiter := ratelimit.NewLimiter(cfg.Rate, burst)
	gate := ratelimit.NewHostGate(cfg.PerHostConcurrency)
	adapt := ratelimit.NewAdaptiveTimeout(cfg.TimeoutMin, cfg.TimeoutMax)
	dialer := newScanDialer(cfg.Exclusions)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan target.Spec)
	var writeMu sync.Mutex
	var firstErr error
	var summary Summary
	emittedRawKeys := make(map[string]struct{})
	emittedRedactedKeys := make(map[string]string)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)

	setFirstErr := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}

	emitRecord := func(rec schema.ScanRecord) bool {
		rawKey := rec.EndpointKey
		if cfg.Redactor != nil {
			cfg.Redactor.RedactRecord(&rec)
		}
		rec.Normalize()
		writeMu.Lock()
		if firstErr != nil || runCtx.Err() != nil {
			writeMu.Unlock()
			return false
		}
		if _, dup := emittedRawKeys[rawKey]; dup {
			writeMu.Unlock()
			return true
		}
		if cfg.Redactor != nil {
			if prevRaw, exists := emittedRedactedKeys[rec.EndpointKey]; exists && prevRaw != rawKey {
				setFirstErr(fmt.Errorf("redacted endpoint key collision between distinct targets (%s); re-run with a different redaction key or split target batch", rec.EndpointKey))
				writeMu.Unlock()
				cancel()
				return false
			}
		}
		if werr := enc.Encode(rec); werr != nil {
			setFirstErr(fmt.Errorf("writing scan record: %w", werr))
			writeMu.Unlock()
			cancel()
			return false
		}
		emittedRawKeys[rawKey] = struct{}{}
		if cfg.Redactor != nil {
			emittedRedactedKeys[rec.EndpointKey] = rawKey
		}
		summary.Total++
		updateSummary(&summary, rec.Grading)
		writeMu.Unlock()
		return true
	}

	processTarget := func(sp target.Spec) bool {
		if runCtx.Err() != nil {
			return false
		}
		budget := wireguard.NewTargetBudget(runCtx, effectiveTargetTimeout)
		defer budget.Cancel()

		hostKey := normalizeHostKey(sp.Host)
		timeout := adapt.TimeoutFor(hostKey)
		dnsTimeout := min(timeout, effectiveTargetTimeout)
		dnsStart := time.Now()
		resolvedIP, rerr := resolveTargetIP(runCtx, sp.Host, cfg.Exclusions, dnsTimeout)
		budget.Deduct(time.Since(dnsStart))
		if runCtx.Err() != nil {
			return false
		}
		if rerr != nil {
			return emitRecord(buildPreProbeErrorRecord(sp, cfg, rerr))
		}
		pinnedIP := resolvedIP.String()

		// Acquire unified concurrency gate in strict lock order: ip:<ip> first,
		// then host:<host> if distinct from the pinned IP. All aliases pointing to
		// one IP share the same ip:<ip> slot and cannot exceed PerHostConcurrency.
		// Budget remains unstarted so queue/rate-limit wait time is never charged.
		releaseIP, err := gate.Acquire(runCtx, "ip:"+pinnedIP)
		if err != nil {
			return false
		}
		var releaseHost func()
		if hostKey != pinnedIP {
			releaseHost, err = gate.Acquire(runCtx, "host:"+hostKey)
			if err != nil {
				releaseIP()
				return false
			}
		}
		releaseAll := func() {
			if releaseHost != nil {
				releaseHost()
			}
			releaseIP()
		}

		if err := limiter.Wait(runCtx); err != nil {
			releaseAll()
			return false
		}

		budget.Start()
		rec := scanOne(runCtx, sp, pinnedIP, cfg, dialer, adapt, budget)
		releaseAll()

		return emitRecord(rec)
	}

	var wg sync.WaitGroup
	workers := min(cfg.Concurrency, max(1, len(targets)))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for sp := range jobs {
				if !processTarget(sp) {
					return
				}
			}
		}()
	}

sendLoop:
	for _, sp := range targets {
		select {
		case <-runCtx.Done():
			break sendLoop
		case jobs <- sp:
		}
	}
	close(jobs)
	wg.Wait()

	if firstErr != nil {
		return summary, firstErr
	}
	return summary, ctx.Err()
}

func resolvePreProbeProtocol(sp target.Spec) (proto, detectedBy string) {
	switch strings.ToLower(strings.TrimSpace(sp.Scheme)) {
	case "":
		proto = detect.InferProtocolByPort(sp.Port)
		if proto != detect.ProtocolTLS {
			return proto, "default_port"
		}
		return detect.ProtocolTLS, "default_tls"
	case "h3":
		return schema.ProtocolQUIC, "explicit_scheme"
	case "postgresql":
		return schema.ProtocolPostgres, "explicit_scheme"
	default:
		return strings.ToLower(strings.TrimSpace(sp.Scheme)), "explicit_scheme"
	}
}

func buildEndpointKey(sp target.Spec, resolvedProto, sni string) string {
	epScheme := resolvedProto
	if strings.EqualFold(strings.TrimSpace(sp.Scheme), "h3") {
		epScheme = "h3"
	}
	canon := target.Spec{
		Scheme: epScheme,
		Host:   sp.Host,
		Port:   sp.Port,
		SNI:    sni,
	}
	return canon.EndpointKey()
}

func buildPreProbeErrorRecord(sp target.Spec, cfg Config, err error) schema.ScanRecord {
	proto, detectedBy := resolvePreProbeProtocol(sp)
	sni := sp.SNI
	if proto == detect.ProtocolSSH {
		sni = ""
	}
	rec := schema.ScanRecord{
		SchemaVersion:  schema.SchemaVersion,
		ScanID:         cfg.ScanID,
		ScannedAt:      time.Now().UTC().Format(time.RFC3339Nano),
		ScannerVersion: cfg.ScannerVersion,
		Target: schema.TargetInfo{
			Host:               sp.Host,
			Port:               sp.Port,
			SNI:                sni,
			Protocol:           proto,
			ProtocolDetectedBy: detectedBy,
		},
		Pass1Classical: schema.Pass1Result{
			Status: "connect_error",
			Error:  err.Error(),
		},
	}
	if cfg.ProbePQC {
		rec.Pass2PQC = &schema.Pass2Result{
			Status:           "skipped_pass1_failed",
			MiddleboxVerdict: "none",
		}
	}
	rec.EndpointKey = buildEndpointKey(sp, proto, sni)
	rec.Grading = grade.EvaluateWithOptions(&rec, grade.EvalOptions{Policy: cfg.NISTPolicy, AsOf: cfg.AsOf})
	return rec
}

func scanOne(
	ctx context.Context,
	sp target.Spec,
	pinnedIP string,
	cfg Config,
	dialer *net.Dialer,
	adapt *ratelimit.AdaptiveTimeout,
	budget *wireguard.TargetBudget,
) schema.ScanRecord {
	hostKey := normalizeHostKey(sp.Host)
	timeout := adapt.TimeoutFor(hostKey)
	dialAddr := net.JoinHostPort(pinnedIP, strconv.Itoa(sp.Port))
	rawScheme := strings.ToLower(strings.TrimSpace(sp.Scheme))

	if budget != nil && budget.Expired() && ctx.Err() == nil {
		proto, detectedBy := resolvePreProbeProtocol(sp)
		sni := sp.SNI
		if proto == detect.ProtocolSSH {
			sni = ""
		}
		rec := schema.ScanRecord{
			SchemaVersion:  schema.SchemaVersion,
			ScanID:         cfg.ScanID,
			ScannedAt:      time.Now().UTC().Format(time.RFC3339Nano),
			ScannerVersion: cfg.ScannerVersion,
			Target: schema.TargetInfo{
				Host:               sp.Host,
				ResolvedIP:         pinnedIP,
				Port:               sp.Port,
				SNI:                sni,
				Protocol:           proto,
				ProtocolDetectedBy: detectedBy,
			},
			Pass1Classical: schema.Pass1Result{
				Status: "timeout",
				Error:  context.DeadlineExceeded.Error(),
			},
		}
		if cfg.ProbePQC {
			rec.Pass2PQC = &schema.Pass2Result{
				Status:           "skipped_pass1_failed",
				MiddleboxVerdict: "none",
			}
		}
		rec.EndpointKey = buildEndpointKey(sp, rec.Target.Protocol, rec.Target.SNI)
		rec.Grading = grade.EvaluateWithOptions(&rec, grade.EvalOptions{Policy: cfg.NISTPolicy, AsOf: cfg.AsOf})
		return rec
	}

	var rec schema.ScanRecord
	if rawScheme == schema.ProtocolQUIC || rawScheme == "h3" {
		// QUIC / HTTP/3 runs over UDP — skip TCP detect.Detect entirely.
		alpn := []string{"h3", "hq-29"}
		if rawScheme == "h3" {
			alpn = []string{"h3"}
		}
		quicServerName := sp.SNI
		if quicServerName == "" {
			quicServerName = strings.Trim(sp.Host, "[]")
		}
		verifyHost := sp.SNI
		if verifyHost == "" {
			verifyHost = strings.Trim(sp.Host, "[]")
		}
		rec = schema.ScanRecord{
			SchemaVersion:  schema.SchemaVersion,
			ScanID:         cfg.ScanID,
			ScannedAt:      time.Now().UTC().Format(time.RFC3339Nano),
			ScannerVersion: cfg.ScannerVersion,
			Target: schema.TargetInfo{
				Host:               sp.Host,
				ResolvedIP:         pinnedIP,
				Port:               sp.Port,
				SNI:                sp.SNI,
				Protocol:           schema.ProtocolQUIC,
				ProtocolDetectedBy: "explicit_scheme",
			},
		}
		qres := quicprobe.Probe(ctx, quicprobe.Options{
			DialAddr:   dialAddr,
			Dialer:     dialer,
			ServerName: quicServerName,
			VerifyHost: verifyHost,
			ALPN:       alpn,
			ProbePQC:   cfg.ProbePQC,
			IncludePEM: cfg.IncludePEM,
			Timeout:    timeout,
			Budget:     budget,
			RootCAs:    cfg.RootCAs,
		})
		rec.Pass1Classical = qres.Pass1
		rec.Pass2PQC = qres.Pass2
		rec.Certificates = qres.Certs
		if qres.ResolvedIP != "" {
			rec.Target.ResolvedIP = qres.ResolvedIP
		}
	} else {
		detCtx := ctx
		var detCancel context.CancelFunc
		if budget != nil {
			detCtx, detCancel = budget.SubContext(timeout, 0.25)
		}
		det := detect.Detect(detCtx, dialer, pinnedIP, sp.Port, sp.Scheme, timeout)
		if detCancel != nil {
			detCancel()
		}

		resolved := pinnedIP
		if det.ResolvedIP != "" {
			resolved = det.ResolvedIP
		}

		sni := sp.SNI
		if det.Protocol == detect.ProtocolSSH {
			sni = ""
		}
		rec = schema.ScanRecord{
			SchemaVersion:  schema.SchemaVersion,
			ScanID:         cfg.ScanID,
			ScannedAt:      time.Now().UTC().Format(time.RFC3339Nano),
			ScannerVersion: cfg.ScannerVersion,
			Target: schema.TargetInfo{
				Host:               sp.Host,
				ResolvedIP:         resolved,
				Port:               sp.Port,
				SNI:                sni,
				Protocol:           det.Protocol,
				ProtocolDetectedBy: det.DetectedBy,
			},
		}

		userAgent := strings.TrimSpace(cfg.UserAgent)
		if userAgent == "" {
			userAgent = DefaultUserAgent(cfg.ScannerVersion)
		}

		if det.Err != nil && wireguard.IsWireLimitErr(det.Err) {
			rec.Pass1Classical = schema.Pass1Result{
				Status: "wire_limit_exceeded",
				Error:  det.Err.Error(),
			}
			if cfg.ProbePQC {
				rec.Pass2PQC = &schema.Pass2Result{
					Status:           "skipped_pass1_failed",
					MiddleboxVerdict: "none",
				}
			}
		} else if det.Protocol == detect.ProtocolSSH {
			res := sshprobe.Probe(ctx, sp.Host, sp.Port, sshprobe.Options{
				ProbePQC:  cfg.ProbePQC,
				Timeout:   timeout,
				Dialer:    dialer,
				DialIP:    pinnedIP,
				UserAgent: userAgent,
				Budget:    budget,
			})
			rec.Pass1Classical = res.Pass1
			rec.Pass2PQC = res.Pass2
			if res.ResolvedIP != "" {
				rec.Target.ResolvedIP = res.ResolvedIP
			}
		} else {
			tlsOpts := tlsprobe.Options{
				ProbePQC:          cfg.ProbePQC,
				IncludePEM:        cfg.IncludePEM,
				RootCAs:           cfg.RootCAs,
				Timeout:           timeout,
				Dialer:            dialer,
				DialIP:            pinnedIP,
				Budget:            budget,
				ReverseOrderProbe: cfg.ReverseOrderProbe,
				VerifyCooldown:    cfg.VerifyCooldown,
			}
			isSTARTTLS := schema.IsSTARTTLSProtocol(det.Protocol)
			if isSTARTTLS {
				proto := det.Protocol
				tlsOpts.DialFn = starttls.NewDialFn(func(dctx context.Context) (net.Conn, error) {
					return dialer.DialContext(dctx, "tcp", dialAddr)
				}, proto)
				tlsOpts.NextProtos = []string{}
				tlsOpts.ClassifyDialErr = starttls.ClassifyErr
			}
			res := tlsprobe.Probe(ctx, sp.Host, sp.Port, sp.SNI, tlsOpts)
			fellBackToSSH := false
			if sp.Scheme == "" &&
				!isSTARTTLS &&
				(res.Pass1.Status == "protocol_mismatch" || res.Pass1.Status == "eof" || res.Pass1.Status == "reset") &&
				(budget == nil || !budget.Expired()) {
				peekCtx := ctx
				var peekCancel context.CancelFunc
				if budget != nil {
					peekCtx, peekCancel = budget.SubContext(timeout, 0.34)
				}
				isSSH, ip, berr := detect.PeekSSHBanner(peekCtx, dialer, dialAddr, timeout)
				if peekCancel != nil {
					peekCancel()
				}
				if wireguard.IsWireLimitErr(berr) {
					rec.Target.Protocol = detect.ProtocolSSH
					rec.Target.ProtocolDetectedBy = "ssh_banner_fallback_wire_limit"
					if ip != "" {
						rec.Target.ResolvedIP = ip
					}
					rec.Pass1Classical = schema.Pass1Result{
						Status: "wire_limit_exceeded",
						Error:  berr.Error(),
					}
					if cfg.ProbePQC {
						rec.Pass2PQC = &schema.Pass2Result{
							Status:           "skipped_pass1_failed",
							MiddleboxVerdict: "none",
						}
					}
					fellBackToSSH = true
				} else if isSSH {
					rec.Target.Protocol = detect.ProtocolSSH
					rec.Target.ProtocolDetectedBy = "ssh_banner_fallback"
					if ip != "" {
						rec.Target.ResolvedIP = ip
					}
					sres := sshprobe.Probe(ctx, sp.Host, sp.Port, sshprobe.Options{
						ProbePQC:  cfg.ProbePQC,
						Timeout:   timeout,
						Dialer:    dialer,
						DialIP:    pinnedIP,
						UserAgent: userAgent,
						Budget:    budget,
					})
					rec.Pass1Classical = sres.Pass1
					rec.Pass2PQC = sres.Pass2
					if sres.ResolvedIP != "" {
						rec.Target.ResolvedIP = sres.ResolvedIP
					}
					fellBackToSSH = true
				}
			}
			if !fellBackToSSH {
				rec.Pass1Classical = res.Pass1
				rec.Pass2PQC = res.Pass2
				rec.Certificates = res.Certs
				if res.ResolvedIP != "" {
					rec.Target.ResolvedIP = res.ResolvedIP
				}
			}
		}
	}

	if rec.Target.Protocol == detect.ProtocolSSH {
		rec.Target.SNI = ""
	}
	// Observe Pass-1 handshake RTT only so Pass-2 middlebox timeouts do not skew adaptive deadlines.
	if rec.Pass1Classical.Status == "ok" && rec.Pass1Classical.DurationMS > 0 {
		adapt.Observe(hostKey, time.Duration(rec.Pass1Classical.DurationMS)*time.Millisecond)
	}
	rec.EndpointKey = buildEndpointKey(sp, rec.Target.Protocol, rec.Target.SNI)
	rec.Grading = grade.EvaluateWithOptions(&rec, grade.EvalOptions{Policy: cfg.NISTPolicy, AsOf: cfg.AsOf})
	return rec
}

func updateSummary(s *Summary, g schema.GradingResult) {
	if !g.CNSA2Compliant {
		s.NonCNSA2++
	}
	if g.NISTTransition != nil {
		switch g.NISTTransition.OverallStatus {
		case nistpolicy.StatusDeprecated:
			s.NISTDeprecated++
		case nistpolicy.StatusDisallowed:
			s.NISTDisallowed++
		}
	}
	switch g.PQCReadiness {
	case grade.ReadinessCNSA20:
		s.CNSA2Ready++
	case grade.ReadinessHybridFull:
		s.HybridNISTFull++
	case grade.ReadinessPartialKEX:
		s.PartialKEXOnly++
		s.PartialOrNone++
	case grade.ReadinessPartialAuth:
		s.PartialAuthOnly++
		s.PartialOrNone++
	case grade.ReadinessNone:
		s.None++
		s.PartialOrNone++
	case grade.ReadinessBlockedMB:
		s.BlockedMiddlebox++
		s.PartialOrNone++
	default:
		s.Errors++
	}
}

// WriteAtomicFile validates path, creates missing non-symlink parent directories without
// following symlinks or collapsing ".." segments, and writes atomically with 0600 permissions.
func WriteAtomicFile(path string, fn func(w io.Writer) error) error {
	return safefile.WriteAtomicFile(path, 0o600, fn)
}
