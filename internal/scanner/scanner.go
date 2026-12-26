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

	"github.com/shade/pqcmap/internal/detect"
	"github.com/shade/pqcmap/internal/grade"
	"github.com/shade/pqcmap/internal/ratelimit"
	"github.com/shade/pqcmap/internal/safefile"
	"github.com/shade/pqcmap/internal/schema"
	"github.com/shade/pqcmap/internal/sshprobe"
	"github.com/shade/pqcmap/internal/target"
	"github.com/shade/pqcmap/internal/tlsprobe"
)

// MaxCABundleBytes caps PEM root CA bundle reads.
const MaxCABundleBytes = 16 * 1024 * 1024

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
	RootCAs            *x509.CertPool
	Exclusions         target.Exclusions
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
}

// LoadCABundle parses a size-bounded regular PEM root CA bundle file, refusing symlinks and FIFOs.
func LoadCABundle(path string) (*x509.CertPool, error) {
	f, err := safefile.OpenRegularReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxCABundleBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxCABundleBytes {
		return nil, fmt.Errorf("CA bundle %q exceeds %d-byte limit", path, MaxCABundleBytes)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("no valid PEM certificates found in CA bundle")
	}
	return pool, nil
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
// closed, then selects the first valid non-zoned address.
func selectPinnedIP(host string, addrs []netip.Addr, exclusions target.Exclusions) (netip.Addr, error) {
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		if exclusions.MatchesAddr(a) {
			return netip.Addr{}, fmt.Errorf("target IP %s excluded by --exclude", a.Unmap().WithZone(""))
		}
	}
	var sawZoned bool
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		if a.Zone() != "" {
			sawZoned = true
			continue
		}
		return a.Unmap(), nil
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
	var firstWriteErr error
	var summary Summary
	emittedKeys := make(map[string]struct{})
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)

	emitRecord := func(rec schema.ScanRecord) bool {
		rec.Normalize()
		writeMu.Lock()
		if firstWriteErr != nil || runCtx.Err() != nil {
			writeMu.Unlock()
			return false
		}
		if _, dup := emittedKeys[rec.EndpointKey]; dup {
			writeMu.Unlock()
			return true
		}
		if werr := enc.Encode(rec); werr != nil {
			firstWriteErr = fmt.Errorf("writing scan record: %w", werr)
			writeMu.Unlock()
			cancel()
			return false
		}
		emittedKeys[rec.EndpointKey] = struct{}{}
		summary.Total++
		updateSummary(&summary, rec.Grading)
		writeMu.Unlock()
		return true
	}

	var wg sync.WaitGroup
	workers := min(cfg.Concurrency, max(1, len(targets)))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for sp := range jobs {
				if runCtx.Err() != nil {
					return
				}
				hostKey := normalizeHostKey(sp.Host)
				timeout := adapt.TimeoutFor(hostKey)
				resolvedIP, rerr := resolveTargetIP(runCtx, sp.Host, cfg.Exclusions, timeout)
				if runCtx.Err() != nil {
					return
				}
				if rerr != nil {
					if !emitRecord(buildPreProbeErrorRecord(sp, cfg, rerr)) {
						return
					}
					continue
				}
				pinnedIP := resolvedIP.String()

				// Acquire unified concurrency gate in strict lock order: ip:<ip> first,
				// then host:<host> if distinct from the pinned IP. All aliases pointing to
				// one IP share the same ip:<ip> slot and cannot exceed PerHostConcurrency.
				releaseIP, err := gate.Acquire(runCtx, "ip:"+pinnedIP)
				if err != nil {
					return
				}
				var releaseHost func()
				if hostKey != pinnedIP {
					releaseHost, err = gate.Acquire(runCtx, "host:"+hostKey)
					if err != nil {
						releaseIP()
						return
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
					return
				}
				rec := scanOne(runCtx, sp, pinnedIP, cfg, dialer, adapt)
				releaseAll()

				if !emitRecord(rec) {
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

	if firstWriteErr != nil {
		return summary, firstWriteErr
	}
	return summary, ctx.Err()
}

func buildPreProbeErrorRecord(sp target.Spec, cfg Config, err error) schema.ScanRecord {
	proto := sp.Scheme
	detectedBy := "explicit_scheme"
	if proto == "" {
		proto = detect.ProtocolTLS
		detectedBy = "default_tls"
	}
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
	canon := target.Spec{
		Scheme: proto,
		Host:   sp.Host,
		Port:   sp.Port,
		SNI:    sni,
	}
	rec.EndpointKey = canon.EndpointKey()
	rec.Grading = grade.Evaluate(&rec)
	return rec
}

func scanOne(
	ctx context.Context,
	sp target.Spec,
	pinnedIP string,
	cfg Config,
	dialer *net.Dialer,
	adapt *ratelimit.AdaptiveTimeout,
) schema.ScanRecord {
	hostKey := normalizeHostKey(sp.Host)
	timeout := adapt.TimeoutFor(hostKey)
	det := detect.Detect(ctx, dialer, pinnedIP, sp.Port, sp.Scheme, timeout)
	dialAddr := net.JoinHostPort(pinnedIP, strconv.Itoa(sp.Port))

	resolved := pinnedIP
	if det.ResolvedIP != "" {
		resolved = det.ResolvedIP
	}

	sni := sp.SNI
	if det.Protocol == detect.ProtocolSSH {
		sni = ""
	}
	rec := schema.ScanRecord{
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

	if det.Protocol == detect.ProtocolSSH {
		res := sshprobe.Probe(ctx, sp.Host, sp.Port, sshprobe.Options{
			ProbePQC:  cfg.ProbePQC,
			Timeout:   timeout,
			Dialer:    dialer,
			DialIP:    pinnedIP,
			UserAgent: userAgent,
		})
		rec.Pass1Classical = res.Pass1
		rec.Pass2PQC = res.Pass2
		if res.ResolvedIP != "" {
			rec.Target.ResolvedIP = res.ResolvedIP
		}
	} else {
		res := tlsprobe.Probe(ctx, sp.Host, sp.Port, sp.SNI, tlsprobe.Options{
			ProbePQC:   cfg.ProbePQC,
			IncludePEM: cfg.IncludePEM,
			RootCAs:    cfg.RootCAs,
			Timeout:    timeout,
			Dialer:     dialer,
			DialIP:     pinnedIP,
		})
		if sp.Scheme == "" && (res.Pass1.Status == "protocol_mismatch" || res.Pass1.Status == "eof" || res.Pass1.Status == "reset") {
			if isSSH, ip := detect.PeekSSHBanner(ctx, dialer, dialAddr, timeout); isSSH {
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
				})
				rec.Pass1Classical = sres.Pass1
				rec.Pass2PQC = sres.Pass2
				if sres.ResolvedIP != "" {
					rec.Target.ResolvedIP = sres.ResolvedIP
				}
				goto finish
			}
		}
		rec.Pass1Classical = res.Pass1
		rec.Pass2PQC = res.Pass2
		rec.Certificates = res.Certs
		if res.ResolvedIP != "" {
			rec.Target.ResolvedIP = res.ResolvedIP
		}
	}

finish:
	if rec.Target.Protocol == detect.ProtocolSSH {
		rec.Target.SNI = ""
	}
	// Observe Pass-1 handshake RTT only so Pass-2 middlebox timeouts do not skew adaptive deadlines.
	if rec.Pass1Classical.Status == "ok" && rec.Pass1Classical.DurationMS > 0 {
		adapt.Observe(hostKey, time.Duration(rec.Pass1Classical.DurationMS)*time.Millisecond)
	}
	canon := target.Spec{
		Scheme: rec.Target.Protocol,
		Host:   sp.Host,
		Port:   sp.Port,
		SNI:    rec.Target.SNI,
	}
	rec.EndpointKey = canon.EndpointKey()
	rec.Grading = grade.Evaluate(&rec)
	return rec
}

func updateSummary(s *Summary, g schema.GradingResult) {
	if !g.CNSA2Compliant {
		s.NonCNSA2++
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
