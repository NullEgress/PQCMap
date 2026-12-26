package ratelimit

import (
	"context"
	"math"
	"sync"
	"time"
)

const maxWaitSeconds = 3600.0

// Limiter provides context-cancellable global token-bucket pacing using stdlib only.
type Limiter struct {
	mu     sync.Mutex
	rate   float64 // tokens per second; 0 disables pacing
	burst  float64
	tokens float64
	last   time.Time
}

// NewLimiter constructs a rate limiter permitting rate events/sec with given burst (>= 1).
// Non-positive, NaN, or infinite rates are sanitized (invalid float treated as strict minimum).
func NewLimiter(rate float64, burst int) *Limiter {
	if burst < 1 {
		burst = 1
	}
	if math.IsNaN(rate) || math.IsInf(rate, 0) || rate < 0 {
		rate = 1.0
	}
	b := float64(burst)
	return &Limiter{
		rate:   rate,
		burst:  b,
		tokens: b,
		last:   time.Now(),
	}
}

// Wait blocks until one token is available or ctx is cancelled.
func (l *Limiter) Wait(ctx context.Context) error {
	if l == nil || l.rate == 0 {
		return ctx.Err()
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		l.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(l.last).Seconds()
		if elapsed > 0 {
			l.tokens = math.Min(l.burst, l.tokens+elapsed*l.rate)
			l.last = now
		}
		if l.tokens >= 1.0 {
			l.tokens -= 1.0
			l.mu.Unlock()
			return nil
		}
		waitSec := (1.0 - l.tokens) / l.rate
		l.mu.Unlock()

		if math.IsNaN(waitSec) || math.IsInf(waitSec, 0) || waitSec > maxWaitSeconds {
			waitSec = maxWaitSeconds
		}
		waitDur := time.Duration(waitSec * float64(time.Second))
		if waitDur < time.Millisecond {
			waitDur = time.Millisecond
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
}

type hostSlot struct {
	sem  chan struct{}
	refs int
}

// HostGate enforces maximum concurrent probes per target host/IP with automatic map cleanup.
type HostGate struct {
	limit int
	mu    sync.Mutex
	hosts map[string]*hostSlot
}

// NewHostGate creates a per-host concurrency gate with limit >= 1.
func NewHostGate(limit int) *HostGate {
	if limit < 1 {
		limit = 1
	}
	return &HostGate{
		limit: limit,
		hosts: make(map[string]*hostSlot),
	}
}

// Acquire blocks until a slot is available for key or ctx is cancelled.
// The returned release function must be called exactly once.
func (g *HostGate) Acquire(ctx context.Context, key string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g.mu.Lock()
	slot, ok := g.hosts[key]
	if !ok {
		slot = &hostSlot{sem: make(chan struct{}, g.limit)}
		g.hosts[key] = slot
	}
	slot.refs++
	g.mu.Unlock()

	select {
	case slot.sem <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-slot.sem
			g.releaseRef(key, slot)
			return nil, err
		}
		var once sync.Once
		return func() {
			once.Do(func() {
				<-slot.sem
				g.releaseRef(key, slot)
			})
		}, nil
	case <-ctx.Done():
		g.releaseRef(key, slot)
		return nil, ctx.Err()
	}
}

func (g *HostGate) releaseRef(key string, slot *hostSlot) {
	g.mu.Lock()
	slot.refs--
	if slot.refs == 0 && len(slot.sem) == 0 {
		delete(g.hosts, key)
	}
	g.mu.Unlock()
}

// AdaptiveTimeout tracks an EWMA RTT to scale per-probe deadlines within [min, max].
type AdaptiveTimeout struct {
	min   time.Duration
	max   time.Duration
	mu    sync.Mutex
	ewma  time.Duration
	seen  bool
	hosts map[string]time.Duration
}

// NewAdaptiveTimeout creates a bounded adaptive timeout tracker.
func NewAdaptiveTimeout(minDur, maxDur time.Duration) *AdaptiveTimeout {
	if minDur <= 0 {
		minDur = 2 * time.Second
	}
	if maxDur < minDur {
		maxDur = minDur
	}
	return &AdaptiveTimeout{
		min:   minDur,
		max:   maxDur,
		hosts: make(map[string]time.Duration),
	}
}

// TimeoutFor returns the recommended deadline for host.
func (a *AdaptiveTimeout) TimeoutFor(host string) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	rtt, ok := a.hosts[host]
	if !ok {
		if !a.seen {
			return a.max
		}
		rtt = a.ewma
	}
	const pad = 500 * time.Millisecond
	if a.max <= pad || rtt > (a.max-pad)/4 {
		return a.max
	}
	candidate := rtt*4 + pad
	if candidate < a.min {
		return a.min
	}
	if candidate > a.max {
		return a.max
	}
	return candidate
}

// Observe records a successful probe RTT sample for host, clamped to [0, max].
func (a *AdaptiveTimeout) Observe(host string, sample time.Duration) {
	if sample <= 0 {
		return
	}
	if sample > a.max {
		sample = a.max
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.seen {
		a.ewma = sample
		a.seen = true
	} else {
		a.ewma += (sample - a.ewma) / 4
	}
	prev, ok := a.hosts[host]
	if !ok {
		a.hosts[host] = sample
	} else {
		a.hosts[host] = prev + (sample-prev)/4
	}
	if len(a.hosts) > 8192 {
		clear(a.hosts)
	}
}
