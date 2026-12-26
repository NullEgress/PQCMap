package ratelimit

import (
	"context"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLimiterPacingAndCancellation(t *testing.T) {
	lim := NewLimiter(20, 1) // 50ms per token after burst=1
	ctx := context.Background()
	start := time.Now()
	for range 3 {
		if err := lim.Wait(ctx); err != nil {
			t.Fatalf("Wait failed: %v", err)
		}
	}
	if elapsed := time.Since(start); elapsed < 80*time.Millisecond {
		t.Fatalf("expected >=80ms pacing for 3 tokens at 20/s burst 1, got %v", elapsed)
	}

	cctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer cancel()
	slow := NewLimiter(0.5, 1)
	if err := slow.Wait(cctx); err != nil {
		t.Fatalf("burst token should succeed immediately: %v", err)
	}
	if err := slow.Wait(cctx); err == nil {
		t.Fatal("expected context deadline cancellation")
	}
}

func TestHostGateEnforcesPerHostLimitAndCleansUp(t *testing.T) {
	gate := NewHostGate(1)
	var active atomic.Int32
	var maxActive atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel, err := gate.Acquire(context.Background(), "10.0.0.1")
			if err != nil {
				t.Errorf("Acquire failed: %v", err)
				return
			}
			cur := active.Add(1)
			for {
				prev := maxActive.Load()
				if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(5 * time.Millisecond)
			active.Add(-1)
			rel()
		}()
	}
	wg.Wait()
	if maxActive.Load() != 1 {
		t.Fatalf("expected max per-host concurrency 1, got %d", maxActive.Load())
	}
	gate.mu.Lock()
	remaining := len(gate.hosts)
	gate.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected empty host map after releases, got %d", remaining)
	}
}

func TestAdaptiveTimeoutBounds(t *testing.T) {
	at := NewAdaptiveTimeout(500*time.Millisecond, 3*time.Second)
	if got := at.TimeoutFor("a"); got != 3*time.Second {
		t.Fatalf("expected initial timeout = max (3s), got %v", got)
	}
	at.Observe("a", 10*time.Millisecond)
	if got := at.TimeoutFor("a"); got != 540*time.Millisecond {
		t.Fatalf("expected adaptive 540ms, got %v", got)
	}
	at.Observe("slow", 5*time.Second)
	if got := at.TimeoutFor("slow"); got != 3*time.Second {
		t.Fatalf("expected clamped max 3s, got %v", got)
	}
	// Overflow sample must clamp cleanly to max (C-07).
	at.Observe("huge", math.MaxInt64/2)
	if got := at.TimeoutFor("huge"); got != 3*time.Second {
		t.Fatalf("expected clamped max 3s on overflow sample, got %v", got)
	}

	// Large max + rtt == math.MaxInt64/4 must not overflow rtt*4 + 500ms.
	maxAt := NewAdaptiveTimeout(time.Second, math.MaxInt64)
	maxAt.Observe("h", math.MaxInt64/4)
	if got := maxAt.TimeoutFor("h"); got != math.MaxInt64 {
		t.Fatalf("expected math.MaxInt64 on rtt=MaxInt64/4 with max=MaxInt64, got %v", got)
	}
	// Repeated math.MaxInt64 samples must not overflow EWMA conversion.
	maxAt.Observe("h2", math.MaxInt64)
	maxAt.Observe("h2", math.MaxInt64)
	if got := maxAt.TimeoutFor("h2"); got != math.MaxInt64 {
		t.Fatalf("expected math.MaxInt64 on repeated MaxInt64 samples, got %v", got)
	}

	// Small max <= 500ms must clamp cleanly to max without underflow.
	smallAt := NewAdaptiveTimeout(100*time.Millisecond, 200*time.Millisecond)
	smallAt.Observe("fast", 10*time.Millisecond)
	if got := smallAt.TimeoutFor("fast"); got != 200*time.Millisecond {
		t.Fatalf("expected clamped 200ms when max<=500ms, got %v", got)
	}
}

func TestHostGateCanceledContextNeverAcquires(t *testing.T) {
	gate := NewHostGate(2)
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 100 {
		rel, err := gate.Acquire(canceledCtx, "10.0.0.2")
		if err == nil {
			rel()
			t.Fatal("expected canceled context to fail Acquire")
		}
	}
	// Concurrent cancel race against available slot must never leak refs or slots.
	var wg sync.WaitGroup
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, c := context.WithCancel(context.Background())
			go c()
			rel, err := gate.Acquire(ctx, "10.0.0.3")
			if err == nil {
				rel()
			}
		}()
	}
	wg.Wait()
	gate.mu.Lock()
	remaining := len(gate.hosts)
	gate.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected empty host map after canceled Acquire races, got %d", remaining)
	}
}

func TestLimiterAdversarialRates(t *testing.T) {
	for _, r := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -5, 1e-15} {
		lim := NewLimiter(r, 1)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		if err := lim.Wait(ctx); err != nil {
			t.Fatalf("burst token failed for rate=%v: %v", r, err)
		}
		err := lim.Wait(ctx)
		cancel()
		if err == nil {
			t.Fatalf("expected ctx deadline wait (no spin/bypass) for rate=%v", r)
		}
	}
}
