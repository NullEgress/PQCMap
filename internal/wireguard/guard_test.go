package wireguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Pillar 1: Ergonomics & Invalid Inputs
func TestErrInvariants(t *testing.T) {
	// ErrReadLimitExceeded and ErrWriteLimitExceeded must never wrap io.EOF or mention "eof".
	if errors.Is(ErrReadLimitExceeded, io.EOF) {
		t.Fatal("ErrReadLimitExceeded must not wrap io.EOF")
	}
	if errors.Is(ErrWriteLimitExceeded, io.EOF) {
		t.Fatal("ErrWriteLimitExceeded must not wrap io.EOF")
	}
	if strings.Contains(strings.ToLower(ErrReadLimitExceeded.Error()), "eof") {
		t.Fatalf("ErrReadLimitExceeded must not contain eof: %q", ErrReadLimitExceeded.Error())
	}
	if strings.Contains(strings.ToLower(ErrWriteLimitExceeded.Error()), "eof") {
		t.Fatalf("ErrWriteLimitExceeded must not contain eof: %q", ErrWriteLimitExceeded.Error())
	}

	// IsWireLimitErr behavior
	if !IsWireLimitErr(ErrReadLimitExceeded) {
		t.Fatal("IsWireLimitErr(ErrReadLimitExceeded) must be true")
	}
	if !IsWireLimitErr(ErrWriteLimitExceeded) {
		t.Fatal("IsWireLimitErr(ErrWriteLimitExceeded) must be true")
	}
	if !IsWireLimitErr(fmt.Errorf("wrapped: %w", ErrReadLimitExceeded)) {
		t.Fatal("IsWireLimitErr must detect wrapped ErrReadLimitExceeded")
	}
	if !IsWireLimitErr(fmt.Errorf("wrapped: %w", ErrWriteLimitExceeded)) {
		t.Fatal("IsWireLimitErr must detect wrapped ErrWriteLimitExceeded")
	}
	if IsWireLimitErr(io.EOF) {
		t.Fatal("IsWireLimitErr(io.EOF) must be false")
	}
	if IsWireLimitErr(errors.New("other error")) {
		t.Fatal("IsWireLimitErr(other) must be false")
	}
}

func TestBoundedConnNilInputs(t *testing.T) {
	bc := NewBoundedConn(nil, 100, 100)
	n, err := bc.Read(nil)
	if err != errNilConn {
		t.Fatalf("Read(nil) expected errNilConn, got %v", err)
	}
	if n != 0 {
		t.Fatalf("Read(nil) expected 0 bytes, got %d", n)
	}

	n, err = bc.Write([]byte("x"))
	if err != errNilConn {
		t.Fatalf("Write(nil) expected errNilConn, got %v", err)
	}
	if n != 0 {
		t.Fatalf("Write(nil) expected 0 bytes, got %d", n)
	}

	if bc.MaxWriteSize() != 0 {
		t.Fatal("MaxWriteSize on nil conn must be 0")
	}
	if bc.BytesRead() != 0 {
		t.Fatal("BytesRead on nil conn must be 0")
	}
	if bc.BytesWritten() != 0 {
		t.Fatal("BytesWritten on nil conn must be 0")
	}
	if bc.Unwrap() != nil {
		t.Fatal("Unwrap on nil conn must be nil")
	}
}

func TestBoundedConnNegativeLimits(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()

	go func() {
		_, _ = left.Write([]byte("a"))
	}()

	bc := NewBoundedConn(right, -1, -1)

	// Negative limits clamp to 0, so receiving even 1 byte or writing 1 byte fails closed.
	n, err := bc.Read(make([]byte, 10))
	if !errors.Is(err, ErrReadLimitExceeded) {
		t.Fatalf("Read with negative limit expected ErrReadLimitExceeded, got %v", err)
	}
	if n != 0 {
		t.Fatalf("Read with negative limit expected 0 bytes, got %d", n)
	}

	n, err = bc.Write([]byte("x"))
	if !errors.Is(err, ErrWriteLimitExceeded) {
		t.Fatalf("Write with negative limit expected ErrWriteLimitExceeded, got %v", err)
	}
	if n != 0 {
		t.Fatalf("Write with negative limit expected 0 bytes, got %d", n)
	}
}

// Pillar 2: Operational Edge Cases
func TestBoundedConnReadExactMax(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()

	// Write exactly maxRead bytes from the other side
	data := make([]byte, 100)
	for i := range data {
		data[i] = byte(i)
	}
	go func() {
		_, _ = right.Write(data)
		_ = right.Close()
	}()

	bc := NewBoundedConn(left, 100, 1000)

	// Read exactly 100 bytes
	buf := make([]byte, 100)
	n, err := bc.Read(buf)
	if err != nil {
		t.Fatalf("Read(100) expected nil, got %v", err)
	}
	if n != 100 {
		t.Fatalf("Read(100) expected 100 bytes, got %d", n)
	}
	if bc.BytesRead() != 100 {
		t.Fatalf("BytesRead expected 100, got %d", bc.BytesRead())
	}

	// Next read should return EOF (connection closed by peer)
	n, err = bc.Read(buf)
	if err != io.EOF {
		t.Fatalf("Read after EOF expected io.EOF, got %v", err)
	}
	if n != 0 {
		t.Fatalf("Read after EOF expected 0 bytes, got %d", n)
	}
}

func TestBoundedConnReadExceedMax(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()

	// Write more than maxRead
	data := make([]byte, 200)
	for i := range data {
		data[i] = byte(i)
	}
	go func() {
		_, _ = right.Write(data)
		_ = right.Close()
	}()

	bc := NewBoundedConn(left, 100, 1000)

	// Read exactly 100 bytes
	buf := make([]byte, 100)
	n, err := bc.Read(buf)
	if err != nil {
		t.Fatalf("Read(100) expected nil, got %v", err)
	}
	if n != 100 {
		t.Fatalf("Read(100) expected 100 bytes, got %d", n)
	}

	// Read 1 more byte (should trigger limit)
	n, err = bc.Read(buf)
	if err != ErrReadLimitExceeded {
		t.Fatalf("Read(1) expected ErrReadLimitExceeded, got %v", err)
	}
	if n != 0 {
		t.Fatalf("Read(1) expected 0 bytes, got %d", n)
	}

	// Subsequent reads should also return ErrReadLimitExceeded
	n, err = bc.Read(buf)
	if err != ErrReadLimitExceeded {
		t.Fatalf("Read after exceeded expected ErrReadLimitExceeded, got %v", err)
	}
}

func TestBoundedConnReadExactMaxPlusOne(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()

	// Write exactly maxRead+1 bytes
	data := make([]byte, 101)
	for i := range data {
		data[i] = byte(i)
	}
	go func() {
		_, _ = right.Write(data)
		_ = right.Close()
	}()

	bc := NewBoundedConn(left, 100, 1000)

	// Read 101 bytes (maxRead+1)
	buf := make([]byte, 101)
	n, err := bc.Read(buf)
	if err != ErrReadLimitExceeded {
		t.Fatalf("Read(101) expected ErrReadLimitExceeded, got %v", err)
	}
	if n != 0 {
		t.Fatalf("Read(101) expected 0 bytes, got %d", n)
	}
}

func TestBoundedConnWriteExactMax(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	go func() { _, _ = io.Copy(io.Discard, left) }()

	bc := NewBoundedConn(right, 1000, 100)

	// Write exactly maxWrite bytes
	data := make([]byte, 100)
	n, err := bc.Write(data)
	if err != nil {
		t.Fatalf("Write(100) expected nil, got %v", err)
	}
	if n != 100 {
		t.Fatalf("Write(100) expected 100 bytes, got %d", n)
	}
	if bc.BytesWritten() != 100 {
		t.Fatalf("BytesWritten expected 100, got %d", bc.BytesWritten())
	}
	if bc.MaxWriteSize() != 100 {
		t.Fatalf("MaxWriteSize expected 100, got %d", bc.MaxWriteSize())
	}

	// Next write should fail
	n, err = bc.Write([]byte("x"))
	if err != ErrWriteLimitExceeded {
		t.Fatalf("Write(1) expected ErrWriteLimitExceeded, got %v", err)
	}
	if n != 0 {
		t.Fatalf("Write(1) expected 0 bytes, got %d", n)
	}
}

func TestBoundedConnWriteExceedMax(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()

	bc := NewBoundedConn(right, 1000, 100)

	// Write 101 bytes (maxWrite+1)
	data := make([]byte, 101)
	n, err := bc.Write(data)
	if err != ErrWriteLimitExceeded {
		t.Fatalf("Write(101) expected ErrWriteLimitExceeded, got %v", err)
	}
	if n != 0 {
		t.Fatalf("Write(101) expected 0 bytes, got %d", n)
	}

	// Subsequent writes should also fail
	n, err = bc.Write([]byte("x"))
	if err != ErrWriteLimitExceeded {
		t.Fatalf("Write after exceeded expected ErrWriteLimitExceeded, got %v", err)
	}
}

func TestBoundedConnMaxWriteSizeTracking(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	go func() { _, _ = io.Copy(io.Discard, left) }()

	bc := NewBoundedConn(right, 1000, 1000)

	// Write 50 bytes
	_, _ = bc.Write(make([]byte, 50))
	if bc.MaxWriteSize() != 50 {
		t.Fatalf("MaxWriteSize expected 50, got %d", bc.MaxWriteSize())
	}

	// Write 100 bytes (larger)
	_, _ = bc.Write(make([]byte, 100))
	if bc.MaxWriteSize() != 100 {
		t.Fatalf("MaxWriteSize expected 100, got %d", bc.MaxWriteSize())
	}

	// Write 75 bytes (smaller, should not update)
	_, _ = bc.Write(make([]byte, 75))
	if bc.MaxWriteSize() != 100 {
		t.Fatalf("MaxWriteSize expected 100, got %d", bc.MaxWriteSize())
	}
}

// Pillar 3: Concurrency & Race Stress
func TestBoundedConnConcurrentReads(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()

	bc := NewBoundedConn(left, 10000, 10000)

	// Write enough data to satisfy multiple reads
	data := make([]byte, 10000)
	for i := range data {
		data[i] = byte(i % 256)
	}
	go func() {
		_, _ = right.Write(data)
		_ = right.Close()
	}()

	var wg sync.WaitGroup
	var readErr atomic.Value
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 1000)
			_, err := bc.Read(buf)
			if err != nil && err != io.EOF && err != ErrReadLimitExceeded {
				readErr.Store(err)
			}
		}()
	}
	wg.Wait()

	if err := readErr.Load(); err != nil {
		t.Fatalf("Unexpected read error: %v", err)
	}
}

func TestBoundedConnConcurrentWrites(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	go func() { _, _ = io.Copy(io.Discard, left) }()

	bc := NewBoundedConn(right, 10000, 10000)

	var wg sync.WaitGroup
	var writeErr atomic.Value
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := bc.Write([]byte("x"))
			if err != nil && err != ErrWriteLimitExceeded {
				writeErr.Store(err)
			}
		}()
	}
	wg.Wait()

	if err := writeErr.Load(); err != nil {
		t.Fatalf("Unexpected write error: %v", err)
	}
}

func TestBoundedPacketConnConcurrentReadFrom(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	bpc := NewBoundedPacketConn(pc, 10000, 10000, 1000, 1000)
	_ = bpc.SetReadDeadline(time.Now().Add(2 * time.Second))

	conn, err := net.DialUDP("udp4", nil, pc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	for range 10 {
		if _, err := conn.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
	}

	var wg sync.WaitGroup
	var readErr atomic.Value
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 100)
			_, _, err := bpc.ReadFrom(buf)
			if err != nil && err != io.EOF && !errors.Is(err, ErrReadLimitExceeded) {
				readErr.Store(err)
			}
		}()
	}
	wg.Wait()

	if err := readErr.Load(); err != nil {
		t.Fatalf("Unexpected read error: %v", err)
	}
	if bpc.DatagramsRead() != 10 || bpc.BytesRead() != 50 {
		t.Fatalf("expected 10 datagrams / 50 bytes read, got %d / %d", bpc.DatagramsRead(), bpc.BytesRead())
	}
}

func TestBoundedPacketConnConcurrentWriteTo(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	bpc := NewBoundedPacketConn(pc, 10000, 10000, 1000, 1000)

	var wg sync.WaitGroup
	var writeErr atomic.Value
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := bpc.WriteTo([]byte("hello"), pc.LocalAddr())
			if err != nil && !errors.Is(err, ErrWriteLimitExceeded) {
				writeErr.Store(err)
			}
		}()
	}
	wg.Wait()

	if err := writeErr.Load(); err != nil {
		t.Fatalf("Unexpected write error: %v", err)
	}
	if bpc.DatagramsWritten() != 10 || bpc.BytesWritten() != 50 {
		t.Fatalf("expected 10 datagrams / 50 bytes written, got %d / %d", bpc.DatagramsWritten(), bpc.BytesWritten())
	}
}

func TestBoundedPacketConnDatagramLimits(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	bpc := NewBoundedPacketConn(pc, 10000, 10000, 2, 2)
	_ = bpc.SetReadDeadline(time.Now().Add(2 * time.Second))

	conn, err := net.DialUDP("udp4", nil, pc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	for range 3 {
		if _, err := conn.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
	}

	for i := range 2 {
		buf := make([]byte, 100)
		if _, _, err := bpc.ReadFrom(buf); err != nil {
			t.Fatalf("ReadFrom(%d) expected nil, got %v", i, err)
		}
	}

	buf := make([]byte, 100)
	if _, _, err := bpc.ReadFrom(buf); !errors.Is(err, ErrReadLimitExceeded) {
		t.Fatalf("ReadFrom(3) expected ErrReadLimitExceeded, got %v", err)
	}
}

func TestBoundedPacketConnByteLimits(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	bpc := NewBoundedPacketConn(pc, 10, 10, 100, 100)
	_ = bpc.SetReadDeadline(time.Now().Add(2 * time.Second))

	conn, err := net.DialUDP("udp4", nil, pc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write(make([]byte, 11)); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 100)
	if _, _, err := bpc.ReadFrom(buf); !errors.Is(err, ErrReadLimitExceeded) {
		t.Fatalf("ReadFrom expected ErrReadLimitExceeded, got %v", err)
	}
}

func TestBoundedUDPConnConnectedReadWriteAndLimits(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	rawClient, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer rawClient.Close()

	// Echo 3 datagrams back from server.
	go func() {
		buf := make([]byte, 256)
		for range 3 {
			_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, raddr, rerr := srv.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			_, _ = srv.WriteToUDP(buf[:n], raddr)
		}
	}()

	bc := NewBoundedUDPConn(rawClient, 12, 12, 2, 2)
	_ = bc.SetDeadline(time.Now().Add(2 * time.Second))
	if bc.RemoteAddr() == nil || bc.LocalAddr() == nil {
		t.Fatal("expected non-nil LocalAddr and RemoteAddr on connected UDP")
	}

	if n, err := bc.Write([]byte("123456")); err != nil || n != 6 {
		t.Fatalf("Write 1 failed: n=%d err=%v", n, err)
	}
	buf := make([]byte, 64)
	if n, err := bc.Read(buf); err != nil || n != 6 {
		t.Fatalf("Read 1 failed: n=%d err=%v", n, err)
	}
	if n, err := bc.Write([]byte("123456")); err != nil || n != 6 {
		t.Fatalf("Write 2 failed: n=%d err=%v", n, err)
	}
	if n, err := bc.Read(buf); err != nil || n != 6 {
		t.Fatalf("Read 2 failed: n=%d err=%v", n, err)
	}
	if bc.MaxWriteSize() != 6 || bc.DatagramsWritten() != 2 || bc.DatagramsRead() != 2 {
		t.Fatalf("unexpected counters: maxW=%d dW=%d dR=%d", bc.MaxWriteSize(), bc.DatagramsWritten(), bc.DatagramsRead())
	}
	// 3rd write hits datagram/byte cap and fails closed.
	if _, err := bc.Write([]byte("x")); !errors.Is(err, ErrWriteLimitExceeded) {
		t.Fatalf("expected ErrWriteLimitExceeded on 3rd datagram, got %v", err)
	}
}

func TestBoundedPacketConnUnconnectedUDPRead(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	bpc2 := &BoundedPacketConn{
		pc:                pc,
		conn:              nil,
		maxReadBytes:      1000,
		maxWriteBytes:     1000,
		maxReadDatagrams:  100,
		maxWriteDatagrams: 100,
	}

	buf := make([]byte, 100)
	n, err := bpc2.Read(buf)
	if !errors.Is(err, errUnconnectedUDP) {
		t.Fatalf("Read on unconnected expected errUnconnectedUDP, got %v", err)
	}
	if n != 0 {
		t.Fatalf("Read on unconnected expected 0 bytes, got %d", n)
	}
	if _, err := bpc2.Write([]byte("x")); !errors.Is(err, errUnconnectedUDP) {
		t.Fatalf("Write on unconnected expected errUnconnectedUDP, got %v", err)
	}
}

// Pillar 4: Adversarial Fail-Closed Gate Tests
func TestTargetBudgetPreStartPause(t *testing.T) {
	parent := context.Background()
	budget := NewTargetBudget(parent, 1*time.Second)

	// Context should not be expired before Start
	if budget.Expired() {
		t.Fatal("Budget should not be expired before Start")
	}

	// Remaining should be close to total
	rem := budget.Remaining()
	if rem < 900*time.Millisecond || rem > 1100*time.Millisecond {
		t.Fatalf("Remaining expected ~1s, got %v", rem)
	}

	// Deduct before Start should work
	budget.Deduct(200 * time.Millisecond)
	rem = budget.Remaining()
	if rem < 700*time.Millisecond || rem > 900*time.Millisecond {
		t.Fatalf("Remaining after deduct expected ~800ms, got %v", rem)
	}

	// Start should use remaining time
	budget.Start()
	rem = budget.Remaining()
	if rem < 700*time.Millisecond || rem > 900*time.Millisecond {
		t.Fatalf("Remaining after Start expected ~800ms, got %v", rem)
	}
}

func TestTargetBudgetDeductAfterStart(t *testing.T) {
	parent := context.Background()
	budget := NewTargetBudget(parent, 1*time.Second)
	budget.Start()

	// Deduct after Start should adjust deadline
	budget.Deduct(200 * time.Millisecond)
	rem := budget.Remaining()
	if rem < 700*time.Millisecond || rem > 900*time.Millisecond {
		t.Fatalf("Remaining after deduct expected ~800ms, got %v", rem)
	}

	// Context should reflect new deadline
	ctx := budget.Context()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("Context should have deadline")
	}
	if time.Until(deadline) < 700*time.Millisecond || time.Until(deadline) > 900*time.Millisecond {
		t.Fatalf("Context deadline expected ~800ms from now, got %v", time.Until(deadline))
	}
}

func TestTargetBudgetSubContextIsolation(t *testing.T) {
	parent := context.Background()
	budget := NewTargetBudget(parent, 10*time.Second)
	budget.Start()

	// Create subcontext with small timeout
	subCtx, cancel := budget.SubContext(100*time.Millisecond, 0.5)

	// Parent context should not be expired
	if budget.Expired() {
		t.Fatal("Budget should not be expired after SubContext creation")
	}

	// Wait for subcontext to expire
	select {
	case <-subCtx.Done():
		// Expected
	case <-time.After(200 * time.Millisecond):
		t.Fatal("SubContext should have expired")
	}

	// Parent context should still be valid
	if budget.Expired() {
		t.Fatal("Budget should not be expired after SubContext expiry")
	}

	// Cancel should cancel parent
	cancel()
	budget.Cancel()
	if !budget.Expired() {
		t.Fatal("Budget should be expired after Cancel")
	}
}

func TestTargetBudgetParentDeadlinePropagation(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	budget := NewTargetBudget(parent, 10*time.Second)
	budget.Start()

	// Remaining should be bounded by parent deadline
	rem := budget.Remaining()
	if rem > 600*time.Millisecond {
		t.Fatalf("Remaining should be bounded by parent deadline, got %v", rem)
	}

	// Wait deterministically for parent deadline cancellation.
	<-parent.Done()

	if !budget.Expired() {
		t.Fatal("Budget should be expired after parent deadline")
	}
}

func TestTargetBudgetConcurrentSubContexts(t *testing.T) {
	parent := context.Background()
	budget := NewTargetBudget(parent, 1*time.Second)
	budget.Start()

	var wg sync.WaitGroup
	var subCtxErr atomic.Value
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			subCtx, cancel := budget.SubContext(100*time.Millisecond, 0.5)
			defer cancel()
			select {
			case <-subCtx.Done():
				// Expected
			case <-time.After(200 * time.Millisecond):
				subCtxErr.Store(errors.New("SubContext did not expire"))
			}
		}()
	}
	wg.Wait()

	if err := subCtxErr.Load(); err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	// Budget should not be expired
	if budget.Expired() {
		t.Fatal("Budget should not be expired after concurrent SubContexts")
	}
}

func TestTargetBudgetCancelPropagation(t *testing.T) {
	parent := context.Background()
	budget := NewTargetBudget(parent, 1*time.Second)
	budget.Start()

	// Create subcontext
	subCtx, cancel := budget.SubContext(100*time.Millisecond, 0.5)

	// Cancel budget
	budget.Cancel()

	// Subcontext should also be canceled
	select {
	case <-subCtx.Done():
		// Expected
	case <-time.After(100 * time.Millisecond):
		t.Fatal("SubContext should be canceled when budget is canceled")
	}

	cancel()
}

func TestTargetBudgetZeroDuration(t *testing.T) {
	parent := context.Background()
	budget := NewTargetBudget(parent, 0)

	// Remaining should be 0
	rem := budget.Remaining()
	if rem != 0 {
		t.Fatalf("Remaining expected 0, got %v", rem)
	}

	// Should be expired
	if !budget.Expired() {
		t.Fatal("Budget should be expired with 0 duration")
	}
}

func TestTargetBudgetNegativeDuration(t *testing.T) {
	parent := context.Background()
	budget := NewTargetBudget(parent, -1*time.Second)

	// Remaining should be 0
	rem := budget.Remaining()
	if rem != 0 {
		t.Fatalf("Remaining expected 0, got %v", rem)
	}

	// Should be expired
	if !budget.Expired() {
		t.Fatal("Budget should be expired with negative duration")
	}
}

func TestTargetBudgetNilParent(t *testing.T) {
	budget := NewTargetBudget(nil, 1*time.Second)

	// Should not panic
	if budget.Expired() {
		t.Fatal("Budget should not be expired with nil parent")
	}
}

func TestTargetBudgetMultipleStart(t *testing.T) {
	parent := context.Background()
	budget := NewTargetBudget(parent, 1*time.Second)
	defer budget.Cancel()

	budget.Start()
	firstDeadline, ok1 := budget.Context().Deadline()
	if !ok1 {
		t.Fatal("expected deadline after Start")
	}

	timer := time.NewTimer(15 * time.Millisecond)
	<-timer.C
	timer.Stop()
	budget.Start()
	secondDeadline, ok2 := budget.Context().Deadline()
	if !ok2 || !firstDeadline.Equal(secondDeadline) {
		t.Fatalf("Second Start must be no-op: %v vs %v", firstDeadline, secondDeadline)
	}
}

func TestTargetBudgetDeductExceedsTotal(t *testing.T) {
	parent := context.Background()
	budget := NewTargetBudget(parent, 1*time.Second)
	defer budget.Cancel()

	budget.Deduct(2 * time.Second)

	if rem := budget.Remaining(); rem != 0 {
		t.Fatalf("Remaining expected 0, got %v", rem)
	}
	if !budget.Expired() {
		t.Fatal("Budget should be expired after deduct exceeds total")
	}
}

func TestTargetBudgetSubContextMinFloor(t *testing.T) {
	parent := context.Background()
	budget := NewTargetBudget(parent, 10*time.Second)
	defer budget.Cancel()
	budget.Start()

	// Deduct down to ~100ms remaining; fraction 0.2 yields 20ms -> floored to minSubContextFloor (50ms).
	budget.Deduct(9900 * time.Millisecond)
	subCtx, cancel := budget.SubContext(200*time.Millisecond, 0.2)
	defer cancel()

	deadline, ok := subCtx.Deadline()
	if !ok {
		t.Fatal("SubContext should have deadline")
	}
	rem := time.Until(deadline)
	if rem < 30*time.Millisecond || rem > 75*time.Millisecond {
		t.Fatalf("SubContext remaining expected ~50ms floor, got %v", rem)
	}
}

func TestTargetBudgetSubContextEdgeFractions(t *testing.T) {
	for _, tc := range []struct {
		name string
		frac float64
	}{
		{"NaN", math.NaN()},
		{"Inf", math.Inf(1)},
		{"Negative", -0.5},
		{"GreaterThanOne", 1.5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			budget := NewTargetBudget(context.Background(), 1*time.Second)
			defer budget.Cancel()
			budget.Start()

			// Invalid/out-of-range fractions clamp to 1.0, so perProbeMax (200ms) governs.
			subCtx, cancel := budget.SubContext(200*time.Millisecond, tc.frac)
			defer cancel()
			deadline, ok := subCtx.Deadline()
			if !ok {
				t.Fatal("SubContext should have deadline")
			}
			rem := time.Until(deadline)
			if rem < 140*time.Millisecond || rem > 240*time.Millisecond {
				t.Fatalf("SubContext remaining expected ~200ms, got %v", rem)
			}

			// With perProbeMax=0, clamped fraction=1.0 uses full remaining (~1s).
			subFull, cancelFull := budget.SubContext(0, tc.frac)
			defer cancelFull()
			fullDL, ok := subFull.Deadline()
			if !ok {
				t.Fatal("SubContext(0) should have deadline")
			}
			fullRem := time.Until(fullDL)
			if fullRem < 800*time.Millisecond || fullRem > 1100*time.Millisecond {
				t.Fatalf("SubContext(0) remaining expected ~1s, got %v", fullRem)
			}
		})
	}
}

func TestTargetBudgetSubContextPerProbeMaxCapping(t *testing.T) {
	budget := NewTargetBudget(context.Background(), 1*time.Second)
	defer budget.Cancel()
	budget.Start()

	subCtx, cancel := budget.SubContext(100*time.Millisecond, 1.0)
	defer cancel()

	deadline, ok := subCtx.Deadline()
	if !ok {
		t.Fatal("SubContext should have deadline")
	}
	rem := time.Until(deadline)
	if rem < 70*time.Millisecond || rem > 120*time.Millisecond {
		t.Fatalf("SubContext remaining expected ~100ms, got %v", rem)
	}
}

func TestTargetBudgetSubContextRemainingCapping(t *testing.T) {
	budget := NewTargetBudget(context.Background(), 1*time.Second)
	defer budget.Cancel()
	budget.Start()

	budget.Deduct(900 * time.Millisecond)

	subCtx, cancel := budget.SubContext(1*time.Second, 1.0)
	defer cancel()

	deadline, ok := subCtx.Deadline()
	if !ok {
		t.Fatal("SubContext should have deadline")
	}
	rem := time.Until(deadline)
	if rem < 60*time.Millisecond || rem > 130*time.Millisecond {
		t.Fatalf("SubContext remaining expected ~100ms, got %v", rem)
	}
}

func TestTargetBudgetSubContextZeroRemaining(t *testing.T) {
	budget := NewTargetBudget(context.Background(), 1*time.Second)
	defer budget.Cancel()
	budget.Start()

	budget.Deduct(1 * time.Second)

	subCtx, cancel := budget.SubContext(1*time.Second, 1.0)
	defer cancel()

	if subCtx.Err() == nil {
		t.Fatal("expected already-expired SubContext when remaining == 0")
	}
}

func TestTargetBudgetSubContextParentExpired(t *testing.T) {
	parent, pCancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer pCancel()

	budget := NewTargetBudget(parent, 1*time.Second)
	defer budget.Cancel()
	budget.Start()

	<-parent.Done()

	subCtx, cancel := budget.SubContext(1*time.Second, 1.0)
	defer cancel()

	if subCtx.Err() == nil {
		t.Fatal("expected SubContext expired when parent expired")
	}
}

// delayedChildCancelContext deterministically simulates Go stdlib cancelCtx's window
// where parent.Err() is set and parent.Done() is closed before child contexts observe
// propagation (a race that triggers under coarse Windows timer ticks).
type delayedChildCancelContext struct {
	context.Context
	done chan struct{}
	err  atomic.Value
}

func (c *delayedChildCancelContext) Done() <-chan struct{} {
	return c.done
}

func (c *delayedChildCancelContext) Err() error {
	if v := c.err.Load(); v != nil {
		return v.(error)
	}
	return c.Context.Err()
}

func TestTargetBudgetParentCancelNoPropagationRace(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "deadline_exceeded", err: context.DeadlineExceeded},
		{name: "canceled", err: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := &delayedChildCancelContext{
				Context: context.Background(),
				done:    make(chan struct{}),
			}
			budget := NewTargetBudget(parent, 5*time.Second)
			defer budget.Cancel()
			budget.Start()

			// Simulate parent.Err() set before child context cancellation propagates.
			parent.err.Store(tc.err)

			if rem := budget.Remaining(); rem != 0 {
				t.Fatalf("Remaining()=%v; want 0 when parent.Err()=%v", rem, tc.err)
			}
			if !budget.Expired() {
				t.Fatalf("Expired()=false; want true when parent.Err()=%v", tc.err)
			}
			subCtx, cancel := budget.SubContext(1*time.Second, 1.0)
			defer cancel()
			if !errors.Is(subCtx.Err(), tc.err) {
				t.Fatalf("SubContext().Err()=%v; want %v", subCtx.Err(), tc.err)
			}
			select {
			case <-subCtx.Done():
			default:
				t.Fatal("expected SubContext().Done() to be closed immediately")
			}
		})
	}
}

func TestTargetBudgetSubContextAutoStartsBudget(t *testing.T) {
	budget := NewTargetBudget(context.Background(), 1*time.Second)
	defer budget.Cancel()

	subCtx, cancel := budget.SubContext(100*time.Millisecond, 0.5)
	defer cancel()

	if budget.Expired() {
		t.Fatal("Budget should not be expired immediately after auto-start")
	}
	if _, ok := budget.Context().Deadline(); !ok {
		t.Fatal("Budget Context should have deadline after SubContext auto-start")
	}

	deadline, ok := subCtx.Deadline()
	if !ok {
		t.Fatal("SubContext should have deadline")
	}
	rem := time.Until(deadline)
	if rem < 70*time.Millisecond || rem > 120*time.Millisecond {
		t.Fatalf("SubContext remaining expected ~100ms, got %v", rem)
	}
}

func TestTargetBudgetSubContextCancelBeforeAndAfterStart(t *testing.T) {
	for _, startFirst := range []bool{false, true} {
		budget := NewTargetBudget(context.Background(), 1*time.Second)
		if startFirst {
			budget.Start()
		}
		budget.Cancel()

		subCtx, cancel := budget.SubContext(1*time.Second, 1.0)
		cancel()
		if subCtx.Err() == nil {
			t.Fatalf("startFirst=%v: expected expired/canceled SubContext after Cancel", startFirst)
		}
	}
}

// --- R2-C-01: Datagram Oversize (Loopback + Windows WSAEMSGSIZE / ERROR_MORE_DATA) ---

type oversizeErrPacketConn struct {
	err    error
	closed atomic.Bool
}

func (m *oversizeErrPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, m.err
}
func (m *oversizeErrPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (m *oversizeErrPacketConn) Close() error                              { m.closed.Store(true); return nil }
func (m *oversizeErrPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}
func (m *oversizeErrPacketConn) SetDeadline(time.Time) error      { return nil }
func (m *oversizeErrPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (m *oversizeErrPacketConn) SetWriteDeadline(time.Time) error { return nil }

type oversizeErrConn struct {
	err    error
	closed atomic.Bool
}

func (m *oversizeErrConn) Read([]byte) (int, error)  { return 0, m.err }
func (m *oversizeErrConn) Write(p []byte) (int, error) { return len(p), nil }
func (m *oversizeErrConn) Close() error              { m.closed.Store(true); return nil }
func (m *oversizeErrConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}
func (m *oversizeErrConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
}
func (m *oversizeErrConn) SetDeadline(time.Time) error      { return nil }
func (m *oversizeErrConn) SetReadDeadline(time.Time) error  { return nil }
func (m *oversizeErrConn) SetWriteDeadline(time.Time) error { return nil }

func TestBoundedPacketConnOversizeDatagramWireCap(t *testing.T) {
	t.Run("loopback_readfrom_1200B_against_10B_cap", func(t *testing.T) {
		srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		defer srv.Close()

		cli, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatalf("DialUDP: %v", err)
		}
		defer cli.Close()

		bpc := NewBoundedPacketConn(srv, 10, 4096, 10, 10)
		_ = bpc.SetReadDeadline(time.Now().Add(2 * time.Second))

		payload := make([]byte, 1200)
		if _, err := cli.Write(payload); err != nil {
			t.Fatalf("client Write: %v", err)
		}

		buf := make([]byte, 65536)
		n, _, err := bpc.ReadFrom(buf)
		if !errors.Is(err, ErrReadLimitExceeded) {
			t.Fatalf("ReadFrom got n=%d err=%v, want ErrReadLimitExceeded", n, err)
		}
		if bpc.BytesRead() <= 10 {
			t.Fatalf("BytesRead() = %d, want > 10", bpc.BytesRead())
		}
		if bpc.DatagramsRead() != 1 {
			t.Fatalf("DatagramsRead() = %d, want 1", bpc.DatagramsRead())
		}
	})

	t.Run("loopback_connected_read_1200B_against_10B_cap", func(t *testing.T) {
		srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		defer srv.Close()

		cli, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatalf("DialUDP: %v", err)
		}
		defer cli.Close()

		bpc := NewBoundedUDPConn(cli, 10, 4096, 10, 10)
		_ = bpc.SetReadDeadline(time.Now().Add(2 * time.Second))

		payload := make([]byte, 1200)
		if _, err := srv.WriteToUDP(payload, cli.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatalf("server WriteToUDP: %v", err)
		}

		buf := make([]byte, 65536)
		n, err := bpc.Read(buf)
		if !errors.Is(err, ErrReadLimitExceeded) {
			t.Fatalf("Read got n=%d err=%v, want ErrReadLimitExceeded", n, err)
		}
		if bpc.BytesRead() <= 10 {
			t.Fatalf("BytesRead() = %d, want > 10", bpc.BytesRead())
		}
		if bpc.DatagramsRead() != 1 {
			t.Fatalf("DatagramsRead() = %d, want 1", bpc.DatagramsRead())
		}
	})

	for _, tc := range []struct {
		name  string
		errno syscall.Errno
	}{
		{"WSAEMSGSIZE_10040", syscall.Errno(10040)},
		{"ERROR_MORE_DATA_234", syscall.Errno(234)},
	} {
		t.Run("mock_"+tc.name, func(t *testing.T) {
			wrappedErr := &net.OpError{
				Op:  "read",
				Net: "udp",
				Err: &os.SyscallError{Syscall: "wsarecvfrom", Err: tc.errno},
			}

			// Clamped ReadFrom (maxReadBytes=10, len(p)=65536) -> ErrReadLimitExceeded.
			mpc := &oversizeErrPacketConn{err: wrappedErr}
			bpc := NewBoundedPacketConn(mpc, 10, 4096, 10, 10)
			n, _, err := bpc.ReadFrom(make([]byte, 65536))
			if n != 0 || !errors.Is(err, ErrReadLimitExceeded) {
				t.Fatalf("ReadFrom(%s): got n=%d err=%v, want 0, ErrReadLimitExceeded", tc.name, n, err)
			}
			if bpc.BytesRead() <= 10 {
				t.Fatalf("ReadFrom(%s): BytesRead()=%d, want > 10", tc.name, bpc.BytesRead())
			}
			if bpc.DatagramsRead() != 1 {
				t.Fatalf("ReadFrom(%s): DatagramsRead()=%d, want 1", tc.name, bpc.DatagramsRead())
			}
			if !mpc.closed.Load() {
				t.Fatalf("ReadFrom(%s): expected underlying PacketConn closed", tc.name)
			}

			// Clamped connected Read (maxReadBytes=10, len(p)=65536) -> ErrReadLimitExceeded.
			mc := &oversizeErrConn{err: wrappedErr}
			buc := NewBoundedUDPConn(mc, 10, 4096, 10, 10)
			n, err = buc.Read(make([]byte, 65536))
			if n != 0 || !errors.Is(err, ErrReadLimitExceeded) {
				t.Fatalf("Read(%s): got n=%d err=%v, want 0, ErrReadLimitExceeded", tc.name, n, err)
			}
			if buc.BytesRead() <= 10 {
				t.Fatalf("Read(%s): BytesRead()=%d, want > 10", tc.name, buc.BytesRead())
			}
			if buc.DatagramsRead() != 1 {
				t.Fatalf("Read(%s): DatagramsRead()=%d, want 1", tc.name, buc.DatagramsRead())
			}
			if !mc.closed.Load() {
				t.Fatalf("Read(%s): expected underlying Conn closed", tc.name)
			}

			// Unclamped small caller buffer (maxReadBytes=1000, len(p)=10) must NOT falsely trip ErrReadLimitExceeded.
			mpcSmall := &oversizeErrPacketConn{err: wrappedErr}
			bpcSmall := NewBoundedPacketConn(mpcSmall, 1000, 4096, 10, 10)
			_, _, err = bpcSmall.ReadFrom(make([]byte, 10))
			if errors.Is(err, ErrReadLimitExceeded) || !errors.Is(err, tc.errno) {
				t.Fatalf("unclamped ReadFrom(%s): got err=%v, want original errno", tc.name, err)
			}
			if bpcSmall.DatagramsRead() != 0 {
				t.Fatalf("unclamped ReadFrom(%s): DatagramsRead()=%d, want 0", tc.name, bpcSmall.DatagramsRead())
			}
		})
	}
}

// --- R2-C-02: WrapWithPriorUsage Cumulative Pre-TLS + TLS Budget ---

func TestWrapWithPriorUsageCumulativeBudget(t *testing.T) {
	if WrapWithPriorUsage(nil, 10, 20) != nil {
		t.Fatal("WrapWithPriorUsage(nil, ...) must return nil")
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	wrapped := WrapWithPriorUsage(c1, 90, 25)
	bc := NewBoundedConn(wrapped, 100, 50)
	if bc.Unwrap() != c1 {
		t.Fatal("NewBoundedConn must unwrap priorUsageConn to the underlying net.Conn")
	}
	if bc.BytesRead() != 90 || bc.BytesWritten() != 25 {
		t.Fatalf("prior usage not inherited: read=%d write=%d", bc.BytesRead(), bc.BytesWritten())
	}
	if bc.MaxWriteSize() != 0 {
		t.Fatalf("MaxWriteSize() = %d, want 0 (prior writes must not pollute ClientHelloBytes)", bc.MaxWriteSize())
	}

	go func() {
		_, _ = c2.Write([]byte("0123456789X"))
	}()
	buf := make([]byte, 10)
	n, err := bc.Read(buf)
	if err != nil || n != 10 {
		t.Fatalf("first Read(10) got (%d, %v), want (10, nil)", n, err)
	}
	if _, err := bc.Read(buf); !errors.Is(err, ErrReadLimitExceeded) {
		t.Fatalf("second Read exceeding cumulative cap got %v, want ErrReadLimitExceeded", err)
	}

	// Pre-exceeded prior usage fails closed immediately.
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	exceeded := NewBoundedConn(WrapWithPriorUsage(p1, 101, 51), 100, 50)
	if _, err := exceeded.Read(make([]byte, 1)); !errors.Is(err, ErrReadLimitExceeded) {
		t.Fatalf("pre-exceeded Read got %v, want ErrReadLimitExceeded", err)
	}
	if _, err := exceeded.Write([]byte("a")); !errors.Is(err, ErrWriteLimitExceeded) {
		t.Fatalf("pre-exceeded Write got %v, want ErrWriteLimitExceeded", err)
	}
}

// --- R2-C-03: TargetBudget.SubContext math.MaxInt64 Float Overflow ---

func TestTargetBudgetSubContextMaxInt64NoOverflow(t *testing.T) {
	for _, tc := range []struct {
		name string
		frac float64
	}{
		{"frac_1.0", 1.0},
		{"frac_nextafter_1.0", math.Nextafter(1.0, 0.0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			budget := NewTargetBudget(context.Background(), time.Duration(math.MaxInt64))
			defer budget.Cancel()

			subCtx, cancel := budget.SubContext(5*time.Second, tc.frac)
			defer cancel()

			deadline, ok := subCtx.Deadline()
			if !ok {
				t.Fatalf("%s: expected deadline on SubContext", tc.name)
			}
			rem := time.Until(deadline)
			if rem < 4*time.Second {
				t.Fatalf("%s: time.Until(deadline) = %v, want >= 4s (float64 overflow regression)", tc.name, rem)
			}
		})
	}
}
