// Package wireguard provides concurrency-safe byte/datagram wire caps and per-target
// probe time budgets shared across TLS, SSH, QUIC, and STARTTLS probes.
package wireguard

import (
	"context"
	"errors"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const minSubContextFloor = 50 * time.Millisecond

var (
	// ErrReadLimitExceeded indicates an inbound read exceeded the configured byte or datagram cap.
	// It deliberately does not wrap io.EOF or mention "eof" so transport error classifiers never
	// confuse a defensive wire cap trip with a peer connection close.
	ErrReadLimitExceeded = errors.New("wireguard: inbound read limit exceeded")

	// ErrWriteLimitExceeded indicates an outbound write would exceed the configured byte or datagram cap.
	ErrWriteLimitExceeded = errors.New("wireguard: outbound write limit exceeded")

	errNilConn        = errors.New("wireguard: nil underlying connection")
	errUnconnectedUDP = errors.New("wireguard: unconnected packet connection does not support stream Read/Write")
)

// IsWireLimitErr reports whether err is or wraps ErrReadLimitExceeded or ErrWriteLimitExceeded.
func IsWireLimitErr(err error) bool {
	return errors.Is(err, ErrReadLimitExceeded) || errors.Is(err, ErrWriteLimitExceeded)
}

// BoundedConn wraps a net.Conn with concurrency-safe read/write byte budgets and tracks
// the largest single outbound write (replacing tlsprobe.countingConn).
// Limits <= 0 fail closed at zero bytes (never unlimited).
type BoundedConn struct {
	net.Conn
	maxRead        int64
	maxWrite       int64
	readBytes      atomic.Int64
	writeBytes     atomic.Int64
	maxSingleWrite atomic.Int64
	readExceeded   atomic.Bool
	writeExceeded  atomic.Bool
}

type usageCarrier interface {
	priorUsage() (readBytes, writeBytes int64)
	Unwrap() net.Conn
}

type priorUsageConn struct {
	net.Conn
	priorRead  int64
	priorWrite int64
}

func (c *priorUsageConn) priorUsage() (int64, int64) {
	return c.priorRead, c.priorWrite
}

func (c *priorUsageConn) Unwrap() net.Conn {
	return c.Conn
}

func saturatingAddInt64(a, b int64) int64 {
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// addReadBytesChecked atomically adds delta (> 0) to counter with saturating int64
// arithmetic and reports whether the resulting total exceeds limit (including when
// adding delta would overflow math.MaxInt64).
func addReadBytesChecked(counter *atomic.Int64, delta, limit int64) bool {
	for {
		cur := counter.Load()
		exceeded := cur > limit || delta > limit-cur
		next := saturatingAddInt64(cur, delta)
		if counter.CompareAndSwap(cur, next) {
			return exceeded
		}
	}
}

func saturatingAddAtomicInt64(counter *atomic.Int64, delta int64) {
	for {
		cur := counter.Load()
		next := saturatingAddInt64(cur, delta)
		if counter.CompareAndSwap(cur, next) {
			return
		}
	}
}

// WrapWithPriorUsage attaches pre-existing inbound/outbound byte counts (such as plaintext
// STARTTLS negotiation bytes) to conn so a subsequent NewBoundedConn call accounts for them
// against its cumulative byte caps while keeping MaxWriteSize clean at zero.
func WrapWithPriorUsage(conn net.Conn, priorRead, priorWrite int64) net.Conn {
	if conn == nil {
		return nil
	}
	priorRead = clampNonNegative(priorRead)
	priorWrite = clampNonNegative(priorWrite)
	if uc, ok := conn.(usageCarrier); ok {
		pr, pw := uc.priorUsage()
		priorRead = saturatingAddInt64(priorRead, clampNonNegative(pr))
		priorWrite = saturatingAddInt64(priorWrite, clampNonNegative(pw))
		conn = uc.Unwrap()
	}
	return &priorUsageConn{
		Conn:       conn,
		priorRead:  priorRead,
		priorWrite: priorWrite,
	}
}

// NewBoundedConn wraps conn with strict inbound maxRead and outbound maxWrite byte limits.
// Negative limits are clamped to 0 (fail closed). If conn carries prior wire usage from
// WrapWithPriorUsage, it is unwrapped and pre-charged against maxRead/maxWrite without
// polluting MaxWriteSize.
func NewBoundedConn(conn net.Conn, maxRead, maxWrite int64) *BoundedConn {
	maxRead = clampNonNegative(maxRead)
	maxWrite = clampNonNegative(maxWrite)
	var priorRead, priorWrite int64
	if uc, ok := conn.(usageCarrier); ok {
		priorRead, priorWrite = uc.priorUsage()
		priorRead = clampNonNegative(priorRead)
		priorWrite = clampNonNegative(priorWrite)
		conn = uc.Unwrap()
	}
	bc := &BoundedConn{
		Conn:     conn,
		maxRead:  maxRead,
		maxWrite: maxWrite,
	}
	if priorRead > 0 {
		bc.readBytes.Store(priorRead)
		if priorRead > maxRead {
			bc.readExceeded.Store(true)
		}
	}
	if priorWrite > 0 {
		bc.writeBytes.Store(priorWrite)
		if priorWrite > maxWrite {
			bc.writeExceeded.Store(true)
		}
	}
	return bc
}

// Read clamps p to (remaining read budget + 1) so hostile oversized peer frames are detected
// immediately without allocating or draining megabytes. If cumulative bytes read exceed
// maxRead, the underlying connection is closed and ErrReadLimitExceeded is returned.
func (c *BoundedConn) Read(p []byte) (int, error) {
	if c == nil || c.Conn == nil {
		return 0, errNilConn
	}
	if c.readExceeded.Load() {
		_ = c.Conn.Close()
		return 0, ErrReadLimitExceeded
	}
	used := c.readBytes.Load()
	if used > c.maxRead {
		c.readExceeded.Store(true)
		_ = c.Conn.Close()
		return 0, ErrReadLimitExceeded
	}
	if len(p) == 0 {
		return c.Conn.Read(p)
	}

	remaining := c.maxRead - used
	buf := p
	if remaining < int64(len(p)) {
		buf = p[:int(remaining)+1]
	}

	n, err := c.Conn.Read(buf)
	if n > 0 {
		if addReadBytesChecked(&c.readBytes, int64(n), c.maxRead) {
			c.readExceeded.Store(true)
			_ = c.Conn.Close()
			return 0, ErrReadLimitExceeded
		}
	}
	if err != nil && c.readExceeded.Load() {
		return 0, ErrReadLimitExceeded
	}
	return n, err
}

// Write enforces maxWrite atomically prior to touching the wire, closes the connection and
// returns ErrWriteLimitExceeded if len(p) would overflow the budget, and records the largest
// single successful write for RFC 7685 ClientHello size tracking.
func (c *BoundedConn) Write(p []byte) (int, error) {
	if c == nil || c.Conn == nil {
		return 0, errNilConn
	}
	if c.writeExceeded.Load() {
		_ = c.Conn.Close()
		return 0, ErrWriteLimitExceeded
	}
	want := int64(len(p))
	for {
		cur := c.writeBytes.Load()
		if cur > c.maxWrite || want > c.maxWrite-cur {
			c.writeExceeded.Store(true)
			_ = c.Conn.Close()
			return 0, ErrWriteLimitExceeded
		}
		if c.writeBytes.CompareAndSwap(cur, cur+want) {
			break
		}
	}

	n, err := c.Conn.Write(p)
	if n > 0 {
		updateAtomicMax(&c.maxSingleWrite, int64(n))
	}
	if int64(n) < want {
		c.writeBytes.Add(int64(n) - want)
	}
	if err != nil && c.writeExceeded.Load() {
		return 0, ErrWriteLimitExceeded
	}
	return n, err
}

// MaxWriteSize returns the largest single Write call byte count observed on this connection.
func (c *BoundedConn) MaxWriteSize() int {
	if c == nil {
		return 0
	}
	return int(c.maxSingleWrite.Load())
}

// BytesRead returns total inbound bytes accounted for by this connection.
func (c *BoundedConn) BytesRead() int64 {
	if c == nil {
		return 0
	}
	return c.readBytes.Load()
}

// BytesWritten returns total outbound bytes accounted for by this connection.
func (c *BoundedConn) BytesWritten() int64 {
	if c == nil {
		return 0
	}
	return c.writeBytes.Load()
}

// Unwrap returns the wrapped net.Conn.
func (c *BoundedConn) Unwrap() net.Conn {
	if c == nil {
		return nil
	}
	return c.Conn
}

// BoundedPacketConn wraps either a net.PacketConn or a connected UDP net.Conn and enforces
// atomic inbound/outbound byte and datagram limits with ErrReadLimitExceeded and
// ErrWriteLimitExceeded. It satisfies both net.PacketConn and net.Conn.
type BoundedPacketConn struct {
	pc                net.PacketConn
	conn              net.Conn
	maxReadBytes      int64
	maxWriteBytes     int64
	maxReadDatagrams  int64
	maxWriteDatagrams int64

	readBytes      atomic.Int64
	writeBytes     atomic.Int64
	readDatagrams  atomic.Int64
	writeDatagrams atomic.Int64
	maxSingleWrite atomic.Int64
	readExceeded   atomic.Bool
	writeExceeded  atomic.Bool

	writeMu sync.Mutex
}

// NewBoundedPacketConn wraps a net.PacketConn (e.g., *net.UDPConn) with strict byte and
// datagram limits. Negative limits are clamped to 0 (fail closed).
func NewBoundedPacketConn(pc net.PacketConn, maxReadBytes, maxWriteBytes, maxReadDatagrams, maxWriteDatagrams int64) *BoundedPacketConn {
	b := &BoundedPacketConn{
		pc:                pc,
		maxReadBytes:      clampNonNegative(maxReadBytes),
		maxWriteBytes:     clampNonNegative(maxWriteBytes),
		maxReadDatagrams:  clampNonNegative(maxReadDatagrams),
		maxWriteDatagrams: clampNonNegative(maxWriteDatagrams),
	}
	if c, ok := pc.(net.Conn); ok {
		b.conn = c
	}
	return b
}

// NewBoundedUDPConn wraps a connected UDP net.Conn with strict byte and datagram limits.
// Negative limits are clamped to 0 (fail closed).
func NewBoundedUDPConn(conn net.Conn, maxReadBytes, maxWriteBytes, maxReadDatagrams, maxWriteDatagrams int64) *BoundedPacketConn {
	b := &BoundedPacketConn{
		conn:              conn,
		maxReadBytes:      clampNonNegative(maxReadBytes),
		maxWriteBytes:     clampNonNegative(maxWriteBytes),
		maxReadDatagrams:  clampNonNegative(maxReadDatagrams),
		maxWriteDatagrams: clampNonNegative(maxWriteDatagrams),
	}
	if pc, ok := conn.(net.PacketConn); ok {
		b.pc = pc
	}
	return b
}

func clampNonNegative(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

// ReadFrom reads a single datagram from the wrapped packet/UDP connection while enforcing
// maxReadDatagrams and maxReadBytes atomically.
func (c *BoundedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c == nil || (c.pc == nil && c.conn == nil) {
		return 0, nil, errNilConn
	}
	if c.readExceeded.Load() {
		return 0, nil, ErrReadLimitExceeded
	}
	if !c.reserveReadDatagram() {
		c.readExceeded.Store(true)
		_ = c.Close()
		return 0, nil, ErrReadLimitExceeded
	}

	used := c.readBytes.Load()
	if used > c.maxReadBytes {
		c.readDatagrams.Add(-1)
		c.readExceeded.Store(true)
		_ = c.Close()
		return 0, nil, ErrReadLimitExceeded
	}
	remaining := c.maxReadBytes - used
	buf := p
	clamped := len(p) > 0 && remaining < int64(len(p))
	if clamped {
		buf = p[:int(remaining)+1]
	}
	oversizeExceedsCap := clamped || (len(p) > 0 && remaining == int64(len(p)))

	var (
		n    int
		addr net.Addr
		err  error
	)
	if c.pc != nil {
		n, addr, err = c.pc.ReadFrom(buf)
	} else {
		n, err = c.conn.Read(buf)
		addr = c.conn.RemoteAddr()
	}

	if err != nil && oversizeExceedsCap && isDatagramOversizeErr(err) {
		if remaining < math.MaxInt64 {
			saturatingAddAtomicInt64(&c.readBytes, remaining+1)
		} else {
			saturatingAddAtomicInt64(&c.readBytes, int64(len(buf)))
		}
		c.readExceeded.Store(true)
		_ = c.Close()
		return 0, addr, ErrReadLimitExceeded
	}

	if err != nil && n == 0 {
		c.readDatagrams.Add(-1)
		if c.readExceeded.Load() {
			return 0, nil, ErrReadLimitExceeded
		}
		return 0, addr, err
	}

	if n > 0 {
		if addReadBytesChecked(&c.readBytes, int64(n), c.maxReadBytes) {
			c.readExceeded.Store(true)
			_ = c.Close()
			return 0, nil, ErrReadLimitExceeded
		}
	}
	if c.readDatagrams.Load() > c.maxReadDatagrams {
		c.readExceeded.Store(true)
		_ = c.Close()
		return 0, nil, ErrReadLimitExceeded
	}
	if err != nil && c.readExceeded.Load() {
		return 0, nil, ErrReadLimitExceeded
	}
	return n, addr, err
}

// WriteTo writes a single datagram while enforcing maxWriteDatagrams and maxWriteBytes
// atomically prior to emitting packets onto the network.
func (c *BoundedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c == nil || (c.pc == nil && c.conn == nil) {
		return 0, errNilConn
	}
	want := int64(len(p))
	if !c.reserveWrite(want) {
		_ = c.Close()
		return 0, ErrWriteLimitExceeded
	}

	var (
		n   int
		err error
	)
	if c.pc != nil {
		n, err = c.pc.WriteTo(p, addr)
	} else {
		n, err = c.conn.Write(p)
	}
	return c.finishWrite(want, n, err)
}

// Read reads a datagram from a connected UDP net.Conn while enforcing maxReadDatagrams and
// maxReadBytes atomically.
func (c *BoundedPacketConn) Read(p []byte) (int, error) {
	if c == nil || (c.pc == nil && c.conn == nil) {
		return 0, errNilConn
	}
	if c.conn == nil {
		return 0, errUnconnectedUDP
	}
	if c.readExceeded.Load() {
		return 0, ErrReadLimitExceeded
	}
	if !c.reserveReadDatagram() {
		c.readExceeded.Store(true)
		_ = c.Close()
		return 0, ErrReadLimitExceeded
	}

	used := c.readBytes.Load()
	if used > c.maxReadBytes {
		c.readDatagrams.Add(-1)
		c.readExceeded.Store(true)
		_ = c.Close()
		return 0, ErrReadLimitExceeded
	}
	remaining := c.maxReadBytes - used
	buf := p
	clamped := len(p) > 0 && remaining < int64(len(p))
	if clamped {
		buf = p[:int(remaining)+1]
	}
	oversizeExceedsCap := clamped || (len(p) > 0 && remaining == int64(len(p)))

	n, err := c.conn.Read(buf)
	if err != nil && oversizeExceedsCap && isDatagramOversizeErr(err) {
		if remaining < math.MaxInt64 {
			saturatingAddAtomicInt64(&c.readBytes, remaining+1)
		} else {
			saturatingAddAtomicInt64(&c.readBytes, int64(len(buf)))
		}
		c.readExceeded.Store(true)
		_ = c.Close()
		return 0, ErrReadLimitExceeded
	}
	if err != nil && n == 0 {
		c.readDatagrams.Add(-1)
		if c.readExceeded.Load() {
			return 0, ErrReadLimitExceeded
		}
		return 0, err
	}
	if n > 0 {
		if addReadBytesChecked(&c.readBytes, int64(n), c.maxReadBytes) {
			c.readExceeded.Store(true)
			_ = c.Close()
			return 0, ErrReadLimitExceeded
		}
	}
	if c.readDatagrams.Load() > c.maxReadDatagrams {
		c.readExceeded.Store(true)
		_ = c.Close()
		return 0, ErrReadLimitExceeded
	}
	if err != nil && c.readExceeded.Load() {
		return 0, ErrReadLimitExceeded
	}
	return n, err
}

// Write writes a datagram to a connected UDP net.Conn while enforcing maxWriteDatagrams and
// maxWriteBytes atomically prior to emitting packets onto the network.
func (c *BoundedPacketConn) Write(p []byte) (int, error) {
	if c == nil || (c.pc == nil && c.conn == nil) {
		return 0, errNilConn
	}
	if c.conn == nil {
		return 0, errUnconnectedUDP
	}
	want := int64(len(p))
	if !c.reserveWrite(want) {
		_ = c.Close()
		return 0, ErrWriteLimitExceeded
	}
	n, err := c.conn.Write(p)
	return c.finishWrite(want, n, err)
}

func (c *BoundedPacketConn) reserveReadDatagram() bool {
	for {
		cur := c.readDatagrams.Load()
		if cur >= c.maxReadDatagrams || c.readBytes.Load() > c.maxReadBytes {
			return false
		}
		if c.readDatagrams.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (c *BoundedPacketConn) reserveWrite(want int64) bool {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeExceeded.Load() {
		return false
	}
	curD := c.writeDatagrams.Load()
	curB := c.writeBytes.Load()
	if curD >= c.maxWriteDatagrams || curB > c.maxWriteBytes || want > c.maxWriteBytes-curB {
		c.writeExceeded.Store(true)
		return false
	}
	c.writeDatagrams.Store(curD + 1)
	c.writeBytes.Store(curB + want)
	return true
}

func (c *BoundedPacketConn) finishWrite(want int64, n int, err error) (int, error) {
	if n > 0 {
		updateAtomicMax(&c.maxSingleWrite, int64(n))
	}
	if err != nil {
		c.writeMu.Lock()
		if n == 0 {
			c.writeDatagrams.Add(-1)
			c.writeBytes.Add(-want)
		} else if int64(n) < want {
			c.writeBytes.Add(int64(n) - want)
		}
		c.writeMu.Unlock()
		if c.writeExceeded.Load() {
			return 0, ErrWriteLimitExceeded
		}
		return n, err
	}
	if int64(n) < want {
		c.writeMu.Lock()
		c.writeBytes.Add(int64(n) - want)
		c.writeMu.Unlock()
	}
	return n, nil
}

// Close closes the underlying packet or UDP connection.
func (c *BoundedPacketConn) Close() error {
	if c == nil {
		return nil
	}
	if c.pc != nil {
		return c.pc.Close()
	}
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

// LocalAddr returns the local network address.
func (c *BoundedPacketConn) LocalAddr() net.Addr {
	if c == nil {
		return nil
	}
	if c.pc != nil {
		return c.pc.LocalAddr()
	}
	if c.conn != nil {
		return c.conn.LocalAddr()
	}
	return nil
}

// RemoteAddr returns the remote address for a connected UDP net.Conn, or nil if unconnected.
func (c *BoundedPacketConn) RemoteAddr() net.Addr {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.RemoteAddr()
}

// SetDeadline sets the read and write deadlines on the underlying connection.
func (c *BoundedPacketConn) SetDeadline(t time.Time) error {
	if c == nil {
		return errNilConn
	}
	if c.pc != nil {
		return c.pc.SetDeadline(t)
	}
	if c.conn != nil {
		return c.conn.SetDeadline(t)
	}
	return errNilConn
}

// SetReadDeadline sets the read deadline on the underlying connection.
func (c *BoundedPacketConn) SetReadDeadline(t time.Time) error {
	if c == nil {
		return errNilConn
	}
	if c.pc != nil {
		return c.pc.SetReadDeadline(t)
	}
	if c.conn != nil {
		return c.conn.SetReadDeadline(t)
	}
	return errNilConn
}

// SetWriteDeadline sets the write deadline on the underlying connection.
func (c *BoundedPacketConn) SetWriteDeadline(t time.Time) error {
	if c == nil {
		return errNilConn
	}
	if c.pc != nil {
		return c.pc.SetWriteDeadline(t)
	}
	if c.conn != nil {
		return c.conn.SetWriteDeadline(t)
	}
	return errNilConn
}

// BytesRead returns total inbound datagram bytes observed.
func (c *BoundedPacketConn) BytesRead() int64 {
	if c == nil {
		return 0
	}
	return c.readBytes.Load()
}

// BytesWritten returns total outbound datagram bytes observed.
func (c *BoundedPacketConn) BytesWritten() int64 {
	if c == nil {
		return 0
	}
	return c.writeBytes.Load()
}

// DatagramsRead returns total inbound datagrams observed.
func (c *BoundedPacketConn) DatagramsRead() int64 {
	if c == nil {
		return 0
	}
	return c.readDatagrams.Load()
}

// DatagramsWritten returns total outbound datagrams observed.
func (c *BoundedPacketConn) DatagramsWritten() int64 {
	if c == nil {
		return 0
	}
	return c.writeDatagrams.Load()
}

// MaxWriteSize returns the largest single datagram write size observed.
func (c *BoundedPacketConn) MaxWriteSize() int {
	if c == nil {
		return 0
	}
	return int(c.maxSingleWrite.Load())
}

func updateAtomicMax(dst *atomic.Int64, val int64) {
	for {
		cur := dst.Load()
		if val <= cur {
			return
		}
		if dst.CompareAndSwap(cur, val) {
			return
		}
	}
}

// TargetBudget manages a per-target wall-clock probe budget whose clock does not start
// ticking until Start() is invoked (excluding concurrency-gate and rate-limiter waits),
// supports explicit deductions (e.g. DNS lookup time), and carves isolated sub-phase
// deadlines via SubContext so a single Pass-2 MTU timeout never cancels the target context
// before ControlProbe or Reverse-Order verification can execute.
type TargetBudget struct {
	mu       sync.Mutex
	parent   context.Context
	ctx      context.Context
	cancels  []context.CancelFunc
	total    time.Duration
	deducted time.Duration
	deadline time.Time
	started  bool
	canceled bool
}

// NewTargetBudget creates an unstarted budget bound to parent with total duration.
// The deadline timer does not start until Start() (or the first SubContext()) is called.
func NewTargetBudget(parent context.Context, total time.Duration) *TargetBudget {
	if parent == nil {
		parent = context.Background()
	}
	if total < 0 {
		total = 0
	}
	baseCtx, baseCancel := context.WithCancel(parent)
	return &TargetBudget{
		parent:  parent,
		ctx:     baseCtx,
		cancels: []context.CancelFunc{baseCancel},
		total:   total,
	}
}

// Start begins ticking the target budget from now using (total - deducted).
// Calling Start more than once is a no-op.
func (b *TargetBudget) Start() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.startLocked()
}

func (b *TargetBudget) startLocked() {
	if b.started || b.canceled {
		return
	}
	b.started = true
	rem := b.total - b.deducted
	if rem < 0 {
		rem = 0
	}
	b.deadline = time.Now().Add(rem)
	dlCtx, dlCancel := context.WithDeadline(b.ctx, b.deadline)
	b.ctx = dlCtx
	b.cancels = append(b.cancels, dlCancel)
}

// Deduct subtracts elapsed time (e.g., DNS resolution time) from the budget.
// Non-positive durations are ignored. Safe both before and after Start().
func (b *TargetBudget) Deduct(elapsed time.Duration) {
	if elapsed <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.canceled {
		return
	}
	if !b.started {
		b.deducted += elapsed
		if b.deducted > b.total {
			b.deducted = b.total
		}
		return
	}
	b.deadline = b.deadline.Add(-elapsed)
	dlCtx, dlCancel := context.WithDeadline(b.ctx, b.deadline)
	b.ctx = dlCtx
	b.cancels = append(b.cancels, dlCancel)
}

// Remaining returns the remaining budget duration clamped to >= 0, respecting both the
// target deadline and any earlier parent context deadline.
func (b *TargetBudget) Remaining() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.remainingLocked()
}

func (b *TargetBudget) remainingLocked() time.Duration {
	if b.canceled || b.parent.Err() != nil || b.ctx.Err() != nil {
		return 0
	}
	var rem time.Duration
	if !b.started {
		rem = b.total - b.deducted
	} else {
		rem = time.Until(b.deadline)
	}
	if pdl, ok := b.parent.Deadline(); ok {
		if prem := time.Until(pdl); prem < rem {
			rem = prem
		}
	}
	if rem < 0 {
		return 0
	}
	return rem
}

// Expired reports whether the budget has been canceled, its parent expired, or no time remains.
func (b *TargetBudget) Expired() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.canceled || b.parent.Err() != nil || b.ctx.Err() != nil || b.remainingLocked() <= 0
}

// Context returns the current target-scoped context.
func (b *TargetBudget) Context() context.Context {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ctx
}

// Cancel immediately cancels the target budget and all sub-contexts derived from it,
// releasing all underlying context timers.
func (b *TargetBudget) Cancel() {
	b.mu.Lock()
	if b.canceled {
		b.mu.Unlock()
		return
	}
	b.canceled = true
	cancels := b.cancels
	b.cancels = nil
	b.mu.Unlock()

	for i := len(cancels) - 1; i >= 0; i-- {
		cancels[i]()
	}
}

// SubContext carves an isolated child deadline context derived from b.Context() with
// duration min(perProbeMax, min(remaining, max(50ms, remaining * maxFraction))).
// Expiring the returned sub-context never cancels b.Context() itself.
func (b *TargetBudget) SubContext(perProbeMax time.Duration, maxFraction float64) (context.Context, context.CancelFunc) {
	b.mu.Lock()
	if !b.started && !b.canceled {
		b.startLocked()
	}
	parentCtx := b.ctx
	parentErr := b.parent.Err()
	rem := b.remainingLocked()
	b.mu.Unlock()

	if rem <= 0 || parentErr != nil || parentCtx.Err() != nil {
		if errors.Is(parentErr, context.Canceled) || errors.Is(parentCtx.Err(), context.Canceled) {
			ctx, cancel := context.WithCancel(parentCtx)
			cancel()
			return ctx, cancel
		}
		return context.WithDeadline(parentCtx, time.Now().Add(-time.Nanosecond))
	}

	frac := maxFraction
	if math.IsNaN(frac) || math.IsInf(frac, 0) || frac <= 0 || frac > 1 {
		frac = 1.0
	}
	var fracDur time.Duration
	if frac >= 1.0 {
		fracDur = rem
	} else {
		scaled := float64(rem) * frac
		if scaled >= float64(rem) || scaled >= float64(math.MaxInt64) {
			fracDur = rem
		} else {
			fracDur = time.Duration(scaled)
			if fracDur < 0 {
				fracDur = rem
			}
		}
	}
	if fracDur < minSubContextFloor {
		fracDur = min(rem, minSubContextFloor)
	}
	subDur := fracDur
	if perProbeMax > 0 && perProbeMax < subDur {
		subDur = perProbeMax
	}
	if subDur > rem {
		subDur = rem
	}
	return context.WithTimeout(parentCtx, subDur)
}
