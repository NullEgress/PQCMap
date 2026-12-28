package main

import (
	"container/list"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/NullEgress/PQCMap/internal/tlswire"
	"github.com/NullEgress/PQCMap/internal/wireguard"
)

const (
	defaultIPSWindow = 600 * time.Millisecond
	minIPSWindow     = 50 * time.Millisecond
	maxIPSWindow     = 10 * time.Second
	maxTrackedIPs    = 1024
)

type ipsEntry struct {
	ip          string
	lastAllowed time.Time
}

type ipsRateTracker struct {
	mu      sync.Mutex
	window  time.Duration
	maxIPs  int
	nowFn   func() time.Time
	entries map[string]*list.Element
	order   *list.List
}

func newIPSRateTracker(window time.Duration, maxIPs int) *ipsRateTracker {
	if maxIPs <= 0 {
		maxIPs = maxTrackedIPs
	}
	return &ipsRateTracker{
		window:  window,
		maxIPs:  maxIPs,
		nowFn:   time.Now,
		entries: make(map[string]*list.Element, min(maxIPs, 64)),
		order:   list.New(),
	}
}

func (t *ipsRateTracker) allow(ip string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	nowFn := t.nowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	return t.allowAtLocked(ip, nowFn())
}

func (t *ipsRateTracker) allowAt(ip string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.allowAtLocked(ip, now)
}

func (t *ipsRateTracker) allowAtLocked(ip string, now time.Time) bool {

	if elem, ok := t.entries[ip]; ok {
		entry := elem.Value.(*ipsEntry)
		if now.Sub(entry.lastAllowed) < t.window {
			// Rate-limit tripped: preserve original lastAllowed so subsequent cooldown expires cleanly.
			return false
		}
		entry.lastAllowed = now
		t.order.MoveToBack(elem)
		return true
	}

	// Evict expired entries from the front (oldest lastAllowed) first.
	for front := t.order.Front(); front != nil; {
		next := front.Next()
		entry := front.Value.(*ipsEntry)
		if now.Sub(entry.lastAllowed) < t.window {
			break
		}
		delete(t.entries, entry.ip)
		t.order.Remove(front)
		front = next
	}

	// Enforce hard cardinality ceiling by evicting the oldest remaining entry.
	for len(t.entries) >= t.maxIPs {
		front := t.order.Front()
		if front == nil {
			break
		}
		entry := front.Value.(*ipsEntry)
		delete(t.entries, entry.ip)
		t.order.Remove(front)
	}

	elem := t.order.PushBack(&ipsEntry{
		ip:          ip,
		lastAllowed: now,
	})
	t.entries[ip] = elem
	return true
}

func (t *ipsRateTracker) count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}

func validateIPSWindow(d time.Duration) error {
	if d < minIPSWindow || d > maxIPSWindow {
		return fmt.Errorf("--ips-window must be between %s and %s (got %s)", minIPSWindow, maxIPSWindow, d)
	}
	return nil
}

func validateIPSMiddleboxConfig(listen, upstream string, ipsWindow time.Duration) error {
	if err := validateIPSWindow(ipsWindow); err != nil {
		return err
	}
	return validateMiddleboxConfig("ips-mb", listen, upstream, 1200)
}

func startIPSMiddleboxListener(listen, upstream string, ipsWindow time.Duration) (net.Listener, error) {
	if err := validateIPSWindow(ipsWindow); err != nil {
		return nil, err
	}
	return startMiddleboxListener("ips-mb", listen, upstream, 1200)
}

func extractSourceIP(addr net.Addr) string {
	if addr == nil {
		return "unknown"
	}
	if ta, ok := addr.(*net.TCPAddr); ok && len(ta.IP) > 0 {
		if parsed, ok := netip.AddrFromSlice(ta.IP); ok {
			return parsed.Unmap().String()
		}
		return ta.IP.String()
	}
	raw := strings.TrimSpace(addr.String())
	if host, _, err := net.SplitHostPort(raw); err == nil {
		if parsed, perr := netip.ParseAddr(stripIPv6Zone(host)); perr == nil {
			return parsed.Unmap().String()
		}
		if host != "" {
			return host
		}
	}
	if raw == "" {
		return "unknown"
	}
	return raw
}

func serveIPSMiddleboxListener(
	ln net.Listener,
	upstream string,
	ipsWindow time.Duration,
	connTimeout time.Duration,
	dialTimeout time.Duration,
	tracker *ipsRateTracker,
) error {
	if ln == nil {
		return errors.New("nil ips middlebox listener")
	}
	if err := validateIPSWindow(ipsWindow); err != nil {
		return err
	}
	if connTimeout <= 0 {
		connTimeout = defaultConnTimeout
	}
	if dialTimeout <= 0 {
		dialTimeout = defaultUpstreamDialTimeout
	}
	if tracker == nil {
		tracker = newIPSRateTracker(ipsWindow, maxTrackedIPs)
	}

	sem := make(chan struct{}, maxConcurrentConns)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		client, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			waitTransientAcceptBackoff(acceptErrorBackoff)
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = client.Close()
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer func() {
				<-sem
				_ = c.Close()
				wg.Done()
			}()
			handleIPSConnWithTimeout(c, upstream, tracker, connTimeout, dialTimeout)
		}(client)
	}
}

func handleIPSConnWithTimeout(
	c net.Conn,
	upstream string,
	tracker *ipsRateTracker,
	connTimeout time.Duration,
	dialTimeout time.Duration,
) {
	if c == nil || tracker == nil {
		return
	}
	if connTimeout <= 0 {
		connTimeout = defaultConnTimeout
	}
	if dialTimeout <= 0 {
		dialTimeout = defaultUpstreamDialTimeout
	}
	_ = c.SetDeadline(time.Now().Add(connTimeout))

	bcClient := wireguard.NewBoundedConn(c, maxMiddleboxConnBytes, maxMiddleboxConnBytes)

	// Count ONLY valid 0x16 TLS ClientHello connections so raw TCP readiness probes (e.g., nc -z)
	// and malformed ClientHello records never consume a burst token for the source IP.
	rawRecords, clientHello, _, err := tlswire.ReadClientHelloRecords(bcClient, maxMiddleboxClientHelloBytes)
	if err != nil || !tlswire.IsValidClientHello(clientHello) {
		return
	}

	srcIP := extractSourceIP(c.RemoteAddr())
	if !tracker.allow(srcIP) {
		setTCPNoLinger(bcClient)
		return
	}

	relayMiddleboxUpstream(bcClient, rawRecords, upstream, connTimeout, dialTimeout)
}

func runIPSMiddlebox(listen, upstream string, ipsWindow time.Duration) {
	ln, err := startIPSMiddleboxListener(listen, upstream, ipsWindow)
	if err != nil {
		fatalf("%v", err)
	}
	fmt.Printf("labserver[ips-mb] proxying %s -> %s (ipsWindow=%s)\n", ln.Addr().String(), upstream, ipsWindow)
	if err := serveIPSMiddleboxListener(ln, upstream, ipsWindow, defaultConnTimeout, defaultUpstreamDialTimeout, nil); err != nil {
		fatalf("serve ips-mb: %v", err)
	}
}
