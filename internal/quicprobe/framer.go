package quicprobe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/NullEgress/PQCMap/internal/wireguard"
)

const (
	// MaxInitialDatagramSize is the mandatory client Initial UDP datagram payload size
	// (RFC 9000 §14.1: >= 1200 B; PQCMap pads and caps Initial datagrams at exactly 1200 B).
	MaxInitialDatagramSize = 1200

	// MaxCryptoReassemblyBytes bounds per-level CRYPTO stream reassembly to 256 KiB (SEC-16).
	MaxCryptoReassemblyBytes = 256 * 1024

	// maxCryptoSegments bounds out-of-order CRYPTO fragments to prevent memory fragmentation DoS.
	maxCryptoSegments = 256

	// maxCryptoFramesPerPacket caps CRYPTO frames decoded from a single decrypted QUIC packet.
	maxCryptoFramesPerPacket = 128

	// maxVarint is the largest 62-bit RFC 9000 §16 variable-length integer.
	maxVarint = (uint64(1) << 62) - 1

	// maxCIDLen is the QUIC v1 Connection ID length limit (RFC 9000 §17.2).
	maxCIDLen = 20

	// maxAckRanges caps decoded ACK frame range iterations against CPU-spin packets.
	maxAckRanges = 1024

	// maxTrackedAckPNs caps tracked received packet numbers per encryption level.
	maxTrackedAckPNs = 256

	// maxAckEncodedRanges and maxAckFrameBytes cap outbound ACK frames so Initial
	// (even with a 512 B Retry token) and Handshake packets always fit within 1,200 B.
	maxAckEncodedRanges = 32
	maxAckFrameBytes    = 256

	// maxReasonPhraseLogLen caps sanitized CONNECTION_CLOSE reason phrase length in error strings.
	maxReasonPhraseLogLen = 256
)

type packetType uint8

const (
	packetTypeInitial packetType = iota
	packetTypeZeroRTT
	packetTypeHandshake
	packetTypeRetry
	packetTypeVersionNegotiation
	packetTypeShort
)

var (
	errMalformedVarint  = errors.New("quicprobe: malformed variable-length integer")
	errMalformedPacket  = errors.New("quicprobe: malformed QUIC packet")
	errMalformedFrame   = errors.New("quicprobe: malformed QUIC frame")
	errUnsupportedVer   = errors.New("quicprobe: unsupported QUIC version")
	errOversizedToken   = errors.New("quicprobe: Retry token too large for 1200-byte Initial datagram")
	errProtocolMismatch = errors.New("quicprobe: QUIC protocol mismatch")
)

// appendVarint encodes v using minimal RFC 9000 §16 variable-length integer representation.
func appendVarint(dst []byte, v uint64) ([]byte, error) {
	switch {
	case v < 1<<6:
		return append(dst, byte(v)), nil
	case v < 1<<14:
		return append(dst, byte(0x40|(v>>8)), byte(v)), nil
	case v < 1<<30:
		return append(dst,
			byte(0x80|(v>>24)),
			byte(v>>16),
			byte(v>>8),
			byte(v),
		), nil
	case v <= maxVarint:
		return append(dst,
			byte(0xc0|(v>>56)),
			byte(v>>48),
			byte(v>>40),
			byte(v>>32),
			byte(v>>24),
			byte(v>>16),
			byte(v>>8),
			byte(v),
		), nil
	default:
		return nil, fmt.Errorf("quicprobe: varint value %d exceeds 62-bit limit", v)
	}
}

// varintLen returns the minimal encoded byte length of a valid RFC 9000 §16 varint.
func varintLen(v uint64) int {
	switch {
	case v < 1<<6:
		return 1
	case v < 1<<14:
		return 2
	case v < 1<<30:
		return 4
	default:
		return 8
	}
}

// readVarint decodes one RFC 9000 §16 variable-length integer with strict bounds checks.
func readVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, errMalformedVarint
	}
	prefix := b[0] >> 6
	length := 1 << prefix
	if len(b) < length {
		return 0, 0, errMalformedVarint
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < length; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, length, nil
}

// parsedPacketHeader describes one QUIC packet sliced from a UDP datagram (which may
// contain multiple coalesced QUIC packets per RFC 9000 §12.2).
type parsedPacketHeader struct {
	Type              packetType
	Version           uint32
	DCID              []byte
	SCID              []byte
	Token             []byte   // Initial or Retry token
	SupportedVersions []uint32 // Version Negotiation only
	PNOffset          int      // Offset of protected PN inside Raw
	Raw               []byte   // Exact slice for this packet inside the datagram
}

// parseNextPacket parses the next QUIC packet from datagram starting at index 0, returning
// the parsed packet header and the remaining unparsed bytes in the UDP datagram.
func parseNextPacket(datagram []byte) (parsedPacketHeader, []byte, error) {
	if len(datagram) == 0 {
		return parsedPacketHeader{}, nil, errTruncatedPacket
	}
	first := datagram[0]
	if (first & 0x80) == 0 {
		// Short Header (1-RTT) has no length field and always terminates a datagram.
		return parsedPacketHeader{
			Type: packetTypeShort,
			Raw:  datagram,
		}, nil, nil
	}

	// Long Header requires at least 1 (flags) + 4 (version) + 1 (dcidLen) + 1 (scidLen) = 7 bytes.
	if len(datagram) < 7 {
		return parsedPacketHeader{}, nil, errTruncatedPacket
	}
	ver := binary.BigEndian.Uint32(datagram[1:5])
	off := 5

	dcidLen := int(datagram[off])
	off++
	if off+dcidLen >= len(datagram) {
		return parsedPacketHeader{}, nil, errTruncatedPacket
	}
	dcid := datagram[off : off+dcidLen]
	off += dcidLen

	scidLen := int(datagram[off])
	off++
	if off+scidLen > len(datagram) {
		return parsedPacketHeader{}, nil, errTruncatedPacket
	}
	scid := datagram[off : off+scidLen]
	off += scidLen

	// RFC 9000 §17.2.1: Version Negotiation (Version == 0) consumes the full datagram.
	if ver == 0 {
		rem := datagram[off:]
		if len(rem) == 0 || len(rem)%4 != 0 {
			return parsedPacketHeader{}, nil, errMalformedPacket
		}
		versions := make([]uint32, len(rem)/4)
		for i := range versions {
			versions[i] = binary.BigEndian.Uint32(rem[i*4 : i*4+4])
		}
		return parsedPacketHeader{
			Type:              packetTypeVersionNegotiation,
			Version:           0,
			DCID:              dcid,
			SCID:              scid,
			SupportedVersions: versions,
			Raw:               datagram,
		}, nil, nil
	}

	if ver != quicVersion1 {
		return parsedPacketHeader{}, nil, fmt.Errorf("%w: 0x%08x", errUnsupportedVer, ver)
	}
	if (first & 0x40) == 0 {
		return parsedPacketHeader{}, nil, errMalformedPacket
	}
	if dcidLen > maxCIDLen || scidLen > maxCIDLen {
		return parsedPacketHeader{}, nil, errMalformedPacket
	}

	longType := (first >> 4) & 0x03
	switch longType {
	case 3: // Retry (RFC 9000 §17.2.5) consumes the rest of the datagram.
		rem := datagram[off:]
		if len(rem) <= retryTagSize {
			return parsedPacketHeader{}, nil, errTruncatedPacket
		}
		return parsedPacketHeader{
			Type:    packetTypeRetry,
			Version: ver,
			DCID:    dcid,
			SCID:    scid,
			Token:   rem[:len(rem)-retryTagSize],
			Raw:     datagram,
		}, nil, nil

	case 0, 1, 2: // Initial, 0-RTT, Handshake
		var token []byte
		if longType == 0 {
			tokLen, n, err := readVarint(datagram[off:])
			if err != nil {
				return parsedPacketHeader{}, nil, err
			}
			off += n
			if tokLen > uint64(len(datagram)-off) {
				return parsedPacketHeader{}, nil, errTruncatedPacket
			}
			token = datagram[off : off+int(tokLen)]
			off += int(tokLen)
		}

		pktLen, n, err := readVarint(datagram[off:])
		if err != nil {
			return parsedPacketHeader{}, nil, err
		}
		off += n
		// RFC 9001 §5.4.2: remaining bytes must cover at least 4-byte PN window + 16-byte sample.
		if pktLen < 4+hpSampleLen || pktLen > uint64(len(datagram)-off) {
			return parsedPacketHeader{}, nil, errTruncatedPacket
		}
		pktEnd := off + int(pktLen)
		var pt packetType
		switch longType {
		case 0:
			pt = packetTypeInitial
		case 1:
			pt = packetTypeZeroRTT
		case 2:
			pt = packetTypeHandshake
		}
		return parsedPacketHeader{
			Type:     pt,
			Version:  ver,
			DCID:     dcid,
			SCID:     scid,
			Token:    token,
			PNOffset: off,
			Raw:      datagram[:pktEnd],
		}, datagram[pktEnd:], nil

	default:
		return parsedPacketHeader{}, nil, errMalformedPacket
	}
}

// parsedCryptoFrame represents a single QUIC CRYPTO (0x06) frame.
type parsedCryptoFrame struct {
	Offset uint64
	Data   []byte
}

// parsedCloseFrame represents a QUIC CONNECTION_CLOSE (0x1c or 0x1d) frame.
type parsedCloseFrame struct {
	IsApplication bool
	ErrorCode     uint64
	FrameType     uint64
	Reason        string
}

// parsedFrames aggregates frames extracted from one decrypted QUIC packet payload.
type parsedFrames struct {
	Crypto      []parsedCryptoFrame
	Close       *parsedCloseFrame
	AckEliciting bool
}

// parseFrames decodes QUIC frames inside a decrypted packet payload with strict bounds checks.
func parseFrames(payload []byte) (parsedFrames, error) {
	var out parsedFrames
	off := 0
	for off < len(payload) {
		ftype, n, err := readVarint(payload[off:])
		if err != nil {
			return out, err
		}
		off += n

		switch ftype {
		case 0x00: // PADDING
			for off < len(payload) && payload[off] == 0x00 {
				off++
			}
		case 0x01: // PING
			out.AckEliciting = true
		case 0x02, 0x03: // ACK / ACK_ECN
			if _, n, err = readVarint(payload[off:]); err != nil { // Largest Acknowledged
				return out, err
			}
			off += n
			if _, n, err = readVarint(payload[off:]); err != nil { // ACK Delay
				return out, err
			}
			off += n
			rangeCount, n, err := readVarint(payload[off:])
			if err != nil {
				return out, err
			}
			off += n
			if rangeCount > maxAckRanges {
				return out, errMalformedFrame
			}
			if _, n, err = readVarint(payload[off:]); err != nil { // First ACK Range
				return out, err
			}
			off += n
			for range rangeCount {
				if _, n, err = readVarint(payload[off:]); err != nil { // Gap
					return out, err
				}
				off += n
				if _, n, err = readVarint(payload[off:]); err != nil { // ACK Range Length
					return out, err
				}
				off += n
			}
			if ftype == 0x03 {
				for range 3 { // ECT0, ECT1, ECN-CE
					if _, n, err = readVarint(payload[off:]); err != nil {
						return out, err
					}
					off += n
				}
			}
		case 0x06: // CRYPTO
			out.AckEliciting = true
			if len(out.Crypto) >= maxCryptoFramesPerPacket {
				return out, fmt.Errorf("%w: QUIC packet exceeded %d CRYPTO frames", wireguard.ErrReadLimitExceeded, maxCryptoFramesPerPacket)
			}
			cOff, n, err := readVarint(payload[off:])
			if err != nil {
				return out, err
			}
			off += n
			cLen, n, err := readVarint(payload[off:])
			if err != nil {
				return out, err
			}
			off += n
			if cLen > uint64(len(payload)-off) {
				return out, errMalformedFrame
			}
			data := make([]byte, int(cLen))
			copy(data, payload[off:off+int(cLen)])
			off += int(cLen)
			out.Crypto = append(out.Crypto, parsedCryptoFrame{
				Offset: cOff,
				Data:   data,
			})
		case 0x07: // NEW_TOKEN
			out.AckEliciting = true
			tLen, n, err := readVarint(payload[off:])
			if err != nil {
				return out, err
			}
			off += n
			if tLen > uint64(len(payload)-off) {
				return out, errMalformedFrame
			}
			off += int(tLen)
		case 0x10, 0x12, 0x13, 0x14, 0x16, 0x17, 0x19: // Single-varint transport frames
			out.AckEliciting = true
			if _, n, err = readVarint(payload[off:]); err != nil {
				return out, err
			}
			off += n
		case 0x11, 0x15: // Two-varint transport frames
			out.AckEliciting = true
			for range 2 {
				if _, n, err = readVarint(payload[off:]); err != nil {
					return out, err
				}
				off += n
			}
		case 0x18: // NEW_CONNECTION_ID
			out.AckEliciting = true
			if _, n, err = readVarint(payload[off:]); err != nil { // Sequence Number
				return out, err
			}
			off += n
			if _, n, err = readVarint(payload[off:]); err != nil { // Retire Prior To
				return out, err
			}
			off += n
			if off >= len(payload) {
				return out, errMalformedFrame
			}
			cidLen := int(payload[off])
			off++
			if cidLen > maxCIDLen || off+cidLen+16 > len(payload) {
				return out, errMalformedFrame
			}
			off += cidLen + 16
		case 0x1a, 0x1b: // PATH_CHALLENGE / PATH_RESPONSE
			out.AckEliciting = true
			if off+8 > len(payload) {
				return out, errMalformedFrame
			}
			off += 8
		case 0x1c, 0x1d: // CONNECTION_CLOSE
			errCode, n, err := readVarint(payload[off:])
			if err != nil {
				return out, err
			}
			off += n
			var frameType uint64
			if ftype == 0x1c {
				frameType, n, err = readVarint(payload[off:])
				if err != nil {
					return out, err
				}
				off += n
			}
			reasonLen, n, err := readVarint(payload[off:])
			if err != nil {
				return out, err
			}
			off += n
			if reasonLen > uint64(len(payload)-off) {
				return out, errMalformedFrame
			}
			reason := sanitizeReasonPhrase(payload[off : off+int(reasonLen)])
			off += int(reasonLen)
			out.Close = &parsedCloseFrame{
				IsApplication: ftype == 0x1d,
				ErrorCode:     errCode,
				FrameType:     frameType,
				Reason:        reason,
			}
		case 0x1e: // HANDSHAKE_DONE
			out.AckEliciting = true
		default:
			return out, fmt.Errorf("%w: unsupported frame type 0x%x", errMalformedFrame, ftype)
		}
	}
	return out, nil
}

// sanitizeReasonPhrase returns a printable ASCII summary bounded to maxReasonPhraseLogLen.
func sanitizeReasonPhrase(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	limit := min(len(b), maxReasonPhraseLogLen)
	var sb strings.Builder
	sb.Grow(limit)
	for i := range limit {
		c := b[i]
		if c >= 0x20 && c <= 0x7e {
			sb.WriteByte(c)
		} else {
			sb.WriteByte(' ')
		}
	}
	return strings.TrimSpace(sb.String())
}

// appendCryptoFrame appends a QUIC CRYPTO (0x06) frame to dst.
func appendCryptoFrame(dst []byte, offset uint64, data []byte) ([]byte, error) {
	dst = append(dst, 0x06)
	var err error
	dst, err = appendVarint(dst, offset)
	if err != nil {
		return nil, err
	}
	dst, err = appendVarint(dst, uint64(len(data)))
	if err != nil {
		return nil, err
	}
	return append(dst, data...), nil
}

// appendConnectionCloseFrame appends a QUIC transport CONNECTION_CLOSE (0x1c) frame.
func appendConnectionCloseFrame(dst []byte, errCode, frameType uint64, reason string) ([]byte, error) {
	dst = append(dst, 0x1c)
	var err error
	dst, err = appendVarint(dst, errCode)
	if err != nil {
		return nil, err
	}
	dst, err = appendVarint(dst, frameType)
	if err != nil {
		return nil, err
	}
	dst, err = appendVarint(dst, uint64(len(reason)))
	if err != nil {
		return nil, err
	}
	return append(dst, reason...), nil
}

// ackTracker records received packet numbers for one encryption level and encodes RFC 9000 §19.3 ACK frames.
type ackTracker struct {
	received  []uint64 // sorted ascending, deduplicated
	largestPN int64
}

func newAckTracker() *ackTracker {
	return &ackTracker{largestPN: -1}
}

func (a *ackTracker) Record(pn uint64) {
	if int64(pn) > a.largestPN {
		a.largestPN = int64(pn)
	}
	idx, found := slices.BinarySearch(a.received, pn)
	if found {
		return
	}
	if len(a.received) >= maxTrackedAckPNs {
		// Drop the oldest tracked PN to keep memory bounded while preserving newest ranges.
		if idx == 0 {
			return
		}
		copy(a.received, a.received[1:idx])
		a.received[idx-1] = pn
		return
	}
	a.received = slices.Insert(a.received, idx, pn)
}

func (a *ackTracker) HasPackets() bool {
	return len(a.received) > 0
}

// AppendAckFrame encodes an RFC 9000 §19.3 ACK (0x02) frame covering at most the newest
// maxAckEncodedRanges (32) ranges bounded strictly to maxAckFrameBytes (256 B) so Initial
// and Handshake packets always fit within MaxInitialDatagramSize (1,200 B).
func (a *ackTracker) AppendAckFrame(dst []byte) ([]byte, error) {
	if len(a.received) == 0 {
		return dst, nil
	}
	type pnRange struct {
		low  uint64
		high uint64
	}
	// Build contiguous descending ranges from newest downward, capped at maxAckEncodedRanges.
	ranges := make([]pnRange, 0, min(len(a.received), maxAckEncodedRanges))
	hi := a.received[len(a.received)-1]
	lo := hi
	for i := len(a.received) - 2; i >= 0; i-- {
		pn := a.received[i]
		if pn+1 == lo {
			lo = pn
		} else {
			ranges = append(ranges, pnRange{low: lo, high: hi})
			if len(ranges) >= maxAckEncodedRanges {
				break
			}
			hi = pn
			lo = pn
		}
	}
	if len(ranges) < maxAckEncodedRanges {
		ranges = append(ranges, pnRange{low: lo, high: hi})
	}

	// Trim oldest additional ranges so the encoded ACK frame never exceeds maxAckFrameBytes.
	// Since maxAckEncodedRanges-1 == 31 < 64, ACK Range Count is always a 1-byte varint.
	baseLen := 1 + varintLen(ranges[0].high) + 1 + 1 + varintLen(ranges[0].high-ranges[0].low)
	included := 1
	totalLen := baseLen
	prevLow := ranges[0].low
	for i := 1; i < len(ranges); i++ {
		gap := prevLow - ranges[i].high - 2
		rLen := ranges[i].high - ranges[i].low
		addLen := varintLen(gap) + varintLen(rLen)
		if totalLen+addLen > maxAckFrameBytes {
			break
		}
		totalLen += addLen
		prevLow = ranges[i].low
		included++
	}
	ranges = ranges[:included]

	dst = append(dst, 0x02) // ACK without ECN
	var err error
	dst, err = appendVarint(dst, ranges[0].high) // Largest Acknowledged
	if err != nil {
		return nil, err
	}
	dst, err = appendVarint(dst, 0) // ACK Delay
	if err != nil {
		return nil, err
	}
	dst, err = appendVarint(dst, uint64(len(ranges)-1)) // ACK Range Count
	if err != nil {
		return nil, err
	}
	dst, err = appendVarint(dst, ranges[0].high-ranges[0].low) // First ACK Range
	if err != nil {
		return nil, err
	}
	prevLow = ranges[0].low
	for _, r := range ranges[1:] {
		// RFC 9000 §19.3.1: Gap = smallest_of_prev - largest_of_next - 2
		gap := prevLow - r.high - 2
		dst, err = appendVarint(dst, gap)
		if err != nil {
			return nil, err
		}
		dst, err = appendVarint(dst, r.high-r.low)
		if err != nil {
			return nil, err
		}
		prevLow = r.low
	}
	return dst, nil
}

// cryptoRange tracks one contiguous buffered byte range [start, end) inside cryptoReassembler.buf.
type cryptoRange struct {
	start uint64
	end   uint64
}

// cryptoReassembler reassembles out-of-order QUIC CRYPTO frames per encryption level using a
// bounded flat buffer and sorted disjoint ranges with a hard 256 KiB stream cap (SEC-16) and
// a 2x cumulative input byte cap, eliminating O(N^2) segment reallocation/copy DoS.
type cryptoReassembler struct {
	nextOffset    uint64
	maxBytes      uint64
	maxInputBytes uint64
	totalInput    uint64
	buf           []byte
	ranges        []cryptoRange // sorted ascending, non-overlapping & non-adjacent, ranges[0].start > nextOffset
}

func newCryptoReassembler(maxBytes uint64) *cryptoReassembler {
	if maxBytes == 0 {
		maxBytes = MaxCryptoReassemblyBytes
	}
	maxInput := maxBytes * 2
	if maxInput < maxBytes {
		maxInput = maxBytes
	}
	return &cryptoReassembler{
		maxBytes:      maxBytes,
		maxInputBytes: maxInput,
	}
}

// Add inserts a CRYPTO frame fragment and returns any newly contiguous bytes starting at
// the current stream read offset.
func (r *cryptoReassembler) Add(offset uint64, data []byte) ([]byte, error) {
	if offset > r.maxBytes || uint64(len(data)) > r.maxBytes-offset {
		return nil, fmt.Errorf("%w: QUIC CRYPTO stream offset %d + len %d exceeds %d-byte cap",
			wireguard.ErrReadLimitExceeded, offset, len(data), r.maxBytes)
	}
	inputCost := uint64(len(data))
	if inputCost == 0 {
		inputCost = 1
	}
	if inputCost > r.maxInputBytes-r.totalInput {
		return nil, fmt.Errorf("%w: QUIC CRYPTO cumulative input bytes exceeded %d-byte cap",
			wireguard.ErrReadLimitExceeded, r.maxInputBytes)
	}
	r.totalInput += inputCost
	if len(data) == 0 {
		return nil, nil
	}
	end := offset + uint64(len(data))
	if end <= r.nextOffset {
		// Entirely duplicate/already-delivered bytes.
		return nil, nil
	}
	if offset < r.nextOffset {
		trim := r.nextOffset - offset
		data = data[trim:]
		offset = r.nextOffset
	}

	// Fast path: in-order contiguous delivery that does not reach any buffered range.
	if offset == r.nextOffset && (len(r.ranges) == 0 || end < r.ranges[0].start) {
		ready := make([]byte, len(data))
		copy(ready, data)
		r.nextOffset = end
		return ready, nil
	}

	// Find first buffered range starting strictly after offset.
	idx := sort.Search(len(r.ranges), func(i int) bool {
		return r.ranges[i].start > offset
	})
	// O(1)/O(log S) zero-alloc short-circuit for fully covered sub-ranges.
	if idx > 0 && r.ranges[idx-1].end >= end {
		return nil, nil
	}

	r.ensureBuffer(end)
	r.insertRange(offset, end, data, idx)

	if len(r.ranges) > maxCryptoSegments {
		return nil, fmt.Errorf("%w: QUIC CRYPTO out-of-order segments (%d) exceeded cap (%d)",
			wireguard.ErrReadLimitExceeded, len(r.ranges), maxCryptoSegments)
	}

	// Drain contiguous prefix starting at r.nextOffset (adjacent ranges are already coalesced).
	if len(r.ranges) > 0 && r.ranges[0].start == r.nextOffset {
		drainEnd := r.ranges[0].end
		ready := make([]byte, drainEnd-r.nextOffset)
		copy(ready, r.buf[r.nextOffset:drainEnd])
		r.nextOffset = drainEnd
		r.ranges = r.ranges[1:]
		if len(r.ranges) == 0 && r.nextOffset == r.maxBytes {
			r.buf = nil
		}
		return ready, nil
	}
	return nil, nil
}

func (r *cryptoReassembler) ensureBuffer(end uint64) {
	need := int(end)
	if len(r.buf) >= need {
		return
	}
	if cap(r.buf) >= need {
		r.buf = r.buf[:need]
		return
	}
	newCap := max(cap(r.buf)*2, 4096)
	if newCap < need {
		newCap = need
	}
	if uint64(newCap) > r.maxBytes {
		newCap = int(r.maxBytes)
	}
	nb := make([]byte, need, newCap)
	copy(nb, r.buf)
	r.buf = nb
}

func (r *cryptoReassembler) insertRange(offset, end uint64, data []byte, idx int) {
	startIdx := idx
	if startIdx > 0 && r.ranges[startIdx-1].end >= offset {
		startIdx--
	}

	// Write only uncovered gaps into r.buf, preserving existing bytes on overlap.
	cur := offset
	i := startIdx
	for ; i < len(r.ranges) && r.ranges[i].start <= end; i++ {
		if r.ranges[i].start > cur {
			copy(r.buf[cur:r.ranges[i].start], data[cur-offset:r.ranges[i].start-offset])
		}
		if r.ranges[i].end > cur {
			cur = r.ranges[i].end
		}
	}
	if cur < end {
		copy(r.buf[cur:end], data[cur-offset:end-offset])
	}

	merged := cryptoRange{start: offset, end: end}
	if startIdx < i {
		if r.ranges[startIdx].start < merged.start {
			merged.start = r.ranges[startIdx].start
		}
		if r.ranges[i-1].end > merged.end {
			merged.end = r.ranges[i-1].end
		}
	}

	switch {
	case startIdx == i:
		r.ranges = slices.Insert(r.ranges, startIdx, merged)
	case i == startIdx+1:
		r.ranges[startIdx] = merged
	default:
		r.ranges[startIdx] = merged
		r.ranges = append(r.ranges[:startIdx+1], r.ranges[i:]...)
	}
}

// buildInitialPacket builds and encrypts one QUIC v1 Initial packet. If padTo > 0, PADDING
// frames (0x00) are appended to plaintext so the encrypted wire packet has exact length padTo.
func buildInitialPacket(
	prot *packetProtector,
	dcid, scid, token []byte,
	pn uint64,
	pnLen int,
	plaintext []byte,
	padTo int,
) ([]byte, error) {
	if len(dcid) > maxCIDLen || len(scid) > maxCIDLen {
		return nil, errMalformedPacket
	}
	if pnLen < 1 || pnLen > 4 {
		return nil, fmt.Errorf("quicprobe: invalid PN length %d", pnLen)
	}

	prefixLen := 1 + 4 + 1 + len(dcid) + 1 + len(scid) + varintLen(uint64(len(token))) + len(token)

	pay := plaintext
	if padTo > 0 {
		// Determine exact payload length so prefix + varint(lenField) + pnLen + len(pay) + 16 == padTo.
		// Try 2-byte length varint first (covers 64..16383, which always includes 1200-byte Initials),
		// falling back to 1-byte or 4-byte if needed.
		targetPayLen := -1
		for _, lenVarintBytes := range []int{1, 2, 4} {
			rem := padTo - prefixLen - lenVarintBytes
			if rem < pnLen+aeadTagSize {
				continue
			}
			if varintLen(uint64(rem)) != lenVarintBytes {
				continue
			}
			candPayLen := rem - pnLen - aeadTagSize
			if candPayLen >= len(plaintext) {
				targetPayLen = candPayLen
				break
			}
		}
		if targetPayLen < 0 {
			return nil, fmt.Errorf("quicprobe: Initial packet (%d B plaintext + %d B prefix) cannot fit in %d B datagram",
				len(plaintext), prefixLen, padTo)
		}
		if targetPayLen > len(plaintext) {
			padded := make([]byte, targetPayLen)
			copy(padded, plaintext)
			pay = padded
		}
	}

	// Ensure RFC 9001 §5.4.2 minimum 4-byte PN+plaintext window for HP sampling.
	if pnLen+len(pay) < 4 {
		padded := make([]byte, 4-pnLen)
		copy(padded, pay)
		pay = padded
	}

	lengthField := uint64(pnLen + len(pay) + aeadTagSize)
	hdr := make([]byte, 0, prefixLen+varintLen(lengthField)+pnLen)
	hdr = append(hdr, 0xc0|byte(pnLen-1)) // Long Header, Fixed=1, Type=Initial (00)
	hdr = binary.BigEndian.AppendUint32(hdr, quicVersion1)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, byte(len(scid)))
	hdr = append(hdr, scid...)
	var err error
	hdr, err = appendVarint(hdr, uint64(len(token)))
	if err != nil {
		return nil, err
	}
	hdr = append(hdr, token...)
	hdr, err = appendVarint(hdr, lengthField)
	if err != nil {
		return nil, err
	}
	pnOffset := len(hdr)
	hdr, err = encodePacketNumber(hdr, pn, pnLen)
	if err != nil {
		return nil, err
	}
	return prot.protectPacket(hdr, pay, pnOffset, pn)
}

// buildInitialFlight segments cryptoData starting at baseOffset into one or more QUIC v1
// Initial packets, each padded with PADDING frames to strictly MaxInitialDatagramSize (1,200 B).
func buildInitialFlight(
	prot *packetProtector,
	dcid, scid, token []byte,
	startPN uint64,
	baseOffset uint64,
	cryptoData []byte,
) (datagrams [][]byte, nextPN uint64, totalBytes int, err error) {
	if len(cryptoData) == 0 {
		return nil, startPN, 0, nil
	}
	const pnLen = 2
	prefixLen := 1 + 4 + 1 + len(dcid) + 1 + len(scid) + varintLen(uint64(len(token))) + len(token)
	// For a 1,200-byte datagram, Length varint is always 2 bytes (64..16383).
	const lenVarintBytes = 2
	maxPlaintext := MaxInitialDatagramSize - prefixLen - lenVarintBytes - pnLen - aeadTagSize
	if maxPlaintext < 128 {
		return nil, startPN, 0, errOversizedToken
	}

	pn := startPN
	pos := 0
	for pos < len(cryptoData) {
		streamOff := baseOffset + uint64(pos)
		frameHdrFixed := 1 + varintLen(streamOff) // type 0x06 + offset varint
		avail := maxPlaintext - frameHdrFixed
		if avail < 4 {
			return nil, startPN, 0, errOversizedToken
		}

		// Account for length varint (1 byte if chunk < 64, 2 bytes if 64..16383).
		chunkLen := min(len(cryptoData)-pos, avail-2)
		if chunkLen < 64 && avail-1 >= 1 {
			chunkLen = min(len(cryptoData)-pos, min(63, avail-1))
		}
		if chunkLen <= 0 {
			return nil, startPN, 0, errOversizedToken
		}

		frame, ferr := appendCryptoFrame(nil, streamOff, cryptoData[pos:pos+chunkLen])
		if ferr != nil {
			return nil, startPN, 0, ferr
		}
		pkt, perr := buildInitialPacket(prot, dcid, scid, token, pn, pnLen, frame, MaxInitialDatagramSize)
		if perr != nil {
			return nil, startPN, 0, perr
		}
		datagrams = append(datagrams, pkt)
		totalBytes += len(pkt)
		pn++
		pos += chunkLen
	}
	return datagrams, pn, totalBytes, nil
}

// buildHandshakePacket builds and encrypts one QUIC v1 Handshake packet.
func buildHandshakePacket(
	prot *packetProtector,
	dcid, scid []byte,
	pn uint64,
	pnLen int,
	plaintext []byte,
) ([]byte, error) {
	if len(dcid) > maxCIDLen || len(scid) > maxCIDLen {
		return nil, errMalformedPacket
	}
	if pnLen < 1 || pnLen > 4 {
		return nil, fmt.Errorf("quicprobe: invalid PN length %d", pnLen)
	}
	pay := plaintext
	if pnLen+len(pay) < 4 {
		padded := make([]byte, 4-pnLen)
		copy(padded, pay)
		pay = padded
	}

	lengthField := uint64(pnLen + len(pay) + aeadTagSize)
	hdr := make([]byte, 0, 7+len(dcid)+len(scid)+varintLen(lengthField)+pnLen)
	hdr = append(hdr, 0xe0|byte(pnLen-1)) // Long Header, Fixed=1, Type=Handshake (10)
	hdr = binary.BigEndian.AppendUint32(hdr, quicVersion1)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, byte(len(scid)))
	hdr = append(hdr, scid...)
	var err error
	hdr, err = appendVarint(hdr, lengthField)
	if err != nil {
		return nil, err
	}
	pnOffset := len(hdr)
	hdr, err = encodePacketNumber(hdr, pn, pnLen)
	if err != nil {
		return nil, err
	}
	return prot.protectPacket(hdr, pay, pnOffset, pn)
}

// encodeClientTransportParameters builds minimal RFC 9000 §18.2 client transport parameters
// required for real-world QUIC v1 servers (Go tls.QUICServer, Cloudflare, nginx, Caddy, Quinn).
func encodeClientTransportParameters(scid []byte) []byte {
	var out []byte
	appendTPVarint := func(id, val uint64) {
		var valBuf []byte
		valBuf, _ = appendVarint(valBuf, val)
		out, _ = appendVarint(out, id)
		out, _ = appendVarint(out, uint64(len(valBuf)))
		out = append(out, valBuf...)
	}
	appendTPBytes := func(id uint64, val []byte) {
		out, _ = appendVarint(out, id)
		out, _ = appendVarint(out, uint64(len(val)))
		out = append(out, val...)
	}

	appendTPVarint(0x01, 10000)                // max_idle_timeout = 10s
	appendTPVarint(0x03, MaxInitialDatagramSize) // max_udp_payload_size = 1200
	appendTPVarint(0x04, 65536)                // initial_max_data = 64 KiB
	appendTPVarint(0x05, 16384)                // initial_max_stream_data_bidi_local
	appendTPVarint(0x06, 16384)                // initial_max_stream_data_bidi_remote
	appendTPVarint(0x07, 16384)                // initial_max_stream_data_uni
	appendTPVarint(0x08, 4)                    // initial_max_streams_bidi
	appendTPVarint(0x09, 4)                    // initial_max_streams_uni
	appendTPBytes(0x0c, nil)                   // disable_active_migration
	appendTPBytes(0x0f, scid)                  // initial_source_connection_id (required by RFC 9000 §7.3)
	return out
}
