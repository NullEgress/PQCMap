// Package quicwire implements pure Go 1.27 QUIC v1 (RFC 9000 / RFC 9001) wire framing,
// packet/header protection, Retry Integrity Tag authentication, and transport parameter
// encoding shared across PQCMap clients and lab servers.
package quicwire

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// Version1 is the QUIC version 1 wire identifier (RFC 9000 §15).
	Version1 uint32 = 0x00000001

	// AEADTagSize is the authentication tag size for all TLS 1.3 QUIC AEAD suites.
	AEADTagSize = 16

	// HPSampleLen is the RFC 9001 §5.4.2 header protection sample length.
	HPSampleLen = 16

	// RetryTagSize is the RFC 9001 §5.8 Retry Integrity Tag length.
	RetryTagSize = 16

	// MaxPacketNumber is the maximum 62-bit QUIC packet number (RFC 9000 §12.3).
	MaxPacketNumber = (int64(1) << 62) - 1
)

// RFC 9001 §5.2 QUIC v1 Initial salt.
var initialSaltV1 = [20]byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

// RFC 9001 §5.8 QUIC v1 Retry Integrity Tag fixed AES-128-GCM key and nonce.
var (
	retryKeyV1 = [16]byte{
		0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
		0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
	}
	retryNonceV1 = [12]byte{
		0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2,
		0x23, 0x98, 0x25, 0xbb,
	}
)

var (
	ErrUnsupportedCipherSuite = errors.New("quicwire: unsupported TLS 1.3 cipher suite")
	ErrTruncatedPacket        = errors.New("quicwire: truncated QUIC packet")
	ErrInvalidHeaderBits      = errors.New("quicwire: invalid QUIC header reserved bits")
	ErrPacketDecryptFailed    = errors.New("quicwire: packet AEAD decryption failed")
	ErrInvalidRetryTag        = errors.New("quicwire: invalid RFC 9001 Retry Integrity Tag")
)

// PacketProtector holds RFC 9001 packet protection (AEAD + IV) and header protection
// keys for one direction and encryption level.
type PacketProtector struct {
	suite uint16
	aead  cipher.AEAD
	iv    [12]byte
	hpKey []byte
	hpAES cipher.Block // non-nil for AES-128-GCM and AES-256-GCM; nil for ChaCha20-Poly1305
}

// InitialSecretPair holds client and server Initial secrets and packet protectors
// derived from a QUIC v1 Destination Connection ID per RFC 9001 §5.2.
type InitialSecretPair struct {
	InitialSecret []byte
	ClientSecret  []byte
	ServerSecret  []byte
	Client        *PacketProtector
	Server        *PacketProtector
}

// HKDFExpandLabel implements RFC 8446 §7.1 / RFC 9001 §5.1 HKDF-Expand-Label
// with the mandatory "tls13 " prefix and optional context.
func HKDFExpandLabel(hashFn func() hash.Hash, secret []byte, label string, context []byte, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	if length < 0 || length > 0xffff || len(fullLabel) > 0xff || len(context) > 0xff {
		return nil, errors.New("quicwire: invalid HKDF-Expand-Label parameters")
	}
	info := make([]byte, 0, 2+1+len(fullLabel)+1+len(context))
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	return hkdf.Expand(hashFn, secret, string(info), length)
}

// DeriveInitialSecrets derives RFC 9001 §5.2 QUIC v1 client and server Initial secrets
// and AES-128-GCM packet/header protectors from dcid.
func DeriveInitialSecrets(dcid []byte) (*InitialSecretPair, error) {
	initialSecret, err := hkdf.Extract(sha256.New, dcid, initialSaltV1[:])
	if err != nil {
		return nil, fmt.Errorf("derive initial secret: %w", err)
	}
	clientSecret, err := HKDFExpandLabel(sha256.New, initialSecret, "client in", nil, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("derive client initial secret: %w", err)
	}
	serverSecret, err := HKDFExpandLabel(sha256.New, initialSecret, "server in", nil, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("derive server initial secret: %w", err)
	}
	clientProt, err := NewPacketProtector(tls.TLS_AES_128_GCM_SHA256, clientSecret)
	if err != nil {
		return nil, err
	}
	serverProt, err := NewPacketProtector(tls.TLS_AES_128_GCM_SHA256, serverSecret)
	if err != nil {
		return nil, err
	}
	return &InitialSecretPair{
		InitialSecret: initialSecret,
		ClientSecret:  clientSecret,
		ServerSecret:  serverSecret,
		Client:        clientProt,
		Server:        serverProt,
	}, nil
}

// NewPacketProtector derives RFC 9001 §5.1 packet protection (quic key, quic iv) and
// header protection (quic hp) keys for any of the 3 standard TLS 1.3 cipher suites.
func NewPacketProtector(suite uint16, secret []byte) (*PacketProtector, error) {
	var (
		hashFn func() hash.Hash
		keyLen int
		hpLen  int
		isAES  bool
	)
	switch suite {
	case tls.TLS_AES_128_GCM_SHA256:
		hashFn = sha256.New
		keyLen = 16
		hpLen = 16
		isAES = true
	case tls.TLS_AES_256_GCM_SHA384:
		hashFn = sha512.New384
		keyLen = 32
		hpLen = 32
		isAES = true
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		hashFn = sha256.New
		keyLen = chacha20poly1305.KeySize
		hpLen = chacha20.KeySize
		isAES = false
	default:
		return nil, fmt.Errorf("%w: 0x%04x", ErrUnsupportedCipherSuite, suite)
	}

	key, err := HKDFExpandLabel(hashFn, secret, "quic key", nil, keyLen)
	if err != nil {
		return nil, fmt.Errorf("derive quic key: %w", err)
	}
	iv, err := HKDFExpandLabel(hashFn, secret, "quic iv", nil, 12)
	if err != nil {
		return nil, fmt.Errorf("derive quic iv: %w", err)
	}
	hpKey, err := HKDFExpandLabel(hashFn, secret, "quic hp", nil, hpLen)
	if err != nil {
		return nil, fmt.Errorf("derive quic hp: %w", err)
	}

	p := &PacketProtector{
		suite: suite,
		hpKey: hpKey,
	}
	copy(p.iv[:], iv)

	if isAES {
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, fmt.Errorf("init AES cipher: %w", err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("init AES-GCM: %w", err)
		}
		hpBlock, err := aes.NewCipher(hpKey)
		if err != nil {
			return nil, fmt.Errorf("init AES header protection: %w", err)
		}
		p.aead = aead
		p.hpAES = hpBlock
	} else {
		aead, err := chacha20poly1305.New(key)
		if err != nil {
			return nil, fmt.Errorf("init ChaCha20-Poly1305: %w", err)
		}
		p.aead = aead
	}
	return p, nil
}

// BuildNonce constructs the 12-byte RFC 9001 §5.3 AEAD nonce by XORing iv with the
// big-endian 62-bit packet number left-padded with zeros.
func (p *PacketProtector) BuildNonce(pn uint64) [12]byte {
	var nonce [12]byte
	if p != nil {
		copy(nonce[:], p.iv[:])
	}
	var pnBuf [8]byte
	binary.BigEndian.PutUint64(pnBuf[:], pn)
	for i := range 8 {
		nonce[4+i] ^= pnBuf[i]
	}
	return nonce
}

// HeaderProtectionMask computes the 5-byte RFC 9001 §5.4 header protection mask from a
// 16-byte sample slice.
func (p *PacketProtector) HeaderProtectionMask(sample []byte) ([5]byte, error) {
	var mask [5]byte
	if p == nil || (p.hpAES == nil && len(p.hpKey) == 0) {
		return mask, errors.New("quicwire: nil packet protector")
	}
	if len(sample) != HPSampleLen {
		return mask, ErrTruncatedPacket
	}
	if p.hpAES != nil {
		var blockOut [aes.BlockSize]byte
		p.hpAES.Encrypt(blockOut[:], sample)
		copy(mask[:], blockOut[:5])
		return mask, nil
	}
	// RFC 9001 §5.4.4: ChaCha20 Header Protection.
	// counter = sample[0..3] (little-endian uint32), nonce = sample[4..15] (12 bytes).
	counter := binary.LittleEndian.Uint32(sample[0:4])
	stream, err := chacha20.NewUnauthenticatedCipher(p.hpKey, sample[4:16])
	if err != nil {
		return mask, fmt.Errorf("init ChaCha20 HP: %w", err)
	}
	stream.SetCounter(counter)
	stream.XORKeyStream(mask[:], mask[:])
	return mask, nil
}

// ProtectPacket encrypts plaintext with AEAD using hdr (which must end with the pnLen-byte
// unprotected packet number starting at pnOffset) as AAD, then applies RFC 9001 §5.4 header
// protection and returns the complete wire packet.
func (p *PacketProtector) ProtectPacket(hdr, plaintext []byte, pnOffset int, pn uint64) ([]byte, error) {
	if p == nil || p.aead == nil {
		return nil, errors.New("quicwire: nil packet protector")
	}
	if pn > uint64(MaxPacketNumber) {
		return nil, fmt.Errorf("quicwire: packet number %d exceeds 62-bit limit", pn)
	}
	if pnOffset < 1 || pnOffset >= len(hdr) {
		return nil, ErrTruncatedPacket
	}
	pnLen := len(hdr) - pnOffset
	if pnLen < 1 || pnLen > 4 {
		return nil, fmt.Errorf("quicwire: invalid packet number length %d", pnLen)
	}
	// RFC 9001 §5.4.2: packet must contain at least 4 bytes starting at pnOffset plus 16-byte sample.
	if pnLen+len(plaintext)+AEADTagSize < 4+HPSampleLen {
		return nil, ErrTruncatedPacket
	}

	nonce := p.BuildNonce(pn)
	out := make([]byte, len(hdr), len(hdr)+len(plaintext)+AEADTagSize)
	copy(out, hdr)
	out = p.aead.Seal(out, nonce[:], plaintext, hdr)

	sampleOffset := pnOffset + 4
	if sampleOffset+HPSampleLen > len(out) {
		return nil, ErrTruncatedPacket
	}
	mask, err := p.HeaderProtectionMask(out[sampleOffset : sampleOffset+HPSampleLen])
	if err != nil {
		return nil, err
	}

	if (out[0] & 0x80) != 0 {
		out[0] ^= mask[0] & 0x0f
	} else {
		out[0] ^= mask[0] & 0x1f
	}
	for i := range pnLen {
		out[pnOffset+i] ^= mask[1+i]
	}
	return out, nil
}

// UnprotectPacket removes RFC 9001 §5.4 header protection from a copy of pkt, decodes the
// full packet number relative to largestPN (-1 if none received yet), verifies reserved header
// bits, and AEAD-decrypts the payload. It never mutates the caller's slice.
func (p *PacketProtector) UnprotectPacket(pkt []byte, pnOffset int, largestPN int64) (plaintext []byte, pn uint64, unprotectedHdr []byte, err error) {
	if p == nil || p.aead == nil {
		return nil, 0, nil, errors.New("quicwire: nil packet protector")
	}
	if pnOffset < 1 || pnOffset > len(pkt) {
		return nil, 0, nil, ErrTruncatedPacket
	}
	sampleOffset := pnOffset + 4
	if sampleOffset < pnOffset || sampleOffset+HPSampleLen > len(pkt) {
		return nil, 0, nil, ErrTruncatedPacket
	}

	mask, err := p.HeaderProtectionMask(pkt[sampleOffset : sampleOffset+HPSampleLen])
	if err != nil {
		return nil, 0, nil, err
	}

	isLong := (pkt[0] & 0x80) != 0
	firstByte := pkt[0]
	if isLong {
		firstByte ^= mask[0] & 0x0f
	} else {
		firstByte ^= mask[0] & 0x1f
	}

	pnLen := int(firstByte&0x03) + 1
	payloadOffset := pnOffset + pnLen
	if payloadOffset+AEADTagSize > len(pkt) {
		return nil, 0, nil, ErrTruncatedPacket
	}

	// Copy header up to end of PN and unmask PN bytes.
	hdr := make([]byte, payloadOffset)
	copy(hdr, pkt[:payloadOffset])
	hdr[0] = firstByte
	var truncatedPN uint32
	for i := range pnLen {
		b := hdr[pnOffset+i] ^ mask[1+i]
		hdr[pnOffset+i] = b
		truncatedPN = (truncatedPN << 8) | uint32(b)
	}

	// RFC 9000 §17.2 / §17.3: reserved bits must be zero after removing header protection.
	if isLong && (firstByte&0x0c) != 0 {
		return nil, 0, nil, ErrInvalidHeaderBits
	}
	if !isLong && (firstByte&0x18) != 0 {
		return nil, 0, nil, ErrInvalidHeaderBits
	}

	pn, err = DecodePacketNumber(largestPN, truncatedPN, uint(pnLen*8))
	if err != nil {
		return nil, 0, nil, err
	}

	nonce := p.BuildNonce(pn)
	plaintext, err = p.aead.Open(nil, nonce[:], pkt[payloadOffset:], hdr)
	if err != nil {
		return nil, 0, nil, ErrPacketDecryptFailed
	}
	return plaintext, pn, hdr, nil
}

// DecodePacketNumber implements RFC 9000 Appendix A.3 packet number reconstruction.
// largestPN must be -1 when no packet has been received in this packet number space yet.
func DecodePacketNumber(largestPN int64, truncatedPN uint32, pnBits uint) (uint64, error) {
	if pnBits != 8 && pnBits != 16 && pnBits != 24 && pnBits != 32 {
		return 0, fmt.Errorf("quicwire: invalid packet number bit width %d", pnBits)
	}
	if largestPN < -1 || largestPN > MaxPacketNumber {
		return 0, fmt.Errorf("quicwire: out-of-range largestPN %d", largestPN)
	}
	expectedPN := largestPN + 1
	pnWin := int64(1) << pnBits
	pnHwin := pnWin / 2
	pnMask := pnWin - 1

	candidatePN := (expectedPN &^ pnMask) | (int64(truncatedPN) & pnMask)
	if candidatePN <= expectedPN-pnHwin && candidatePN < (int64(1)<<62)-pnWin {
		return uint64(candidatePN + pnWin), nil
	}
	if candidatePN > expectedPN+pnHwin && candidatePN >= pnWin {
		return uint64(candidatePN - pnWin), nil
	}
	if candidatePN < 0 || candidatePN > MaxPacketNumber {
		return 0, fmt.Errorf("quicwire: decoded packet number %d out of range", candidatePN)
	}
	return uint64(candidatePN), nil
}

// ComputeRetryIntegrityTag computes the 16-byte RFC 9001 §5.8 Retry Integrity Tag for a
// QUIC v1 Retry packet (retryWithoutTag must exclude the trailing 16-byte tag).
func ComputeRetryIntegrityTag(origDCID, retryWithoutTag []byte) ([RetryTagSize]byte, error) {
	var tag [RetryTagSize]byte
	if len(origDCID) > 0xff {
		return tag, errors.New("quicwire: original DCID exceeds 255 bytes")
	}
	if len(retryWithoutTag) == 0 {
		return tag, ErrTruncatedPacket
	}
	pseudo := make([]byte, 0, 1+len(origDCID)+len(retryWithoutTag))
	pseudo = append(pseudo, byte(len(origDCID)))
	pseudo = append(pseudo, origDCID...)
	pseudo = append(pseudo, retryWithoutTag...)

	block, err := aes.NewCipher(retryKeyV1[:])
	if err != nil {
		return tag, fmt.Errorf("init retry AES: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return tag, fmt.Errorf("init retry AES-GCM: %w", err)
	}
	sealed := gcm.Seal(nil, retryNonceV1[:], nil, pseudo)
	copy(tag[:], sealed)
	return tag, nil
}

// VerifyRetryIntegrityTag verifies the trailing 16-byte RFC 9001 §5.8 Retry Integrity Tag
// on a complete QUIC v1 Retry packet against origDCID using constant-time comparison.
func VerifyRetryIntegrityTag(origDCID, retryPacket []byte) error {
	if len(retryPacket) <= RetryTagSize {
		return ErrTruncatedPacket
	}
	expected, err := ComputeRetryIntegrityTag(origDCID, retryPacket[:len(retryPacket)-RetryTagSize])
	if err != nil {
		return err
	}
	actual := retryPacket[len(retryPacket)-RetryTagSize:]
	if subtle.ConstantTimeCompare(expected[:], actual) != 1 {
		return ErrInvalidRetryTag
	}
	return nil
}

// EncodePacketNumber appends the lowest pnLen bytes (1..4) of pn in big-endian order.
func EncodePacketNumber(dst []byte, pn uint64, pnLen int) ([]byte, error) {
	switch pnLen {
	case 1:
		return append(dst, byte(pn)), nil
	case 2:
		return append(dst, byte(pn>>8), byte(pn)), nil
	case 3:
		return append(dst, byte(pn>>16), byte(pn>>8), byte(pn)), nil
	case 4:
		return append(dst, byte(pn>>24), byte(pn>>16), byte(pn>>8), byte(pn)), nil
	default:
		return nil, fmt.Errorf("quicwire: invalid packet number length %d", pnLen)
	}
}
