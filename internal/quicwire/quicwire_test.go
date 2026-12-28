package quicwire

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/NullEgress/PQCMap/internal/wireguard"
)

func mustUnhex(t *testing.T, s string) []byte {
	t.Helper()
	clean := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, s)
	b, err := hex.DecodeString(clean)
	if err != nil {
		t.Fatalf("hex.DecodeString: %v", err)
	}
	return b
}

func padZeros(n int, b []byte) []byte {
	out := make([]byte, max(n, len(b)))
	copy(out, b)
	return out
}

// TestRFC9001AppendixAOfficialVectors verifies exact byte-for-byte compliance against the
// official IETF RFC 9001 Appendix A.1, A.2, A.3, A.4, and A.5 test vectors, plus AES-256-GCM-SHA384.
func TestRFC9001AppendixAOfficialVectors(t *testing.T) {
	dcid := mustUnhex(t, "8394c8f03e515708")
	pair, err := DeriveInitialSecrets(dcid)
	if err != nil {
		t.Fatalf("DeriveInitialSecrets: %v", err)
	}

	// RFC 9001 Appendix A.1: Initial Keys
	t.Run("Appendix_A1_InitialKeys", func(t *testing.T) {
		checks := []struct {
			name string
			got  []byte
			want string
		}{
			{"initial_secret", pair.InitialSecret, "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"},
			{"client_initial_secret", pair.ClientSecret, "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"},
			{"client_iv", pair.Client.iv[:], "fa044b2f42a3fd3b46fb255c"},
			{"client_hp", pair.Client.hpKey, "9f50449e04a0e810283a1e9933adedd2"},
			{"server_initial_secret", pair.ServerSecret, "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"},
			{"server_iv", pair.Server.iv[:], "0ac1493ca1905853b0bba03e"},
			{"server_hp", pair.Server.hpKey, "c206b8d9b9f0f37644430b490eeaa314"},
		}
		for _, tc := range checks {
			want := mustUnhex(t, tc.want)
			if !bytes.Equal(tc.got, want) {
				t.Errorf("%s mismatch:\n got: %x\nwant: %x", tc.name, tc.got, want)
			}
		}
		clientKey, err := HKDFExpandLabel(sha256.New, pair.ClientSecret, "quic key", nil, 16)
		if err != nil {
			t.Fatalf("client key: %v", err)
		}
		if want := mustUnhex(t, "1f369613dd76d5467730efcbe3b1a22d"); !bytes.Equal(clientKey, want) {
			t.Errorf("client_key mismatch:\n got: %x\nwant: %x", clientKey, want)
		}
		serverKey, err := HKDFExpandLabel(sha256.New, pair.ServerSecret, "quic key", nil, 16)
		if err != nil {
			t.Fatalf("server key: %v", err)
		}
		if want := mustUnhex(t, "cf3a5331653c364c88f0f379b6067e37"); !bytes.Equal(serverKey, want) {
			t.Errorf("server_key mismatch:\n got: %x\nwant: %x", serverKey, want)
		}
	})

	// RFC 9001 Appendix A.2: Client Initial Packet Protection & Decryption
	t.Run("Appendix_A2_ClientInitial", func(t *testing.T) {
		hdr := mustUnhex(t, "c300000001088394c8f03e5157080000 449e00000002")
		pay := padZeros(1162, mustUnhex(t, `
			060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868
			04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578
			616d706c652e636f6dff01000100000a 00080006001d00170018001000070005
			04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba
			baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400
			0d0010000e0403050306030203080408 050806002d00020101001c0002400100
			3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000
			75300901100f088394c8f03e51570806 048000ffff
		`))
		wantProt := mustUnhex(t, `
			c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11
			d242b123dc9bd8bab936b47d92ec356c 0bab7df5976d27cd449f63300099f399
			1c260ec4c60d17b31f8429157bb35a12 82a643a8d2262cad67500cadb8e7378c
			8eb7539ec4d4905fed1bee1fc8aafba1 7c750e2c7ace01e6005f80fcb7df6212
			30c83711b39343fa028cea7f7fb5ff89 eac2308249a02252155e2347b63d58c5
			457afd84d05dfffdb20392844ae81215 4682e9cf012f9021a6f0be17ddd0c208
			4dce25ff9b06cde535d0f920a2db1bf3 62c23e596d11a4f5a6cf3948838a3aec
			4e15daf8500a6ef69ec4e3feb6b1d98e 610ac8b7ec3faf6ad760b7bad1db4ba3
			485e8a94dc250ae3fdb41ed15fb6a8e5 eba0fc3dd60bc8e30c5c4287e53805db
			059ae0648db2f64264ed5e39be2e20d8 2df566da8dd5998ccabdae053060ae6c
			7b4378e846d29f37ed7b4ea9ec5d82e7 961b7f25a9323851f681d582363aa5f8
			9937f5a67258bf63ad6f1a0b1d96dbd4 faddfcefc5266ba6611722395c906556
			be52afe3f565636ad1b17d508b73d874 3eeb524be22b3dcbc2c7468d54119c74
			68449a13d8e3b95811a198f3491de3e7 fe942b330407abf82a4ed7c1b311663a
			c69890f4157015853d91e923037c227a 33cdd5ec281ca3f79c44546b9d90ca00
			f064c99e3dd97911d39fe9c5d0b23a22 9a234cb36186c4819e8b9c5927726632
			291d6a418211cc2962e20fe47feb3edf 330f2c603a9d48c0fcb5699dbfe58964
			25c5bac4aee82e57a85aaf4e2513e4f0 5796b07ba2ee47d80506f8d2c25e50fd
			14de71e6c418559302f939b0e1abd576 f279c4b2e0feb85c1f28ff18f58891ff
			ef132eef2fa09346aee33c28eb130ff2 8f5b766953334113211996d20011a198
			e3fc433f9f2541010ae17c1bf202580f 6047472fb36857fe843b19f5984009dd
			c324044e847a4f4a0ab34f719595de37 252d6235365e9b84392b061085349d73
			203a4a13e96f5432ec0fd4a1ee65accd d5e3904df54c1da510b0ff20dcc0c77f
			cb2c0e0eb605cb0504db87632cf3d8b4 dae6e705769d1de354270123cb11450e
			fc60ac47683d7b8d0f811365565fd98c 4c8eb936bcab8d069fc33bd801b03ade
			a2e1fbc5aa463d08ca19896d2bf59a07 1b851e6c239052172f296bfb5e724047
			90a2181014f3b94a4e97d117b4381303 68cc39dbb2d198065ae3986547926cd2
			162f40a29f0c3c8745c0f50fba3852e5 66d44575c29d39a03f0cda721984b6f4
			40591f355e12d439ff150aab7613499d bd49adabc8676eef023b15b65bfc5ca0
			6948109f23f350db82123535eb8a7433 bdabcb909271a6ecbcb58b936a88cd4e
			8f2e6ff5800175f113253d8fa9ca8885 c2f552e657dc603f252e1a8e308f76f0
			be79e2fb8f5d5fbbe2e30ecadd220723 c8c0aea8078cdfcb3868263ff8f09400
			54da48781893a7e49ad5aff4af300cd8 04a6b6279ab3ff3afb64491c85194aab
			760d58a606654f9f4400e8b38591356f bf6425aca26dc85244259ff2b19c41b9
			f96f3ca9ec1dde434da7d2d392b905dd f3d1f9af93d1af5950bd493f5aa731b4
			056df31bd267b6b90a079831aaf579be 0a39013137aac6d404f518cfd4684064
			7e78bfe706ca4cf5e9c5453e9f7cfd2b 8b4c8d169a44e55c88d4a9a7f9474241
			e221af44860018ab0856972e194cd934
		`)
		pnOff := len(hdr) - 4
		gotProt, err := pair.Client.ProtectPacket(hdr, pay, pnOff, 2)
		if err != nil {
			t.Fatalf("ProtectPacket: %v", err)
		}
		if !bytes.Equal(gotProt, wantProt) {
			t.Fatalf("Client Initial protected bytes mismatch (len got=%d want=%d)", len(gotProt), len(wantProt))
		}
		parsed, rem, err := ParseNextPacket(wantProt)
		if err != nil || len(rem) != 0 || parsed.Type != PacketTypeInitial || parsed.PNOffset != pnOff {
			t.Fatalf("ParseNextPacket failed: parsed=%+v rem=%d err=%v", parsed, len(rem), err)
		}
		gotPay, gotPN, gotHdr, err := pair.Client.UnprotectPacket(parsed.Raw, parsed.PNOffset, -1)
		if err != nil {
			t.Fatalf("UnprotectPacket: %v", err)
		}
		if gotPN != 2 || !bytes.Equal(gotHdr, hdr) || !bytes.Equal(gotPay, pay) {
			t.Fatalf("Client Initial unprotect mismatch: pn=%d", gotPN)
		}
		frames, err := ParseFrames(gotPay)
		if err != nil || len(frames.Crypto) != 1 || frames.Crypto[0].Offset != 0 || len(frames.Crypto[0].Data) != 241 {
			t.Fatalf("ParseFrames on A.2 Client Initial failed: frames=%+v err=%v", frames, err)
		}
	})

	// RFC 9001 Appendix A.3: Server Initial Packet Protection & Decryption
	t.Run("Appendix_A3_ServerInitial", func(t *testing.T) {
		hdr := mustUnhex(t, "c1000000010008f067a5502a4262b500 40750001")
		pay := mustUnhex(t, `
			02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739
			88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94
			0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00
			020304
		`)
		wantProt := mustUnhex(t, `
			cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a
			5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3
			dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84
			022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4
			2158407dd074ee
		`)
		pnOff := len(hdr) - 2
		gotProt, err := pair.Server.ProtectPacket(hdr, pay, pnOff, 1)
		if err != nil {
			t.Fatalf("ProtectPacket: %v", err)
		}
		if !bytes.Equal(gotProt, wantProt) {
			t.Fatalf("Server Initial protected bytes mismatch:\n got: %x\nwant: %x", gotProt, wantProt)
		}
		parsed, rem, err := ParseNextPacket(wantProt)
		if err != nil || len(rem) != 0 || parsed.Type != PacketTypeInitial {
			t.Fatalf("ParseNextPacket A.3 failed: err=%v rem=%d", err, len(rem))
		}
		gotPay, gotPN, gotHdr, err := pair.Server.UnprotectPacket(parsed.Raw, parsed.PNOffset, -1)
		if err != nil {
			t.Fatalf("UnprotectPacket A.3: %v", err)
		}
		if gotPN != 1 || !bytes.Equal(gotHdr, hdr) || !bytes.Equal(gotPay, pay) {
			t.Fatalf("Server Initial unprotect mismatch: pn=%d", gotPN)
		}
		frames, err := ParseFrames(gotPay)
		if err != nil || len(frames.Crypto) != 1 || frames.Crypto[0].Offset != 0 {
			t.Fatalf("ParseFrames A.3 failed: frames=%+v err=%v", frames, err)
		}
		wantServerHello := pay[9:] // ACK(5) + CRYPTO header(0x06, 0x00, 0x40, 0x5a) = 9 bytes
		if !bytes.Equal(frames.Crypto[0].Data, wantServerHello) || len(frames.Crypto[0].Data) != 0x5a || frames.Crypto[0].Data[0] != 0x02 {
			t.Fatalf("A.3 ServerHello CRYPTO payload mismatch: len=%d first=0x%02x", len(frames.Crypto[0].Data), frames.Crypto[0].Data[0])
		}
	})

	// RFC 9001 Appendix A.4: Retry Integrity Tag
	t.Run("Appendix_A4_RetryIntegrityTag", func(t *testing.T) {
		retryPkt := mustUnhex(t, "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba")
		parsed, rem, err := ParseNextPacket(retryPkt)
		if err != nil || len(rem) != 0 || parsed.Type != PacketTypeRetry {
			t.Fatalf("ParseNextPacket A.4 failed: parsed=%+v err=%v", parsed, err)
		}
		if string(parsed.Token) != "token" {
			t.Fatalf("Retry token = %q, want %q", parsed.Token, "token")
		}
		if err := VerifyRetryIntegrityTag(dcid, parsed.Raw); err != nil {
			t.Fatalf("VerifyRetryIntegrityTag valid vector failed: %v", err)
		}
		tag, err := ComputeRetryIntegrityTag(dcid, retryPkt[:len(retryPkt)-RetryTagSize])
		if err != nil {
			t.Fatalf("ComputeRetryIntegrityTag: %v", err)
		}
		if want := mustUnhex(t, "04a265ba2eff4d829058fb3f0f2496ba"); !bytes.Equal(tag[:], want) {
			t.Fatalf("Retry tag mismatch:\n got: %x\nwant: %x", tag[:], want)
		}
		tampered := append([]byte(nil), retryPkt...)
		tampered[len(tampered)-1] ^= 0x01
		if err := VerifyRetryIntegrityTag(dcid, tampered); !errors.Is(err, ErrInvalidRetryTag) {
			t.Fatalf("tampered Retry tag err = %v, want ErrInvalidRetryTag", err)
		}
	})

	// RFC 9001 Appendix A.5: ChaCha20-Poly1305 Packet & Header Protection
	t.Run("Appendix_A5_ChaCha20Poly1305", func(t *testing.T) {
		secret := mustUnhex(t, "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
		prot, err := NewPacketProtector(tls.TLS_CHACHA20_POLY1305_SHA256, secret)
		if err != nil {
			t.Fatalf("NewPacketProtector ChaCha20: %v", err)
		}
		hdr := mustUnhex(t, "4200bff4")
		pay := mustUnhex(t, "01")
		wantProt := mustUnhex(t, "4cfe4189655e5cd55c41f69080575d7999c25a5bfb")
		gotProt, err := prot.ProtectPacket(hdr, pay, 1, 654360564)
		if err != nil {
			t.Fatalf("ProtectPacket ChaCha20: %v", err)
		}
		if !bytes.Equal(gotProt, wantProt) {
			t.Fatalf("ChaCha20 protected mismatch:\n got: %x\nwant: %x", gotProt, wantProt)
		}
		gotPay, gotPN, gotHdr, err := prot.UnprotectPacket(wantProt, 1, 654360563)
		if err != nil || gotPN != 654360564 || !bytes.Equal(gotHdr, hdr) || !bytes.Equal(gotPay, pay) {
			t.Fatalf("ChaCha20 unprotect mismatch: pn=%d err=%v", gotPN, err)
		}
	})

	// AES-256-GCM-SHA384 (CNSA 2.0) Handshake Packet & Header Protection roundtrip
	t.Run("AES256GCM_SHA384_HandshakeRoundtrip", func(t *testing.T) {
		secret := make([]byte, 48)
		for i := range secret {
			secret[i] = byte(i + 1)
		}
		prot, err := NewPacketProtector(tls.TLS_AES_256_GCM_SHA384, secret)
		if err != nil {
			t.Fatalf("NewPacketProtector AES-256-GCM: %v", err)
		}
		plaintext := []byte{0x06, 0x00, 0x08, 'c', 'n', 's', 'a', '2', 'q', 'u', 'i'}
		wire, err := BuildHandshakePacket(prot, []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, 42, 2, plaintext)
		if err != nil {
			t.Fatalf("BuildHandshakePacket AES-256: %v", err)
		}
		parsed, rem, err := ParseNextPacket(wire)
		if err != nil || len(rem) != 0 || parsed.Type != PacketTypeHandshake {
			t.Fatalf("ParseNextPacket AES-256: parsed=%+v err=%v", parsed, err)
		}
		gotPay, gotPN, _, err := prot.UnprotectPacket(parsed.Raw, parsed.PNOffset, 41)
		if err != nil || gotPN != 42 || !bytes.Equal(gotPay, plaintext) {
			t.Fatalf("UnprotectPacket AES-256: pn=%d pay=%x err=%v", gotPN, gotPay, err)
		}
	})
}

// TestVarintAndPacketNumbers covers AppendVarint/ReadVarint/VarintLen at 0, 63, 64, 16383, 16384,
// (1<<30)-1, 1<<30, MaxVarint, MaxVarint+1 error, truncated ReadVarint; EncodePacketNumber (1..4 + invalid 0/5);
// DecodePacketNumber (RFC 9000 Appendix A.3 example largestPN=0xa82f30ea truncatedPN=0x9b32 pnBits=16 -> 0xa82f9b32,
// wraparound, invalid pnBits/largestPN).
func TestVarintAndPacketNumbers(t *testing.T) {
	t.Run("VarintBoundaries", func(t *testing.T) {
		cases := []struct {
			val     uint64
			wantLen int
		}{
			{0, 1}, {63, 1}, {64, 2}, {16383, 2}, {16384, 4}, {(1 << 30) - 1, 4}, {1 << 30, 8}, {MaxVarint, 8},
		}
		for _, c := range cases {
			if got := VarintLen(c.val); got != c.wantLen {
				t.Errorf("VarintLen(%d) = %d, want %d", c.val, got, c.wantLen)
			}
			enc, err := AppendVarint(nil, c.val)
			if err != nil {
				t.Errorf("AppendVarint(%d) err = %v", c.val, err)
				continue
			}
			if len(enc) != c.wantLen {
				t.Errorf("AppendVarint(%d) len = %d, want %d", c.val, len(enc), c.wantLen)
			}
			dec, n, err := ReadVarint(enc)
			if err != nil || dec != c.val || n != c.wantLen {
				t.Errorf("ReadVarint(%x) = %d, %d, %v; want %d, %d, nil", enc, dec, n, err, c.val, c.wantLen)
			}
		}
		// MaxVarint+1 should error
		if _, err := AppendVarint(nil, MaxVarint+1); err == nil {
			t.Error("AppendVarint(MaxVarint+1) should error")
		}
		// Truncated ReadVarint
		for i := 0; i < 8; i++ {
			_, _, err := ReadVarint([]byte{0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}[:i])
			if err != ErrMalformedVarint {
				t.Errorf("ReadVarint truncated %d bytes err = %v, want ErrMalformedVarint", i, err)
			}
		}
	})

	t.Run("EncodePacketNumber", func(t *testing.T) {
		for _, pnLen := range []int{1, 2, 3, 4} {
			pn := uint64(0xdeadbeef)
			enc, err := EncodePacketNumber(nil, pn, pnLen)
			if err != nil {
				t.Errorf("EncodePacketNumber(%d, %d) err = %v", pn, pnLen, err)
				continue
			}
			if len(enc) != pnLen {
				t.Errorf("EncodePacketNumber(%d, %d) len = %d, want %d", pn, pnLen, len(enc), pnLen)
			}
			// Invalid lengths
			if _, err := EncodePacketNumber(nil, pn, 0); err == nil {
				t.Errorf("EncodePacketNumber(0) should error")
			}
			if _, err := EncodePacketNumber(nil, pn, 5); err == nil {
				t.Errorf("EncodePacketNumber(5) should error")
			}
		}
	})

	t.Run("DecodePacketNumber", func(t *testing.T) {
		// RFC 9000 Appendix A.3: largestPN=0xa82f30ea, truncatedPN=0x9b32, pnBits=16 -> 0xa82f9b32
		largestPN := int64(0xa82f30ea)
		truncatedPN := uint32(0x9b32)
		pnBits := uint(16)
		got, err := DecodePacketNumber(largestPN, truncatedPN, pnBits)
		if err != nil {
			t.Fatalf("DecodePacketNumber(A.3) err = %v", err)
		}
		want := uint64(0xa82f9b32)
		if got != want {
			t.Errorf("DecodePacketNumber(A.3) = 0x%x, want 0x%x", got, want)
		}

		// Truncated-bits wraparound cases (forward & backward within RFC 9000 Appendix A.3 window)
		if got, err := DecodePacketNumber(0xff, 0x01, 8); err != nil || got != 0x101 {
			t.Errorf("DecodePacketNumber(forward wrap) = (0x%x, %v), want (0x101, nil)", got, err)
		}
		if got, err := DecodePacketNumber(0x101, 0xfe, 8); err != nil || got != 0xfe {
			t.Errorf("DecodePacketNumber(backward wrap) = (0x%x, %v), want (0xfe, nil)", got, err)
		}
		// Near MaxPacketNumber: backward decode stays in range; exceeding MaxPacketNumber fails closed.
		if got, err := DecodePacketNumber(MaxPacketNumber, 0xfe, 8); err != nil || got != uint64(MaxPacketNumber-1) {
			t.Errorf("DecodePacketNumber(near max backward) = (0x%x, %v), want (0x%x, nil)", got, err, MaxPacketNumber-1)
		}
		if _, err := DecodePacketNumber(MaxPacketNumber, 0x00, 8); err == nil {
			t.Error("DecodePacketNumber(exceeding MaxPacketNumber) should fail closed")
		}

		// Invalid pnBits
		for _, bits := range []uint{0, 4, 12, 64} {
			if _, err := DecodePacketNumber(0, 0, bits); err == nil {
				t.Errorf("DecodePacketNumber(bits=%d) should error", bits)
			}
		}
		// Invalid largestPN
		for _, lpn := range []int64{-2, MaxPacketNumber + 1} {
			if _, err := DecodePacketNumber(lpn, 0, 8); err == nil {
				t.Errorf("DecodePacketNumber(largestPN=%d) should error", lpn)
			}
		}
	})
}

// TestPacketBuildersAndRoundtrips covers BuildInitialPacket, BuildServerInitialPacket,
// BuildInitialFlight, BuildHandshakePacket, BuildRetryPacket, BuildVersionNegotiationPacket,
// ParseNextPacket, PacketType.String(), and error conditions.
func TestPacketBuildersAndRoundtrips(t *testing.T) {
	dcid := mustUnhex(t, "8394c8f03e515708")
	scid := mustUnhex(t, "94a8098f301b2e64")
	token := []byte("test-token")
	prot, err := NewPacketProtector(tls.TLS_AES_128_GCM_SHA256, []byte("secret"))
	if err != nil {
		t.Fatalf("NewPacketProtector: %v", err)
	}

	t.Run("BuildInitialPacket", func(t *testing.T) {
		// Normal roundtrip
		ptxt := []byte{0x06, 0x00, 0x04, 't', 'e', 's', 't'}
		wire, err := BuildInitialPacket(prot, dcid, scid, nil, 0, 2, ptxt, 0)
		if err != nil {
			t.Fatalf("BuildInitialPacket: %v", err)
		}
		parsed, rem, err := ParseNextPacket(wire)
		if err != nil || len(rem) != 0 || parsed.Type != PacketTypeInitial {
			t.Fatalf("ParseNextPacket: parsed=%+v rem=%d err=%v", parsed, len(rem), err)
		}
		unprot, pn, _, err := prot.UnprotectPacket(parsed.Raw, parsed.PNOffset, -1)
		if err != nil || pn != 0 || !bytes.Equal(unprot, ptxt) {
			t.Fatalf("UnprotectPacket: pn=%d unprot=%x err=%v", pn, unprot, err)
		}

		// padTo 1200
		wire1200, err := BuildInitialPacket(prot, dcid, scid, nil, 0, 2, ptxt, 1200)
		if err != nil {
			t.Fatalf("BuildInitialPacket padTo=1200: %v", err)
		}
		if len(wire1200) != 1200 {
			t.Errorf("BuildInitialPacket padTo=1200 len = %d, want 1200", len(wire1200))
		}

		// padTo too small
		if _, err := BuildInitialPacket(prot, dcid, scid, nil, 0, 2, ptxt, 10); err == nil {
			t.Error("BuildInitialPacket padTo too small should error")
		}

		// Oversized CID
		bigCID := make([]byte, MaxCIDLen+1)
		if _, err := BuildInitialPacket(prot, bigCID, scid, nil, 0, 2, ptxt, 0); err == nil {
			t.Error("BuildInitialPacket oversized DCID should error")
		}
		if _, err := BuildInitialPacket(prot, dcid, bigCID, nil, 0, 2, ptxt, 0); err == nil {
			t.Error("BuildInitialPacket oversized SCID should error")
		}

		// Invalid pnLen
		if _, err := BuildInitialPacket(prot, dcid, scid, nil, 0, 0, ptxt, 0); err == nil {
			t.Error("BuildInitialPacket pnLen=0 should error")
		}
		if _, err := BuildInitialPacket(prot, dcid, scid, nil, 0, 5, ptxt, 0); err == nil {
			t.Error("BuildInitialPacket pnLen=5 should error")
		}

		// nil protector
		if _, err := BuildInitialPacket(nil, dcid, scid, nil, 0, 2, ptxt, 0); err == nil {
			t.Error("BuildInitialPacket nil protector should error")
		}

		// pn > MaxPacketNumber
		if _, err := BuildInitialPacket(prot, dcid, scid, nil, uint64(MaxPacketNumber)+1, 2, ptxt, 0); err == nil {
			t.Error("BuildInitialPacket pn > MaxPacketNumber should error")
		}
	})

	t.Run("BuildServerInitialPacket", func(t *testing.T) {
		ptxt := []byte{0x06, 0x00, 0x04, 's', 'e', 'r', 'v'}
		wire, err := BuildServerInitialPacket(prot, dcid, scid, 1, 2, ptxt)
		if err != nil {
			t.Fatalf("BuildServerInitialPacket: %v", err)
		}
		parsed, rem, err := ParseNextPacket(wire)
		if err != nil || len(rem) != 0 || parsed.Type != PacketTypeInitial {
			t.Fatalf("ParseNextPacket: parsed=%+v rem=%d err=%v", parsed, len(rem), err)
		}
		unprot, pn, _, err := prot.UnprotectPacket(parsed.Raw, parsed.PNOffset, -1)
		if err != nil || pn != 1 || !bytes.Equal(unprot, ptxt) {
			t.Fatalf("UnprotectPacket: pn=%d unprot=%x err=%v", pn, unprot, err)
		}
	})

	t.Run("BuildInitialFlight", func(t *testing.T) {
		// 2500 B CRYPTO payload -> 1200 B datagrams
		cryptoData := make([]byte, 2500)
		for i := range cryptoData {
			cryptoData[i] = byte(i)
		}
		datagrams, nextPN, totalBytes, err := BuildInitialFlight(prot, dcid, scid, token, 0, 0, cryptoData)
		if err != nil {
			t.Fatalf("BuildInitialFlight: %v", err)
		}
		if len(datagrams) < 2 {
			t.Errorf("BuildInitialFlight datagrams len = %d, want >= 2", len(datagrams))
		}
		for i, d := range datagrams {
			if len(d) != 1200 {
				t.Errorf("datagram[%d] len = %d, want 1200", i, len(d))
			}
		}
		if nextPN != uint64(len(datagrams)) {
			t.Errorf("nextPN = %d, want %d", nextPN, len(datagrams))
		}
		if totalBytes != 1200*len(datagrams) {
			t.Errorf("totalBytes = %d, want %d", totalBytes, 1200*len(datagrams))
		}

		// CryptoReassembler roundtrip
		reasmer := NewCryptoReassembler(0)
		var reassembled []byte
		for i, d := range datagrams {
			parsed, _, err := ParseNextPacket(d)
			if err != nil {
				t.Fatalf("ParseNextPacket datagram[%d]: %v", i, err)
			}
			unprot, _, _, err := prot.UnprotectPacket(parsed.Raw, parsed.PNOffset, int64(i)-1)
			if err != nil {
				t.Fatalf("UnprotectPacket datagram[%d]: %v", i, err)
			}
			frames, err := ParseFrames(unprot)
			if err != nil || len(frames.Crypto) != 1 {
				t.Fatalf("ParseFrames datagram[%d]: frames=%+v err=%v", i, frames, err)
			}
			chunk, err := reasmer.Add(frames.Crypto[0].Offset, frames.Crypto[0].Data)
			if err != nil {
				t.Fatalf("CryptoReassembler.Add datagram[%d]: %v", i, err)
			}
			reassembled = append(reassembled, chunk...)
		}
		if !bytes.Equal(reassembled, cryptoData) {
			t.Errorf("CryptoReassembler roundtrip mismatch: len(got)=%d len(want)=%d", len(reassembled), len(cryptoData))
		}

		// Empty payload
		datagrams, _, _, err = BuildInitialFlight(prot, dcid, scid, token, 0, 0, nil)
		if err != nil || len(datagrams) != 0 {
			t.Errorf("BuildInitialFlight empty payload: datagrams=%v err=%v", datagrams, err)
		}

		// Oversized token
		bigToken := make([]byte, 1200)
		if _, _, _, err := BuildInitialFlight(prot, dcid, scid, bigToken, 0, 0, cryptoData); err == nil {
			t.Error("BuildInitialFlight oversized token should error")
		} else if !errors.Is(err, ErrOversizedToken) {
			t.Errorf("BuildInitialFlight oversized token err = %v, want ErrOversizedToken", err)
		}

		// Oversized CID
		bigCID := make([]byte, MaxCIDLen+1)
		if _, _, _, err := BuildInitialFlight(prot, bigCID, scid, token, 0, 0, cryptoData); err == nil {
			t.Error("BuildInitialFlight oversized DCID should error")
		}
		if _, _, _, err := BuildInitialFlight(prot, dcid, bigCID, token, 0, 0, cryptoData); err == nil {
			t.Error("BuildInitialFlight oversized SCID should error")
		}
	})

	t.Run("BuildHandshakePacket", func(t *testing.T) {
		ptxt := []byte{0x06, 0x00, 0x04, 'h', 'a', 'n', 'd'}
		for _, suite := range []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256} {
			prot, err := NewPacketProtector(suite, []byte("secret"))
			if err != nil {
				t.Fatalf("NewPacketProtector(%d): %v", suite, err)
			}
			wire, err := BuildHandshakePacket(prot, dcid, scid, 0, 2, ptxt)
			if err != nil {
				t.Fatalf("BuildHandshakePacket(%d): %v", suite, err)
			}
			parsed, rem, err := ParseNextPacket(wire)
			if err != nil || len(rem) != 0 || parsed.Type != PacketTypeHandshake {
				t.Fatalf("ParseNextPacket(%d): parsed=%+v rem=%d err=%v", suite, parsed, len(rem), err)
			}
			unprot, pn, _, err := prot.UnprotectPacket(parsed.Raw, parsed.PNOffset, -1)
			if err != nil || pn != 0 || !bytes.Equal(unprot, ptxt) {
				t.Fatalf("UnprotectPacket(%d): pn=%d unprot=%x err=%v", suite, pn, unprot, err)
			}
		}
		// Short <4 B payload
		shortPxt := []byte{0x06, 0x00, 0x01, 'x'}
		wire, err := BuildHandshakePacket(prot, dcid, scid, 0, 2, shortPxt)
		if err != nil {
			t.Fatalf("BuildHandshakePacket short: %v", err)
		}
		parsed, _, err := ParseNextPacket(wire)
		if err != nil || parsed.Type != PacketTypeHandshake {
			t.Fatalf("ParseNextPacket short: err=%v", err)
		}
		unprot, _, _, err := prot.UnprotectPacket(parsed.Raw, parsed.PNOffset, -1)
		if err != nil || !bytes.Equal(unprot, shortPxt) {
			t.Fatalf("UnprotectPacket short: err=%v unprot=%x", err, unprot)
		}
	})

	t.Run("BuildRetryPacket", func(t *testing.T) {
		// Roundtrip ParseNextPacket + VerifyRetryIntegrityTag
		origDCID := mustUnhex(t, "8394c8f03e515708")
		wire, err := BuildRetryPacket(origDCID, dcid, scid, token)
		if err != nil {
			t.Fatalf("BuildRetryPacket: %v", err)
		}
		parsed, rem, err := ParseNextPacket(wire)
		if err != nil || len(rem) != 0 || parsed.Type != PacketTypeRetry {
			t.Fatalf("ParseNextPacket: parsed=%+v rem=%d err=%v", parsed, len(rem), err)
		}
		if !bytes.Equal(parsed.Token, token) {
			t.Errorf("Retry token = %q, want %q", parsed.Token, token)
		}
		if err := VerifyRetryIntegrityTag(origDCID, wire); err != nil {
			t.Fatalf("VerifyRetryIntegrityTag: %v", err)
		}

		// Empty token
		if _, err := BuildRetryPacket(origDCID, dcid, scid, nil); err == nil {
			t.Error("BuildRetryPacket empty token should error")
		}

		// Oversized CID
		bigCID := make([]byte, MaxCIDLen+1)
		if _, err := BuildRetryPacket(origDCID, bigCID, scid, token); err == nil {
			t.Error("BuildRetryPacket oversized DCID should error")
		}
		if _, err := BuildRetryPacket(origDCID, dcid, bigCID, token); err == nil {
			t.Error("BuildRetryPacket oversized SCID should error")
		}

		// Tampered tag
		tampered := append([]byte(nil), wire...)
		tampered[len(tampered)-1] ^= 0x01
		if err := VerifyRetryIntegrityTag(origDCID, tampered); !errors.Is(err, ErrInvalidRetryTag) {
			t.Errorf("tampered tag err = %v, want ErrInvalidRetryTag", err)
		}

		// Wrong origDCID
		wrongDCID := mustUnhex(t, "0000000000000000")
		if err := VerifyRetryIntegrityTag(wrongDCID, wire); !errors.Is(err, ErrInvalidRetryTag) {
			t.Errorf("wrong origDCID err = %v, want ErrInvalidRetryTag", err)
		}
	})

	t.Run("BuildVersionNegotiationPacket", func(t *testing.T) {
		// Roundtrip
		wire, err := BuildVersionNegotiationPacket(dcid, scid, []uint32{Version1, 0xdeadbeef})
		if err != nil {
			t.Fatalf("BuildVersionNegotiationPacket: %v", err)
		}
		parsed, rem, err := ParseNextPacket(wire)
		if err != nil || len(rem) != 0 || parsed.Type != PacketTypeVersionNegotiation {
			t.Fatalf("ParseNextPacket: parsed=%+v rem=%d err=%v", parsed, len(rem), err)
		}
		if !slices.Equal(parsed.SupportedVersions, []uint32{Version1, 0xdeadbeef}) {
			t.Errorf("versions = %v, want %v", parsed.SupportedVersions, []uint32{Version1, 0xdeadbeef})
		}

		// >20 B CID allowed
		bigCID := make([]byte, 255)
		wire, err = BuildVersionNegotiationPacket(bigCID, bigCID, []uint32{Version1})
		if err != nil {
			t.Fatalf("BuildVersionNegotiationPacket big CID: %v", err)
		}
		parsed, _, err = ParseNextPacket(wire)
		if err != nil || parsed.Type != PacketTypeVersionNegotiation {
			t.Fatalf("ParseNextPacket big CID: err=%v", err)
		}

		// Empty versions
		if _, err := BuildVersionNegotiationPacket(dcid, scid, nil); err == nil {
			t.Error("BuildVersionNegotiationPacket empty versions should error")
		}

		// >255 B CID
		tooBigCID := make([]byte, 256)
		if _, err := BuildVersionNegotiationPacket(tooBigCID, scid, []uint32{Version1}); err == nil {
			t.Error("BuildVersionNegotiationPacket >255 B CID should error")
		}
	})

	t.Run("CoalescedParsing", func(t *testing.T) {
		// Build Initial + Handshake + Short
		ptxt := []byte{0x06, 0x00, 0x04, 't', 'e', 's', 't'}
		initWire, err := BuildInitialPacket(prot, dcid, scid, nil, 0, 2, ptxt, 0)
		if err != nil {
			t.Fatalf("BuildInitialPacket: %v", err)
		}
		hsWire, err := BuildHandshakePacket(prot, dcid, scid, 1, 2, ptxt)
		if err != nil {
			t.Fatalf("BuildHandshakePacket: %v", err)
		}
		shortHdr := []byte{0x04, 0x00, 0x00, 0x00, 0x01} // Short header, pn=1
		shortWire := append([]byte(nil), shortHdr...)
		shortWire = append(shortWire, make([]byte, 16)...) // dummy payload

		coalesced := append(append([]byte(nil), initWire...), hsWire...)
		coalesced = append(coalesced, shortWire...)

		// Parse Initial
		parsed, rem, err := ParseNextPacket(coalesced)
		if err != nil || parsed.Type != PacketTypeInitial {
			t.Fatalf("ParseNextPacket Initial: parsed=%+v err=%v", parsed, err)
		}
		// Parse Handshake
		parsed, rem, err = ParseNextPacket(rem)
		if err != nil || parsed.Type != PacketTypeHandshake {
			t.Fatalf("ParseNextPacket Handshake: parsed=%+v err=%v", parsed, err)
		}
		// Parse Short
		parsed, rem, err = ParseNextPacket(rem)
		if err != nil || parsed.Type != PacketTypeShort {
			t.Fatalf("ParseNextPacket Short: parsed=%+v err=%v", parsed, err)
		}
		if len(rem) != 0 {
			t.Errorf("remaining = %d, want 0", len(rem))
		}
	})

	t.Run("PacketTypeString", func(t *testing.T) {
		if got := PacketTypeInitial.String(); got != "Initial" {
			t.Errorf("PacketTypeInitial.String() = %q, want %q", got, "Initial")
		}
		if got := PacketTypeHandshake.String(); got != "Handshake" {
			t.Errorf("PacketTypeHandshake.String() = %q, want %q", got, "Handshake")
		}
		if got := PacketTypeRetry.String(); got != "Retry" {
			t.Errorf("PacketTypeRetry.String() = %q, want %q", got, "Retry")
		}
		if got := PacketTypeVersionNegotiation.String(); got != "VersionNegotiation" {
			t.Errorf("PacketTypeVersionNegotiation.String() = %q, want %q", got, "VersionNegotiation")
		}
		if got := PacketTypeShort.String(); got != "Short" {
			t.Errorf("PacketTypeShort.String() = %q, want %q", got, "Short")
		}
		if got := PacketTypeUnknown.String(); got != "Unknown" {
			t.Errorf("PacketTypeUnknown.String() = %q, want %q", got, "Unknown")
		}
	})

	t.Run("UnsupportedVersion", func(t *testing.T) {
		// Version 0 is VersionNegotiation, not unsupported
		vnWire := mustUnhex(t, "8000000000088394c8f03e5157080894a8098f301b2e6400000001")
		parsed, _, err := ParseNextPacket(vnWire)
		if err != nil || parsed.Type != PacketTypeVersionNegotiation {
			t.Fatalf("VersionNegotiation parse: err=%v parsed=%+v", err, parsed)
		}

		// Unsupported version
		badVerWire := mustUnhex(t, "c000000002088394c8f03e5157080894a8098f301b2e6400000000")
		_, _, err = ParseNextPacket(badVerWire)
		if !errors.Is(err, ErrUnsupportedVersion) {
			t.Errorf("unsupported version err = %v, want ErrUnsupportedVersion", err)
		}

		// Fixed bit 0 on QUIC v1 -> ErrMalformedPacket
		badFixedWire := mustUnhex(t, "8000000001088394c8f03e5157080894a8098f301b2e6400000000")
		_, _, err = ParseNextPacket(badFixedWire)
		if !errors.Is(err, ErrMalformedPacket) {
			t.Errorf("fixed bit 0 err = %v, want ErrMalformedPacket", err)
		}
	})
}

// TestPacketProtectorSafety covers nil protector BuildNonce/HeaderProtectionMask/ProtectPacket/UnprotectPacket,
// NewPacketProtector unsupported suite -> ErrUnsupportedCipherSuite, HKDFExpandLabel invalid params,
// UnprotectPacket does not mutate caller slice, rejects non-zero reserved bits (long & short headers -> ErrInvalidHeaderBits)
// and tampered ciphertext (-> ErrPacketDecryptFailed).
func TestPacketProtectorSafety(t *testing.T) {
	t.Run("NilProtectorMethods", func(t *testing.T) {
		var nilProt *PacketProtector
		// BuildNonce should not panic
		nonce := nilProt.BuildNonce(0)
		if nonce != ([12]byte{}) {
			t.Errorf("nilProt.BuildNonce(0) = %x, want zero", nonce)
		}

		// HeaderProtectionMask should error
		if _, err := nilProt.HeaderProtectionMask(make([]byte, 16)); err == nil {
			t.Error("nilProt.HeaderProtectionMask should error")
		}

		// ProtectPacket should error
		if _, err := nilProt.ProtectPacket([]byte{}, []byte{}, 1, 0); err == nil {
			t.Error("nilProt.ProtectPacket should error")
		}

		// UnprotectPacket should error
		if _, _, _, err := nilProt.UnprotectPacket([]byte{}, 1, -1); err == nil {
			t.Error("nilProt.UnprotectPacket should error")
		}
	})

	t.Run("NewPacketProtectorUnsupportedSuite", func(t *testing.T) {
		if _, err := NewPacketProtector(0x1234, []byte("secret")); !errors.Is(err, ErrUnsupportedCipherSuite) {
			t.Errorf("NewPacketProtector(0x1234) err = %v, want ErrUnsupportedCipherSuite", err)
		}
	})

	t.Run("HKDFExpandLabelInvalidParams", func(t *testing.T) {
		secret := make([]byte, 32)
		for i := range secret {
			secret[i] = byte(i)
		}
		// Negative length
		if _, err := HKDFExpandLabel(sha256.New, secret, "label", nil, -1); err == nil {
			t.Error("HKDFExpandLabel negative length should error")
		}
		// Length > 0xffff
		if _, err := HKDFExpandLabel(sha256.New, secret, "label", nil, 0x10000); err == nil {
			t.Error("HKDFExpandLabel length > 0xffff should error")
		}
		// Label > 0xff
		bigLabel := make([]byte, 256)
		if _, err := HKDFExpandLabel(sha256.New, secret, string(bigLabel), nil, 16); err == nil {
			t.Error("HKDFExpandLabel label > 0xff should error")
		}
		// Context > 0xff
		bigCtx := make([]byte, 256)
		if _, err := HKDFExpandLabel(sha256.New, secret, "label", bigCtx, 16); err == nil {
			t.Error("HKDFExpandLabel context > 0xff should error")
		}
	})

	t.Run("UnprotectPacketNoMutation", func(t *testing.T) {
		prot, err := NewPacketProtector(tls.TLS_AES_128_GCM_SHA256, []byte("secret"))
		if err != nil {
			t.Fatalf("NewPacketProtector: %v", err)
		}
		hdr := mustUnhex(t, "c300000001088394c8f03e5157080000 1b00000000")
		pay := []byte{0x06, 0x00, 0x04, 't', 'e', 's', 't'}
		wire, err := prot.ProtectPacket(hdr, pay, len(hdr)-4, 0)
		if err != nil {
			t.Fatalf("ProtectPacket: %v", err)
		}
		origWire := append([]byte(nil), wire...)
		gotPay, gotPN, _, err := prot.UnprotectPacket(wire, len(hdr)-4, -1)
		if err != nil {
			t.Fatalf("UnprotectPacket: %v", err)
		}
		if gotPN != 0 || !bytes.Equal(gotPay, pay) {
			t.Fatalf("UnprotectPacket payload/pn mismatch: pn=%d pay=%x", gotPN, gotPay)
		}
		if !bytes.Equal(wire, origWire) {
			t.Error("UnprotectPacket mutated caller slice")
		}
	})

	t.Run("RejectNonZeroReservedBits", func(t *testing.T) {
		prot, err := NewPacketProtector(tls.TLS_AES_128_GCM_SHA256, []byte("secret"))
		if err != nil {
			t.Fatalf("NewPacketProtector: %v", err)
		}
		// Long header with non-zero reserved bits
		longHdr := mustUnhex(t, "c300000001088394c8f03e5157080000 1b00000000")
		longPay := []byte{0x06, 0x00, 0x04, 't', 'e', 's', 't'}
		longWire, err := prot.ProtectPacket(longHdr, longPay, len(longHdr)-4, 0)
		if err != nil {
			t.Fatalf("ProtectPacket long: %v", err)
		}
		// Tamper reserved bits after protection
		longWire[0] ^= 0x04
		_, _, _, err = prot.UnprotectPacket(longWire, len(longHdr)-4, -1)
		if !errors.Is(err, ErrInvalidHeaderBits) {
			t.Errorf("long header reserved bits err = %v, want ErrInvalidHeaderBits", err)
		}

		// Short header with non-zero reserved bits (bit 0x08 / 0x10)
		shortHdr := []byte{0x43, 0x00, 0x00, 0x00, 0x01}
		shortPay := make([]byte, 16)
		shortWire, err := prot.ProtectPacket(shortHdr, shortPay, 1, 1)
		if err != nil {
			t.Fatalf("ProtectPacket short: %v", err)
		}
		shortWire[0] ^= 0x08 // Flips a reserved bit in the unprotected first byte after HP unmask
		_, _, _, err = prot.UnprotectPacket(shortWire, 1, -1)
		if !errors.Is(err, ErrInvalidHeaderBits) {
			t.Errorf("short header reserved bits err = %v, want ErrInvalidHeaderBits", err)
		}
	})

	t.Run("RejectTamperedCiphertext", func(t *testing.T) {
		prot, err := NewPacketProtector(tls.TLS_AES_128_GCM_SHA256, []byte("secret"))
		if err != nil {
			t.Fatalf("NewPacketProtector: %v", err)
		}
		hdr := mustUnhex(t, "c300000001088394c8f03e5157080000 1b00000000")
		pay := []byte{0x06, 0x00, 0x04, 't', 'e', 's', 't'}
		wire, err := prot.ProtectPacket(hdr, pay, len(hdr)-4, 0)
		if err != nil {
			t.Fatalf("ProtectPacket: %v", err)
		}
		// Baseline decrypts cleanly before tampering.
		if _, _, _, err := prot.UnprotectPacket(wire, len(hdr)-4, -1); err != nil {
			t.Fatalf("baseline UnprotectPacket: %v", err)
		}
		// Tamper ciphertext
		wire[len(wire)-1] ^= 0x01
		_, _, _, err = prot.UnprotectPacket(wire, len(hdr)-4, -1)
		if !errors.Is(err, ErrPacketDecryptFailed) {
			t.Errorf("tampered ciphertext err = %v, want ErrPacketDecryptFailed", err)
		}
	})
}

// TestTransportParametersEncoding verifies EncodeClientTransportParameters and
// EncodeServerTransportParameters decode cleanly as varint-ID / varint-len / value TLV pairs
// with the expected QUIC transport parameter IDs and exact CID byte values.
func TestTransportParametersEncoding(t *testing.T) {
	scid := mustUnhex(t, "abcd1234")
	serverSCID := mustUnhex(t, "deadbeef")
	retrySCID := mustUnhex(t, "cafebabe")
	origDCID := mustUnhex(t, "11223344")

	decodeTPs := func(t *testing.T, raw []byte) ([]uint64, map[uint64][]byte) {
		t.Helper()
		var ids []uint64
		vals := make(map[uint64][]byte)
		off := 0
		for off < len(raw) {
			id, n, err := ReadVarint(raw[off:])
			if err != nil {
				t.Fatalf("ReadVarint ID at off %d: %v", off, err)
			}
			off += n
			lenVal, n, err := ReadVarint(raw[off:])
			if err != nil {
				t.Fatalf("ReadVarint len at off %d: %v", off, err)
			}
			off += n
			if lenVal > uint64(len(raw)-off) {
				t.Fatalf("TP ID 0x%x length %d exceeds remaining %d bytes", id, lenVal, len(raw)-off)
			}
			ids = append(ids, id)
			vals[id] = raw[off : off+int(lenVal)]
			off += int(lenVal)
		}
		return ids, vals
	}

	// --- Client Transport Parameters ---
	clientTP := EncodeClientTransportParameters(scid)
	gotClientIDs, clientVals := decodeTPs(t, clientTP)
	wantClientIDs := []uint64{0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0c, 0x0f}
	if !slices.Equal(gotClientIDs, wantClientIDs) {
		t.Errorf("client TP IDs = %x, want %x", gotClientIDs, wantClientIDs)
	}
	if len(clientVals[0x0c]) != 0 {
		t.Errorf("client disable_active_migration len = %d, want 0", len(clientVals[0x0c]))
	}
	if !bytes.Equal(clientVals[0x0f], scid) {
		t.Errorf("client initial_source_connection_id = %x, want %x", clientVals[0x0f], scid)
	}
	if maxUDP, _, err := ReadVarint(clientVals[0x03]); err != nil || maxUDP != MaxInitialDatagramSize {
		t.Errorf("client max_udp_payload_size = (%d, %v), want (%d, nil)", maxUDP, err, MaxInitialDatagramSize)
	}

	// --- Server Transport Parameters (no retry) ---
	serverTPNoRetry := EncodeServerTransportParameters(origDCID, serverSCID, nil)
	gotSrvIDs, srvVals := decodeTPs(t, serverTPNoRetry)
	wantSrvNoRetry := []uint64{0x00, 0x01, 0x03, 0x04, 0x0f}
	if !slices.Equal(gotSrvIDs, wantSrvNoRetry) {
		t.Errorf("server TP (no retry) IDs = %x, want %x", gotSrvIDs, wantSrvNoRetry)
	}
	if !bytes.Equal(srvVals[0x00], origDCID) {
		t.Errorf("server original_destination_connection_id = %x, want %x", srvVals[0x00], origDCID)
	}
	if !bytes.Equal(srvVals[0x0f], serverSCID) {
		t.Errorf("server initial_source_connection_id = %x, want %x", srvVals[0x0f], serverSCID)
	}

	// --- Server Transport Parameters (with retry) ---
	serverTPWithRetry := EncodeServerTransportParameters(origDCID, serverSCID, retrySCID)
	gotSrvRetryIDs, srvRetryVals := decodeTPs(t, serverTPWithRetry)
	wantSrvWithRetry := []uint64{0x00, 0x01, 0x03, 0x04, 0x0f, 0x10}
	if !slices.Equal(gotSrvRetryIDs, wantSrvWithRetry) {
		t.Errorf("server TP (with retry) IDs = %x, want %x", gotSrvRetryIDs, wantSrvWithRetry)
	}
	if !bytes.Equal(srvRetryVals[0x00], origDCID) {
		t.Errorf("server (retry) origDCID = %x, want %x", srvRetryVals[0x00], origDCID)
	}
	if !bytes.Equal(srvRetryVals[0x0f], serverSCID) {
		t.Errorf("server (retry) serverSCID = %x, want %x", srvRetryVals[0x0f], serverSCID)
	}
	if !bytes.Equal(srvRetryVals[0x10], retrySCID) {
		t.Errorf("server retry_source_connection_id = %x, want %x", srvRetryVals[0x10], retrySCID)
	}
}

// TestParseFramesAndCloseSanitization covers valid frame types, control-byte sanitization,
// truncation of long reason phrases, and adversarial rejections (ErrMalformedFrame,
// wireguard.ErrReadLimitExceeded).
func TestParseFramesAndCloseSanitization(t *testing.T) {
	t.Run("ValidFrames", func(t *testing.T) {
		// PADDING (0x00)
		if _, err := ParseFrames([]byte{0x00, 0x00, 0x00}); err != nil {
			t.Fatalf("PADDING frame error: %v", err)
		}
		// PING (0x01)
		frames, err := ParseFrames([]byte{0x01})
		if err != nil {
			t.Fatalf("PING frame error: %v", err)
		}
		if !frames.AckEliciting {
			t.Error("PING should be ack-eliciting")
		}
		// ACK (0x02) with minimal range count 0
		frames, err = ParseFrames([]byte{0x02, 0x00, 0x00, 0x00, 0x00})
		if err != nil {
			t.Fatalf("ACK frame error: %v", err)
		}
		// ACK_ECN (0x03) with minimal range count 0 and 3 ECN counters
		frames, err = ParseFrames([]byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		if err != nil {
			t.Fatalf("ACK_ECN frame error: %v", err)
		}
		// CRYPTO (0x06)
		cryptoFrame, err := AppendCryptoFrame(nil, 0, []byte("test"))
		if err != nil {
			t.Fatalf("AppendCryptoFrame: %v", err)
		}
		frames, err = ParseFrames(cryptoFrame)
		if err != nil {
			t.Fatalf("CRYPTO frame error: %v", err)
		}
		if len(frames.Crypto) != 1 || frames.Crypto[0].Offset != 0 || string(frames.Crypto[0].Data) != "test" {
			t.Errorf("CRYPTO frame data mismatch: %+v", frames.Crypto)
		}
		// NEW_TOKEN (0x07)
		frames, err = ParseFrames([]byte{0x07, 0x04, 't', 'o', 'k', 'n'})
		if err != nil {
			t.Fatalf("NEW_TOKEN frame error: %v", err)
		}
		// Single-varint (0x10, 1-byte varint 0x22 = 34)
		frames, err = ParseFrames([]byte{0x10, 0x22})
		if err != nil {
			t.Fatalf("single-varint frame error: %v", err)
		}
		// Two-varint (0x11, 1-byte varints 0x22, 0x23)
		frames, err = ParseFrames([]byte{0x11, 0x22, 0x23})
		if err != nil {
			t.Fatalf("two-varint frame error: %v", err)
		}
		// NEW_CONNECTION_ID (0x18) with CID len 8 and 16-byte stateless reset token
		ncid := append([]byte{0x18, 0x00, 0x00, 0x08}, make([]byte, 8+16)...)
		frames, err = ParseFrames(ncid)
		if err != nil {
			t.Fatalf("NEW_CONNECTION_ID frame error: %v", err)
		}
		// PATH_CHALLENGE (0x1a)
		frames, err = ParseFrames([]byte{0x1a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		if err != nil {
			t.Fatalf("PATH_CHALLENGE frame error: %v", err)
		}
		// PATH_RESPONSE (0x1b)
		frames, err = ParseFrames([]byte{0x1b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		if err != nil {
			t.Fatalf("PATH_RESPONSE frame error: %v", err)
		}
		// HANDSHAKE_DONE (0x1e)
		frames, err = ParseFrames([]byte{0x1e})
		if err != nil {
			t.Fatalf("HANDSHAKE_DONE frame error: %v", err)
		}
		// Transport CONNECTION_CLOSE (0x1c)
		closeReason := "test close"
		ccFrame, err := AppendConnectionCloseFrame(nil, 0x01, 0x00, closeReason)
		if err != nil {
			t.Fatalf("AppendConnectionCloseFrame error: %v", err)
		}
		frames, err = ParseFrames(ccFrame)
		if err != nil {
			t.Fatalf("transport CONNECTION_CLOSE parse error: %v", err)
		}
		if frames.Close == nil || frames.Close.IsApplication || frames.Close.ErrorCode != 0x01 || frames.Close.Reason != closeReason {
			t.Errorf("transport CONNECTION_CLOSE mismatch: %+v", frames.Close)
		}
		// Application CONNECTION_CLOSE (0x1d: no frameType field)
		appCC := []byte{0x1d, 0x01, 0x09, 'a', 'p', 'p', ' ', 'c', 'l', 'o', 's', 'e'}
		frames, err = ParseFrames(appCC)
		if err != nil {
			t.Fatalf("application CONNECTION_CLOSE parse error: %v", err)
		}
		if frames.Close == nil || !frames.Close.IsApplication || frames.Close.ErrorCode != 0x01 || frames.Close.Reason != "app close" {
			t.Errorf("application CONNECTION_CLOSE mismatch: %+v", frames.Close)
		}
	})

	t.Run("ControlByteSanitization", func(t *testing.T) {
		// Control bytes \x00, \r, \n, \x7f replaced with spaces and leading/trailing spaces trimmed.
		reason := []byte{0x00, '\r', 'a', '\n', 0x7f, 'b', 'c', '\r', '\n'}
		ccFrame, err := AppendConnectionCloseFrame(nil, 0x01, 0x00, string(reason))
		if err != nil {
			t.Fatalf("AppendConnectionCloseFrame error: %v", err)
		}
		frames, err := ParseFrames(ccFrame)
		if err != nil {
			t.Fatalf("CONNECTION_CLOSE parse error: %v", err)
		}
		if frames.Close == nil {
			t.Fatal("Close frame is nil")
		}
		want := "a  bc"
		if frames.Close.Reason != want {
			t.Errorf("sanitized reason: got %q, want %q", frames.Close.Reason, want)
		}
	})

	t.Run("TruncateLongReasonPhrase", func(t *testing.T) {
		longReason := strings.Repeat("a", MaxReasonPhraseLogLen+100)
		ccFrame, err := AppendConnectionCloseFrame(nil, 0x01, 0x00, longReason)
		if err != nil {
			t.Fatalf("AppendConnectionCloseFrame error: %v", err)
		}
		frames, err := ParseFrames(ccFrame)
		if err != nil {
			t.Fatalf("CONNECTION_CLOSE parse error: %v", err)
		}
		if len(frames.Close.Reason) != MaxReasonPhraseLogLen {
			t.Errorf("reason length %d, want %d", len(frames.Close.Reason), MaxReasonPhraseLogLen)
		}
	})

	t.Run("AdversarialRejections", func(t *testing.T) {
		// ACK rangeCount > MaxAckRanges
		bigRangeCount := uint64(MaxAckRanges + 1)
		var buf []byte
		buf = append(buf, 0x02)                   // ACK
		buf, _ = AppendVarint(buf, 0)             // Largest
		buf, _ = AppendVarint(buf, 0)             // ACK Delay
		buf, _ = AppendVarint(buf, bigRangeCount) // Range Count
		buf, _ = AppendVarint(buf, 0)             // First Range
		_, err := ParseFrames(buf)
		if !errors.Is(err, ErrMalformedFrame) {
			t.Errorf("ACK rangeCount > MaxAckRanges: got err %v, want ErrMalformedFrame", err)
		}

		// >MaxCryptoFramesPerPacket CRYPTO frames
		var cryptoBuf []byte
		for i := 0; i < MaxCryptoFramesPerPacket+1; i++ {
			frame, _ := AppendCryptoFrame(nil, 0, []byte{0x00})
			cryptoBuf = append(cryptoBuf, frame...)
		}
		_, err = ParseFrames(cryptoBuf)
		if !errors.Is(err, wireguard.ErrReadLimitExceeded) {
			t.Errorf(">MaxCryptoFramesPerPacket: got err %v, want ErrReadLimitExceeded", err)
		}

		// Unknown frame type 0x3f
		_, err = ParseFrames([]byte{0x3f})
		if !errors.Is(err, ErrMalformedFrame) {
			t.Errorf("unknown frame type 0x3f: got err %v, want ErrMalformedFrame", err)
		}

		// Truncated CRYPTO (offset=0, len=5, only 4 bytes follow)
		truncCrypto := []byte{0x06, 0x00, 0x05, 't', 'e', 's', 't'}
		_, err = ParseFrames(truncCrypto)
		if !errors.Is(err, ErrMalformedFrame) {
			t.Errorf("truncated CRYPTO: got err %v, want ErrMalformedFrame", err)
		}

		// Truncated NEW_TOKEN
		truncToken := []byte{0x07, 0x05, 't', 'o', 'k'} // len=3 but claims 5
		_, err = ParseFrames(truncToken)
		if !errors.Is(err, ErrMalformedFrame) {
			t.Errorf("truncated NEW_TOKEN: got err %v, want ErrMalformedFrame", err)
		}

		// Truncated NEW_CONNECTION_ID (missing CID+secret)
		truncNcid := []byte{0x18, 0x00, 0x00, 0x10} // claims CID len 16, but no bytes follow
		_, err = ParseFrames(truncNcid)
		if !errors.Is(err, ErrMalformedFrame) {
			t.Errorf("truncated NEW_CONNECTION_ID: got err %v, want ErrMalformedFrame", err)
		}

		// Truncated PATH_CHALLENGE
		truncPC := []byte{0x1a, 0x00, 0x00, 0x00} // only 3 bytes, need 8
		_, err = ParseFrames(truncPC)
		if !errors.Is(err, ErrMalformedFrame) {
			t.Errorf("truncated PATH_CHALLENGE: got err %v, want ErrMalformedFrame", err)
		}

		// Truncated CONNECTION_CLOSE (reason len exceeds remaining)
		truncCC := []byte{0x1c, 0x01, 0x00, 0x0a, 't', 'e', 's', 't'} // claims 10 bytes, has 4
		_, err = ParseFrames(truncCC)
		if !errors.Is(err, ErrMalformedFrame) {
			t.Errorf("truncated CONNECTION_CLOSE: got err %v, want ErrMalformedFrame", err)
		}
	})
}

// TestAckTrackerAndCryptoReassemblerBounds verifies AckTracker LargestPN/Record/AppendAckFrame
// behavior and CryptoReassembler boundary conditions, overlap preservation, and error propagation.
func TestAckTrackerAndCryptoReassemblerBounds(t *testing.T) {
	t.Run("AckTrackerLargestPN", func(t *testing.T) {
		tracker := NewAckTracker()
		if tracker.LargestPN() != -1 {
			t.Errorf("LargestPN initial: got %d, want -1", tracker.LargestPN())
		}
	})

	t.Run("AckTrackerRecordDedupEviction", func(t *testing.T) {
		tracker := NewAckTracker()
		// Record duplicates
		tracker.Record(10)
		tracker.Record(10)
		if tracker.LargestPN() != 10 {
			t.Errorf("LargestPN after dup: got %d, want 10", tracker.LargestPN())
		}
		// Fill to MaxTrackedAckPNs and evict oldest (10)
		for i := uint64(0); i < MaxTrackedAckPNs; i++ {
			tracker.Record(100 + i)
		}
		if len(tracker.received) != MaxTrackedAckPNs {
			t.Errorf("len(received) = %d, want %d", len(tracker.received), MaxTrackedAckPNs)
		}
		if tracker.received[0] != 100 {
			t.Errorf("oldest tracked PN = %d, want 100 (10 evicted)", tracker.received[0])
		}
		if tracker.LargestPN() != 100+MaxTrackedAckPNs-1 {
			t.Errorf("LargestPN after eviction: got %d, want %d", tracker.LargestPN(), 100+MaxTrackedAckPNs-1)
		}
		// Record a new larger PN beyond the cap (evicts 100)
		tracker.Record(500)
		if tracker.LargestPN() != 500 || tracker.received[0] != 101 {
			t.Errorf("after recording 500: largest=%d oldest=%d, want 500 and 101", tracker.LargestPN(), tracker.received[0])
		}
	})

	t.Run("AckTrackerAppendAckFrameSize", func(t *testing.T) {
		tracker := NewAckTracker()
		for i := uint64(0); i < 100; i++ {
			tracker.Record(i)
		}
		frame, err := tracker.AppendAckFrame(nil)
		if err != nil {
			t.Fatalf("AppendAckFrame error: %v", err)
		}
		if len(frame) > MaxAckFrameBytes {
			t.Errorf("ACK frame size %d exceeds MaxAckFrameBytes %d", len(frame), MaxAckFrameBytes)
		}
		// Parse it back to ensure validity
		frames, err := ParseFrames(frame)
		if err != nil {
			t.Fatalf("Parsed ACK frame error: %v", err)
		}
		if frames.Close != nil {
			t.Error("ACK frame should not have Close")
		}
	})

	t.Run("CryptoReassemblerOutOfBounds", func(t *testing.T) {
		cr := NewCryptoReassembler(MaxCryptoReassemblyBytes)
		// Offset at boundary
		_, err := cr.Add(MaxCryptoReassemblyBytes, []byte{0x00})
		if !errors.Is(err, wireguard.ErrReadLimitExceeded) {
			t.Errorf("offset at boundary: got err %v, want ErrReadLimitExceeded", err)
		}
		// Offset beyond boundary
		_, err = cr.Add(MaxCryptoReassemblyBytes+1, []byte{0x00})
		if !errors.Is(err, wireguard.ErrReadLimitExceeded) {
			t.Errorf("offset beyond boundary: got err %v, want ErrReadLimitExceeded", err)
		}
	})

	t.Run("CryptoReassemblerOverflowOffset", func(t *testing.T) {
		cr := NewCryptoReassembler(100)
		// Offset + len overflows uint64 (simulated by large offset)
		_, err := cr.Add(0xffffffffffffffff, []byte{0x00})
		if !errors.Is(err, wireguard.ErrReadLimitExceeded) {
			t.Errorf("overflow offset: got err %v, want ErrReadLimitExceeded", err)
		}
	})

	t.Run("CryptoReassemblerMaxSegments", func(t *testing.T) {
		cr := NewCryptoReassembler(MaxCryptoReassemblyBytes)
		// Insert exactly MaxCryptoSegments disjoint out-of-order segments (starting after offset 0)
		for i := 1; i <= MaxCryptoSegments; i++ {
			off := uint64(i * 10)
			if _, err := cr.Add(off, []byte{byte(i)}); err != nil {
				t.Fatalf("Add segment %d error: %v", i, err)
			}
		}
		// One more disjoint segment exceeds MaxCryptoSegments
		_, err := cr.Add(uint64((MaxCryptoSegments+1)*10), []byte{0xff})
		if !errors.Is(err, wireguard.ErrReadLimitExceeded) {
			t.Errorf(">MaxCryptoSegments: got err %v, want ErrReadLimitExceeded", err)
		}
	})

	t.Run("CryptoReassemblerOverlapPreservesFirst", func(t *testing.T) {
		cr := NewCryptoReassembler(100)
		// Buffer out-of-order [1,4), then overlapping [2,5) with different bytes, then drain via [0,1)
		if ready, err := cr.Add(1, []byte{0x02, 0x03, 0x04}); err != nil || len(ready) != 0 {
			t.Fatalf("Add [1,4): ready=%x err=%v", ready, err)
		}
		if ready, err := cr.Add(2, []byte{0xaa, 0xbb, 0xcc}); err != nil || len(ready) != 0 {
			t.Fatalf("Add overlap [2,5): ready=%x err=%v", ready, err)
		}
		ready, err := cr.Add(0, []byte{0x01})
		if err != nil {
			t.Fatalf("Add [0,1): %v", err)
		}
		want := []byte{0x01, 0x02, 0x03, 0x04, 0xcc}
		if !bytes.Equal(ready, want) {
			t.Errorf("overlap reassembled = %x, want %x", ready, want)
		}
	})

	t.Run("CryptoReassemblerExactBoundary", func(t *testing.T) {
		cr := NewCryptoReassembler(MaxCryptoReassemblyBytes)
		// Fill exactly to boundary (256 * 1024 = 262144)
		for i := uint64(0); i < MaxCryptoReassemblyBytes; i += 1024 {
			ready, err := cr.Add(i, make([]byte, 1024))
			if err != nil || len(ready) != 1024 {
				t.Fatalf("Add at offset %d: len=%d err=%v", i, len(ready), err)
			}
		}
		if cr.nextOffset != MaxCryptoReassemblyBytes {
			t.Errorf("nextOffset at boundary: got %d, want %d", cr.nextOffset, MaxCryptoReassemblyBytes)
		}
	})

	t.Run("CryptoReassembler2xCumulativeInput", func(t *testing.T) {
		cr := NewCryptoReassembler(100)
		// maxInputBytes = 200; send 4 overlapping 50-byte chunks (total 200 <= 200), then 1 more byte fails
		chunk := make([]byte, 50)
		for i := range 4 {
			if _, err := cr.Add(1, chunk); err != nil {
				t.Fatalf("chunk %d within 2x cap failed: %v", i, err)
			}
		}
		_, err := cr.Add(1, []byte{0x01})
		if !errors.Is(err, wireguard.ErrReadLimitExceeded) {
			t.Errorf(">2xCumulativeInput: got err %v, want ErrReadLimitExceeded", err)
		}
	})
}

// TestNoShadowClonesOutsideQUICWire implements the exact AST anti-clone gate described in design_invariants.
func TestNoShadowClonesOutsideQUICWire(t *testing.T) {
	internalDir := filepath.Clean(filepath.Join("..", "..", "internal"))
	quicwireDir := filepath.Clean(filepath.Join(internalDir, "quicwire"))
	labSimulatorsDir := filepath.Clean(filepath.Join("..", "..", "lab", "simulators"))

	isForbiddenDecl := func(name string) bool {
		low := strings.ToLower(name)
		switch low {
		case "deriveinitialsecrets", "newpacketprotector", "computeretryintegritytag",
			"verifyretryintegritytag", "encodeservertransportparameters", "encodeclienttransportparameters",
			"appendvarint", "readvarint", "hkdfexpandlabel", "buildretrypacket",
			"buildversionnegotiationpacket", "buildinitialpacket", "buildserverinitialpacket",
			"buildinitialflight", "buildhandshakepacket", "parsenextpacket", "parseframes",
			"parseframesforpackettype", "decodepacketnumber":
			return true
		}
		return false
	}

	pkgs := make(map[string]struct{})
	labGoFiles := 0
	fset := token.NewFileSet()

	// Walk internal directory, skipping internal/quicwire
	err := filepath.WalkDir(internalDir, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		clean := filepath.Clean(path)
		if d.IsDir() {
			if clean == quicwireDir {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		f, perr := parser.ParseFile(fset, clean, nil, 0)
		if perr != nil {
			t.Errorf("failed to parse %s: %v", clean, perr)
			return nil
		}
		pkgs[filepath.Dir(clean)] = struct{}{}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name == nil {
				continue
			}
			if isForbiddenDecl(fn.Name.Name) {
				pos := fset.Position(fn.Pos())
				t.Errorf("forbidden function %s declared in %s:%d:%d", fn.Name.Name, clean, pos.Line, pos.Column)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("filepath.WalkDir internal: %v", err)
	}

	// Walk lab/simulators directory
	err = filepath.WalkDir(labSimulatorsDir, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		clean := filepath.Clean(path)
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		labGoFiles++
		f, perr := parser.ParseFile(fset, clean, nil, 0)
		if perr != nil {
			t.Errorf("failed to parse %s: %v", clean, perr)
			return nil
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name == nil {
				continue
			}
			if isForbiddenDecl(fn.Name.Name) {
				pos := fset.Position(fn.Pos())
				t.Errorf("forbidden function %s declared in %s:%d:%d", fn.Name.Name, clean, pos.Line, pos.Column)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("filepath.WalkDir lab/simulators: %v", err)
	}

	if len(pkgs) < 5 {
		t.Errorf("scanned internal packages %d < 5", len(pkgs))
	}
	if labGoFiles < 1 {
		t.Errorf("scanned lab/simulators .go files %d < 1", labGoFiles)
	}
}
func TestParseFrames_LENS_A03_StructuralHardening(t *testing.T) {
	t.Run("EmptyPayloadRejected", func(t *testing.T) {
		if _, err := ParseFrames(nil); !errors.Is(err, ErrMalformedFrame) {
			t.Fatalf("nil payload: expected ErrMalformedFrame, got %v", err)
		}
		if _, err := ParseFrames([]byte{}); !errors.Is(err, ErrMalformedFrame) {
			t.Fatalf("empty payload: expected ErrMalformedFrame, got %v", err)
		}
	})

	t.Run("NewTokenBounds", func(t *testing.T) {
		if _, err := ParseFrames([]byte{0x07, 0x00}); !errors.Is(err, ErrMalformedFrame) {
			t.Fatalf("NEW_TOKEN tLen==0: expected ErrMalformedFrame, got %v", err)
		}
		frames, err := ParseFrames([]byte{0x07, 0x01, 0xaa})
		if err != nil {
			t.Fatalf("valid NEW_TOKEN tLen==1 failed: %v", err)
		}
		if !frames.AckEliciting {
			t.Error("expected AckEliciting for NEW_TOKEN")
		}
	})

	t.Run("NewConnectionIDBounds", func(t *testing.T) {
		// cidLen == 0 rejected
		pay0 := append([]byte{0x18, 0x00, 0x00, 0x00}, make([]byte, 16)...)
		if _, err := ParseFrames(pay0); !errors.Is(err, ErrMalformedFrame) {
			t.Fatalf("NEW_CONNECTION_ID cidLen==0: expected ErrMalformedFrame, got %v", err)
		}

		// cidLen == 21 rejected (> MaxCIDLen 20)
		pay21 := append([]byte{0x18, 0x00, 0x00, 0x15}, make([]byte, 21+16)...)
		if _, err := ParseFrames(pay21); !errors.Is(err, ErrMalformedFrame) {
			t.Fatalf("NEW_CONNECTION_ID cidLen==21: expected ErrMalformedFrame, got %v", err)
		}

		// retirePriorTo > seqNum rejected
		payRetire := append([]byte{0x18, 0x01, 0x02, 0x04}, make([]byte, 4+16)...)
		if _, err := ParseFrames(payRetire); !errors.Is(err, ErrMalformedFrame) {
			t.Fatalf("NEW_CONNECTION_ID retirePriorTo>seqNum: expected ErrMalformedFrame, got %v", err)
		}

		// Valid boundaries: seqNum=0, retirePriorTo=0, cidLen=1; seqNum=5, retirePriorTo=5, cidLen=20
		payValid1 := append([]byte{0x18, 0x00, 0x00, 0x01}, make([]byte, 1+16)...)
		if frames, err := ParseFrames(payValid1); err != nil || !frames.AckEliciting {
			t.Fatalf("valid NEW_CONNECTION_ID cidLen=1 failed: frames=%+v err=%v", frames, err)
		}
		payValid20 := append([]byte{0x18, 0x05, 0x05, 0x14}, make([]byte, 20+16)...)
		if frames, err := ParseFrames(payValid20); err != nil || !frames.AckEliciting {
			t.Fatalf("valid NEW_CONNECTION_ID cidLen=20 failed: frames=%+v err=%v", frames, err)
		}
	})

	t.Run("FirstCloseFramePreserved", func(t *testing.T) {
		close1, err := AppendConnectionCloseFrame(nil, 0x128, 0x06, "first-alert")
		if err != nil {
			t.Fatal(err)
		}
		close2, err := AppendConnectionCloseFrame(nil, 0x00, 0x00, "second-benign")
		if err != nil {
			t.Fatal(err)
		}

		// (a) transport 0x1c followed by transport 0x1c retains FIRST close frame
		pay := append(append([]byte(nil), close1...), close2...)
		frames, err := ParseFrames(pay)
		if err != nil {
			t.Fatalf("multiple transport close frames failed: %v", err)
		}
		if frames.Close == nil || frames.Close.IsApplication || frames.Close.ErrorCode != 0x128 || frames.Close.Reason != "first-alert" {
			t.Fatalf("expected first close preserved, got %+v", frames.Close)
		}

		// (b) transport 0x1c followed by application 0x1d retains FIRST transport close
		appClose := []byte{0x1d, 0x02, 0x09, 'a', 'p', 'p', '-', 'c', 'l', 'o', 's', 'e'}
		pay2 := append(append([]byte(nil), close1...), appClose...)
		frames2, err := ParseFrames(pay2)
		if err != nil {
			t.Fatalf("transport then app close failed: %v", err)
		}
		if frames2.Close == nil || frames2.Close.IsApplication || frames2.Close.ErrorCode != 0x128 {
			t.Fatalf("expected first transport close preserved, got %+v", frames2.Close)
		}

		// (c) valid 0x1c followed by truncated second 0x1c still fails closed
		pay3 := append(append([]byte(nil), close1...), 0x1c, 0x00, 0x00, 0x08, 'a', 'b')
		if _, err := ParseFrames(pay3); !errors.Is(err, ErrMalformedFrame) {
			t.Fatalf("valid close + malformed second close: expected ErrMalformedFrame, got %v", err)
		}
	})
}

func TestParseFramesForPacketType_LENS_A03_RFC9000Matrix(t *testing.T) {
	validFrameByType := func(t *testing.T, ftype byte) []byte {
		t.Helper()
		switch ftype {
		case 0x00:
			return []byte{0x00, 0x00}
		case 0x01:
			return []byte{0x01}
		case 0x02:
			return []byte{0x02, 0x00, 0x00, 0x00, 0x00}
		case 0x03:
			return []byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
		case 0x06:
			f, err := AppendCryptoFrame(nil, 0, []byte("ok"))
			if err != nil {
				t.Fatal(err)
			}
			return f
		case 0x07:
			return []byte{0x07, 0x02, 't', 'k'}
		case 0x10, 0x12, 0x13, 0x14, 0x16, 0x17, 0x19:
			return []byte{ftype, 0x01}
		case 0x11, 0x15:
			return []byte{ftype, 0x01, 0x02}
		case 0x18:
			return append([]byte{0x18, 0x01, 0x00, 0x04}, make([]byte, 4+16)...)
		case 0x1a, 0x1b:
			return append([]byte{ftype}, make([]byte, 8)...)
		case 0x1c:
			f, err := AppendConnectionCloseFrame(nil, 0x00, 0x00, "ok")
			if err != nil {
				t.Fatal(err)
			}
			return f
		case 0x1d:
			return []byte{0x1d, 0x01, 0x02, 'o', 'k'}
		case 0x1e:
			return []byte{0x1e}
		default:
			t.Fatalf("unexpected frame type 0x%02x", ftype)
			return nil
		}
	}

	t.Run("InitialAndHandshakeAllowlist", func(t *testing.T) {
		allowed := []byte{0x00, 0x01, 0x02, 0x03, 0x06, 0x1c}
		for _, ftype := range allowed {
			pay := validFrameByType(t, ftype)
			if _, err := ParseFramesForPacketType(PacketTypeInitial, pay); err != nil {
				t.Fatalf("PacketTypeInitial allowed 0x%02x failed: %v", ftype, err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeHandshake, pay); err != nil {
				t.Fatalf("PacketTypeHandshake allowed 0x%02x failed: %v", ftype, err)
			}
		}

		disallowed := []byte{0x07, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1d, 0x1e}
		for _, ftype := range disallowed {
			pay := validFrameByType(t, ftype)
			if _, err := ParseFramesForPacketType(PacketTypeInitial, pay); !errors.Is(err, ErrMalformedFrame) {
				t.Fatalf("PacketTypeInitial disallowed 0x%02x: expected ErrMalformedFrame, got %v", ftype, err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeHandshake, pay); !errors.Is(err, ErrMalformedFrame) {
				t.Fatalf("PacketTypeHandshake disallowed 0x%02x: expected ErrMalformedFrame, got %v", ftype, err)
			}
		}

		// Empty payload rejected
		for _, pt := range []PacketType{PacketTypeInitial, PacketTypeHandshake} {
			if _, err := ParseFramesForPacketType(pt, nil); !errors.Is(err, ErrMalformedFrame) {
				t.Fatalf("%s empty payload: expected ErrMalformedFrame, got %v", pt, err)
			}
		}

		// Mixed valid CRYPTO followed by disallowed 0x1d or 0x1e fails closed
		crypto := validFrameByType(t, 0x06)
		for _, bad := range []byte{0x1d, 0x1e, 0x07} {
			mixed := append(append([]byte(nil), crypto...), validFrameByType(t, bad)...)
			if _, err := ParseFramesForPacketType(PacketTypeInitial, mixed); !errors.Is(err, ErrMalformedFrame) {
				t.Fatalf("Initial CRYPTO+0x%02x: expected ErrMalformedFrame, got %v", bad, err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeHandshake, mixed); !errors.Is(err, ErrMalformedFrame) {
				t.Fatalf("Handshake CRYPTO+0x%02x: expected ErrMalformedFrame, got %v", bad, err)
			}
		}
	})

	t.Run("PacketType0RTTAllowlist", func(t *testing.T) {
		for _, ftype := range []byte{0x00, 0x01, 0x10, 0x11, 0x18, 0x1a, 0x1c, 0x1d} {
			if _, err := ParseFramesForPacketType(PacketType0RTT, validFrameByType(t, ftype)); err != nil {
				t.Fatalf("0-RTT allowed 0x%02x failed: %v", ftype, err)
			}
		}
		for _, ftype := range []byte{0x02, 0x03, 0x06, 0x07, 0x1b, 0x1e} {
			if _, err := ParseFramesForPacketType(PacketType0RTT, validFrameByType(t, ftype)); !errors.Is(err, ErrMalformedFrame) {
				t.Fatalf("0-RTT disallowed 0x%02x: expected ErrMalformedFrame, got %v", ftype, err)
			}
		}
	})

	t.Run("PacketTypeShortAndNonFrameTypes", func(t *testing.T) {
		for _, ftype := range []byte{0x07, 0x18, 0x1d, 0x1e} {
			if _, err := ParseFramesForPacketType(PacketTypeShort, validFrameByType(t, ftype)); err != nil {
				t.Fatalf("Short allowed 0x%02x failed: %v", ftype, err)
			}
		}
		if _, err := ParseFramesForPacketType(PacketTypeShort, nil); !errors.Is(err, ErrMalformedFrame) {
			t.Fatalf("Short empty payload: expected ErrMalformedFrame, got %v", err)
		}
		if _, err := ParseFramesForPacketType(PacketTypeShort, []byte{0x07, 0x00}); !errors.Is(err, ErrMalformedFrame) {
			t.Fatalf("Short empty NEW_TOKEN: expected ErrMalformedFrame, got %v", err)
		}

		ping := validFrameByType(t, 0x01)
		for _, pt := range []PacketType{PacketTypeRetry, PacketTypeVersionNegotiation, PacketTypeUnknown} {
			if _, err := ParseFramesForPacketType(pt, ping); !errors.Is(err, ErrMalformedFrame) {
				t.Fatalf("%s with PING: expected ErrMalformedFrame, got %v", pt, err)
			}
		}
	})
}

func TestParseFrames_LENS_A_R2_01_RFC9000StrictWireChecks(t *testing.T) {
	t.Run("NonMinimalFrameTypesRejected", func(t *testing.T) {
		// Non-minimal encodings must fail closed
		nonMinimal := [][]byte{
			{0x40, 0x00}, // PADDING type non-minimal
			{0x40, 0x01}, // PING type non-minimal
			{0x80, 0x00, 0x00, 0x06, 0x00, 0x01, 'a'},                          // CRYPTO type non-minimal
			{0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00}, // CONNECTION_CLOSE type non-minimal
			{0x00, 0x40, 0x01}, // Valid PADDING followed by non-minimal PING
		}
		for _, payload := range nonMinimal {
			if _, err := ParseFrames(payload); !errors.Is(err, ErrMalformedFrame) {
				t.Errorf("ParseFrames(%x): expected ErrMalformedFrame, got %v", payload, err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeInitial, payload); !errors.Is(err, ErrMalformedFrame) {
				t.Errorf("ParseFramesForPacketType(Initial, %x): expected ErrMalformedFrame, got %v", payload, err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeHandshake, payload); !errors.Is(err, ErrMalformedFrame) {
				t.Errorf("ParseFramesForPacketType(Handshake, %x): expected ErrMalformedFrame, got %v", payload, err)
			}
		}

		// Minimal encodings must succeed
		minimal := [][]byte{
			{0x00},                   // PADDING
			{0x01},                   // PING
			{0x06, 0x00, 0x01, 'a'},  // CRYPTO
			{0x1c, 0x00, 0x00, 0x00}, // CONNECTION_CLOSE
		}
		for _, payload := range minimal {
			if _, err := ParseFrames(payload); err != nil {
				t.Errorf("ParseFrames(%x): unexpected error: %v", payload, err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeInitial, payload); err != nil {
				t.Errorf("ParseFramesForPacketType(Initial, %x): unexpected error: %v", payload, err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeHandshake, payload); err != nil {
				t.Errorf("ParseFramesForPacketType(Handshake, %x): unexpected error: %v", payload, err)
			}
		}
	})

	t.Run("AckRangeUnderflowRejected", func(t *testing.T) {
		// Helper to build ACK frames
		buildACK := func(largest, delay, count, first uint64) []byte {
			b := []byte{0x02}
			b, _ = AppendVarint(b, largest)
			b, _ = AppendVarint(b, delay)
			b, _ = AppendVarint(b, count)
			b, _ = AppendVarint(b, first)
			return b
		}
		buildACKWithRanges := func(largest, delay, count, first, gap, rangeLen uint64) []byte {
			b := []byte{0x02}
			b, _ = AppendVarint(b, largest)
			b, _ = AppendVarint(b, delay)
			b, _ = AppendVarint(b, count)
			b, _ = AppendVarint(b, first)
			b, _ = AppendVarint(b, gap)
			b, _ = AppendVarint(b, rangeLen)
			return b
		}
		buildACKECN := func(largest, delay, count, first uint64) []byte {
			b := []byte{0x03}
			b, _ = AppendVarint(b, largest)
			b, _ = AppendVarint(b, delay)
			b, _ = AppendVarint(b, count)
			b, _ = AppendVarint(b, first)
			b, _ = AppendVarint(b, 0)
			b, _ = AppendVarint(b, 0)
			b, _ = AppendVarint(b, 0)
			return b
		}
		buildACKECNWithRanges := func(largest, delay, count, first, gap, rangeLen uint64) []byte {
			b := []byte{0x03}
			b, _ = AppendVarint(b, largest)
			b, _ = AppendVarint(b, delay)
			b, _ = AppendVarint(b, count)
			b, _ = AppendVarint(b, first)
			b, _ = AppendVarint(b, gap)
			b, _ = AppendVarint(b, rangeLen)
			b, _ = AppendVarint(b, 0)
			b, _ = AppendVarint(b, 0)
			b, _ = AppendVarint(b, 0)
			return b
		}

		// Invalid ACK ranges
		invalidACKs := [][]byte{
			buildACK(0, 0, 0, 1),                 // firstAckRange > largestAck
			buildACK(5, 0, 0, 6),                 // firstAckRange > largestAck
			buildACKWithRanges(5, 0, 1, 2, 4, 0), // gap > smallest
			buildACKWithRanges(5, 0, 1, 4, 0, 0), // smallest-gap < 2 (5-4-0=1 < 2)
			buildACKWithRanges(5, 0, 1, 3, 1, 0), // smallest-gap < 2 (5-3-1=1 < 2)
			buildACKWithRanges(5, 0, 1, 2, 0, 2), // rangeLen > smallest
		}
		for _, payload := range invalidACKs {
			if _, err := ParseFrames(payload); !errors.Is(err, ErrMalformedFrame) {
				t.Errorf("ParseFrames(ACK invalid): expected ErrMalformedFrame, got %v", err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeInitial, payload); !errors.Is(err, ErrMalformedFrame) {
				t.Errorf("ParseFramesForPacketType(Initial, ACK invalid): expected ErrMalformedFrame, got %v", err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeHandshake, payload); !errors.Is(err, ErrMalformedFrame) {
				t.Errorf("ParseFramesForPacketType(Handshake, ACK invalid): expected ErrMalformedFrame, got %v", err)
			}
		}

		// Invalid ACK_ECN ranges
		invalidACKECNs := [][]byte{
			buildACKECN(0, 0, 0, 1),                 // firstAckRange > largestAck
			buildACKECN(5, 0, 0, 6),                 // firstAckRange > largestAck
			buildACKECNWithRanges(5, 0, 1, 2, 4, 0), // gap > smallest
			buildACKECNWithRanges(5, 0, 1, 4, 0, 0), // smallest-gap < 2
			buildACKECNWithRanges(5, 0, 1, 3, 1, 0), // smallest-gap < 2
			buildACKECNWithRanges(5, 0, 1, 2, 0, 2), // rangeLen > smallest
		}
		for _, payload := range invalidACKECNs {
			if _, err := ParseFrames(payload); !errors.Is(err, ErrMalformedFrame) {
				t.Errorf("ParseFrames(ACK_ECN invalid): expected ErrMalformedFrame, got %v", err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeInitial, payload); !errors.Is(err, ErrMalformedFrame) {
				t.Errorf("ParseFramesForPacketType(Initial, ACK_ECN invalid): expected ErrMalformedFrame, got %v", err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeHandshake, payload); !errors.Is(err, ErrMalformedFrame) {
				t.Errorf("ParseFramesForPacketType(Handshake, ACK_ECN invalid): expected ErrMalformedFrame, got %v", err)
			}
		}

		// Valid tight boundaries for ACK
		validACKs := [][]byte{
			buildACK(0, 0, 0, 0),
			buildACKWithRanges(2, 0, 1, 0, 0, 0),
			buildACKWithRanges(5, 0, 1, 2, 0, 1),
		}
		for _, payload := range validACKs {
			if _, err := ParseFrames(payload); err != nil {
				t.Errorf("ParseFrames(ACK valid): unexpected error: %v", err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeInitial, payload); err != nil {
				t.Errorf("ParseFramesForPacketType(Initial, ACK valid): unexpected error: %v", err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeHandshake, payload); err != nil {
				t.Errorf("ParseFramesForPacketType(Handshake, ACK valid): unexpected error: %v", err)
			}
		}

		// Valid tight boundaries for ACK_ECN
		validACKECNs := [][]byte{
			buildACKECN(0, 0, 0, 0),
			buildACKECNWithRanges(2, 0, 1, 0, 0, 0),
			buildACKECNWithRanges(5, 0, 1, 2, 0, 1),
		}
		for _, payload := range validACKECNs {
			if _, err := ParseFrames(payload); err != nil {
				t.Errorf("ParseFrames(ACK_ECN valid): unexpected error: %v", err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeInitial, payload); err != nil {
				t.Errorf("ParseFramesForPacketType(Initial, ACK_ECN valid): unexpected error: %v", err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeHandshake, payload); err != nil {
				t.Errorf("ParseFramesForPacketType(Handshake, ACK_ECN valid): unexpected error: %v", err)
			}
		}
	})

	t.Run("CryptoOffsetPlusLenOverflowRejected", func(t *testing.T) {
		// Helper to build CRYPTO frames
		buildCRYPTO := func(offset, length uint64, data []byte) []byte {
			b := []byte{0x06}
			b, _ = AppendVarint(b, offset)
			b, _ = AppendVarint(b, length)
			b = append(b, data...)
			return b
		}

		// Invalid CRYPTO frames (offset + len > MaxVarint)
		invalidCRYPTOs := [][]byte{
			buildCRYPTO(MaxVarint, 1, []byte{'a'}),
			buildCRYPTO(MaxVarint-1, 2, []byte{'a', 'b'}),
		}
		for _, payload := range invalidCRYPTOs {
			if _, err := ParseFrames(payload); !errors.Is(err, ErrMalformedFrame) {
				t.Errorf("ParseFrames(CRYPTO overflow): expected ErrMalformedFrame, got %v", err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeInitial, payload); !errors.Is(err, ErrMalformedFrame) {
				t.Errorf("ParseFramesForPacketType(Initial, CRYPTO overflow): expected ErrMalformedFrame, got %v", err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeHandshake, payload); !errors.Is(err, ErrMalformedFrame) {
				t.Errorf("ParseFramesForPacketType(Handshake, CRYPTO overflow): expected ErrMalformedFrame, got %v", err)
			}
		}

		// Valid exact boundaries for CRYPTO
		validCRYPTOs := [][]byte{
			buildCRYPTO(MaxVarint, 0, nil),
			buildCRYPTO(MaxVarint-1, 1, []byte{'z'}),
		}
		for _, payload := range validCRYPTOs {
			if _, err := ParseFrames(payload); err != nil {
				t.Errorf("ParseFrames(CRYPTO valid): unexpected error: %v", err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeInitial, payload); err != nil {
				t.Errorf("ParseFramesForPacketType(Initial, CRYPTO valid): unexpected error: %v", err)
			}
			if _, err := ParseFramesForPacketType(PacketTypeHandshake, payload); err != nil {
				t.Errorf("ParseFramesForPacketType(Handshake, CRYPTO valid): unexpected error: %v", err)
			}
		}
	})
}
