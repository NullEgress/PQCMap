package quicprobe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/NullEgress/PQCMap/internal/grade"
	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/tlswire"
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
	pair, err := deriveInitialSecrets(dcid)
	if err != nil {
		t.Fatalf("deriveInitialSecrets: %v", err)
	}

	// RFC 9001 Appendix A.1: Initial Keys
	t.Run("Appendix_A1_InitialKeys", func(t *testing.T) {
		checks := []struct {
			name string
			got  []byte
			want string
		}{
			{"initial_secret", pair.initialSecret, "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"},
			{"client_initial_secret", pair.clientSecret, "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"},
			{"client_iv", pair.client.iv[:], "fa044b2f42a3fd3b46fb255c"},
			{"client_hp", pair.client.hpKey, "9f50449e04a0e810283a1e9933adedd2"},
			{"server_initial_secret", pair.serverSecret, "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"},
			{"server_iv", pair.server.iv[:], "0ac1493ca1905853b0bba03e"},
			{"server_hp", pair.server.hpKey, "c206b8d9b9f0f37644430b490eeaa314"},
		}
		for _, tc := range checks {
			want := mustUnhex(t, tc.want)
			if !bytes.Equal(tc.got, want) {
				t.Errorf("%s mismatch:\n got: %x\nwant: %x", tc.name, tc.got, want)
			}
		}
		clientKey, err := hkdfExpandLabel(sha256.New, pair.clientSecret, "quic key", nil, 16)
		if err != nil {
			t.Fatalf("client key: %v", err)
		}
		if want := mustUnhex(t, "1f369613dd76d5467730efcbe3b1a22d"); !bytes.Equal(clientKey, want) {
			t.Errorf("client_key mismatch:\n got: %x\nwant: %x", clientKey, want)
		}
		serverKey, err := hkdfExpandLabel(sha256.New, pair.serverSecret, "quic key", nil, 16)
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
		gotProt, err := pair.client.protectPacket(hdr, pay, pnOff, 2)
		if err != nil {
			t.Fatalf("protectPacket: %v", err)
		}
		if !bytes.Equal(gotProt, wantProt) {
			t.Fatalf("Client Initial protected bytes mismatch (len got=%d want=%d)", len(gotProt), len(wantProt))
		}
		parsed, rem, err := parseNextPacket(wantProt)
		if err != nil || len(rem) != 0 || parsed.Type != packetTypeInitial || parsed.PNOffset != pnOff {
			t.Fatalf("parseNextPacket failed: parsed=%+v rem=%d err=%v", parsed, len(rem), err)
		}
		gotPay, gotPN, gotHdr, err := pair.client.unprotectPacket(parsed.Raw, parsed.PNOffset, -1)
		if err != nil {
			t.Fatalf("unprotectPacket: %v", err)
		}
		if gotPN != 2 || !bytes.Equal(gotHdr, hdr) || !bytes.Equal(gotPay, pay) {
			t.Fatalf("Client Initial unprotect mismatch: pn=%d", gotPN)
		}
		frames, err := parseFrames(gotPay)
		if err != nil || len(frames.Crypto) != 1 || frames.Crypto[0].Offset != 0 || len(frames.Crypto[0].Data) != 241 {
			t.Fatalf("parseFrames on A.2 Client Initial failed: frames=%+v err=%v", frames, err)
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
		gotProt, err := pair.server.protectPacket(hdr, pay, pnOff, 1)
		if err != nil {
			t.Fatalf("protectPacket: %v", err)
		}
		if !bytes.Equal(gotProt, wantProt) {
			t.Fatalf("Server Initial protected bytes mismatch:\n got: %x\nwant: %x", gotProt, wantProt)
		}
		parsed, rem, err := parseNextPacket(wantProt)
		if err != nil || len(rem) != 0 || parsed.Type != packetTypeInitial {
			t.Fatalf("parseNextPacket A.3 failed: err=%v rem=%d", err, len(rem))
		}
		gotPay, gotPN, gotHdr, err := pair.server.unprotectPacket(parsed.Raw, parsed.PNOffset, -1)
		if err != nil {
			t.Fatalf("unprotectPacket A.3: %v", err)
		}
		if gotPN != 1 || !bytes.Equal(gotHdr, hdr) || !bytes.Equal(gotPay, pay) {
			t.Fatalf("Server Initial unprotect mismatch: pn=%d", gotPN)
		}
		frames, err := parseFrames(gotPay)
		if err != nil || len(frames.Crypto) != 1 || frames.Crypto[0].Offset != 0 {
			t.Fatalf("parseFrames A.3 failed: frames=%+v err=%v", frames, err)
		}
		suite, isTLS13, complete, err := tlswire.ParseServerHelloCipher(frames.Crypto[0].Data)
		if err != nil || !complete || !isTLS13 || suite != tls.TLS_AES_128_GCM_SHA256 {
			t.Fatalf("tlswire.ParseServerHelloCipher A.3: suite=0x%04x tls13=%v complete=%v err=%v", suite, isTLS13, complete, err)
		}
	})

	// RFC 9001 Appendix A.4: Retry Integrity Tag
	t.Run("Appendix_A4_RetryIntegrityTag", func(t *testing.T) {
		retryPkt := mustUnhex(t, "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba")
		parsed, rem, err := parseNextPacket(retryPkt)
		if err != nil || len(rem) != 0 || parsed.Type != packetTypeRetry {
			t.Fatalf("parseNextPacket A.4 failed: parsed=%+v err=%v", parsed, err)
		}
		if string(parsed.Token) != "token" {
			t.Fatalf("Retry token = %q, want %q", parsed.Token, "token")
		}
		if err := verifyRetryIntegrityTag(dcid, parsed.Raw); err != nil {
			t.Fatalf("verifyRetryIntegrityTag valid vector failed: %v", err)
		}
		tag, err := computeRetryIntegrityTag(dcid, retryPkt[:len(retryPkt)-retryTagSize])
		if err != nil {
			t.Fatalf("computeRetryIntegrityTag: %v", err)
		}
		if want := mustUnhex(t, "04a265ba2eff4d829058fb3f0f2496ba"); !bytes.Equal(tag[:], want) {
			t.Fatalf("Retry tag mismatch:\n got: %x\nwant: %x", tag[:], want)
		}
		tampered := append([]byte(nil), retryPkt...)
		tampered[len(tampered)-1] ^= 0x01
		if err := verifyRetryIntegrityTag(dcid, tampered); !errors.Is(err, errInvalidRetryTag) {
			t.Fatalf("tampered Retry tag err = %v, want errInvalidRetryTag", err)
		}
	})

	// RFC 9001 Appendix A.5: ChaCha20-Poly1305 Packet & Header Protection
	t.Run("Appendix_A5_ChaCha20Poly1305", func(t *testing.T) {
		secret := mustUnhex(t, "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
		prot, err := newPacketProtector(tls.TLS_CHACHA20_POLY1305_SHA256, secret)
		if err != nil {
			t.Fatalf("newPacketProtector ChaCha20: %v", err)
		}
		hdr := mustUnhex(t, "4200bff4")
		pay := mustUnhex(t, "01")
		wantProt := mustUnhex(t, "4cfe4189655e5cd55c41f69080575d7999c25a5bfb")
		gotProt, err := prot.protectPacket(hdr, pay, 1, 654360564)
		if err != nil {
			t.Fatalf("protectPacket ChaCha20: %v", err)
		}
		if !bytes.Equal(gotProt, wantProt) {
			t.Fatalf("ChaCha20 protected mismatch:\n got: %x\nwant: %x", gotProt, wantProt)
		}
		gotPay, gotPN, gotHdr, err := prot.unprotectPacket(wantProt, 1, 654360563)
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
		prot, err := newPacketProtector(tls.TLS_AES_256_GCM_SHA384, secret)
		if err != nil {
			t.Fatalf("newPacketProtector AES-256-GCM: %v", err)
		}
		plaintext := []byte{0x06, 0x00, 0x08, 'c', 'n', 's', 'a', '2', 'q', 'u', 'i'}
		wire, err := buildHandshakePacket(prot, []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, 42, 2, plaintext)
		if err != nil {
			t.Fatalf("buildHandshakePacket AES-256: %v", err)
		}
		parsed, rem, err := parseNextPacket(wire)
		if err != nil || len(rem) != 0 || parsed.Type != packetTypeHandshake {
			t.Fatalf("parseNextPacket AES-256: parsed=%+v err=%v", parsed, err)
		}
		gotPay, gotPN, _, err := prot.unprotectPacket(parsed.Raw, parsed.PNOffset, 41)
		if err != nil || gotPN != 42 || !bytes.Equal(gotPay, plaintext) {
			t.Fatalf("unprotectPacket AES-256: pn=%d pay=%x err=%v", gotPN, gotPay, err)
		}
	})
}

// makeMLDSA87ThreeCertChain generates a real ~22 KB 3-certificate ML-DSA-87 chain
// (Root CA -> Intermediate CA -> Leaf) using Go 1.27 crypto/mldsa and crypto/x509.
func makeMLDSA87ThreeCertChain(t *testing.T) (tls.Certificate, *x509.CertPool, int) {
	t.Helper()
	now := time.Now().UTC()

	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("GenerateKey MLDSA87 root: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: "PQCMap QUIC ML-DSA-87 Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SignatureAlgorithm:    x509.MLDSA87,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.PublicKey(), rootKey)
	if err != nil {
		t.Fatalf("CreateCertificate root: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("ParseCertificate root: %v", err)
	}

	interKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("GenerateKey MLDSA87 intermediate: %v", err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(102),
		Subject:               pkix.Name{CommonName: "PQCMap QUIC ML-DSA-87 Intermediate CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SignatureAlgorithm:    x509.MLDSA87,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, interKey.PublicKey(), rootKey)
	if err != nil {
		t.Fatalf("CreateCertificate intermediate: %v", err)
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatalf("ParseCertificate intermediate: %v", err)
	}

	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("GenerateKey MLDSA87 leaf: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(103),
		Subject:            pkix.Name{CommonName: "quic.localhost"},
		DNSNames:           []string{"quic.localhost", "localhost"},
		IPAddresses:        []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(24 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: x509.MLDSA87,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, leafKey.PublicKey(), interKey)
	if err != nil {
		t.Fatalf("CreateCertificate leaf: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	totalDER := len(leafDER) + len(interDER) + len(rootDER)
	return tls.Certificate{
		Certificate: [][]byte{leafDER, interDER, rootDER},
		PrivateKey:  leafKey,
	}, pool, totalDER
}

type mockQUICServerConfig struct {
	tlsConfig                              *tls.Config
	enforceInitialSize                     bool
	enforceAntiAmplification               bool
	requireRetry                           bool
	retryTokenLen                          int
	badRetryTag                            bool
	infiniteRetry                          bool
	dropSecondInitialDatagram              bool
	sendAckOnlyOnFirstInitial              bool
	dropPQCInitial                         bool
	sendJunkUDPOnPQC                       bool
	dropCNSA2Initial                       bool
	stallAfterServerInitial                bool
	rejectPQCWithAlert                     uint8
	floodUDPOnPQC                          bool
	floodUDPOnAES256                       bool
	cryptoGapBombOnPQC                     bool
	sendVersionNegotiationOnly             bool
	sendTLS12ServerHello                   bool
	sendLateRetryAfterInitialFragment      bool
	sendMalformedInitialBeforeServerHello  bool
	sendInvalidPacketsBeforeServerHello    bool
	sendHandshakeBeforeServerHello         bool
	sendLateVNAfterInitialFragment         bool
	sendWrongCIDVNBeforeServerHello        bool
	sendVNWithV1BeforeServerHello          bool
	sendVNAfterRetry                       bool
	floodUDPOnCNSA2                        bool
	onDropSecondInitialDatagram            func()
	onPass2AfterServerHello                func()
}

type mockQUICServer struct {
	pc   *net.UDPConn
	addr string
	cfg  mockQUICServerConfig

	closeOnce sync.Once
	done      chan struct{}

	initialSizeViolations  atomic.Int64
	antiAmpBlocks          atomic.Int64
	handshakeAcksReceived  atomic.Int64
	shortHeaderPacketsRecv atomic.Int64
	retriesSent            atomic.Int64
	totalRxDatagrams       atomic.Int64
}

type mockPeerState struct {
	origDCID         []byte
	curDCID          []byte
	clientSCID       []byte
	serverSCID       []byte
	retrySCID        []byte
	retrySent        bool
	secrets          *initialSecretPair
	serverHSProt     *packetProtector
	clientHSProt     *packetProtector
	srv              *tls.QUICConn
	initReasm        *cryptoReassembler
	hsReasm          *cryptoReassembler
	initAck          *ackTracker
	hsAck            *ackTracker
	initBuf          []byte
	initDispatched   int
	srvInitPN        uint64
	srvHSPN          uint64
	srvInitOffset    uint64
	srvHSOffset      uint64
	rxBytes          int64
	txBytes          int64
	initDatagrams    int
	addressValidated bool
	pendingQueue     [][]byte
	stalled          bool
	closed           bool
}

func startMockQUICServer(t *testing.T, cfg mockQUICServerConfig) *mockQUICServer {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	s := &mockQUICServer{
		pc:   pc,
		addr: pc.LocalAddr().String(),
		cfg:  cfg,
		done: make(chan struct{}),
	}
	go s.serve()
	t.Cleanup(func() { s.Close() })
	return s
}

func (s *mockQUICServer) Close() {
	s.closeOnce.Do(func() {
		_ = s.pc.Close()
		<-s.done
	})
}

func (s *mockQUICServer) serve() {
	defer close(s.done)
	peers := make(map[string]*mockPeerState)
	defer func() {
		for _, p := range peers {
			if p.srv != nil {
				_ = p.srv.Close()
			}
		}
	}()

	buf := make([]byte, 65536)
	for {
		n, raddr, err := s.pc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		s.totalRxDatagrams.Add(1)
		datagram := append([]byte(nil), buf[:n]...)
		key := raddr.String()
		st := peers[key]
		if st == nil {
			scid := make([]byte, 8)
			_, _ = io.ReadFull(rand.Reader, scid)
			st = &mockPeerState{
				serverSCID: scid,
				initReasm:  newCryptoReassembler(MaxCryptoReassemblyBytes),
				hsReasm:    newCryptoReassembler(MaxCryptoReassemblyBytes),
				initAck:    newAckTracker(),
				hsAck:      newAckTracker(),
			}
			peers[key] = st
		}
		if st.closed {
			continue
		}
		st.rxBytes += int64(len(datagram))
		s.handleDatagram(raddr, st, datagram)
	}
}

func (s *mockQUICServer) handleDatagram(raddr *net.UDPAddr, st *mockPeerState, datagram []byte) {
	rem := datagram
	for len(rem) > 0 && !st.closed {
		pkt, next, err := parseNextPacket(rem)
		if err != nil {
			return
		}
		rem = next

		switch pkt.Type {
		case packetTypeShort:
			s.shortHeaderPacketsRecv.Add(1)
			return

		case packetTypeInitial:
			if s.cfg.sendVersionNegotiationOnly {
				vn := buildVersionNegotiationPacket(pkt.SCID, pkt.DCID, []uint32{0x6b3343cf}) // QUIC v2 only
				_, _ = s.pc.WriteToUDP(vn, raddr)
				return
			}
			if s.cfg.enforceInitialSize && len(datagram) != MaxInitialDatagramSize {
				s.initialSizeViolations.Add(1)
				return
			}

			// Handle Retry modes before decrypting.
			if s.cfg.infiniteRetry {
				s.sendRetry(raddr, st, pkt.DCID, pkt.SCID, false)
				return
			}
			if (s.cfg.requireRetry || s.cfg.badRetryTag) && len(pkt.Token) == 0 {
				if !st.retrySent {
					st.origDCID = append([]byte(nil), pkt.DCID...)
					st.clientSCID = append([]byte(nil), pkt.SCID...)
					st.retrySent = true
					s.sendRetry(raddr, st, pkt.DCID, pkt.SCID, s.cfg.badRetryTag)
				}
				return
			}
			if len(pkt.Token) > 0 && s.cfg.requireRetry {
				// Valid retried Initial: reset server Initial state for the Retry DCID.
				if !bytes.Equal(st.curDCID, pkt.DCID) {
					st.curDCID = append([]byte(nil), pkt.DCID...)
					sec, serr := deriveInitialSecrets(pkt.DCID)
					if serr != nil {
						return
					}
					st.secrets = sec
					st.initReasm = newCryptoReassembler(MaxCryptoReassemblyBytes)
					st.initAck = newAckTracker()
					st.initBuf = nil
					st.initDispatched = 0
					st.initDatagrams = 0
					st.addressValidated = true // Retry token validates peer address per RFC 9000 §8.1.
				}
			}

			st.initDatagrams++
			if s.cfg.dropSecondInitialDatagram && st.initDatagrams >= 2 {
				if st.initDispatched == 0 && s.cfg.onDropSecondInitialDatagram != nil {
					s.cfg.onDropSecondInitialDatagram()
				}
				return
			}

			if st.secrets == nil {
				st.origDCID = append([]byte(nil), pkt.DCID...)
				st.curDCID = append([]byte(nil), pkt.DCID...)
				st.clientSCID = append([]byte(nil), pkt.SCID...)
				sec, serr := deriveInitialSecrets(pkt.DCID)
				if serr != nil {
					return
				}
				st.secrets = sec
			}

			plain, pn, _, uerr := st.secrets.client.unprotectPacket(pkt.Raw, pkt.PNOffset, st.initAck.largestPN)
			if uerr != nil {
				return
			}
			st.initAck.Record(pn)
			frames, ferr := parseFrames(plain)
			if ferr != nil {
				return
			}
			if frames.Close != nil {
				st.closed = true
				return
			}

			for _, cf := range frames.Crypto {
				chunk, cerr := st.initReasm.Add(cf.Offset, cf.Data)
				if cerr != nil || len(chunk) == 0 {
					continue
				}
				st.initBuf = append(st.initBuf, chunk...)
			}
			if s.cfg.sendAckOnlyOnFirstInitial && st.initDatagrams == 1 && st.initDispatched == 0 {
				ackOnly, aerr := st.initAck.AppendAckFrame(nil)
				if aerr == nil {
					ackPkt, perr := buildInitialPacket(st.secrets.server, st.clientSCID, st.serverSCID, nil, st.srvInitPN, 2, ackOnly, 0)
					if perr == nil {
						st.srvInitPN++
						_, _ = s.pc.WriteToUDP(ackPkt, raddr)
						st.txBytes += int64(len(ackPkt))
					}
				}
			}
			// Wait until at least one complete ClientHello handshake message is reassembled before
			// inspecting PQC markers or handing off to tls.QUICServer.
			if st.initDispatched == 0 {
				if len(st.initBuf) < 4 {
					return
				}
				chLen := int(st.initBuf[1])<<16 | int(st.initBuf[2])<<8 | int(st.initBuf[3])
				if len(st.initBuf) < 4+chLen {
					return
				}
				fullCH := st.initBuf[:4+chLen]
				if s.cfg.sendTLS12ServerHello {
					// Minimal valid TLS 1.2 ServerHello without supported_versions extension.
					var body []byte
					body = append(body, 0x03, 0x03) // legacy_version TLS 1.2
					body = append(body, make([]byte, 32)...)
					body = append(body, 0x00)       // sid len 0
					body = append(body, 0xc0, 0x2f) // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
					body = append(body, 0x00)       // compression 0
					sh := make([]byte, 4+len(body))
					sh[0] = 0x02
					sh[1] = byte(len(body) >> 16)
					sh[2] = byte(len(body) >> 8)
					sh[3] = byte(len(body))
					copy(sh[4:], body)
					cf, _ := appendCryptoFrame(nil, 0, sh)
					p, perr := buildInitialPacket(st.secrets.server, st.clientSCID, st.serverSCID, nil, st.srvInitPN, 2, cf, 0)
					if perr == nil {
						st.srvInitPN++
						_, _ = s.pc.WriteToUDP(p, raddr)
					}
					st.closed = true
					return
				}
				if s.cfg.dropPQCInitial && clientHelloHasPQCGroup(fullCH) {
					if s.cfg.sendJunkUDPOnPQC {
						_, _ = s.pc.WriteToUDP([]byte("unauthenticated-junk-udp-datagram"), raddr)
					}
					return
				}
				if s.cfg.dropCNSA2Initial && !clientHelloOffersOnlyAES256(fullCH) && clientHelloHasCNSA2Group(fullCH) {
					return
				}
				if s.cfg.rejectPQCWithAlert != 0 && clientHelloHasPQCGroup(fullCH) {
					s.sendInitialClose(raddr, st, 0x100+uint64(s.cfg.rejectPQCWithAlert))
					st.closed = true
					return
				}
				if s.cfg.floodUDPOnPQC && clientHelloHasPQCGroup(fullCH) {
					junk := make([]byte, 1200)
					for range 200 {
						_, _ = s.pc.WriteToUDP(junk, raddr)
					}
					st.closed = true
					return
				}
				if s.cfg.floodUDPOnCNSA2 && !clientHelloOffersOnlyAES256(fullCH) && clientHelloHasCNSA2Group(fullCH) {
					junk := make([]byte, 1200)
					for range 900 {
						_, _ = s.pc.WriteToUDP(junk, raddr)
					}
					st.closed = true
					return
				}
				if s.cfg.floodUDPOnAES256 && clientHelloOffersOnlyAES256(fullCH) {
					junk := make([]byte, 1200)
					for range 900 {
						_, _ = s.pc.WriteToUDP(junk, raddr)
					}
					st.closed = true
					return
				}
				if s.cfg.cryptoGapBombOnPQC && clientHelloHasPQCGroup(fullCH) {
					bomb, _ := appendCryptoFrame(nil, 300*1024, []byte("gap-bomb"))
					p, perr := buildInitialPacket(st.secrets.server, st.clientSCID, st.serverSCID, nil, st.srvInitPN, 2, bomb, 0)
					if perr == nil {
						st.srvInitPN++
						_, _ = s.pc.WriteToUDP(p, raddr)
					}
					st.closed = true
					return
				}
			}
			if st.initDispatched < len(st.initBuf) {
				toFeed := st.initBuf[st.initDispatched:]
				st.initDispatched = len(st.initBuf)
				if st.srv == nil {
					st.srv = tls.QUICServer(&tls.QUICConfig{TLSConfig: s.cfg.tlsConfig})
					st.srv.SetTransportParameters(encodeServerTransportParameters(st.origDCID, st.serverSCID, st.retrySCID))
					if err := st.srv.Start(context.Background()); err != nil {
						return
					}
				}
				if err := st.srv.HandleData(tls.QUICEncryptionLevelInitial, toFeed); err != nil {
					s.handleServerTLSErr(raddr, st, err)
					return
				}
				s.drainServerEvents(raddr, st)
			}
			s.flushPending(raddr, st)

		case packetTypeHandshake:
			if st.clientHSProt == nil {
				return
			}
			plain, pn, _, uerr := st.clientHSProt.unprotectPacket(pkt.Raw, pkt.PNOffset, st.hsAck.largestPN)
			if uerr != nil {
				return
			}
			st.hsAck.Record(pn)
			// RFC 9000 §8.1: authenticated Handshake packet validates client address, lifting 3x limit!
			st.addressValidated = true
			s.handshakeAcksReceived.Add(1)

			frames, ferr := parseFrames(plain)
			if ferr != nil {
				return
			}
			if frames.Close != nil {
				st.closed = true
				return
			}
			for _, cf := range frames.Crypto {
				chunk, cerr := st.hsReasm.Add(cf.Offset, cf.Data)
				if cerr != nil || len(chunk) == 0 {
					continue
				}
				if st.srv != nil {
					if err := st.srv.HandleData(tls.QUICEncryptionLevelHandshake, chunk); err != nil {
						s.handleServerTLSErr(raddr, st, err)
						return
					}
					s.drainServerEvents(raddr, st)
				}
			}
			s.flushPending(raddr, st)
		}
	}
}

func (s *mockQUICServer) drainServerEvents(raddr *net.UDPAddr, st *mockPeerState) {
	if st.srv == nil {
		return
	}
	for {
		ev := st.srv.NextEvent()
		switch ev.Kind {
		case tls.QUICNoEvent:
			return
		case tls.QUICSetWriteSecret:
			if ev.Level == tls.QUICEncryptionLevelHandshake {
				p, err := newPacketProtector(ev.Suite, append([]byte(nil), ev.Data...))
				if err == nil {
					st.serverHSProt = p
				}
			}
		case tls.QUICSetReadSecret:
			if ev.Level == tls.QUICEncryptionLevelHandshake {
				p, err := newPacketProtector(ev.Suite, append([]byte(nil), ev.Data...))
				if err == nil {
					st.clientHSProt = p
				}
			}
		case tls.QUICWriteData:
			data := append([]byte(nil), ev.Data...)
			switch ev.Level {
			case tls.QUICEncryptionLevelInitial:
				s.enqueueServerInitial(st, data)
				if s.cfg.stallAfterServerInitial && st.initDatagrams >= 2 {
					st.stalled = true
					if s.cfg.onPass2AfterServerHello != nil {
						s.cfg.onPass2AfterServerHello()
					}
					return
				}
			case tls.QUICEncryptionLevelHandshake:
				if st.stalled {
					return
				}
				s.enqueueServerHandshake(st, data)
			}
		case tls.QUICErrorEvent:
			s.handleServerTLSErr(raddr, st, ev.Err)
			return
		}
	}
}

func (s *mockQUICServer) enqueueServerInitial(st *mockPeerState, data []byte) {
	if s.cfg.sendMalformedInitialBeforeServerHello && st.srvInitPN == 0 {
		// Send an authenticated Initial packet with PN 99, bogus SCID, and unsupported frame 0x3f.
		bogusSCID := []byte{0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99}
		if badPkt, err := buildInitialPacket(st.secrets.server, st.clientSCID, bogusSCID, nil, 99, 2, []byte{0x3f, 0x00, 0x00, 0x00}, 0); err == nil {
			st.pendingQueue = append(st.pendingQueue, badPkt)
		}
	}
	if s.cfg.sendInvalidPacketsBeforeServerHello && st.srvInitPN == 0 {
		closeFrame, _ := appendConnectionCloseFrame(nil, 0x128, 0x06, "injected-should-be-discarded")
		// (a) Server Initial with non-empty Token (forbidden by RFC 9000 §17.2.2).
		if tokPkt, err := buildInitialPacket(st.secrets.server, st.clientSCID, st.serverSCID, []byte("server-token"), 50, 2, closeFrame, 0); err == nil {
			st.pendingQueue = append(st.pendingQueue, tokPkt)
		}
		// (b) Server Initial with wrong DCID (!= client SCID).
		wrongDCID := append([]byte(nil), st.clientSCID...)
		wrongDCID[0] ^= 0xff
		if badDCIDPkt, err := buildInitialPacket(st.secrets.server, wrongDCID, st.serverSCID, nil, 51, 2, closeFrame, 0); err == nil {
			st.pendingQueue = append(st.pendingQueue, badDCIDPkt)
		}
	}
	if s.cfg.sendWrongCIDVNBeforeServerHello && st.srvInitPN == 0 {
		badDCID := append([]byte(nil), st.clientSCID...)
		badDCID[0] ^= 0xff
		badSCID := append([]byte(nil), st.origDCID...)
		badSCID[0] ^= 0xff
		st.pendingQueue = append(st.pendingQueue,
			buildVersionNegotiationPacket(badDCID, st.origDCID, []uint32{0x6b3343cf}),
			buildVersionNegotiationPacket(st.clientSCID, badSCID, []uint32{0x6b3343cf}),
		)
	}
	if s.cfg.sendVNWithV1BeforeServerHello && st.srvInitPN == 0 {
		st.pendingQueue = append(st.pendingQueue,
			buildVersionNegotiationPacket(st.clientSCID, st.origDCID, []uint32{quicVersion1, 0x6b3343cf}),
		)
	}
	if s.cfg.sendVNAfterRetry && st.retrySent && st.srvInitPN == 0 {
		st.pendingQueue = append(st.pendingQueue,
			buildVersionNegotiationPacket(st.clientSCID, st.origDCID, []uint32{0x6b3343cf}),
		)
	}
	if s.cfg.sendLateVNAfterInitialFragment && len(data) >= 8 {
		half := len(data) / 2
		f1, _ := appendCryptoFrame(nil, st.srvInitOffset, data[:half])
		p1, err1 := buildInitialPacket(st.secrets.server, st.clientSCID, st.serverSCID, nil, st.srvInitPN, 2, f1, 0)
		st.srvInitPN++
		st.srvInitOffset += uint64(half)

		lateVN := buildVersionNegotiationPacket(st.clientSCID, st.origDCID, []uint32{0x6b3343cf})

		f2, _ := appendCryptoFrame(nil, st.srvInitOffset, data[half:])
		p2, err2 := buildInitialPacket(st.secrets.server, st.clientSCID, st.serverSCID, nil, st.srvInitPN, 2, f2, 0)
		st.srvInitPN++
		st.srvInitOffset += uint64(len(data) - half)
		if err1 == nil && err2 == nil {
			st.pendingQueue = append(st.pendingQueue, p1, lateVN, p2)
		}
		return
	}
	if s.cfg.sendLateRetryAfterInitialFragment && len(data) >= 8 {
		// Split ServerHello into two Initial packets with a valid Retry packet injected between them.
		half := len(data) / 2
		f1, _ := appendCryptoFrame(nil, st.srvInitOffset, data[:half])
		p1, err1 := buildInitialPacket(st.secrets.server, st.clientSCID, st.serverSCID, nil, st.srvInitPN, 2, f1, 0)
		st.srvInitPN++
		st.srvInitOffset += uint64(half)

		retrySCID := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22}
		var rBody []byte
		rBody = append(rBody, 0xf0)
		rBody = binary.BigEndian.AppendUint32(rBody, quicVersion1)
		rBody = append(rBody, byte(len(st.clientSCID)))
		rBody = append(rBody, st.clientSCID...)
		rBody = append(rBody, byte(len(retrySCID)))
		rBody = append(rBody, retrySCID...)
		rBody = append(rBody, []byte("late-retry-token")...)
		tag, _ := computeRetryIntegrityTag(st.origDCID, rBody)
		lateRetry := append(rBody, tag[:]...)

		f2, _ := appendCryptoFrame(nil, st.srvInitOffset, data[half:])
		p2, err2 := buildInitialPacket(st.secrets.server, st.clientSCID, st.serverSCID, nil, st.srvInitPN, 2, f2, 0)
		st.srvInitPN++
		st.srvInitOffset += uint64(len(data) - half)
		if err1 == nil && err2 == nil {
			st.pendingQueue = append(st.pendingQueue, p1, lateRetry, p2)
		}
		return
	}

	const maxChunk = 1050
	for pos := 0; pos < len(data); {
		end := min(pos+maxChunk, len(data))
		var plain []byte
		if pos == 0 && st.initAck.HasPackets() {
			plain, _ = st.initAck.AppendAckFrame(plain)
		}
		plain, _ = appendCryptoFrame(plain, st.srvInitOffset, data[pos:end])
		pkt, err := buildInitialPacket(st.secrets.server, st.clientSCID, st.serverSCID, nil, st.srvInitPN, 2, plain, 0)
		if err != nil {
			return
		}
		st.srvInitPN++
		st.srvInitOffset += uint64(end - pos)
		st.pendingQueue = append(st.pendingQueue, pkt)
		pos = end
	}
}

func (s *mockQUICServer) enqueueServerHandshake(st *mockPeerState, data []byte) {
	if st.serverHSProt == nil {
		return
	}
	if s.cfg.sendInvalidPacketsBeforeServerHello && st.srvHSPN == 0 {
		closeFrame, _ := appendConnectionCloseFrame(nil, 0x128, 0x06, "wrong-dcid-hs")
		wrongDCID := append([]byte(nil), st.clientSCID...)
		wrongDCID[0] ^= 0xff
		if badHSPkt, err := buildHandshakePacket(st.serverHSProt, wrongDCID, st.serverSCID, 52, 2, closeFrame); err == nil {
			st.pendingQueue = append(st.pendingQueue, badHSPkt)
		}
	}
	const maxChunk = 1100
	for pos := 0; pos < len(data); {
		end := min(pos+maxChunk, len(data))
		plain, _ := appendCryptoFrame(nil, st.srvHSOffset, data[pos:end])
		pkt, err := buildHandshakePacket(st.serverHSProt, st.clientSCID, st.serverSCID, st.srvHSPN, 2, plain)
		if err != nil {
			return
		}
		st.srvHSPN++
		st.srvHSOffset += uint64(end - pos)
		st.pendingQueue = append(st.pendingQueue, pkt)
		pos = end
	}
}

func (s *mockQUICServer) flushPending(raddr *net.UDPAddr, st *mockPeerState) {
	if s.cfg.sendHandshakeBeforeServerHello && len(st.pendingQueue) >= 2 {
		// Reorder: deliver Handshake packets FIRST, then an unauthenticated overwrite datagram
		// (so client's reused UDP read buffer is overwritten), then Initial ServerHello last.
		var inits, handshakes [][]byte
		for _, pkt := range st.pendingQueue {
			if len(pkt) > 0 && ((pkt[0]>>4)&0x03) == 2 {
				handshakes = append(handshakes, pkt)
			} else {
				inits = append(inits, pkt)
			}
		}
		if len(handshakes) > 0 && len(inits) > 0 {
			overwrite := bytes.Repeat([]byte{0xfe}, 96)
			reordered := make([][]byte, 0, len(handshakes)+1+len(inits))
			reordered = append(reordered, handshakes...)
			reordered = append(reordered, overwrite)
			reordered = append(reordered, inits...)
			st.pendingQueue = reordered
		}
	}
	for len(st.pendingQueue) > 0 {
		pkt := st.pendingQueue[0]
		if s.cfg.enforceAntiAmplification && !st.addressValidated {
			if st.txBytes+int64(len(pkt)) > 3*st.rxBytes {
				s.antiAmpBlocks.Add(1)
				return
			}
		}
		_, err := s.pc.WriteToUDP(pkt, raddr)
		if err != nil {
			return
		}
		st.txBytes += int64(len(pkt))
		st.pendingQueue = st.pendingQueue[1:]
	}
}

func (s *mockQUICServer) sendRetry(raddr *net.UDPAddr, st *mockPeerState, origDCID, clientSCID []byte, corruptTag bool) {
	retrySCID := make([]byte, 8)
	_, _ = io.ReadFull(rand.Reader, retrySCID)
	st.retrySCID = retrySCID
	token := []byte("pqcmap-retry-token")
	if s.cfg.retryTokenLen > 0 {
		token = bytes.Repeat([]byte{'T'}, s.cfg.retryTokenLen)
	}

	var body []byte
	body = append(body, 0xf0) // Long Header, Fixed=1, Type=Retry (11)
	body = binary.BigEndian.AppendUint32(body, quicVersion1)
	body = append(body, byte(len(clientSCID)))
	body = append(body, clientSCID...)
	body = append(body, byte(len(retrySCID)))
	body = append(body, retrySCID...)
	body = append(body, token...)

	tag, err := computeRetryIntegrityTag(origDCID, body)
	if err != nil {
		return
	}
	if corruptTag {
		tag[0] ^= 0xff
	}
	pkt := append(body, tag[:]...)
	s.retriesSent.Add(1)
	_, _ = s.pc.WriteToUDP(pkt, raddr)
}

func (s *mockQUICServer) sendInitialClose(raddr *net.UDPAddr, st *mockPeerState, errCode uint64) {
	if st.secrets == nil {
		return
	}
	frame, err := appendConnectionCloseFrame(nil, errCode, 0x06, "tls alert")
	if err != nil {
		return
	}
	pkt, err := buildInitialPacket(st.secrets.server, st.clientSCID, st.serverSCID, nil, st.srvInitPN, 2, frame, 0)
	if err != nil {
		return
	}
	st.srvInitPN++
	_, _ = s.pc.WriteToUDP(pkt, raddr)
}

func (s *mockQUICServer) handleServerTLSErr(raddr *net.UDPAddr, st *mockPeerState, err error) {
	var alertErr tls.AlertError
	code := uint64(0x128) // handshake_failure default
	if errors.As(err, &alertErr) {
		code = 0x100 + uint64(alertErr)
	}
	s.sendInitialClose(raddr, st, code)
	st.closed = true
}

func encodeServerTransportParameters(origDCID, serverSCID, retrySCID []byte) []byte {
	var out []byte
	appendTPVarint := func(id, val uint64) {
		var vb []byte
		vb, _ = appendVarint(vb, val)
		out, _ = appendVarint(out, id)
		out, _ = appendVarint(out, uint64(len(vb)))
		out = append(out, vb...)
	}
	appendTPBytes := func(id uint64, val []byte) {
		out, _ = appendVarint(out, id)
		out, _ = appendVarint(out, uint64(len(val)))
		out = append(out, val...)
	}
	appendTPBytes(0x00, origDCID)
	appendTPVarint(0x01, 10000)
	appendTPVarint(0x03, MaxInitialDatagramSize)
	appendTPVarint(0x04, 65536)
	appendTPBytes(0x0f, serverSCID)
	if len(retrySCID) > 0 {
		appendTPBytes(0x10, retrySCID)
	}
	return out
}

func buildVersionNegotiationPacket(dcid, scid []byte, versions []uint32) []byte {
	out := []byte{0x80, 0x00, 0x00, 0x00, 0x00}
	out = append(out, byte(len(dcid)))
	out = append(out, dcid...)
	out = append(out, byte(len(scid)))
	out = append(out, scid...)
	for _, v := range versions {
		out = binary.BigEndian.AppendUint32(out, v)
	}
	return out
}

// clientHelloHasNamedGroup parses TLS 1.3 ClientHello supported_groups (0x000a) and
// key_share (0x0033) wire entries strictly so random key-share bytes never match group IDs.
func clientHelloHasNamedGroup(ch []byte, targets []uint16) bool {
	if len(ch) < 42 || ch[0] != 0x01 {
		return false
	}
	hasTarget := func(id uint16) bool {
		for _, t := range targets {
			if id == t {
				return true
			}
		}
		return false
	}
	sidLen := int(ch[38])
	csOff := 39 + sidLen
	if csOff+2 > len(ch) {
		return false
	}
	csLen := int(binary.BigEndian.Uint16(ch[csOff : csOff+2]))
	compOff := csOff + 2 + csLen
	if compOff+1 > len(ch) {
		return false
	}
	compLen := int(ch[compOff])
	extOff := compOff + 1 + compLen
	if extOff+2 > len(ch) {
		return false
	}
	extTotal := int(binary.BigEndian.Uint16(ch[extOff : extOff+2]))
	extOff += 2
	if extOff+extTotal > len(ch) {
		return false
	}
	end := extOff + extTotal
	for extOff+4 <= end {
		extType := binary.BigEndian.Uint16(ch[extOff : extOff+2])
		extLen := int(binary.BigEndian.Uint16(ch[extOff+2 : extOff+4]))
		extOff += 4
		if extOff+extLen > end {
			return false
		}
		body := ch[extOff : extOff+extLen]
		switch extType {
		case 0x000a: // supported_groups: uint16 list_len + uint16[]
			if len(body) >= 2 {
				listLen := int(binary.BigEndian.Uint16(body[0:2]))
				if 2+listLen <= len(body) {
					for pos := 2; pos+2 <= 2+listLen; pos += 2 {
						if hasTarget(binary.BigEndian.Uint16(body[pos : pos+2])) {
							return true
						}
					}
				}
			}
		case 0x0033: // key_share: uint16 entries_len + (uint16 group, uint16 key_len, key[])*
			if len(body) >= 2 {
				entriesLen := int(binary.BigEndian.Uint16(body[0:2]))
				if 2+entriesLen <= len(body) {
					for pos := 2; pos+4 <= 2+entriesLen; {
						grp := binary.BigEndian.Uint16(body[pos : pos+2])
						klen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
						if hasTarget(grp) {
							return true
						}
						pos += 4 + klen
					}
				}
			}
		}
		extOff += extLen
	}
	return false
}

// clientHelloHasPQCGroup checks whether a raw TLS 1.3 ClientHello contains any PQC/hybrid
// named group codepoint in its supported_groups (0x000a) or key_share (0x0033) extensions.
func clientHelloHasPQCGroup(ch []byte) bool {
	return clientHelloHasNamedGroup(ch, []uint16{0x11eb, 0x11ec, 0x11ed, 0x0202})
}

func clientHelloHasCNSA2Group(ch []byte) bool {
	return clientHelloHasNamedGroup(ch, []uint16{0x11ed, 0x0202})
}

func clientHelloOffersOnlyAES256(ch []byte) bool {
	if len(ch) < 42 || ch[0] != 0x01 {
		return false
	}
	sidLen := int(ch[38])
	csOff := 39 + sidLen
	if csOff+2 > len(ch) {
		return false
	}
	csLen := int(binary.BigEndian.Uint16(ch[csOff : csOff+2]))
	if csLen != 2 || csOff+4 > len(ch) {
		return false
	}
	return binary.BigEndian.Uint16(ch[csOff+2:csOff+4]) == tls.TLS_AES_256_GCM_SHA384
}

// TestLiveQUICServerMLDSA87And3xAntiAmplification exercises a real Go 1.27 crypto/tls.QUICServer
// serving a ~22 KB 3-cert ML-DSA-87 chain with strict 1,200 B Initial enforcement and strict
// RFC 9000 §8.1 3x anti-amplification gating.
func TestLiveQUICServerMLDSA87And3xAntiAmplification(t *testing.T) {
	cert, roots, totalDER := makeMLDSA87ThreeCertChain(t)
	if totalDER < 20*1024 {
		t.Fatalf("expected ~22 KB ML-DSA-87 3-cert chain, got %d bytes", totalDER)
	}

	srv := startMockQUICServer(t, mockQUICServerConfig{
		tlsConfig: &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.X25519},
			NextProtos:       []string{"h3"},
		},
		enforceInitialSize:       true,
		enforceAntiAmplification: true,
	})

	res := Probe(context.Background(), Options{
		DialAddr:   srv.addr,
		ServerName: "quic.localhost",
		VerifyHost: "quic.localhost",
		ALPN:       []string{"h3"},
		ProbePQC:   true,
		IncludePEM: true,
		Timeout:    5 * time.Second,
		RootCAs:    roots,
	})

	if res.Pass1.Status != "ok" || res.Pass1.TLS == nil {
		t.Fatalf("Pass1 failed: %+v", res.Pass1)
	}
	if res.TLS.Version != "TLS 1.3" || res.TLS.ALPN != "h3" {
		t.Fatalf("unexpected Pass1 TLS info: %+v", res.TLS)
	}
	if !res.TLS.ChainVerified || res.TLS.VerifyError != "" {
		t.Fatalf("expected ML-DSA-87 chain verified, got err=%q diags=%v", res.TLS.VerifyError, res.TLS.ChainDiagnostics)
	}
	if len(res.Certs) != 3 {
		t.Fatalf("expected 3 ML-DSA-87 certs, got %d", len(res.Certs))
	}
	for i, c := range res.Certs {
		if c.PublicKeyAlgorithm != "ML-DSA-87" || c.SignatureAlgorithm != "ML-DSA-87" {
			t.Fatalf("cert[%d] unexpected algos: pk=%q sig=%q", i, c.PublicKeyAlgorithm, c.SignatureAlgorithm)
		}
		if c.PEM == "" {
			t.Fatalf("cert[%d] missing PEM when IncludePEM=true", i)
		}
	}
	if res.Pass2 == nil || res.Pass2.Status != "ok" {
		t.Fatalf("Pass2 failed: %+v", res.Pass2)
	}
	if res.Pass2.QUICInitialDatagrams < 2 || res.Pass2.QUICInitialBytes < 2400 {
		t.Fatalf("expected multi-datagram PQC Initial (>=2 datagrams, >=2400 B), got %d datagrams / %d B",
			res.Pass2.QUICInitialDatagrams, res.Pass2.QUICInitialBytes)
	}
	if !res.Pass2.CNSA2KEXSupported || res.Pass2.NegotiatedCurveID != "SecP384r1MLKEM1024" {
		t.Fatalf("expected CNSA2 SecP384r1MLKEM1024, got supported=%v curve=%q",
			res.Pass2.CNSA2KEXSupported, res.Pass2.NegotiatedCurveID)
	}
	if res.Pass2.AES256GCMSupported == nil || !*res.Pass2.AES256GCMSupported {
		t.Fatalf("expected AES256GCMSupported == true, got %+v", res.Pass2.AES256GCMSupported)
	}
	if res.MiddleboxVerdict != "none" || res.Pass2.MiddleboxVerdict != "none" {
		t.Fatalf("expected MiddleboxVerdict == none, got res=%q p2=%q", res.MiddleboxVerdict, res.Pass2.MiddleboxVerdict)
	}
	if v := srv.initialSizeViolations.Load(); v != 0 {
		t.Fatalf("client sent %d Initial datagrams violating exact 1,200 B size", v)
	}
	if b := srv.antiAmpBlocks.Load(); b == 0 {
		t.Fatalf("expected server 3x anti-amplification gate to engage on ~22 KB ML-DSA-87 chain, got 0 blocks")
	}
	if acks := srv.handshakeAcksReceived.Load(); acks == 0 {
		t.Fatalf("expected encrypted client Handshake ACKs to lift 3x anti-amplification limit, got 0")
	}
	if sh := srv.shortHeaderPacketsRecv.Load(); sh != 0 {
		t.Fatalf("zero-mutation invariant violated: client sent %d 1-RTT/HTTP3 packets", sh)
	}

	// Verify grading pipeline compatibility on emitted record.
	g := grade.Evaluate(&schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: schema.ProtocolQUIC},
		Pass1Classical: res.Pass1,
		Pass2PQC:       res.Pass2,
		Certificates:   res.Certs,
	})
	if g.KEXGrade != grade.KEXCNSA20 || g.ChainAuthGrade != grade.AuthCNSA20 || g.MiddleboxStatus != "none" {
		t.Fatalf("unexpected QUIC grading result: %+v", g)
	}
	if g.PQCReadiness != grade.ReadinessHybridFull && g.PQCReadiness != grade.ReadinessCNSA20 {
		t.Fatalf("unexpected QUIC readiness: %+v", g)
	}
	_ = fmt.Sprintf("verified %d B ML-DSA-87 chain across %d Initial datagrams", totalDER, res.Pass2.QUICInitialDatagrams)
}

func makeECDSATestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(201),
		Subject:               pkix.Name{CommonName: "quic.localhost"},
		DNSNames:              []string{"quic.localhost", "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate ECDSA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate ECDSA: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

func newExcludingDialer(excludedIP string) *net.Dialer {
	blocked := netip.MustParseAddr(excludedIP)
	return &net.Dialer{
		Control: func(_ string, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return err
			}
			if addr.Unmap() == blocked.Unmap() {
				return fmt.Errorf("target IP %s excluded by --exclude", addr)
			}
			return nil
		},
	}
}

func newTestBudget(parent context.Context, d time.Duration) *wireguard.TargetBudget {
	b := wireguard.NewTargetBudget(parent, d)
	b.Start()
	return b
}
func makeMockTLSConfig(cert tls.Certificate, curves []tls.CurveID) *tls.Config {
	if len(curves) == 0 {
		curves = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.X25519}
	}
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
		NextProtos:       []string{"h3"},
	}
}

func TestQUICRetryHandling(t *testing.T) {
	t.Run("valid_1_retry", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:          makeMockTLSConfig(cert, nil),
			enforceInitialSize: true,
			requireRetry:       true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %s: %s", res.Pass1.Status, res.Pass1.Error)
		}
		if res.Pass2 == nil || res.Pass2.Status != "ok" {
			t.Fatalf("Pass2 expected ok, got %+v", res.Pass2)
		}
		if res.Pass2.QUICRetryCount != 1 {
			t.Fatalf("expected QUICRetryCount==1, got %d", res.Pass2.QUICRetryCount)
		}
		if res.Pass2.QUICInitialDatagrams < 2 {
			t.Fatalf("expected QUICInitialDatagrams>=2, got %d", res.Pass2.QUICInitialDatagrams)
		}
		if v := srv.initialSizeViolations.Load(); v != 0 {
			t.Fatalf("expected 0 initialSizeViolations, got %d", v)
		}
		if sh := srv.shortHeaderPacketsRecv.Load(); sh != 0 {
			t.Fatalf("expected 0 short-header/HTTP3 packets, got %d", sh)
		}
	})

	t.Run("bad_retry_tag", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:   makeMockTLSConfig(cert, nil),
			badRetryTag: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			ProbePQC:   true,
			Timeout:    1 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "protocol_mismatch" {
			t.Fatalf("Pass1 expected protocol_mismatch, got %s: %s", res.Pass1.Status, res.Pass1.Error)
		}
		if res.Pass2 == nil || res.Pass2.Status != "skipped_pass1_failed" {
			t.Fatalf("Pass2 expected skipped_pass1_failed, got %+v", res.Pass2)
		}
	})

	t.Run("infinite_retry_loop", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:     makeMockTLSConfig(cert, nil),
			infiniteRetry: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			ProbePQC:   true,
			Timeout:    1 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "protocol_mismatch" {
			t.Fatalf("Pass1 expected protocol_mismatch, got %s: %s", res.Pass1.Status, res.Pass1.Error)
		}
		if res.Pass2 == nil || res.Pass2.Status != "skipped_pass1_failed" {
			t.Fatalf("Pass2 expected skipped_pass1_failed, got %+v", res.Pass2)
		}
		if got := srv.retriesSent.Load(); got != 2 {
			t.Fatalf("expected exactly 2 retries before fail-closed halt (zero amplification loop), got %d", got)
		}
	})
}

func TestQUICMiddleboxVerdicts(t *testing.T) {
	t.Run("drop_second_initial_datagram", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                 makeMockTLSConfig(cert, nil),
			enforceInitialSize:        true,
			dropSecondInitialDatagram: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil {
			t.Fatal("Pass2 is nil")
		}
		if res.Pass2.MiddleboxVerdict != "quic_udp_fragmentation_drop" {
			t.Fatalf("expected MiddleboxVerdict quic_udp_fragmentation_drop, got %q (status=%s err=%s ctrl=%+v)",
				res.Pass2.MiddleboxVerdict, res.Pass2.Status, res.Pass2.Error, res.Pass2.ControlProbe)
		}
		if res.MiddleboxVerdict != "quic_udp_fragmentation_drop" {
			t.Fatalf("expected Result.MiddleboxVerdict quic_udp_fragmentation_drop, got %q", res.MiddleboxVerdict)
		}
		if res.Pass2.ControlProbe == nil || !res.Pass2.ControlProbe.Executed {
			t.Fatalf("expected ControlProbe.Executed==true, got %+v", res.Pass2.ControlProbe)
		}
		if res.Pass2.ControlProbe.PaddedBytes != 2400 {
			t.Fatalf("expected ControlProbe.PaddedBytes==2400, got %d", res.Pass2.ControlProbe.PaddedBytes)
		}
		g := grade.Evaluate(&schema.ScanRecord{
			Target:         schema.TargetInfo{Protocol: schema.ProtocolQUIC},
			Pass1Classical: res.Pass1,
			Pass2PQC:       res.Pass2,
			Certificates:   res.Certs,
		})
		if g.PQCReadiness != grade.ReadinessBlockedMB {
			t.Fatalf("expected grade.ReadinessBlockedMB, got %+v", g)
		}
	})

	t.Run("drop_pqc_initial", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:          makeMockTLSConfig(cert, nil),
			enforceInitialSize: true,
			dropPQCInitial:     true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil {
			t.Fatal("Pass2 is nil")
		}
		if res.Pass2.MiddleboxVerdict != "pqc_codepoint_intolerance" || res.MiddleboxVerdict != "pqc_codepoint_intolerance" {
			t.Fatalf("expected MiddleboxVerdict pqc_codepoint_intolerance, got p2=%q res=%q (ctrl=%+v)",
				res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict, res.Pass2.ControlProbe)
		}
		if res.Pass2.ControlProbe == nil || res.Pass2.ControlProbe.Status != "server_hello" {
			t.Fatalf("expected ControlProbe.Status server_hello, got %+v", res.Pass2.ControlProbe)
		}
		g := grade.Evaluate(&schema.ScanRecord{
			Target:         schema.TargetInfo{Protocol: schema.ProtocolQUIC},
			Pass1Classical: res.Pass1,
			Pass2PQC:       res.Pass2,
			Certificates:   res.Certs,
		})
		if g.PQCReadiness != grade.ReadinessBlockedMB {
			t.Fatalf("expected grade.ReadinessBlockedMB, got %+v", g)
		}
	})

	t.Run("stall_after_server_initial", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:               makeMockTLSConfig(cert, nil),
			enforceInitialSize:      true,
			stallAfterServerInitial: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil {
			t.Fatal("Pass2 is nil")
		}
		if res.Pass2.MiddleboxVerdict != "quic_anti_amplification_stall" || res.MiddleboxVerdict != "quic_anti_amplification_stall" {
			t.Fatalf("expected MiddleboxVerdict quic_anti_amplification_stall, got p2=%q res=%q (status=%s)",
				res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict, res.Pass2.Status)
		}
		g := grade.Evaluate(&schema.ScanRecord{
			Target:         schema.TargetInfo{Protocol: schema.ProtocolQUIC},
			Pass1Classical: res.Pass1,
			Pass2PQC:       res.Pass2,
			Certificates:   res.Certs,
		})
		if g.PQCReadiness != grade.ReadinessBlockedMB {
			t.Fatalf("expected grade.ReadinessBlockedMB, got %+v", g)
		}
	})

	t.Run("reject_pqc_with_alert_40", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:          makeMockTLSConfig(cert, nil),
			rejectPQCWithAlert: 40,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    1 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil {
			t.Fatal("Pass2 is nil")
		}
		if res.Pass2.Status != "tls_alert" {
			t.Fatalf("expected Pass2.Status tls_alert, got %q (%s)", res.Pass2.Status, res.Pass2.Error)
		}
		if res.Pass2.TLSAlertCode == nil || *res.Pass2.TLSAlertCode != 40 {
			t.Fatalf("expected TLSAlertCode 40, got %v", res.Pass2.TLSAlertCode)
		}
		if res.Pass2.MiddleboxVerdict != "pqc_rejected_tls_alert" || res.MiddleboxVerdict != "pqc_rejected_tls_alert" {
			t.Fatalf("expected MiddleboxVerdict pqc_rejected_tls_alert, got p2=%q res=%q",
				res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict)
		}
	})

	t.Run("classical_only_server", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig: makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    1 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.Status != "ok" {
			t.Fatalf("expected Pass2.Status ok, got %+v", res.Pass2)
		}
		if res.Pass2.CNSA2KEXSupported {
			t.Fatalf("expected CNSA2KEXSupported false")
		}
		if res.Pass2.MiddleboxVerdict != "none" || res.MiddleboxVerdict != "none" {
			t.Fatalf("classical-only server must not be middlebox: p2=%q res=%q",
				res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict)
		}
	})

	t.Run("version_negotiation_only", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                  makeMockTLSConfig(cert, nil),
			sendVersionNegotiationOnly: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			ProbePQC:   true,
			Timeout:    1 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "protocol_mismatch" {
			t.Fatalf("expected Pass1.Status protocol_mismatch, got %q (%s)", res.Pass1.Status, res.Pass1.Error)
		}
		if res.Pass2 == nil || res.Pass2.Status != "skipped_pass1_failed" {
			t.Fatalf("expected Pass2.Status skipped_pass1_failed, got %+v", res.Pass2)
		}
	})
}

func TestQUICWireLimitPrecedence(t *testing.T) {
	t.Run("flood_udp_on_pqc", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:     makeMockTLSConfig(cert, nil),
			floodUDPOnPQC: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.Status != "wire_limit_exceeded" {
			t.Fatalf("expected Pass2.Status wire_limit_exceeded, got %+v", res.Pass2)
		}
		if res.Pass2.MiddleboxVerdict != "none" || res.MiddleboxVerdict != "none" {
			t.Fatalf("wire_limit_exceeded must never set middlebox verdict: p2=%q res=%q",
				res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict)
		}
	})

	t.Run("crypto_gap_bomb_on_pqc", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:          makeMockTLSConfig(cert, nil),
			cryptoGapBombOnPQC: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.Status != "wire_limit_exceeded" {
			t.Fatalf("expected Pass2.Status wire_limit_exceeded, got %+v", res.Pass2)
		}
		if res.Pass2.MiddleboxVerdict != "none" || res.MiddleboxVerdict != "none" {
			t.Fatalf("wire_limit_exceeded must never set middlebox verdict: p2=%q res=%q",
				res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict)
		}
	})
}

func TestCryptoReassemblerBoundsAndOrdering(t *testing.T) {
	t.Run("out_of_order_reassembly", func(t *testing.T) {
		r := newCryptoReassembler(MaxCryptoReassemblyBytes)
		ready, err := r.Add(3, []byte{1, 2, 3})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(ready) != 0 {
			t.Fatalf("expected empty ready before offset 0 arrives, got %d bytes", len(ready))
		}
		ready, err = r.Add(0, []byte{4, 5, 6})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []byte{4, 5, 6, 1, 2, 3}
		if !bytes.Equal(ready, want) {
			t.Fatalf("reassembled = %v, want %v", ready, want)
		}
	})

	t.Run("overlapping_duplicate_segments", func(t *testing.T) {
		r := newCryptoReassembler(MaxCryptoReassemblyBytes)
		ready, err := r.Add(0, []byte{1, 2, 3, 4, 5})
		if err != nil || !bytes.Equal(ready, []byte{1, 2, 3, 4, 5}) {
			t.Fatalf("initial add failed: ready=%v err=%v", ready, err)
		}
		// Partial overlap with already-delivered bytes (offsets 3..5 trimmed; offset 5..6 emitted).
		ready, err = r.Add(3, []byte{6, 7, 8})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !bytes.Equal(ready, []byte{8}) {
			t.Fatalf("expected only non-duplicate suffix [8], got %v", ready)
		}
		// Fully duplicate segment at offset 0.
		ready, err = r.Add(0, []byte{9, 9, 9})
		if err != nil || len(ready) != 0 {
			t.Fatalf("expected 0 bytes on duplicate, got len=%d err=%v", len(ready), err)
		}
	})

	t.Run("exact_max_boundary", func(t *testing.T) {
		r := newCryptoReassembler(MaxCryptoReassemblyBytes)
		data := make([]byte, MaxCryptoReassemblyBytes)
		ready, err := r.Add(0, data)
		if err != nil || len(ready) != MaxCryptoReassemblyBytes {
			t.Fatalf("exact boundary failed: len=%d err=%v", len(ready), err)
		}
	})

	t.Run("offset_len_exceeds_max", func(t *testing.T) {
		r := newCryptoReassembler(MaxCryptoReassemblyBytes)
		_, err := r.Add(MaxCryptoReassemblyBytes, []byte{1})
		if !errors.Is(err, wireguard.ErrReadLimitExceeded) {
			t.Fatalf("expected wireguard.ErrReadLimitExceeded, got %v", err)
		}
	})

	t.Run("uint64_overflow_offset", func(t *testing.T) {
		r := newCryptoReassembler(MaxCryptoReassemblyBytes)
		_, err := r.Add(^uint64(0), []byte{1})
		if !errors.Is(err, wireguard.ErrReadLimitExceeded) {
			t.Fatalf("expected wireguard.ErrReadLimitExceeded, got %v", err)
		}
	})

	t.Run("too_many_sparse_fragments", func(t *testing.T) {
		r := newCryptoReassembler(MaxCryptoReassemblyBytes)
		// Start at offset 10 so none are contiguous with offset 0.
		for i := 1; i <= maxCryptoSegments; i++ {
			off := uint64(i) * 10
			if _, err := r.Add(off, []byte{byte(i)}); err != nil {
				t.Fatalf("unexpected error at segment %d: %v", i, err)
			}
		}
		_, err := r.Add(uint64(maxCryptoSegments+1)*10, []byte{99})
		if !errors.Is(err, wireguard.ErrReadLimitExceeded) {
			t.Fatalf("expected wireguard.ErrReadLimitExceeded for >maxCryptoSegments, got %v", err)
		}
	})
}

func TestMalformedPacketsZeroPanics(t *testing.T) {
	pair, err := deriveInitialSecrets([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	if err != nil {
		t.Fatalf("deriveInitialSecrets: %v", err)
	}

	tests := []struct {
		name string
		fn   func() error
	}{
		{"empty_datagram", func() error { _, _, err := parseNextPacket(nil); return err }},
		{"truncated_long_header", func() error { _, _, err := parseNextPacket([]byte{0xc0, 0x00}); return err }},
		{"bad_varint_empty", func() error { _, _, err := readVarint(nil); return err }},
		{"bad_varint_truncated_8byte", func() error { _, _, err := readVarint([]byte{0xc0, 0x01, 0x02}); return err }},
		{"initial_length_below_hp_sample", func() error {
			pkt := []byte{
				0xc0, 0x00, 0x00, 0x00, 0x01, // Initial v1
				0x04, 1, 2, 3, 4,             // DCID
				0x04, 5, 6, 7, 8,             // SCID
				0x00,                         // Token len 0
				0x0a,                         // Length = 10 (< 20 HP sample minimum)
				0, 1, 2, 3, 4, 5, 6, 7, 8, 9,
			}
			_, _, err := parseNextPacket(pkt)
			return err
		}},
		{"unprotect_truncated_hp_sample", func() error {
			_, _, _, err := pair.server.unprotectPacket([]byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00}, 5, -1)
			return err
		}},
		{"unprotect_invalid_reserved_bits", func() error {
			// Build a valid Initial packet, then mutate reserved bits in the unprotected header
			// before protecting via manual HP mask so unprotectPacket catches reserved bits != 0.
			hdr := []byte{
				0xcc, 0x00, 0x00, 0x00, 0x01, // Reserved bits 0x0c set!
				0x04, 1, 2, 3, 4,
				0x04, 5, 6, 7, 8,
				0x00,
				0x16, // len = 22 (2 PN + 4 pay + 16 tag)
				0x00, 0x01,
			}
			wire, perr := pair.server.protectPacket(hdr, []byte{0x01, 0x00, 0x00, 0x00}, len(hdr)-2, 1)
			if perr != nil {
				return perr
			}
			_, _, _, err := pair.server.unprotectPacket(wire, len(hdr)-2, -1)
			return err
		}},
		{"huge_ack_range_count", func() error {
			var b []byte
			b = append(b, 0x02) // ACK
			b, _ = appendVarint(b, 10)
			b, _ = appendVarint(b, 0)
			b, _ = appendVarint(b, maxAckRanges+1)
			b, _ = appendVarint(b, 0)
			_, err := parseFrames(b)
			return err
		}},
		{"truncated_crypto_frame", func() error {
			_, err := parseFrames([]byte{0x06, 0x00, 0x10, 0xaa, 0xbb})
			return err
		}},
		{"truncated_connection_close", func() error {
			_, err := parseFrames([]byte{0x1c, 0x00, 0x00, 0x08, 'a', 'b'})
			return err
		}},
		{"truncated_new_connection_id", func() error {
			_, err := parseFrames([]byte{0x18, 0x01, 0x00, 0x08, 1, 2, 3})
			return err
		}},
		{"unknown_frame_type", func() error {
			_, err := parseFrames([]byte{0x3f})
			return err
		}},
		{"bogus_packet_number_bits", func() error {
			_, err := decodePacketNumber(0, 0, 10)
			return err
		}},
		{"malformed_client_hello", func() error {
			_, err := rewriteClientHelloCipherSuites([]byte{0x01, 0x00, 0x00, 0x01}, []uint16{tls.TLS_AES_256_GCM_SHA384})
			return err
		}},
		{"malformed_server_hello", func() error {
			_, _, _, err := tlswire.ParseServerHelloCipher([]byte{0x02, 0x00, 0x00, 0x01, 0x00})
			return err
		}},
		{"truncated_retry_packet", func() error {
			return verifyRetryIntegrityTag([]byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte{0xf0, 0x00})
		}},
		{"oversized_dcid_packet", func() error {
			pkt := make([]byte, 64)
			pkt[0] = 0xc0
			binary.BigEndian.PutUint32(pkt[1:5], quicVersion1)
			pkt[5] = 21 // > maxCIDLen (20)
			_, _, err := parseNextPacket(pkt)
			return err
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panic in %s: %v", tc.name, r)
				}
			}()
			if err := tc.fn(); err == nil {
				t.Fatalf("expected non-nil error for malformed input %s", tc.name)
			}
		})
	}
}

func TestExcludeDialerControlZeroUDPPackets(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cert, roots := makeECDSATestCert(t)
	srv := startMockQUICServer(t, mockQUICServerConfig{
		tlsConfig: makeMockTLSConfig(cert, nil),
	})
	dialer := newExcludingDialer("127.0.0.1")
	res := Probe(ctx, Options{
		DialAddr:   srv.addr,
		Dialer:     dialer,
		ServerName: "quic.localhost",
		ProbePQC:   true,
		Timeout:    1 * time.Second,
		RootCAs:    roots,
	})
	if res.Pass1.Status != "connect_error" {
		t.Fatalf("Pass1 expected connect_error, got %q (%s)", res.Pass1.Status, res.Pass1.Error)
	}
	if res.Pass2 == nil || res.Pass2.Status != "skipped_pass1_failed" {
		t.Fatalf("Pass2 expected skipped_pass1_failed, got %+v", res.Pass2)
	}
	if rx := srv.totalRxDatagrams.Load(); rx != 0 {
		t.Fatalf("SEC-11 violation: expected 0 UDP packets sent to excluded IP, got %d", rx)
	}
}

func TestTargetBudgetSubPhaseCarving(t *testing.T) {
	ctx := context.Background()
	budget := newTestBudget(ctx, 1200*time.Millisecond)
	defer budget.Cancel()
	cert, roots := makeECDSATestCert(t)
	srv := startMockQUICServer(t, mockQUICServerConfig{
		tlsConfig:                 makeMockTLSConfig(cert, nil),
		enforceInitialSize:        true,
		dropSecondInitialDatagram: true,
	})
	res := Probe(ctx, Options{
		DialAddr:   srv.addr,
		ServerName: "quic.localhost",
		VerifyHost: "quic.localhost",
		ProbePQC:   true,
		Timeout:    350 * time.Millisecond,
		Budget:     budget,
		RootCAs:    roots,
	})
	if res.Pass1.Status != "ok" {
		t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
	}
	if res.Pass2 == nil {
		t.Fatal("Pass2 is nil")
	}
	if res.Pass2.MiddleboxVerdict != "quic_udp_fragmentation_drop" {
		t.Fatalf("expected MiddleboxVerdict quic_udp_fragmentation_drop, got %q (ctrl=%+v)",
			res.Pass2.MiddleboxVerdict, res.Pass2.ControlProbe)
	}
	if res.Pass2.ControlProbe == nil || !res.Pass2.ControlProbe.Executed {
		t.Fatalf("expected ControlProbe.Executed==true under TargetBudget carving, got %+v", res.Pass2.ControlProbe)
	}
}

// --- A1-01: O(N^2) CRYPTO Reassembly DoS & Per-Packet CRYPTO Frame Cap ---

func TestA101CryptoReassemblerNoQuadraticDoS(t *testing.T) {
	t.Run("256KiB_segment_plus_10000_overlapping_1byte_frames", func(t *testing.T) {
		r := newCryptoReassembler(MaxCryptoReassemblyBytes)
		big := bytes.Repeat([]byte{0xab}, MaxCryptoReassemblyBytes-1)
		if ready, err := r.Add(1, big); err != nil || len(ready) != 0 {
			t.Fatalf("initial 256KiB-1 segment: len=%d err=%v", len(ready), err)
		}

		one := []byte{0xcd}
		start := time.Now()
		for range 10000 {
			ready, err := r.Add(1, one)
			if err != nil || len(ready) != 0 {
				t.Fatalf("overlapping 1-byte frame failed: len=%d err=%v", len(ready), err)
			}
		}
		if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
			t.Fatalf("10,000 overlapping 1-byte CRYPTO frames took %v (want < 100ms)", elapsed)
		}

		// Verify O(1) zero-allocation short-circuit on fully covered sub-range.
		rAlloc := newCryptoReassembler(MaxCryptoReassemblyBytes)
		if _, err := rAlloc.Add(1, big); err != nil {
			t.Fatal(err)
		}
		allocs := testing.AllocsPerRun(100, func() {
			if _, err := rAlloc.Add(1, one); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
		if allocs != 0 {
			t.Fatalf("expected 0 allocs on fully covered sub-range, got %v", allocs)
		}

		// Delivering offset 0 drains the exact 256 KiB stream with original bytes preserved.
		ready, err := r.Add(0, []byte{0x01})
		if err != nil || len(ready) != MaxCryptoReassemblyBytes {
			t.Fatalf("final drain: len=%d err=%v", len(ready), err)
		}
		if ready[0] != 0x01 || ready[1] != 0xab || ready[len(ready)-1] != 0xab {
			t.Fatalf("corrupted reassembled bytes: [0]=0x%02x [1]=0x%02x [last]=0x%02x",
				ready[0], ready[1], ready[len(ready)-1])
		}
	})

	t.Run("reverse_ordered_4096_single_byte_segments", func(t *testing.T) {
		r := newCryptoReassembler(MaxCryptoReassemblyBytes)
		start := time.Now()
		for off := uint64(4096); off >= 1; off-- {
			ready, err := r.Add(off, []byte{byte(off & 0xff)})
			if err != nil || len(ready) != 0 {
				t.Fatalf("reverse segment offset %d: len=%d err=%v", off, len(ready), err)
			}
		}
		if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
			t.Fatalf("4,096 reverse-ordered 1-byte segments took %v (want < 100ms)", elapsed)
		}
		ready, err := r.Add(0, []byte{0x00})
		if err != nil || len(ready) != 4097 {
			t.Fatalf("final drain: len=%d err=%v", len(ready), err)
		}
		for i := range 4097 {
			if ready[i] != byte(i&0xff) {
				t.Fatalf("byte mismatch at offset %d: got 0x%02x, want 0x%02x", i, ready[i], byte(i&0xff))
			}
		}
	})

	t.Run("cumulative_input_exceeding_2x_cap_fails_closed", func(t *testing.T) {
		r := newCryptoReassembler(MaxCryptoReassemblyBytes)
		chunk := make([]byte, 4096)
		var lastErr error
		for range 200 {
			if _, err := r.Add(1, chunk); err != nil {
				lastErr = err
				break
			}
		}
		if !errors.Is(lastErr, wireguard.ErrReadLimitExceeded) {
			t.Fatalf("expected wireguard.ErrReadLimitExceeded on >2x cumulative CRYPTO input, got %v", lastErr)
		}
	})

	t.Run("per_packet_crypto_frame_cap_fails_closed", func(t *testing.T) {
		var payload []byte
		for i := range maxCryptoFramesPerPacket + 1 {
			var err error
			payload, err = appendCryptoFrame(payload, uint64(i), []byte{'x'})
			if err != nil {
				t.Fatal(err)
			}
		}
		_, err := parseFrames(payload)
		if !errors.Is(err, wireguard.ErrReadLimitExceeded) {
			t.Fatalf("expected wireguard.ErrReadLimitExceeded on >%d CRYPTO frames in one packet, got %v",
				maxCryptoFramesPerPacket, err)
		}
	})
}

// --- A1-02: False quic_anti_amplification_stall on Retry / Initial ACK / Junk UDP ---

func TestA102NoFalseAntiAmplificationStallOnRetryAckOrJunk(t *testing.T) {
	t.Run("retry_plus_drop_second_initial_datagram", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                 makeMockTLSConfig(cert, nil),
			enforceInitialSize:        true,
			requireRetry:              true,
			dropSecondInitialDatagram: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.MiddleboxVerdict != "quic_udp_fragmentation_drop" {
			t.Fatalf("expected quic_udp_fragmentation_drop (never quic_anti_amplification_stall), got Pass2=%+v", res.Pass2)
		}
		if res.Pass2.ControlProbe == nil || !res.Pass2.ControlProbe.Executed {
			t.Fatalf("expected ControlProbe executed after Retry-only drop, got %+v", res.Pass2.ControlProbe)
		}
	})

	t.Run("retry_plus_drop_pqc_initial", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:          makeMockTLSConfig(cert, nil),
			enforceInitialSize: true,
			requireRetry:       true,
			dropPQCInitial:     true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.MiddleboxVerdict != "pqc_codepoint_intolerance" {
			t.Fatalf("expected pqc_codepoint_intolerance (never quic_anti_amplification_stall), got Pass2=%+v", res.Pass2)
		}
		if res.Pass2.ControlProbe == nil || res.Pass2.ControlProbe.Status != "server_hello" {
			t.Fatalf("expected ControlProbe server_hello, got %+v", res.Pass2.ControlProbe)
		}
	})

	t.Run("initial_ack_only_on_datagram1_while_datagram2_dropped", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                 makeMockTLSConfig(cert, nil),
			enforceInitialSize:        true,
			dropSecondInitialDatagram: true,
			sendAckOnlyOnFirstInitial: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.MiddleboxVerdict != "quic_udp_fragmentation_drop" {
			t.Fatalf("expected quic_udp_fragmentation_drop (never quic_anti_amplification_stall), got Pass2=%+v", res.Pass2)
		}
		if res.Pass2.ControlProbe == nil || !res.Pass2.ControlProbe.Executed {
			t.Fatalf("expected ControlProbe executed on Initial ACK-only drop, got %+v", res.Pass2.ControlProbe)
		}
	})

	t.Run("junk_udp_on_pqc_drop_runs_control_probe", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:        makeMockTLSConfig(cert, nil),
			dropPQCInitial:   true,
			sendJunkUDPOnPQC: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.MiddleboxVerdict != "pqc_codepoint_intolerance" {
			t.Fatalf("expected pqc_codepoint_intolerance despite junk UDP, got Pass2=%+v", res.Pass2)
		}
	})
}

// --- A1-03: PQC-Only QUIC wire_limit_exceeded Must Never Promote Pass 1 ---

func TestA103PQCOnlyQUICWireLimitNeverPromotesPass1(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	mlCert, mlRoots, _ := makeMLDSA87ThreeCertChain(t)
	srv := startMockQUICServer(t, mockQUICServerConfig{
		tlsConfig:        makeMockTLSConfig(mlCert, []tls.CurveID{tls.SecP384r1MLKEM1024}),
		floodUDPOnAES256: true,
	})

	res := Probe(ctx, Options{
		DialAddr:   srv.addr,
		ServerName: "quic.localhost",
		VerifyHost: "quic.localhost",
		ProbePQC:   true,
		Timeout:    2 * time.Second,
		RootCAs:    mlRoots,
	})
	if res.Pass1.Status != "tls_alert" {
		t.Fatalf("Pass1.Status = %q, want tls_alert (must never promote Pass1 on wire_limit_exceeded)", res.Pass1.Status)
	}
	if res.Pass1.TLS != nil {
		t.Fatalf("Pass1.TLS = %+v, want nil", res.Pass1.TLS)
	}
	if len(res.Certs) != 0 {
		t.Fatalf("expected 0 certs when Pass1 promotion aborted, got %d", len(res.Certs))
	}
	if res.Pass2 == nil || res.Pass2.Status != "wire_limit_exceeded" {
		t.Fatalf("Pass2 = %+v, want wire_limit_exceeded", res.Pass2)
	}
	if res.Pass2.MiddleboxVerdict != "none" || res.MiddleboxVerdict != "none" {
		t.Fatalf("MiddleboxVerdict must be none on wire_limit_exceeded: p2=%q res=%q",
			res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict)
	}
	if res.Pass2.NegotiatedVersion != "" || res.Pass2.NegotiatedCipherSuite != "" ||
		res.Pass2.NegotiatedCurveID != "" || res.Pass2.CNSA2KEXProbeCurveID != "" ||
		res.Pass2.CNSA2KEXSupported || res.Pass2.AES256GCMSupported != nil {
		t.Fatalf("expected all Pass2 negotiated fields cleared, got %+v", res.Pass2)
	}
	g := grade.Evaluate(&schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: schema.ProtocolQUIC},
		Pass1Classical: res.Pass1,
		Pass2PQC:       res.Pass2,
		Certificates:   res.Certs,
	})
	if g.PQCReadiness != grade.ReadinessError || g.MiddleboxStatus != "none" || g.CNSA2Compliant {
		t.Fatalf("grade.Evaluate = %+v, want ReadinessError + MiddleboxStatus=none + CNSA2Compliant=false", g)
	}
}

// --- A1-05: PQC-Only QUIC AES256GCMSupported, CurveP521, VersionNegotiation ---

func TestA105PQCOnlyAES256CurveP521AndVersionNegotiation(t *testing.T) {
	t.Run("pqc_only_secp384r1mlkem1024_aes256_hrr", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		mlCert, mlRoots, _ := makeMLDSA87ThreeCertChain(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:          makeMockTLSConfig(mlCert, []tls.CurveID{tls.SecP384r1MLKEM1024}),
			enforceInitialSize: true,
		})

		// Direct probeQUICAES256Support exercises the single-datagram X25519 key_share + all-8
		// supported_groups ClientHello triggering TLS 1.3 HRR with 0x1302 from the PQC-only server.
		subCtx, subCancel := context.WithTimeout(ctx, 2*time.Second)
		supported, err := probeQUICAES256Support(subCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
		subCancel()
		if err != nil || !supported {
			t.Fatalf("probeQUICAES256Support on PQC-only server = (%v, %v), want (true, nil)", supported, err)
		}

		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			RootCAs:    mlRoots,
		})
		if res.Pass1.Status != "ok" || res.Pass2 == nil || res.Pass2.Status != "ok" {
			t.Fatalf("expected PQC-only Probe success, got p1=%+v p2=%+v", res.Pass1, res.Pass2)
		}
		if res.Pass2.AES256GCMSupported == nil || !*res.Pass2.AES256GCMSupported {
			t.Fatalf("expected AES256GCMSupported == true for PQC-only SecP384r1MLKEM1024 server, got %v", res.Pass2.AES256GCMSupported)
		}
	})

	t.Run("curve_p521_only_server", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:          makeMockTLSConfig(cert, []tls.CurveID{tls.CurveP521}),
			enforceInitialSize: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" || res.Pass1.TLS == nil || res.Pass1.TLS.CurveID != tls.CurveP521.String() {
			t.Fatalf("Pass1 CurveP521-only failed: %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.Status != "ok" || res.Pass2.NegotiatedCurveID != tls.CurveP521.String() {
			t.Fatalf("Pass2 CurveP521-only failed: %+v", res.Pass2)
		}
		if res.Pass2.AES256GCMSupported == nil || !*res.Pass2.AES256GCMSupported {
			t.Fatalf("expected AES256GCMSupported == true for CurveP521-only server, got %v", res.Pass2.AES256GCMSupported)
		}
	})

	t.Run("version_negotiation_on_aes256_probe_returns_protocol_mismatch", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cert, _ := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                  makeMockTLSConfig(cert, nil),
			sendVersionNegotiationOnly: true,
		})
		start := time.Now()
		subCtx, subCancel := context.WithTimeout(ctx, 2*time.Second)
		supported, err := probeQUICAES256Support(subCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
		subCancel()
		if time.Since(start) >= time.Second {
			t.Fatalf("probeQUICAES256Support did not fail immediately on VersionNegotiation (%v)", time.Since(start))
		}
		if supported || !errors.Is(err, errProtocolMismatch) {
			t.Fatalf("probeQUICAES256Support on VersionNegotiation = (%v, %v), want (false, errProtocolMismatch)", supported, err)
		}
	})
}

// --- A1-06: Retry Token Cap (<= 512 B) & Bounded ACK Frame Encoding (<= 256 B) ---

func TestA106RetryTokenCapAndBoundedAckEncoding(t *testing.T) {
	for _, tokLen := range []int{513, 1110, 1120} {
		t.Run(fmt.Sprintf("oversized_retry_token_%dB", tokLen), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			cert, roots := makeECDSATestCert(t)
			srv := startMockQUICServer(t, mockQUICServerConfig{
				tlsConfig:     makeMockTLSConfig(cert, nil),
				requireRetry:  true,
				retryTokenLen: tokLen,
			})
			res := Probe(ctx, Options{
				DialAddr:   srv.addr,
				ServerName: "quic.localhost",
				VerifyHost: "quic.localhost",
				ProbePQC:   true,
				Timeout:    1 * time.Second,
				RootCAs:    roots,
			})
			if res.Pass1.Status != "protocol_mismatch" {
				t.Fatalf("token=%dB: Pass1.Status=%q (%s), want protocol_mismatch", tokLen, res.Pass1.Status, res.Pass1.Error)
			}
			if rx := srv.totalRxDatagrams.Load(); rx > 2 {
				t.Fatalf("token=%dB: amplification violation: server received %d datagrams (want <= 2)", tokLen, rx)
			}
		})
	}

	t.Run("ack_tracker_256_sparse_pns_bounded_to_256B_and_1200B_packets", func(t *testing.T) {
		at := newAckTracker()
		for i := range 256 {
			at.Record(uint64(i) * (1 << 20))
		}
		ackBytes, err := at.AppendAckFrame(nil)
		if err != nil {
			t.Fatalf("AppendAckFrame: %v", err)
		}
		if len(ackBytes) > maxAckFrameBytes {
			t.Fatalf("ACK frame len=%d exceeds %d B cap", len(ackBytes), maxAckFrameBytes)
		}
		if _, err := parseFrames(ackBytes); err != nil {
			t.Fatalf("encoded bounded ACK frame failed parseFrames: %v", err)
		}

		// Verify bounded ACK fits in a 1,200 B Initial packet with max 512 B Retry token + 20 B CIDs.
		dcid := bytes.Repeat([]byte{0x11}, maxCIDLen)
		scid := bytes.Repeat([]byte{0x22}, maxCIDLen)
		token := bytes.Repeat([]byte{0x33}, maxRetryTokenLen)
		secrets, err := deriveInitialSecrets(dcid)
		if err != nil {
			t.Fatal(err)
		}
		initPkt, err := buildInitialPacket(secrets.client, dcid, scid, token, 1, 2, ackBytes, MaxInitialDatagramSize)
		if err != nil {
			t.Fatalf("buildInitialPacket with 512B token + bounded ACK: %v", err)
		}
		if len(initPkt) != MaxInitialDatagramSize {
			t.Fatalf("Initial packet len=%d, want %d", len(initPkt), MaxInitialDatagramSize)
		}

		// Verify bounded ACK + Handshake packet fits strictly within 1,200 B.
		hsPkt, err := buildHandshakePacket(secrets.client, dcid, scid, 1, 2, ackBytes)
		if err != nil {
			t.Fatalf("buildHandshakePacket with bounded ACK: %v", err)
		}
		if len(hsPkt) > MaxInitialDatagramSize {
			t.Fatalf("Handshake packet len=%d exceeds %d B", len(hsPkt), MaxInitialDatagramSize)
		}
	})
}

// --- A1-07 (+ P3 adoptedServerCID): Strict Server Packet Validation, Deep-Copy, TLS 1.3 & PQC-Only Drop Parity ---

func TestA107StrictPacketValidationDeepCopyLateRetryAndPQCOnlyDrop(t *testing.T) {
	t.Run("malformed_initial_frame_does_not_poison_ack_or_scid", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                             makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
			sendMalformedInitialBeforeServerHello: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   false,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("expected handshake to ignore malformed Initial packet and succeed, got %+v", res.Pass1)
		}
	})

	t.Run("discard_server_initial_with_token_or_wrong_dcid_and_wrong_dcid_hs", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                           makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
			sendInvalidPacketsBeforeServerHello: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   false,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("expected invalid token/wrong-DCID server packets discarded cleanly, got %+v", res.Pass1)
		}
	})

	t.Run("pending_hs_pkts_deep_copy_survives_udp_buf_overwrite", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                      makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
			sendHandshakeBeforeServerHello: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   false,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("expected queued out-of-order Handshake packets to survive UDP buffer overwrite, got %+v", res.Pass1)
		}
	})

	t.Run("control_probe_rejects_tls12_server_hello", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cert, _ := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:            makeMockTLSConfig(cert, nil),
			sendTLS12ServerHello: true,
		})
		subCtx, subCancel := context.WithTimeout(ctx, 2*time.Second)
		ctrl := runQUICControlProbe(subCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
		subCancel()
		if ctrl.Status != "protocol_mismatch" {
			t.Fatalf("runQUICControlProbe on TLS 1.2 ServerHello: status=%q (%s), want protocol_mismatch",
				ctrl.Status, ctrl.Error)
		}
	})

	t.Run("late_retry_after_initial_fragment_ignored_in_control_and_aes256", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, _ := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                         makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
			sendLateRetryAfterInitialFragment: true,
		})

		cCtx, cCancel := context.WithTimeout(ctx, 2*time.Second)
		ctrl := runQUICControlProbe(cCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
		cCancel()
		if ctrl.Status != "server_hello" {
			t.Fatalf("runQUICControlProbe with late Retry after Initial fragment: status=%q (%s), want server_hello",
				ctrl.Status, ctrl.Error)
		}

		aCtx, aCancel := context.WithTimeout(ctx, 2*time.Second)
		supported, err := probeQUICAES256Support(aCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
		aCancel()
		if err != nil || !supported {
			t.Fatalf("probeQUICAES256Support with late Retry after Initial fragment = (%v, %v), want (true, nil)",
				supported, err)
		}
	})

	t.Run("pqc_only_cnsa2_drop_invokes_classify_pass2_drop", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:        makeMockTLSConfig(cert, []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768}),
			dropCNSA2Initial: true,
		})
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" || res.Pass2 == nil || res.Pass2.Status != "ok" {
			t.Fatalf("expected PQC-only fallback to succeed on X25519MLKEM768, got p1=%+v p2=%+v", res.Pass1, res.Pass2)
		}
		if res.Pass2.CNSA2KEXSupported {
			t.Fatalf("expected CNSA2KEXSupported=false when CNSA2 Initial dropped")
		}
		if res.Pass2.ControlProbe == nil || !res.Pass2.ControlProbe.Executed {
			t.Fatalf("expected classifyQUICPass2Drop to execute ControlProbe in probePQCOnlyQUIC, got %+v", res.Pass2.ControlProbe)
		}
		if res.Pass2.MiddleboxVerdict != "pqc_codepoint_intolerance" || res.MiddleboxVerdict != "pqc_codepoint_intolerance" {
			t.Fatalf("expected pqc_codepoint_intolerance from probePQCOnlyQUIC drop classification, got p2=%q res=%q",
				res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict)
		}
	})
}

// --- A2-01: QUIC TargetBudget Expiry & Non-Timeout Drop Never Fabricate Verdicts ---

func TestA201QUICBudgetExpiryAndNonTimeoutNeverFabricateVerdicts(t *testing.T) {
	t.Run("budget_expires_mid_control_probe_emits_inconclusive", func(t *testing.T) {
		ctx := context.Background()
		budget := wireguard.NewTargetBudget(ctx, 5*time.Second)
		defer budget.Cancel()
		budget.Start()

		cert, roots := makeECDSATestCert(t)
		var dropCalls atomic.Int32
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                 makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
			enforceInitialSize:        true,
			dropSecondInitialDatagram: true,
			onDropSecondInitialDatagram: func() {
				// 1st drop = Pass 2 PQC multi-datagram flight; 2nd drop = ControlProbe 2-datagram flight.
				// Expire TargetBudget while ControlProbe is awaiting a reply.
				if dropCalls.Add(1) >= 2 {
					budget.Deduct(10 * time.Hour)
				}
			},
		})

		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    250 * time.Millisecond,
			Budget:     budget,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.ControlProbe == nil || !res.Pass2.ControlProbe.Executed {
			t.Fatalf("expected ControlProbe executed, got Pass2=%+v", res.Pass2)
		}
		if res.Pass2.MiddleboxVerdict != "inconclusive" || res.MiddleboxVerdict != "inconclusive" {
			t.Fatalf("expected inconclusive when TargetBudget expires mid-ControlProbe, got p2=%q res=%q",
				res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict)
		}
	})

	t.Run("budget_expires_mid_pass2_after_server_hello_emits_inconclusive", func(t *testing.T) {
		ctx := context.Background()
		budget := wireguard.NewTargetBudget(ctx, 5*time.Second)
		defer budget.Cancel()
		budget.Start()

		cert, roots := makeECDSATestCert(t)
		var once sync.Once
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:               makeMockTLSConfig(cert, nil),
			enforceInitialSize:      true,
			stallAfterServerInitial: true,
			onPass2AfterServerHello: func() {
				// Expire TargetBudget right after ServerHello is queued on Pass 2.
				once.Do(func() {
					budget.Deduct(10 * time.Hour)
				})
			},
		})

		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    300 * time.Millisecond,
			Budget:     budget,
			RootCAs:    roots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1 expected ok, got %+v", res.Pass1)
		}
		if res.Pass2 == nil || res.Pass2.MiddleboxVerdict != "inconclusive" || res.MiddleboxVerdict != "inconclusive" {
			t.Fatalf("expected inconclusive when TargetBudget expires mid-Pass2 after ServerHello, got Pass2=%+v res=%q",
				res.Pass2, res.MiddleboxVerdict)
		}
	})

	t.Run("reset_after_server_hello_never_fabricates_anti_amp_stall", func(t *testing.T) {
		p2 := &schema.Pass2Result{MiddleboxVerdict: "none"}
		dropRes := handshakeOutcome{
			serverHelloReceived: true,
			serverCryptoBytes:   128,
			txBytes:             2400,
			rxBytes:             1200,
			retryCount:          0,
			err:                 syscall.ECONNRESET,
		}
		classifyQUICPass2Drop(
			context.Background(),
			Options{},
			&net.Dialer{},
			"127.0.0.1:443",
			"quic.localhost",
			[]string{"h3"},
			200*time.Millisecond,
			func(d time.Duration, _ float64) (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), d)
			},
			dropRes,
			p2,
		)
		if p2.MiddleboxVerdict != "inconclusive" {
			t.Fatalf("reset after ServerHello got verdict %q, want inconclusive (never quic_anti_amplification_stall)", p2.MiddleboxVerdict)
		}
	})
}

// --- A2-02: Normal Pass 2 Secondary wire_limit_exceeded Must Zero All Negotiated Fields ---

func TestNormalPass2SecondaryWireLimitClearsNegotiatedFields(t *testing.T) {
	t.Run("secondary_aes256_flood_clears_negotiated_fields", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()

		mlCert, mlRoots, _ := makeMLDSA87ThreeCertChain(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:        makeMockTLSConfig(mlCert, []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519}),
			floodUDPOnAES256: true,
		})

		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			RootCAs:    mlRoots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1.Status = %q, want ok", res.Pass1.Status)
		}
		if res.Pass2 == nil || res.Pass2.Status != "wire_limit_exceeded" {
			t.Fatalf("Pass2 = %+v, want Status=wire_limit_exceeded", res.Pass2)
		}
		if res.Pass2.MiddleboxVerdict != "none" || res.MiddleboxVerdict != "none" {
			t.Fatalf("MiddleboxVerdict must be none: p2=%q res=%q", res.Pass2.MiddleboxVerdict, res.MiddleboxVerdict)
		}
		if res.Pass2.NegotiatedVersion != "" || res.Pass2.NegotiatedCipherSuite != "" ||
			res.Pass2.NegotiatedCurveID != "" || res.Pass2.CNSA2KEXProbeCurveID != "" ||
			res.Pass2.CNSA2KEXSupported || res.Pass2.AES256GCMSupported != nil ||
			res.Pass2.DowngradeDetected {
			t.Fatalf("expected ALL Pass2 negotiated fields zeroed on wire_limit_exceeded, got %+v", res.Pass2)
		}
		g := grade.Evaluate(&schema.ScanRecord{
			Target:         schema.TargetInfo{Protocol: schema.ProtocolQUIC},
			Pass1Classical: res.Pass1,
			Pass2PQC:       res.Pass2,
			Certificates:   res.Certs,
		})
		if g.KEXGrade != grade.KEXClassicalStr || g.MiddleboxStatus != "none" ||
			g.CNSA2Compliant || g.PQCReadiness == grade.ReadinessCNSA20 ||
			g.PQCReadiness == grade.ReadinessHybridFull || g.PQCReadiness == grade.ReadinessBlockedMB {
			t.Fatalf("grade.Evaluate = %+v, want KEXGrade=CLASSICAL_STRONG + MiddleboxStatus=none + CNSA2Compliant=false", g)
		}
	})

	t.Run("secondary_cnsa2_flood_clears_negotiated_fields", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()

		mlCert, mlRoots, _ := makeMLDSA87ThreeCertChain(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:       makeMockTLSConfig(mlCert, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}),
			floodUDPOnCNSA2: true,
		})

		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   true,
			Timeout:    2 * time.Second,
			RootCAs:    mlRoots,
		})
		if res.Pass1.Status != "ok" {
			t.Fatalf("Pass1.Status = %q, want ok", res.Pass1.Status)
		}
		if res.Pass2 == nil || res.Pass2.Status != "wire_limit_exceeded" ||
			res.Pass2.MiddleboxVerdict != "none" || res.MiddleboxVerdict != "none" {
			t.Fatalf("Pass2 = %+v res.MiddleboxVerdict=%q, want wire_limit_exceeded + none", res.Pass2, res.MiddleboxVerdict)
		}
		if res.Pass2.NegotiatedVersion != "" || res.Pass2.NegotiatedCipherSuite != "" ||
			res.Pass2.NegotiatedCurveID != "" || res.Pass2.CNSA2KEXProbeCurveID != "" ||
			res.Pass2.CNSA2KEXSupported || res.Pass2.AES256GCMSupported != nil ||
			res.Pass2.DowngradeDetected {
			t.Fatalf("expected ALL Pass2 negotiated fields zeroed on CNSA2 wire_limit_exceeded, got %+v", res.Pass2)
		}
	})
}

// --- A2-04: RFC 9000 §6.2 Version Negotiation Validation ---

func TestQUICVersionNegotiationRFC9000Validation(t *testing.T) {
	discardCases := []struct {
		name string
		cfg  func(cert tls.Certificate) mockQUICServerConfig
	}{
		{
			name: "late_vn_after_initial_fragment_discarded",
			cfg: func(cert tls.Certificate) mockQUICServerConfig {
				return mockQUICServerConfig{
					tlsConfig:                      makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
					sendLateVNAfterInitialFragment: true,
				}
			},
		},
		{
			name: "wrong_cid_vn_discarded",
			cfg: func(cert tls.Certificate) mockQUICServerConfig {
				return mockQUICServerConfig{
					tlsConfig:                       makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
					sendWrongCIDVNBeforeServerHello: true,
				}
			},
		},
		{
			name: "vn_listing_quic_v1_discarded",
			cfg: func(cert tls.Certificate) mockQUICServerConfig {
				return mockQUICServerConfig{
					tlsConfig:                     makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
					sendVNWithV1BeforeServerHello: true,
				}
			},
		},
		{
			name: "late_vn_after_retry_discarded",
			cfg: func(cert tls.Certificate) mockQUICServerConfig {
				return mockQUICServerConfig{
					tlsConfig:        makeMockTLSConfig(cert, []tls.CurveID{tls.X25519}),
					requireRetry:     true,
					sendVNAfterRetry: true,
				}
			},
		},
	}

	for _, tc := range discardCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			cert, roots := makeECDSATestCert(t)
			srv := startMockQUICServer(t, tc.cfg(cert))

			// 1. Handshake probe (runQUICHandshake) must discard invalid/late VN and succeed.
			res := Probe(ctx, Options{
				DialAddr:   srv.addr,
				ServerName: "quic.localhost",
				VerifyHost: "quic.localhost",
				ProbePQC:   false,
				Timeout:    2 * time.Second,
				RootCAs:    roots,
			})
			if res.Pass1.Status != "ok" {
				t.Fatalf("Probe Pass1 expected ok, got %+v", res.Pass1)
			}

			// 2. ControlProbe (runQUICControlProbe) must discard invalid/late VN and succeed.
			cCtx, cCancel := context.WithTimeout(ctx, 2*time.Second)
			ctrl := runQUICControlProbe(cCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
			cCancel()
			if ctrl.Status != "server_hello" {
				t.Fatalf("runQUICControlProbe expected server_hello, got %+v", ctrl)
			}

			// 3. AES-256 probe (probeQUICAES256Support) must discard invalid/late VN and succeed.
			aCtx, aCancel := context.WithTimeout(ctx, 2*time.Second)
			supported, err := probeQUICAES256Support(aCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
			aCancel()
			if err != nil || !supported {
				t.Fatalf("probeQUICAES256Support = (%v, %v), want (true, nil)", supported, err)
			}
		})
	}

	t.Run("genuine_pre_initial_vn_without_v1_fails_fast", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cert, roots := makeECDSATestCert(t)
		srv := startMockQUICServer(t, mockQUICServerConfig{
			tlsConfig:                  makeMockTLSConfig(cert, nil),
			sendVersionNegotiationOnly: true,
		})

		start := time.Now()
		res := Probe(ctx, Options{
			DialAddr:   srv.addr,
			ServerName: "quic.localhost",
			VerifyHost: "quic.localhost",
			ProbePQC:   false,
			Timeout:    2 * time.Second,
			RootCAs:    roots,
		})
		if time.Since(start) >= time.Second {
			t.Fatalf("Probe did not fail fast on genuine VN (%v)", time.Since(start))
		}
		if res.Pass1.Status != "protocol_mismatch" {
			t.Fatalf("Probe Pass1 expected protocol_mismatch, got %+v", res.Pass1)
		}

		cCtx, cCancel := context.WithTimeout(ctx, 2*time.Second)
		ctrl := runQUICControlProbe(cCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
		cCancel()
		if ctrl.Status != "protocol_mismatch" {
			t.Fatalf("runQUICControlProbe expected protocol_mismatch, got %+v", ctrl)
		}

		aCtx, aCancel := context.WithTimeout(ctx, 2*time.Second)
		supported, err := probeQUICAES256Support(aCtx, ctx, &net.Dialer{}, srv.addr, "quic.localhost", []string{"h3"})
		aCancel()
		if supported || !errors.Is(err, errProtocolMismatch) {
			t.Fatalf("probeQUICAES256Support = (%v, %v), want (false, errProtocolMismatch)", supported, err)
		}
	})
}
