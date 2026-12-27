package tlswire_test

import (
	"crypto/tls"
	"encoding/binary"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NullEgress/PQCMap/internal/tlswire"
)

func buildServerHello(random []byte, sid []byte, cipher uint16, compMethod byte, includeExtHeader bool, exts ...[]byte) []byte {
	var body []byte
	body = append(body, 0x03, 0x03) // legacy_version = TLS 1.2
	if len(random) == 32 {
		body = append(body, random...)
	} else {
		var r [32]byte
		for i := range r {
			r[i] = byte(i + 1)
		}
		body = append(body, r[:]...)
	}
	body = append(body, byte(len(sid)))
	body = append(body, sid...)
	body = binary.BigEndian.AppendUint16(body, cipher)
	body = append(body, compMethod)

	if includeExtHeader || len(exts) > 0 {
		var extBytes []byte
		for _, e := range exts {
			extBytes = append(extBytes, e...)
		}
		body = binary.BigEndian.AppendUint16(body, uint16(len(extBytes)))
		body = append(body, extBytes...)
	}

	hsLen := len(body)
	out := make([]byte, 4+hsLen)
	out[0] = 0x02
	out[1] = byte(hsLen >> 16)
	out[2] = byte(hsLen >> 8)
	out[3] = byte(hsLen)
	copy(out[4:], body)
	return out
}

func makeExt(extType uint16, payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint16(out[0:2], extType)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(payload)))
	copy(out[4:], payload)
	return out
}

func TestParseServerHelloCipher_TruncatedPrefixes(t *testing.T) {
	full := buildServerHello(nil, nil, tls.TLS_AES_256_GCM_SHA384, 0x00, true,
		makeExt(0x002b, []byte{0x03, 0x04}),
	)

	for _, cut := range []int{0, 1, 2, 3, 4, 10, len(full) - 1} {
		suite, isTLS13, complete, err := tlswire.ParseServerHelloCipher(full[:cut])
		if err != nil || complete || suite != 0 || isTLS13 {
			t.Fatalf("cut=%d: got (0x%04x, %v, %v, %v), want (0, false, false, nil)",
				cut, suite, isTLS13, complete, err)
		}
	}
}

func TestParseServerHelloCipher_ValidTLS13AndHRRAndTLS12(t *testing.T) {
	t.Run("tls13_aes256_no_sid", func(t *testing.T) {
		buf := buildServerHello(nil, nil, tls.TLS_AES_256_GCM_SHA384, 0x00, true,
			makeExt(0x002b, []byte{0x03, 0x04}),
		)
		suite, isTLS13, complete, err := tlswire.ParseServerHelloCipher(buf)
		if err != nil || !complete || !isTLS13 || suite != tls.TLS_AES_256_GCM_SHA384 {
			t.Fatalf("got (0x%04x, %v, %v, %v)", suite, isTLS13, complete, err)
		}
	})

	t.Run("tls13_aes128_with_sid_and_key_share", func(t *testing.T) {
		sid := make([]byte, 32)
		for i := range sid {
			sid[i] = byte(0xa0 + i)
		}
		buf := buildServerHello(nil, sid, tls.TLS_AES_128_GCM_SHA256, 0x00, true,
			makeExt(0x0033, []byte{0x00, 0x1d, 0x00, 0x04, 1, 2, 3, 4}),
			makeExt(0x002b, []byte{0x03, 0x04}),
		)
		suite, isTLS13, complete, err := tlswire.ParseServerHelloCipher(buf)
		if err != nil || !complete || !isTLS13 || suite != tls.TLS_AES_128_GCM_SHA256 {
			t.Fatalf("got (0x%04x, %v, %v, %v)", suite, isTLS13, complete, err)
		}
	})

	t.Run("tls13_hello_retry_request", func(t *testing.T) {
		// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") magic random.
		hrrRandom := []byte{
			0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
			0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
			0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
			0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
		}
		buf := buildServerHello(hrrRandom, nil, tls.TLS_AES_256_GCM_SHA384, 0x00, true,
			makeExt(0x002b, []byte{0x03, 0x04}),
			makeExt(0x0033, []byte{0x11, 0xed}), // SecP384r1MLKEM1024 selected_group
		)
		suite, isTLS13, complete, err := tlswire.ParseServerHelloCipher(buf)
		if err != nil || !complete || !isTLS13 || suite != tls.TLS_AES_256_GCM_SHA384 {
			t.Fatalf("HRR got (0x%04x, %v, %v, %v)", suite, isTLS13, complete, err)
		}
	})

	t.Run("tls12_no_extensions", func(t *testing.T) {
		buf := buildServerHello(nil, []byte{0x01, 0x02}, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, 0x00, false)
		suite, isTLS13, complete, err := tlswire.ParseServerHelloCipher(buf)
		if err != nil || !complete || isTLS13 || suite != tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 {
			t.Fatalf("TLS 1.2 no ext got (0x%04x, %v, %v, %v)", suite, isTLS13, complete, err)
		}
	})

	t.Run("tls12_other_extensions_only", func(t *testing.T) {
		buf := buildServerHello(nil, nil, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, 0x00, true,
			makeExt(0xff01, []byte{0x00}), // renegotiation_info
		)
		suite, isTLS13, complete, err := tlswire.ParseServerHelloCipher(buf)
		if err != nil || !complete || isTLS13 || suite != tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 {
			t.Fatalf("TLS 1.2 other ext got (0x%04x, %v, %v, %v)", suite, isTLS13, complete, err)
		}
	})

	t.Run("tls12_supported_versions_0x0303", func(t *testing.T) {
		buf := buildServerHello(nil, nil, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, 0x00, true,
			makeExt(0x002b, []byte{0x03, 0x03}),
		)
		suite, isTLS13, complete, err := tlswire.ParseServerHelloCipher(buf)
		if err != nil || !complete || isTLS13 || suite != tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 {
			t.Fatalf("TLS 1.2 SV 0x0303 got (0x%04x, %v, %v, %v)", suite, isTLS13, complete, err)
		}
	})

	t.Run("streaming_buffer_with_following_handshake_msg", func(t *testing.T) {
		buf := buildServerHello(nil, nil, tls.TLS_AES_256_GCM_SHA384, 0x00, true,
			makeExt(0x002b, []byte{0x03, 0x04}),
		)
		// Coalesced second handshake message (EncryptedExtensions 0x08) after 4+hsLen.
		buf = append(buf, 0x08, 0x00, 0x00, 0x02, 0x00, 0x00)
		suite, isTLS13, complete, err := tlswire.ParseServerHelloCipher(buf)
		if err != nil || !complete || !isTLS13 || suite != tls.TLS_AES_256_GCM_SHA384 {
			t.Fatalf("streaming got (0x%04x, %v, %v, %v)", suite, isTLS13, complete, err)
		}
	})
}

func TestParseServerHelloCipher_StrictWireRejections(t *testing.T) {
	valid := func() []byte {
		return buildServerHello(nil, nil, tls.TLS_AES_256_GCM_SHA384, 0x00, true,
			makeExt(0x002b, []byte{0x03, 0x04}),
		)
	}

	setHSLen := func(buf []byte, hsLen int) {
		buf[1] = byte(hsLen >> 16)
		buf[2] = byte(hsLen >> 8)
		buf[3] = byte(hsLen)
	}

	cases := []struct {
		name string
		buf  []byte
	}{
		{
			name: "unexpected_type_client_hello",
			buf: func() []byte {
				b := valid()
				b[0] = 0x01
				return b
			}(),
		},
		{
			name: "unexpected_type_encrypted_extensions",
			buf: func() []byte {
				b := valid()
				b[0] = 0x08
				return b
			}(),
		},
		{
			name: "hslen_below_38",
			buf:  []byte{0x02, 0x00, 0x00, 37, 0x03, 0x03},
		},
		{
			name: "hslen_exceeds_max",
			buf: func() []byte {
				b := make([]byte, 4)
				b[0] = 0x02
				setHSLen(b, tlswire.MaxServerHelloLen+1)
				return b
			}(),
		},
		{
			name: "session_id_len_exceeds_32",
			buf: func() []byte {
				b := valid()
				b[4+34] = 33
				return b
			}(),
		},
		{
			name: "session_id_overflows_msg",
			buf: func() []byte {
				b := buildServerHello(nil, nil, tls.TLS_AES_256_GCM_SHA384, 0x00, false)
				b[4+34] = 16 // declares 16-byte SID in 38-byte message
				return b
			}(),
		},
		{
			name: "non_zero_compression_method_0x01",
			buf:  buildServerHello(nil, nil, tls.TLS_AES_256_GCM_SHA384, 0x01, true, makeExt(0x002b, []byte{0x03, 0x04})),
		},
		{
			name: "non_zero_compression_method_0xff",
			buf:  buildServerHello(nil, nil, tls.TLS_AES_256_GCM_SHA384, 0xff, false),
		},
		{
			name: "truncated_extensions_length_1_byte",
			buf: func() []byte {
				b := buildServerHello(nil, nil, tls.TLS_AES_256_GCM_SHA384, 0x00, false)
				b = append(b, 0x00)
				setHSLen(b, len(b)-4)
				return b
			}(),
		},
		{
			name: "trailing_garbage_after_extensions",
			buf: func() []byte {
				// Message declares hsLen covering 1 extra trailing byte past extOff+extTotal.
				b := valid()
				b = append(b, 0xde)
				setHSLen(b, len(b)-4)
				return b
			}(),
		},
		{
			name: "extensions_total_overflows_msg",
			buf: func() []byte {
				b := valid()
				// extTotal is at msg[38:40] = b[42:44]; inflate by 1.
				cur := binary.BigEndian.Uint16(b[42:44])
				binary.BigEndian.PutUint16(b[42:44], cur+1)
				return b
			}(),
		},
		{
			name: "truncated_extension_header",
			buf: func() []byte {
				b := buildServerHello(nil, nil, tls.TLS_AES_256_GCM_SHA384, 0x00, false)
				// extTotal = 2, only 2 bytes of extension header present (< 4).
				b = append(b, 0x00, 0x02, 0x00, 0x2b)
				setHSLen(b, len(b)-4)
				return b
			}(),
		},
		{
			name: "truncated_extension_payload",
			buf: func() []byte {
				b := buildServerHello(nil, nil, tls.TLS_AES_256_GCM_SHA384, 0x00, false)
				// extTotal = 5, ext header claims extLen = 4, only 1 byte payload follows.
				b = append(b, 0x00, 0x05, 0x00, 0x33, 0x00, 0x04, 0xaa)
				setHSLen(b, len(b)-4)
				return b
			}(),
		},
		{
			name: "duplicate_supported_versions",
			buf: buildServerHello(nil, nil, tls.TLS_AES_256_GCM_SHA384, 0x00, true,
				makeExt(0x002b, []byte{0x03, 0x04}),
				makeExt(0x002b, []byte{0x03, 0x04}),
			),
		},
		{
			name: "wrong_supported_versions_len_0",
			buf:  buildServerHello(nil, nil, tls.TLS_AES_256_GCM_SHA384, 0x00, true, makeExt(0x002b, nil)),
		},
		{
			name: "wrong_supported_versions_len_1",
			buf:  buildServerHello(nil, nil, tls.TLS_AES_256_GCM_SHA384, 0x00, true, makeExt(0x002b, []byte{0x03})),
		},
		{
			name: "wrong_supported_versions_len_3",
			buf:  buildServerHello(nil, nil, tls.TLS_AES_256_GCM_SHA384, 0x00, true, makeExt(0x002b, []byte{0x02, 0x03, 0x04})),
		},
		{
			name: "wrong_supported_versions_len_4",
			buf:  buildServerHello(nil, nil, tls.TLS_AES_256_GCM_SHA384, 0x00, true, makeExt(0x002b, []byte{0x03, 0x04, 0x03, 0x03})),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			suite, isTLS13, complete, err := tlswire.ParseServerHelloCipher(tc.buf)
			if err == nil || complete || suite != 0 || isTLS13 {
				t.Fatalf("%s: got (0x%04x, %v, %v, %v), want (0, false, false, non-nil err)",
					tc.name, suite, isTLS13, complete, err)
			}
		})
	}
}

func TestParseServerHelloCipher_InvalidLegacyVersionRejected(t *testing.T) {
	withLegacyVer := func(ver uint16, tls13 bool) []byte {
		var buf []byte
		if tls13 {
			buf = buildServerHello(nil, nil, tls.TLS_AES_256_GCM_SHA384, 0x00, true,
				makeExt(0x002b, []byte{0x03, 0x04}),
			)
		} else {
			buf = buildServerHello(nil, nil, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, 0x00, false)
		}
		binary.BigEndian.PutUint16(buf[4:6], ver)
		return buf
	}

	// Out-of-range legacy_version values must be rejected regardless of supported_versions.
	for _, ver := range []uint16{0x0000, 0x0200, 0x0304, 0x0403, 0xffff} {
		for _, tls13 := range []bool{false, true} {
			suite, isTLS13, complete, err := tlswire.ParseServerHelloCipher(withLegacyVer(ver, tls13))
			if err == nil || complete || suite != 0 || isTLS13 {
				t.Fatalf("legacyVer=0x%04x tls13=%v: got (0x%04x, %v, %v, %v), want error",
					ver, tls13, suite, isTLS13, complete, err)
			}
		}
	}

	// RFC 8446 §4.1.3: TLS 1.3 ServerHello MUST carry legacy_version == 0x0303.
	for _, ver := range []uint16{0x0300, 0x0301, 0x0302} {
		suite, isTLS13, complete, err := tlswire.ParseServerHelloCipher(withLegacyVer(ver, true))
		if err == nil || complete || suite != 0 || isTLS13 {
			t.Fatalf("TLS 1.3 with legacyVer=0x%04x: got (0x%04x, %v, %v, %v), want error",
				ver, suite, isTLS13, complete, err)
		}
	}

	// Classical non-TLS-1.3 ServerHello with 0x0300..0x0303 must be accepted with isTLS13==false.
	for _, ver := range []uint16{0x0300, 0x0301, 0x0302, 0x0303} {
		suite, isTLS13, complete, err := tlswire.ParseServerHelloCipher(withLegacyVer(ver, false))
		if err != nil || !complete || isTLS13 || suite != tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 {
			t.Fatalf("classical legacyVer=0x%04x: got (0x%04x, %v, %v, %v), want valid non-TLS-1.3",
				ver, suite, isTLS13, complete, err)
		}
	}

	// TLS 1.3 ServerHello with legacy_version == 0x0303 must be accepted with isTLS13==true.
	suite, isTLS13, complete, err := tlswire.ParseServerHelloCipher(withLegacyVer(tls.VersionTLS12, true))
	if err != nil || !complete || !isTLS13 || suite != tls.TLS_AES_256_GCM_SHA384 {
		t.Fatalf("TLS 1.3 legacyVer=0x0303: got (0x%04x, %v, %v, %v), want valid TLS 1.3",
			suite, isTLS13, complete, err)
	}
}

func TestTLSVersionName(t *testing.T) {
	tests := []struct {
		v    uint16
		want string
	}{
		{tls.VersionTLS10, "TLS 1.0"},
		{tls.VersionTLS11, "TLS 1.1"},
		{tls.VersionTLS12, "TLS 1.2"},
		{tls.VersionTLS13, "TLS 1.3"},
		{0, ""},
		{0x0305, "0x0305"},
		{0x0300, "0x0300"},
	}
	for _, tt := range tests {
		if got := tlswire.TLSVersionName(tt.v); got != tt.want {
			t.Errorf("TLSVersionName(0x%04x) = %q, want %q", tt.v, got, tt.want)
		}
	}
}

func TestCurveName(t *testing.T) {
	tests := []struct {
		id   tls.CurveID
		want string
	}{
		{0, "NONE"},
		{tls.X25519, tls.X25519.String()},
		{tls.CurveP256, tls.CurveP256.String()},
		{tls.CurveP384, tls.CurveP384.String()},
		{tls.CurveP521, tls.CurveP521.String()},
		{tls.X25519MLKEM768, tls.X25519MLKEM768.String()},
		{tls.SecP384r1MLKEM1024, tls.SecP384r1MLKEM1024.String()},
		{tls.MLKEM1024, tls.MLKEM1024.String()},
	}
	for _, tt := range tests {
		if got := tlswire.CurveName(tt.id); got != tt.want {
			t.Errorf("CurveName(%v) = %q, want %q", tt.id, got, tt.want)
		}
	}
}

func TestIsIPLiteral(t *testing.T) {
	tests := []struct {
		host string
		want bool
	}{
		{"127.0.0.1", true},
		{" 10.0.0.1 ", true},
		{"::1", true},
		{"[::1]", true},
		{"[2001:db8::1]", true},
		{" 2001:db8::1 ", true},
		{"example.com", false},
		{"localhost", false},
		{"", false},
		{"   ", false},
		{"999.1.1.1", false},
		{"[example.com]", false},
	}
	for _, tt := range tests {
		if got := tlswire.IsIPLiteral(tt.host); got != tt.want {
			t.Errorf("IsIPLiteral(%q) = %v, want %v", tt.host, got, tt.want)
		}
	}
}

// TestNoShadowClonesOutsideTLSwire is a permanent AST anti-clone gate asserting that
// canonical TLS wire parsers and formatting helpers live exclusively in internal/tlswire.
func TestNoShadowClonesOutsideTLSwire(t *testing.T) {
	internalDir := filepath.Clean(filepath.Join("..", "..", "internal"))
	tlswireDir := filepath.Clean(filepath.Join(internalDir, "tlswire"))

	isForbiddenDecl := func(name string) bool {
		low := strings.ToLower(name)
		if strings.HasPrefix(low, "parse") && strings.HasSuffix(low, "serverhellocipher") {
			return true
		}
		switch low {
		case "tlsversionname", "curvename", "isipliteral":
			return true
		default:
			return false
		}
	}

	pkgs := make(map[string]struct{})
	fset := token.NewFileSet()

	err := filepath.WalkDir(internalDir, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		clean := filepath.Clean(path)
		if d.IsDir() {
			if clean == tlswireDir {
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
				t.Errorf("forbidden shadow clone declaration %q outside internal/tlswire at %s:%d",
					fn.Name.Name, pos.Filename, pos.Line)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk internal/: %v", err)
	}
	if len(pkgs) < 5 {
		t.Fatalf("AST anti-clone gate scanned only %d packages under %s; expected >= 5", len(pkgs), internalDir)
	}
}
