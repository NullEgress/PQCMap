package tlswire_test

import (
	"bytes"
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
	labDir := filepath.Clean(filepath.Join("..", "..", "lab"))
	tlswireDir := filepath.Clean(filepath.Join(internalDir, "tlswire"))

	isForbiddenDecl := func(name string) bool {
		low := strings.ToLower(name)
		if strings.HasPrefix(low, "parse") && strings.HasSuffix(low, "serverhellocipher") {
			return true
		}
		if strings.HasPrefix(low, "rewriteclienthello") {
			return true
		}
		switch low {
		case "tlsversionname",
			"curvename",
			"isipliteral",
			"ispqcgroupcodepoint",
			"iscnsa2groupcodepoint",
			"isvalidclienthello",
			"clienthellohasnamedgroup",
			"clienthellohaspqcgroup",
			"clienthellohascnsa2group",
			"clienthellooffersonlycipher",
			"clienthellooffersonlyaes256",
			"readclienthellorecords",
			"rewriteclienthellociphersuites",
			"rewriteclienthellosupportedgroups":
			return true
		}
		return false
	}

	pkgs := make(map[string]struct{})
	fset := token.NewFileSet()

	for _, root := range []string{internalDir, labDir} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, werr error) error {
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
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	if len(pkgs) < 7 {
		t.Fatalf("AST anti-clone gate scanned only %d packages across internal/+lab/; expected >= 7", len(pkgs))
	}
}


// TestIsPQCGroupCodepoint_ClosedSet verifies the closed positive set and adjacent negatives.
func TestIsPQCGroupCodepoint_ClosedSet(t *testing.T) {
	tests := []struct {
		grp  uint16
		want bool
	}{
		{0x0200, true}, // MLKEM512
		{0x0201, true}, // MLKEM768
		{0x0202, true}, // MLKEM1024
		{0x11eb, true}, // SecP256r1MLKEM768
		{0x11ec, true}, // X25519MLKEM768
		{0x11ed, true}, // SecP384r1MLKEM1024
		// Classical / non-PQC
		{0x001d, false}, // X25519
		{0x0017, false}, // secp256r1
		{0x0018, false}, // secp384r1
		{0x0019, false}, // secp521r1
		{0x00ff, false}, // GREASE
		{0x0000, false}, // NONE
		{0xffff, false}, // GREASE
		// Adjacent codepoints
		{0x01ff, false},
		{0x0203, false},
		{0x11ea, false},
		{0x11ee, false},
	}
	for _, tt := range tests {
		if got := tlswire.IsPQCGroupCodepoint(tt.grp); got != tt.want {
			t.Errorf("IsPQCGroupCodepoint(0x%04x) = %v, want %v", tt.grp, got, tt.want)
		}
	}
}

// TestIsCNSA2GroupCodepoint_ClosedSet verifies CNSA 2.0 Level-5 ML-KEM-1024 groups.
func TestIsCNSA2GroupCodepoint_ClosedSet(t *testing.T) {
	tests := []struct {
		grp  uint16
		want bool
	}{
		{0x0202, true}, // MLKEM1024
		{0x11ed, true}, // SecP384r1MLKEM1024
		// Non-CNSA2
		{0x0200, false},
		{0x0201, false},
		{0x11eb, false},
		{0x11ec, false},
		{0x001d, false},
		{0x00ff, false},
		{0x0000, false},
		{0xffff, false},
	}
	for _, tt := range tests {
		if got := tlswire.IsCNSA2GroupCodepoint(tt.grp); got != tt.want {
			t.Errorf("IsCNSA2GroupCodepoint(0x%04x) = %v, want %v", tt.grp, got, tt.want)
		}
	}
}

type keyShareSpec struct {
	Group uint16
	Key   []byte
}

func putUint24(dst []byte, v int) {
	dst[0] = byte(v >> 16)
	dst[1] = byte(v >> 8)
	dst[2] = byte(v)
}

func wrapTLSRecord(contentType, major, minor byte, payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = contentType
	out[1] = major
	out[2] = minor
	binary.BigEndian.PutUint16(out[3:5], uint16(len(payload)))
	copy(out[5:], payload)
	return out
}

// buildClientHello constructs a valid RFC 8446 ClientHello handshake message for testing.
func buildClientHello(cipherSuites []uint16, hasExt bool, exts ...[]byte) []byte {
	var body []byte
	body = append(body, 0x03, 0x03) // legacy_version
	var r [32]byte
	for i := range r {
		r[i] = byte(i + 1)
	}
	body = append(body, r[:]...)
	sid := []byte{0x01, 0x02}
	body = append(body, byte(len(sid)))
	body = append(body, sid...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(cipherSuites)*2))
	for _, cs := range cipherSuites {
		body = binary.BigEndian.AppendUint16(body, cs)
	}
	body = append(body, 0x01, 0x00) // compression_methods: [null]

	if hasExt || len(exts) > 0 {
		var extBytes []byte
		for _, e := range exts {
			extBytes = append(extBytes, e...)
		}
		body = binary.BigEndian.AppendUint16(body, uint16(len(extBytes)))
		body = append(body, extBytes...)
	}

	hsLen := len(body)
	out := make([]byte, 4+hsLen)
	out[0] = 0x01
	putUint24(out[1:4], hsLen)
	copy(out[4:], body)
	return out
}

// buildKeyShareExt constructs an RFC 8446 ClientHello key_share (0x0033) extension.
func buildKeyShareExt(shares []keyShareSpec) []byte {
	var entries []byte
	for _, s := range shares {
		entries = binary.BigEndian.AppendUint16(entries, s.Group)
		entries = binary.BigEndian.AppendUint16(entries, uint16(len(s.Key)))
		entries = append(entries, s.Key...)
	}
	var payload []byte
	payload = binary.BigEndian.AppendUint16(payload, uint16(len(entries)))
	payload = append(payload, entries...)
	return makeExt(0x0033, payload)
}

// buildSupportedGroupsExt constructs an RFC 8446 supported_groups (0x000a) extension.
func buildSupportedGroupsExt(groups []uint16) []byte {
	var payload []byte
	payload = binary.BigEndian.AppendUint16(payload, uint16(len(groups)*2))
	for _, g := range groups {
		payload = binary.BigEndian.AppendUint16(payload, g)
	}
	return makeExt(0x000a, payload)
}

// TestClientHelloHasNamedGroup_ErgonomicsAndInvalidInputs tests nil match and strict RFC 8446 rejections.
func TestClientHelloHasNamedGroup_ErgonomicsAndInvalidInputs(t *testing.T) {
	validPQCCH := buildClientHello([]uint16{tls.TLS_AES_128_GCM_SHA256}, true,
		buildSupportedGroupsExt([]uint16{uint16(tls.X25519), uint16(tls.X25519MLKEM768)}),
	)

	// nil match func must fail closed without panicking.
	if tlswire.ClientHelloHasNamedGroup(validPQCCH, nil) {
		t.Fatal("nil match func should return false")
	}

	// Wrong handshake message type (ServerHello 0x02).
	wrongType := make([]byte, len(validPQCCH))
	copy(wrongType, validPQCCH)
	wrongType[0] = 0x02
	if tlswire.ClientHelloHasNamedGroup(wrongType, tlswire.IsPQCGroupCodepoint) {
		t.Fatal("non-ClientHello handshake type should fail closed")
	}

	// Truncated prefixes (including 0..len-1).
	for _, cut := range []int{0, 1, 2, 3, 4, 10, 38, 41, len(validPQCCH) - 1} {
		if tlswire.ClientHelloHasNamedGroup(validPQCCH[:cut], tlswire.IsPQCGroupCodepoint) {
			t.Fatalf("cut=%d: expected false for truncated ClientHello", cut)
		}
	}

	// Declared 24-bit hsLen mismatch (4+hsLen != len(ch)).
	mismatchHS := make([]byte, len(validPQCCH)+1)
	copy(mismatchHS, validPQCCH)
	if tlswire.ClientHelloHasNamedGroup(mismatchHS, tlswire.IsPQCGroupCodepoint) {
		t.Fatal("4+hsLen != len(ch) trailing byte should fail closed")
	}

	// extensions total mismatch (no min() clamping allowed).
	mismatchExtTotal := make([]byte, len(validPQCCH)+2)
	copy(mismatchExtTotal, validPQCCH)
	putUint24(mismatchExtTotal[1:4], len(mismatchExtTotal)-4)
	if tlswire.ClientHelloHasNamedGroup(mismatchExtTotal, tlswire.IsPQCGroupCodepoint) {
		t.Fatal("pos+extTotal != len(ch) trailing bytes should fail closed")
	}

	// Malformed trailing extension AFTER a valid matching PQC supported_groups extension must still fail closed.
	matchThenCorrupt := func() []byte {
		goodExt := buildSupportedGroupsExt([]uint16{uint16(tls.X25519MLKEM768)})
		// Truncated second extension claiming extLen=8 with only 2 payload bytes.
		badSecondExt := []byte{0x00, 0x10, 0x00, 0x08, 0xaa, 0xbb}
		var rawExts []byte
		rawExts = append(rawExts, goodExt...)
		rawExts = append(rawExts, badSecondExt...)

		var body []byte
		body = append(body, 0x03, 0x03)
		body = append(body, make([]byte, 32)...)
		body = append(body, 0x00)                                                  // sidLen=0
		body = binary.BigEndian.AppendUint16(body, 2)                              // csLen=2
		body = binary.BigEndian.AppendUint16(body, tls.TLS_AES_256_GCM_SHA384)     // suite
		body = append(body, 0x01, 0x00)                                            // comp
		body = binary.BigEndian.AppendUint16(body, uint16(len(rawExts)))           // extTotal matches rawExts
		body = append(body, rawExts...)
		out := make([]byte, 4+len(body))
		out[0] = 0x01
		putUint24(out[1:4], len(body))
		copy(out[4:], body)
		return out
	}()
	if tlswire.ClientHelloHasNamedGroup(matchThenCorrupt, tlswire.IsPQCGroupCodepoint) {
		t.Fatal("malformed extension after matching PQC extension must fail closed")
	}

	// Malformed supported_groups sub-lengths (empty listLen=0, odd listLen=3, listLen mismatch).
	for _, tc := range []struct {
		name string
		ext  []byte
	}{
		{"sg_too_short_1b", makeExt(0x000a, []byte{0x00})},
		{"sg_empty_list", makeExt(0x000a, []byte{0x00, 0x00})},
		{"sg_odd_list", makeExt(0x000a, []byte{0x00, 0x03, 0x11, 0xec, 0x00})},
		{"sg_list_underflow", makeExt(0x000a, []byte{0x00, 0x02, 0x11, 0xec, 0x00, 0x1d})},
		{"sg_list_overflow", makeExt(0x000a, []byte{0x00, 0x04, 0x11, 0xec})},
		{"ks_too_short_1b", makeExt(0x0033, []byte{0x00})},
		{"ks_entries_overflow", makeExt(0x0033, []byte{0x00, 0x06, 0x11, 0xec, 0x00, 0x01})},
		{"ks_entry_hdr_trunc", makeExt(0x0033, []byte{0x00, 0x03, 0x11, 0xec, 0x00})},
		{"ks_zero_key_len", makeExt(0x0033, []byte{0x00, 0x04, 0x11, 0xec, 0x00, 0x00})},
		{"ks_key_len_overflow", makeExt(0x0033, []byte{0x00, 0x06, 0x11, 0xec, 0x00, 0x05, 0xaa, 0xbb})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ch := buildClientHello([]uint16{tls.TLS_AES_128_GCM_SHA256}, true, tc.ext)
			if tlswire.ClientHelloHasNamedGroup(ch, tlswire.IsPQCGroupCodepoint) {
				t.Fatalf("%s: expected fail-closed false", tc.name)
			}
		})
	}

	// session_id > 32, cipher_suites == 0, odd cipher_suites, compression_methods == 0.
	makeRawCH := func(sidLen int, csBytes []byte, compBytes []byte, extPayload []byte) []byte {
		var body []byte
		body = append(body, 0x03, 0x03)
		body = append(body, make([]byte, 32)...)
		body = append(body, byte(sidLen))
		body = append(body, make([]byte, sidLen)...)
		body = binary.BigEndian.AppendUint16(body, uint16(len(csBytes)))
		body = append(body, csBytes...)
		body = append(body, byte(len(compBytes)))
		body = append(body, compBytes...)
		body = binary.BigEndian.AppendUint16(body, uint16(len(extPayload)))
		body = append(body, extPayload...)
		out := make([]byte, 4+len(body))
		out[0] = 0x01
		putUint24(out[1:4], len(body))
		copy(out[4:], body)
		return out
	}
	pqcSG := buildSupportedGroupsExt([]uint16{uint16(tls.X25519MLKEM768)})

	for _, tc := range []struct {
		name string
		ch   []byte
	}{
		{"sid_33", makeRawCH(33, []byte{0x13, 0x01}, []byte{0x00}, pqcSG)},
		{"cs_empty", makeRawCH(0, nil, []byte{0x00}, pqcSG)},
		{"cs_odd_3", makeRawCH(0, []byte{0x13, 0x01, 0x13}, []byte{0x00}, pqcSG)},
		{"comp_empty", makeRawCH(0, []byte{0x13, 0x01}, nil, pqcSG)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tlswire.ClientHelloHasNamedGroup(tc.ch, tlswire.IsPQCGroupCodepoint) {
				t.Fatalf("%s: expected fail-closed false", tc.name)
			}
		})
	}
}

// TestClientHelloHasPQCAndCNSA2AndOffersOnlyCipher verifies positive and negative matching across extensions.
func TestClientHelloHasPQCAndCNSA2AndOffersOnlyCipher(t *testing.T) {
	// Every PQC group codepoint in supported_groups and key_share.
	for _, grp := range []uint16{0x0200, 0x0201, 0x0202, 0x11eb, 0x11ec, 0x11ed} {
		chSG := buildClientHello([]uint16{tls.TLS_AES_256_GCM_SHA384}, true,
			buildSupportedGroupsExt([]uint16{uint16(tls.X25519), grp}),
		)
		if !tlswire.ClientHelloHasPQCGroup(chSG) {
			t.Fatalf("grp=0x%04x in supported_groups: expected ClientHelloHasPQCGroup=true", grp)
		}
		wantCNSA2 := grp == 0x0202 || grp == 0x11ed
		if got := tlswire.ClientHelloHasCNSA2Group(chSG); got != wantCNSA2 {
			t.Fatalf("grp=0x%04x in supported_groups: ClientHelloHasCNSA2Group=%v, want %v", grp, got, wantCNSA2)
		}

		chKS := buildClientHello([]uint16{tls.TLS_AES_256_GCM_SHA384}, true,
			buildKeyShareExt([]keyShareSpec{
				{Group: uint16(tls.X25519), Key: []byte{1, 2, 3, 4}},
				{Group: grp, Key: []byte{5, 6, 7, 8}},
			}),
		)
		if !tlswire.ClientHelloHasPQCGroup(chKS) {
			t.Fatalf("grp=0x%04x in key_share: expected ClientHelloHasPQCGroup=true", grp)
		}
		if got := tlswire.ClientHelloHasCNSA2Group(chKS); got != wantCNSA2 {
			t.Fatalf("grp=0x%04x in key_share: ClientHelloHasCNSA2Group=%v, want %v", grp, got, wantCNSA2)
		}
	}

	// Classical X25519 key_share whose random key bytes embed PQC codepoints (0x11ec, 0x11ed, 0x0202)
	// MUST NOT trigger false positives.
	deceptiveKey := []byte{0x11, 0xec, 0x11, 0xed, 0x02, 0x02, 0x02, 0x00}
	classicalCH := buildClientHello([]uint16{tls.TLS_AES_256_GCM_SHA384}, true,
		buildSupportedGroupsExt([]uint16{uint16(tls.X25519), uint16(tls.CurveP256)}),
		buildKeyShareExt([]keyShareSpec{
			{Group: uint16(tls.X25519), Key: deceptiveKey},
		}),
	)
	if tlswire.ClientHelloHasPQCGroup(classicalCH) || tlswire.ClientHelloHasCNSA2Group(classicalCH) {
		t.Fatal("PQC byte pattern inside classical X25519 key_share payload must not match")
	}

	// Empty key_share client_shares (RFC 8446 §4.2.8 permits empty client_shares requesting HRR).
	emptyKSCH := buildClientHello([]uint16{tls.TLS_AES_256_GCM_SHA384}, true,
		buildKeyShareExt(nil),
	)
	if tlswire.ClientHelloHasPQCGroup(emptyKSCH) {
		t.Fatal("empty key_share must return false")
	}

	// No extensions and empty extensions block.
	noExtCH := buildClientHello([]uint16{tls.TLS_AES_256_GCM_SHA384}, false)
	emptyExtCH := buildClientHello([]uint16{tls.TLS_AES_256_GCM_SHA384}, true)
	if tlswire.ClientHelloHasPQCGroup(noExtCH) || tlswire.ClientHelloHasPQCGroup(emptyExtCH) {
		t.Fatal("no/empty extensions must return false")
	}

	// ClientHelloOffersOnlyCipher checks.
	if !tlswire.ClientHelloOffersOnlyCipher(classicalCH, tls.TLS_AES_256_GCM_SHA384) {
		t.Fatal("expected single TLS_AES_256_GCM_SHA384 cipher suite to return true")
	}
	if tlswire.ClientHelloOffersOnlyCipher(classicalCH, tls.TLS_AES_128_GCM_SHA256) {
		t.Fatal("expected mismatched target cipher to return false")
	}
	multiCS := buildClientHello([]uint16{tls.TLS_AES_256_GCM_SHA384, tls.TLS_AES_128_GCM_SHA256}, true,
		buildSupportedGroupsExt([]uint16{uint16(tls.X25519)}),
	)
	if tlswire.ClientHelloOffersOnlyCipher(multiCS, tls.TLS_AES_256_GCM_SHA384) {
		t.Fatal("multiple cipher suites must return false")
	}
	if !tlswire.ClientHelloOffersOnlyCipher(noExtCH, tls.TLS_AES_256_GCM_SHA384) {
		t.Fatal("valid TLS 1.2 ClientHello without extensions offering sole target cipher must return true")
	}
	if tlswire.ClientHelloOffersOnlyCipher(classicalCH[:len(classicalCH)-1], tls.TLS_AES_256_GCM_SHA384) {
		t.Fatal("truncated ClientHello must return false in ClientHelloOffersOnlyCipher")
	}
}

// TestReadClientHelloRecords_InvalidBoundsAndWireRejections verifies all fail-closed conditions.
func TestReadClientHelloRecords_InvalidBoundsAndWireRejections(t *testing.T) {
	if _, _, _, err := tlswire.ReadClientHelloRecords(nil, 4096); err == nil {
		t.Fatal("nil reader must fail closed")
	}
	for _, badCap := range []int{-100, -1, 0, 1, 3, 65537, 100000} {
		if _, _, _, err := tlswire.ReadClientHelloRecords(strings.NewReader(""), badCap); err == nil {
			t.Fatalf("maxHandshakeBytes=%d must fail closed", badCap)
		}
	}

	validCH := buildClientHello([]uint16{tls.TLS_AES_256_GCM_SHA384}, true,
		buildSupportedGroupsExt([]uint16{uint16(tls.X25519MLKEM768)}),
	)

	cases := []struct {
		name   string
		wire   []byte
		maxCap int
	}{
		{
			name:   "empty_eof",
			wire:   nil,
			maxCap: 4096,
		},
		{
			name:   "truncated_record_header_3b",
			wire:   []byte{0x16, 0x03, 0x01},
			maxCap: 4096,
		},
		{
			name:   "non_handshake_content_type_0x17",
			wire:   wrapTLSRecord(0x17, 0x03, 0x03, validCH),
			maxCap: 4096,
		},
		{
			name:   "non_handshake_alert_0x15",
			wire:   wrapTLSRecord(0x15, 0x03, 0x03, []byte{0x02, 0x28}),
			maxCap: 4096,
		},
		{
			name:   "wrong_major_version_0x02",
			wire:   wrapTLSRecord(0x16, 0x02, 0x00, validCH),
			maxCap: 4096,
		},
		{
			name:   "zero_length_record",
			wire:   []byte{0x16, 0x03, 0x01, 0x00, 0x00},
			maxCap: 4096,
		},
		{
			name: "record_len_exceeds_16384",
			wire: []byte{
				0x16, 0x03, 0x01,
				byte((tlswire.MaxTLSPlaintextRecordLen + 1) >> 8),
				byte((tlswire.MaxTLSPlaintextRecordLen + 1) & 0xff),
			},
			maxCap: 65536,
		},
		{
			name:   "handshake_type_not_client_hello_0x02",
			wire:   wrapTLSRecord(0x16, 0x03, 0x03, []byte{0x02, 0x00, 0x00, 0x02, 0xaa, 0xbb}),
			maxCap: 4096,
		},
		{
			name:   "handshake_type_not_client_hello_1byte_frag",
			wire:   wrapTLSRecord(0x16, 0x03, 0x03, []byte{0x02}),
			maxCap: 4096,
		},
		{
			name:   "record_exceeds_maxHandshakeBytes",
			wire:   wrapTLSRecord(0x16, 0x03, 0x01, validCH),
			maxCap: len(validCH) - 1,
		},
		{
			name: "declared_hslen_exceeds_maxHandshakeBytes_in_frag1",
			wire: func() []byte {
				// First fragment is only 10 bytes, but declares 24-bit hsLen = 5000 while maxCap = 1024.
				frag := make([]byte, 10)
				frag[0] = 0x01
				putUint24(frag[1:4], 5000)
				return wrapTLSRecord(0x16, 0x03, 0x01, frag)
			}(),
			maxCap: 1024,
		},
		{
			name:   "truncated_record_payload_eof",
			wire:   wrapTLSRecord(0x16, 0x03, 0x01, validCH)[:5+len(validCH)-3],
			maxCap: 4096,
		},
		{
			name:   "missing_second_fragment_eof",
			wire:   wrapTLSRecord(0x16, 0x03, 0x01, validCH[:20]),
			maxCap: 4096,
		},
		{
			name: "second_fragment_non_handshake_0x14",
			wire: append(
				wrapTLSRecord(0x16, 0x03, 0x01, validCH[:20]),
				wrapTLSRecord(0x14, 0x03, 0x03, []byte{0x01})...,
			),
			maxCap: 4096,
		},
		{
			name: "second_fragment_trailing_bytes_past_client_hello_boundary",
			wire: append(
				wrapTLSRecord(0x16, 0x03, 0x01, validCH[:20]),
				wrapTLSRecord(0x16, 0x03, 0x01, append(append([]byte{}, validCH[20:]...), 0xde, 0xad))...,
			),
			maxCap: 4096,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, ch, firstLen, err := tlswire.ReadClientHelloRecords(strings.NewReader(string(tc.wire)), tc.maxCap)
			if err == nil || raw != nil || ch != nil || firstLen != 0 {
				t.Fatalf("%s: got (len=%d, len=%d, %d, %v), want error", tc.name, len(raw), len(ch), firstLen, err)
			}
		})
	}
}

// TestReadClientHelloRecords_ReassemblyAndBoundaries verifies single-record, first-record coalesced,
// 1-byte header fragmentation, multi-record hybrid PQC fragmentation, and exact 4..65536 / 16384 boundaries.
func TestReadClientHelloRecords_ReassemblyAndBoundaries(t *testing.T) {
	// Construct a realistic ~1,600-byte hybrid PQC ClientHello (X25519MLKEM768 key share = 1216 bytes).
	pqcShare := make([]byte, 1216)
	for i := range pqcShare {
		pqcShare[i] = byte(i * 31)
	}
	pqcCH := buildClientHello(
		[]uint16{tls.TLS_AES_256_GCM_SHA384, tls.TLS_AES_128_GCM_SHA256},
		true,
		buildSupportedGroupsExt([]uint16{uint16(tls.SecP384r1MLKEM1024), uint16(tls.X25519MLKEM768), uint16(tls.X25519)}),
		buildKeyShareExt([]keyShareSpec{
			{Group: uint16(tls.X25519MLKEM768), Key: pqcShare},
		}),
	)

	t.Run("single_record_exact", func(t *testing.T) {
		wire := wrapTLSRecord(0x16, 0x03, 0x01, pqcCH)
		raw, ch, firstLen, err := tlswire.ReadClientHelloRecords(strings.NewReader(string(wire)), 16384)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(raw) != string(wire) {
			t.Fatalf("rawRecords mismatch: got %d bytes, want %d", len(raw), len(wire))
		}
		if string(ch) != string(pqcCH) {
			t.Fatalf("clientHello mismatch: got %d bytes, want %d", len(ch), len(pqcCH))
		}
		if firstLen != len(pqcCH) {
			t.Fatalf("firstRecordLen = %d, want %d", firstLen, len(pqcCH))
		}
		if !tlswire.ClientHelloHasPQCGroup(ch) || !tlswire.ClientHelloHasCNSA2Group(ch) {
			t.Fatal("reassembled ClientHello failed PQC/CNSA2 group inspection")
		}
	})

	t.Run("first_record_coalesced_extra_bytes_rejected_fail_closed", func(t *testing.T) {
		extra := []byte{0x14, 0x00, 0x00, 0x02, 0xaa, 0xbb}
		coalescedPayload := append(append([]byte{}, pqcCH...), extra...)
		wire := wrapTLSRecord(0x16, 0x03, 0x03, coalescedPayload)

		raw, ch, firstLen, err := tlswire.ReadClientHelloRecords(strings.NewReader(string(wire)), 16384)
		if err == nil || raw != nil || ch != nil || firstLen != 0 {
			t.Fatalf("first-record coalesced trailing bytes must fail closed, got (raw=%d, ch=%d, first=%d, err=%v)", len(raw), len(ch), firstLen, err)
		}
	})

	t.Run("header_split_1_byte_records_plus_tail", func(t *testing.T) {
		var wire []byte
		for i := 0; i < 4; i++ {
			wire = append(wire, wrapTLSRecord(0x16, 0x03, 0x01, pqcCH[i:i+1])...)
		}
		wire = append(wire, wrapTLSRecord(0x16, 0x03, 0x01, pqcCH[4:600])...)
		wire = append(wire, wrapTLSRecord(0x16, 0x03, 0x01, pqcCH[600:])...)

		raw, ch, firstLen, err := tlswire.ReadClientHelloRecords(strings.NewReader(string(wire)), 16384)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(raw) != string(wire) {
			t.Fatalf("rawRecords mismatch: got %d, want %d", len(raw), len(wire))
		}
		if string(ch) != string(pqcCH) {
			t.Fatalf("clientHello mismatch: got %d, want %d", len(ch), len(pqcCH))
		}
		if firstLen != 1 {
			t.Fatalf("firstRecordLen = %d, want 1", firstLen)
		}
		if !tlswire.ClientHelloHasPQCGroup(ch) {
			t.Fatal("reassembled fragmented ClientHello failed ClientHelloHasPQCGroup")
		}
	})

	t.Run("min_9byte_empty_client_hello_rejected_and_min_valid_45byte_accepted", func(t *testing.T) {
		// 9-byte bogus 16 03 01 00 04 01 00 00 00 MUST fail closed inside tlswire itself.
		minBogus := []byte{0x01, 0x00, 0x00, 0x00}
		bogusWire := wrapTLSRecord(0x16, 0x03, 0x01, minBogus)
		if raw, ch, firstLen, err := tlswire.ReadClientHelloRecords(strings.NewReader(string(bogusWire)), 4); err == nil || raw != nil || ch != nil || firstLen != 0 {
			t.Fatalf("9-byte empty ClientHello must fail closed, got (%d, %d, %d, %v)", len(raw), len(ch), firstLen, err)
		}
		if raw, ch, firstLen, err := tlswire.ReadClientHelloRecords(strings.NewReader(string(bogusWire)), 4096); err == nil || raw != nil || ch != nil || firstLen != 0 {
			t.Fatalf("9-byte empty ClientHello with maxCap=4096 must fail closed, got (%d, %d, %d, %v)", len(raw), len(ch), firstLen, err)
		}

		// Minimum structurally valid TLS 1.2 ClientHello (0-byte session_id, 1 cipher suite, 1 compression method, no extensions) = 45 bytes.
		var body []byte
		body = append(body, 0x03, 0x03)
		body = append(body, make([]byte, 32)...)
		body = append(body, 0x00)       // sidLen = 0
		body = append(body, 0x00, 0x02) // csLen = 2
		body = append(body, 0x13, 0x02) // TLS_AES_256_GCM_SHA384
		body = append(body, 0x01, 0x00) // comp = [null]
		minValidCH := make([]byte, 4+len(body))
		minValidCH[0] = 0x01
		putUint24(minValidCH[1:4], len(body))
		copy(minValidCH[4:], body)
		if len(minValidCH) != 45 {
			t.Fatalf("test setup bug: minValidCH len=%d, want 45", len(minValidCH))
		}
		validWire := wrapTLSRecord(0x16, 0x03, 0x01, minValidCH)
		raw, ch, firstLen, err := tlswire.ReadClientHelloRecords(strings.NewReader(string(validWire)), 45)
		if err != nil {
			t.Fatalf("exact 45-byte minimal valid ClientHello failed: %v", err)
		}
		if !bytes.Equal(raw, validWire) || !bytes.Equal(ch, minValidCH) || firstLen != 45 {
			t.Fatalf("unexpected 45-byte result: raw=%d ch=%d first=%d", len(raw), len(ch), firstLen)
		}
	})

	t.Run("max_record_16384_and_maxHandshakeBytes_65536", func(t *testing.T) {
		// Build a structurally valid 65,536-byte ClientHello using supported_groups + RFC 7685 padding (0x0015),
		// split across four exact 16,384-byte TLSPlaintext records.
		sgExt := buildSupportedGroupsExt([]uint16{uint16(tls.X25519MLKEM768)})
		// Fixed header with 0-byte sid, 1 cipher, 1 comp, 2-byte extTotal = 4+2+32+1+4+2+2 = 47 bytes.
		// Remaining extension space = 65536 - 47 = 65489 bytes (<= 65535 uint16 max).
		padPayloadLen := (65536 - 47) - len(sgExt) - 4
		padExt := makeExt(0x0015, make([]byte, padPayloadLen))
		var body []byte
		body = append(body, 0x03, 0x03)
		body = append(body, make([]byte, 32)...)
		body = append(body, 0x00)
		body = append(body, 0x00, 0x02, 0x13, 0x02)
		body = append(body, 0x01, 0x00)
		extBytes := append(append([]byte(nil), sgExt...), padExt...)
		body = binary.BigEndian.AppendUint16(body, uint16(len(extBytes)))
		body = append(body, extBytes...)
		const totalLen = 65536
		bigHS := make([]byte, 4+len(body))
		bigHS[0] = 0x01
		putUint24(bigHS[1:4], len(body))
		copy(bigHS[4:], body)
		if len(bigHS) != totalLen {
			t.Fatalf("test setup bug: bigHS len=%d, want %d", len(bigHS), totalLen)
		}

		var wire []byte
		for off := 0; off < totalLen; off += tlswire.MaxTLSPlaintextRecordLen {
			wire = append(wire, wrapTLSRecord(0x16, 0x03, 0x03, bigHS[off:off+tlswire.MaxTLSPlaintextRecordLen])...)
		}

		raw, ch, firstLen, err := tlswire.ReadClientHelloRecords(strings.NewReader(string(wire)), 65536)
		if err != nil {
			t.Fatalf("65536-byte 4x16384 reassembly failed: %v", err)
		}
		if len(raw) != totalLen+4*5 || !bytes.Equal(ch, bigHS) || firstLen != tlswire.MaxTLSPlaintextRecordLen {
			t.Fatalf("unexpected 65536 reassembly sizes: raw=%d ch=%d first=%d", len(raw), len(ch), firstLen)
		}
		if !tlswire.ClientHelloHasPQCGroup(ch) {
			t.Fatal("65536-byte reassembled ClientHello failed ClientHelloHasPQCGroup")
		}
	})
}

// TestTLSwireZeroInternalImports proves internal/tlswire has 0 non-stdlib imports.
func TestTLSwireZeroInternalImports(t *testing.T) {
	entries, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob *.go: %v", err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, entry := range entries {
		if strings.HasSuffix(entry, "_test.go") {
			continue
		}
		checked++
		f, perr := parser.ParseFile(fset, entry, nil, parser.ImportsOnly)
		if perr != nil {
			t.Fatalf("parse %s: %v", entry, perr)
		}
		for _, imp := range f.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(impPath, ".") {
				t.Errorf("non-stdlib import %q in %s violates internal/tlswire zero-dependency invariant", impPath, entry)
			}
		}
	}
	if checked == 0 {
		t.Fatal("expected at least 1 non-test .go file in internal/tlswire")
	}
}
func TestIsValidClientHello_StrictRFC8446(t *testing.T) {
	// Build a minimal valid TLS 1.2 ClientHello (45 bytes: 4 hdr + 2 ver + 32 rand + 1 sidLen(0) + 2 csLen + 2 cipher + 1 compLen(1) + 1 comp(0)).
	makeMinimalCH := func(major, minor byte) []byte {
		body := make([]byte, 45)
		body[0] = 0x01
		putUint24(body[1:4], len(body)-4)
		body[4] = major
		body[5] = minor
		body[38] = 0x00 // sidLen = 0
		body[39] = 0x00
		body[40] = 0x02 // csLen = 2
		body[41] = 0x13
		body[42] = 0x02 // TLS_AES_256_GCM_SHA384
		body[43] = 0x01 // compLen = 1
		body[44] = 0x00 // null compression
		return body
	}
	baseBody := makeMinimalCH(0x03, 0x03)

	t.Run("valid_legacy_versions_0300_to_0303", func(t *testing.T) {
		for _, minor := range []byte{0x00, 0x01, 0x02, 0x03} {
			if !tlswire.IsValidClientHello(makeMinimalCH(0x03, minor)) {
				t.Fatalf("legacy_version 0x03%02x should be valid", minor)
			}
		}
		validWithExt := buildClientHello([]uint16{tls.TLS_AES_256_GCM_SHA384}, true,
			buildSupportedGroupsExt([]uint16{uint16(tls.X25519MLKEM768)}),
		)
		if !tlswire.IsValidClientHello(validWithExt) {
			t.Fatal("valid TLS 1.3 ClientHello with extensions should be valid")
		}
	})

	t.Run("fail_closed_invalid_legacy_versions", func(t *testing.T) {
		for _, ver := range [][2]byte{{0x02, 0x00}, {0x03, 0x04}, {0x03, 0xff}, {0x04, 0x00}} {
			if tlswire.IsValidClientHello(makeMinimalCH(ver[0], ver[1])) {
				t.Fatalf("legacy_version 0x%02x%02x should be invalid", ver[0], ver[1])
			}
		}
	})

	t.Run("fail_closed_sidLen_33", func(t *testing.T) {
		var body []byte
		body = append(body, 0x03, 0x03)
		body = append(body, make([]byte, 32)...)
		body = append(body, 33)
		body = append(body, make([]byte, 33)...)
		body = append(body, 0x00, 0x02, 0x13, 0x02, 0x01, 0x00)
		ch := make([]byte, 4+len(body))
		ch[0] = 0x01
		putUint24(ch[1:4], len(body))
		copy(ch[4:], body)
		if tlswire.IsValidClientHello(ch) {
			t.Fatal("sidLen 33 should be invalid")
		}
	})

	t.Run("fail_closed_compLen_0", func(t *testing.T) {
		var body []byte
		body = append(body, 0x03, 0x03)
		body = append(body, make([]byte, 32)...)
		body = append(body, 0x00, 0x00, 0x02, 0x13, 0x02, 0x00)
		ch := make([]byte, 4+len(body))
		ch[0] = 0x01
		putUint24(ch[1:4], len(body))
		copy(ch[4:], body)
		if tlswire.IsValidClientHello(ch) {
			t.Fatal("compLen 0 should be invalid")
		}
	})

	t.Run("fail_closed_empty_and_odd_cipher_suites", func(t *testing.T) {
		var emptyBody []byte
		emptyBody = append(emptyBody, 0x03, 0x03)
		emptyBody = append(emptyBody, make([]byte, 32)...)
		emptyBody = append(emptyBody, 0x00, 0x00, 0x00, 0x01, 0x00)
		emptyCH := make([]byte, 4+len(emptyBody))
		emptyCH[0] = 0x01
		putUint24(emptyCH[1:4], len(emptyBody))
		copy(emptyCH[4:], emptyBody)
		if tlswire.IsValidClientHello(emptyCH) {
			t.Fatal("empty cipher_suites should be invalid")
		}

		var oddBody []byte
		oddBody = append(oddBody, 0x03, 0x03)
		oddBody = append(oddBody, make([]byte, 32)...)
		oddBody = append(oddBody, 0x00, 0x00, 0x03, 0x13, 0x02, 0x13, 0x01, 0x00)
		oddCH := make([]byte, 4+len(oddBody))
		oddCH[0] = 0x01
		putUint24(oddCH[1:4], len(oddBody))
		copy(oddCH[4:], oddBody)
		if tlswire.IsValidClientHello(oddCH) {
			t.Fatal("odd cipher_suites length should be invalid")
		}
	})

	t.Run("fail_closed_duplicate_0x000a_extension", func(t *testing.T) {
		sg1 := buildSupportedGroupsExt([]uint16{uint16(tls.X25519)})
		sg2 := buildSupportedGroupsExt([]uint16{uint16(tls.CurveP256)})
		ch := buildClientHello([]uint16{tls.TLS_AES_256_GCM_SHA384}, true, sg1, sg2)
		if tlswire.IsValidClientHello(ch) {
			t.Fatal("duplicate 0x000a supported_groups extension should be invalid")
		}
	})

	t.Run("fail_closed_duplicate_0x0033_extension", func(t *testing.T) {
		ks1 := buildKeyShareExt([]keyShareSpec{{Group: uint16(tls.X25519), Key: []byte{1, 2, 3, 4}}})
		ks2 := buildKeyShareExt([]keyShareSpec{{Group: uint16(tls.CurveP256), Key: []byte{5, 6, 7, 8}}})
		ch := buildClientHello([]uint16{tls.TLS_AES_256_GCM_SHA384}, true, ks1, ks2)
		if tlswire.IsValidClientHello(ch) {
			t.Fatal("duplicate 0x0033 key_share extension should be invalid")
		}
	})

	t.Run("fail_closed_truncated_trailing_and_wrong_type", func(t *testing.T) {
		if tlswire.IsValidClientHello(baseBody[:10]) {
			t.Fatal("truncated body should be invalid")
		}
		trailing := append(append([]byte(nil), baseBody...), 0x00)
		if tlswire.IsValidClientHello(trailing) {
			t.Fatal("trailing byte past 4+hsLen should be invalid")
		}
		wrongType := append([]byte(nil), baseBody...)
		wrongType[0] = 0x02
		if tlswire.IsValidClientHello(wrongType) {
			t.Fatal("wrong handshake type should be invalid")
		}
	})
}

type recordCountingReader struct {
	r         *strings.Reader
	bytesRead int
	limit     int
	breached  bool
}

func (c *recordCountingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.bytesRead += n
	if c.limit > 0 && c.bytesRead > c.limit {
		c.breached = true
	}
	return n, err
}

func TestReadClientHelloRecords_LENS_A02_Hardening(t *testing.T) {
	validLongCH := buildClientHello(
		[]uint16{tls.TLS_AES_256_GCM_SHA384},
		true,
		buildSupportedGroupsExt([]uint16{uint16(tls.X25519MLKEM768), uint16(tls.X25519)}),
		buildKeyShareExt([]keyShareSpec{{Group: uint16(tls.X25519), Key: make([]byte, 32)}}),
	)
	if len(validLongCH) <= tlswire.MaxClientHelloRecords {
		t.Fatalf("test setup bug: validLongCH len=%d must exceed MaxClientHelloRecords=%d", len(validLongCH), tlswire.MaxClientHelloRecords)
	}

	t.Run("65_one_byte_records_fail_closed_before_reading_record_65", func(t *testing.T) {
		var wire []byte
		for i := 0; i < tlswire.MaxClientHelloRecords+1; i++ {
			wire = append(wire, wrapTLSRecord(0x16, 0x03, 0x01, validLongCH[i:i+1])...)
		}
		// 64 records of (5-byte header + 1-byte payload) = 384 bytes; record #65 begins at byte 384.
		cr := &recordCountingReader{
			r:     strings.NewReader(string(wire)),
			limit: tlswire.MaxClientHelloRecords * 6,
		}
		raw, ch, firstLen, err := tlswire.ReadClientHelloRecords(cr, 65536)
		if err == nil || raw != nil || ch != nil || firstLen != 0 {
			t.Fatalf("65 one-byte records must fail closed, got (%d, %d, %d, %v)", len(raw), len(ch), firstLen, err)
		}
		if cr.breached || cr.bytesRead > tlswire.MaxClientHelloRecords*6 {
			t.Fatalf("ReadClientHelloRecords read %d bytes (into record #65); must fail closed BEFORE reading record #65 (limit %d)", cr.bytesRead, tlswire.MaxClientHelloRecords*6)
		}
	})

	t.Run("exact_64_records_valid_ClientHello_succeeds", func(t *testing.T) {
		var wire []byte
		// 63 one-byte records + 1 final record carrying the rest = exact MaxClientHelloRecords (64).
		for i := 0; i < tlswire.MaxClientHelloRecords-1; i++ {
			wire = append(wire, wrapTLSRecord(0x16, 0x03, 0x01, validLongCH[i:i+1])...)
		}
		wire = append(wire, wrapTLSRecord(0x16, 0x03, 0x01, validLongCH[tlswire.MaxClientHelloRecords-1:])...)

		raw, ch, firstLen, err := tlswire.ReadClientHelloRecords(strings.NewReader(string(wire)), 65536)
		if err != nil {
			t.Fatalf("exact 64-record valid ClientHello failed: %v", err)
		}
		if !bytes.Equal(raw, wire) || !bytes.Equal(ch, validLongCH) || firstLen != 1 {
			t.Fatalf("unexpected 64-record result: raw=%d ch=%d first=%d", len(raw), len(ch), firstLen)
		}
		if !tlswire.IsValidClientHello(ch) {
			t.Fatal("reassembled ClientHello should satisfy IsValidClientHello")
		}
	})

	t.Run("invalid_legacy_record_version_16_03_ff_and_16_03_04_rejected", func(t *testing.T) {
		for _, minor := range []byte{0x04, 0xff} {
			wire := wrapTLSRecord(0x16, 0x03, minor, validLongCH)
			if raw, ch, firstLen, err := tlswire.ReadClientHelloRecords(strings.NewReader(string(wire)), 65536); err == nil || raw != nil || ch != nil || firstLen != 0 {
				t.Fatalf("legacy_record_version 0x03%02x must fail closed, got (%d, %d, %d, %v)", minor, len(raw), len(ch), firstLen, err)
			}
		}
	})

	t.Run("9_byte_empty_ClientHello_rejected", func(t *testing.T) {
		rec := []byte{0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00}
		if raw, ch, firstLen, err := tlswire.ReadClientHelloRecords(strings.NewReader(string(rec)), 65536); err == nil || raw != nil || ch != nil || firstLen != 0 {
			t.Fatalf("9-byte empty ClientHello must fail closed, got (%d, %d, %d, %v)", len(raw), len(ch), firstLen, err)
		}
	})

	t.Run("malformed_extensions_inside_single_record_rejected", func(t *testing.T) {
		dupSG := buildClientHello([]uint16{tls.TLS_AES_256_GCM_SHA384}, true,
			buildSupportedGroupsExt([]uint16{uint16(tls.X25519)}),
			buildSupportedGroupsExt([]uint16{uint16(tls.CurveP256)}),
		)
		oddSG := buildClientHello([]uint16{tls.TLS_AES_256_GCM_SHA384}, true,
			makeExt(0x000a, []byte{0x00, 0x03, 0x00, 0x1d, 0x00}),
		)
		for _, tc := range []struct {
			name string
			ch   []byte
		}{{"duplicate_0x000a", dupSG}, {"odd_supported_groups", oddSG}} {
			wire := wrapTLSRecord(0x16, 0x03, 0x01, tc.ch)
			if raw, ch, firstLen, err := tlswire.ReadClientHelloRecords(strings.NewReader(string(wire)), 65536); err == nil || raw != nil || ch != nil || firstLen != 0 {
				t.Fatalf("%s: expected ReadClientHelloRecords fail closed, got (%d, %d, %d, %v)", tc.name, len(raw), len(ch), firstLen, err)
			}
		}
	})
}

func TestRewriteClientHello_LENS_A05_StrictAndOverflowGuards(t *testing.T) {
	buildBaseCH := func() []byte {
		sgExt := buildSupportedGroupsExt([]uint16{uint16(tls.X25519)})
		ksExt := buildKeyShareExt([]keyShareSpec{
			{Group: uint16(tls.X25519), Key: []byte{1, 2, 3, 4}},
		})
		sniExt := makeExt(0x0000, []byte{0x00, 0x07, 0x00, 0x00, 0x04, 't', 'e', 's', 't'})
		return buildClientHello([]uint16{tls.TLS_AES_256_GCM_SHA384, tls.TLS_AES_128_GCM_SHA256}, true, sniExt, sgExt, ksExt)
	}

	makeMalformedCH := func(sidLen int, legacyMaj, legacyMin byte, compBytes []byte, exts ...[]byte) []byte {
		var body []byte
		body = append(body, legacyMaj, legacyMin)
		body = append(body, make([]byte, 32)...)
		body = append(body, byte(sidLen))
		body = append(body, make([]byte, sidLen)...)
		body = append(body, 0x00, 0x02, 0x13, 0x02)
		body = append(body, byte(len(compBytes)))
		body = append(body, compBytes...)
		var extBytes []byte
		for _, e := range exts {
			extBytes = append(extBytes, e...)
		}
		body = binary.BigEndian.AppendUint16(body, uint16(len(extBytes)))
		body = append(body, extBytes...)
		ch := make([]byte, 4+len(body))
		ch[0] = 0x01
		putUint24(ch[1:4], len(body))
		copy(ch[4:], body)
		return ch
	}

	t.Run("round_trip_RewriteClientHelloCipherSuites", func(t *testing.T) {
		base := buildBaseCH()
		rewritten, err := tlswire.RewriteClientHelloCipherSuites(base, []uint16{tls.TLS_AES_256_GCM_SHA384})
		if err != nil {
			t.Fatalf("RewriteClientHelloCipherSuites failed: %v", err)
		}
		if !tlswire.IsValidClientHello(rewritten) {
			t.Fatal("rewritten ClientHello should satisfy IsValidClientHello")
		}
		if !tlswire.ClientHelloOffersOnlyCipher(rewritten, tls.TLS_AES_256_GCM_SHA384) {
			t.Fatal("rewritten ClientHello should offer only TLS_AES_256_GCM_SHA384")
		}
		if tlswire.ClientHelloHasPQCGroup(rewritten) {
			t.Fatal("rewritten ClientHello should not have PQC group")
		}
		if !tlswire.ClientHelloHasNamedGroup(rewritten, func(g uint16) bool { return g == uint16(tls.X25519) }) {
			t.Fatal("sibling supported_groups / key_share extensions should be preserved")
		}
	})

	t.Run("round_trip_RewriteClientHelloSupportedGroups", func(t *testing.T) {
		base := buildBaseCH()
		rewritten, err := tlswire.RewriteClientHelloSupportedGroups(base, []uint16{uint16(tls.SecP384r1MLKEM1024), uint16(tls.X25519MLKEM768)})
		if err != nil {
			t.Fatalf("RewriteClientHelloSupportedGroups failed: %v", err)
		}
		if !tlswire.IsValidClientHello(rewritten) {
			t.Fatal("rewritten ClientHello should satisfy IsValidClientHello")
		}
		if !tlswire.ClientHelloHasPQCGroup(rewritten) || !tlswire.ClientHelloHasCNSA2Group(rewritten) {
			t.Fatal("rewritten ClientHello should match both PQC and CNSA 2.0 groups")
		}
		// Verify key_share (X25519) sibling extension remained intact.
		if !tlswire.ClientHelloHasNamedGroup(rewritten, func(g uint16) bool { return g == uint16(tls.X25519) }) {
			t.Fatal("sibling key_share X25519 should be preserved")
		}
	})

	sgValid := buildSupportedGroupsExt([]uint16{uint16(tls.X25519)})
	malformedInputs := []struct {
		name string
		ch   []byte
	}{
		{"sidLen_33", makeMalformedCH(33, 0x03, 0x03, []byte{0x00}, sgValid)},
		{"compLen_0", makeMalformedCH(0, 0x03, 0x03, nil, sgValid)},
		{"legacy_version_0304", makeMalformedCH(0, 0x03, 0x04, []byte{0x00}, sgValid)},
		{"legacy_version_03ff", makeMalformedCH(0, 0x03, 0xff, []byte{0x00}, sgValid)},
		{"legacy_version_0200", makeMalformedCH(0, 0x02, 0x00, []byte{0x00}, sgValid)},
		{"duplicate_0x000a", buildClientHello([]uint16{tls.TLS_AES_256_GCM_SHA384}, true, sgValid, sgValid)},
		{"truncated", buildBaseCH()[:20]},
	}

	t.Run("rejections_and_overflow_RewriteClientHelloCipherSuites", func(t *testing.T) {
		base := buildBaseCH()
		if _, err := tlswire.RewriteClientHelloCipherSuites(base, nil); err == nil {
			t.Fatal("empty ciphers must fail closed")
		}
		for _, tc := range malformedInputs {
			if _, err := tlswire.RewriteClientHelloCipherSuites(tc.ch, []uint16{tls.TLS_AES_256_GCM_SHA384}); err == nil {
				t.Fatalf("RewriteClientHelloCipherSuites(%s) must fail closed", tc.name)
			}
		}
		if _, err := tlswire.RewriteClientHelloCipherSuites(base, make([]uint16, 32768)); err == nil {
			t.Fatal("len(ciphers)==32768 must fail closed against uint16 overflow")
		}
		if _, err := tlswire.RewriteClientHelloCipherSuites(base, make([]uint16, 32769)); err == nil {
			t.Fatal("len(ciphers)==32769 must fail closed against uint16 overflow")
		}
	})

	t.Run("rejections_and_overflow_RewriteClientHelloSupportedGroups", func(t *testing.T) {
		base := buildBaseCH()
		if _, err := tlswire.RewriteClientHelloSupportedGroups(base, nil); err == nil {
			t.Fatal("empty groups must fail closed")
		}
		for _, tc := range malformedInputs {
			if _, err := tlswire.RewriteClientHelloSupportedGroups(tc.ch, []uint16{uint16(tls.X25519)}); err == nil {
				t.Fatalf("RewriteClientHelloSupportedGroups(%s) must fail closed", tc.name)
			}
		}
		for _, n := range []int{32765, 32767, 32768} {
			if _, err := tlswire.RewriteClientHelloSupportedGroups(base, make([]uint16, n)); err == nil {
				t.Fatalf("len(groups)==%d must fail closed against uint16 overflow", n)
			}
		}
		ksOnly := buildClientHello([]uint16{tls.TLS_AES_256_GCM_SHA384}, true,
			buildKeyShareExt([]keyShareSpec{{Group: uint16(tls.X25519), Key: []byte{1, 2, 3, 4}}}),
		)
		if _, err := tlswire.RewriteClientHelloSupportedGroups(ksOnly, []uint16{uint16(tls.X25519)}); err == nil {
			t.Fatal("missing 0x000a extension must fail closed")
		}

		// Valid ClientHello with 65,400 B padding extension -> valid input, but rewriting supported_groups
		// with 100 groups pushes newExtTotal past 65,535 bytes and must fail closed.
		padExt := makeExt(0x0015, make([]byte, 65400))
		nearMaxBase := buildClientHello([]uint16{tls.TLS_AES_256_GCM_SHA384}, true, sgValid, padExt)
		if !tlswire.IsValidClientHello(nearMaxBase) {
			t.Fatal("test setup bug: nearMaxBase must be valid ClientHello")
		}
		if _, err := tlswire.RewriteClientHelloSupportedGroups(nearMaxBase, make([]uint16, 100)); err == nil {
			t.Fatal("rewritten extensions total > 65535 must fail closed")
		}
	})
}
