package tlswire

import (
	"crypto/tls"
	"testing"
)

func FuzzTLSWireParsers(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00})
	f.Add([]byte{0x01, 0x00, 0x00, 0x26, 0x03, 0x03,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0x00, 0x00, 0x02, 0x13, 0x02, 0x01, 0x00})
	f.Add([]byte{0x02, 0x00, 0x00, 0x26, 0x03, 0x03,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0x00, 0x13, 0x02, 0x00})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxTLSPlaintextRecordLen*2 {
			data = data[:MaxTLSPlaintextRecordLen*2]
		}
		valid := IsValidClientHello(data)
		_ = ClientHelloHasPQCGroup(data)
		_ = ClientHelloHasCNSA2Group(data)
		_ = ClientHelloOffersOnlyCipher(data, tls.TLS_AES_256_GCM_SHA384)
		_, _, _, _ = ParseServerHelloCipher(data)
		if rewritten, err := RewriteClientHelloCipherSuites(data, []uint16{tls.TLS_AES_256_GCM_SHA384}); err == nil {
			if !valid {
				t.Fatalf("RewriteClientHelloCipherSuites succeeded on invalid ClientHello")
			}
			if !IsValidClientHello(rewritten) {
				t.Fatalf("RewriteClientHelloCipherSuites produced invalid ClientHello")
			}
		}
		if rewritten, err := RewriteClientHelloSupportedGroups(data, []uint16{uint16(tls.X25519)}); err == nil {
			if !valid {
				t.Fatalf("RewriteClientHelloSupportedGroups succeeded on invalid ClientHello")
			}
			if !IsValidClientHello(rewritten) {
				t.Fatalf("RewriteClientHelloSupportedGroups produced invalid ClientHello")
			}
		}
	})
}
