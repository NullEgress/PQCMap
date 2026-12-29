package quicwire

import "testing"

func FuzzQUICWireFraming(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x00})
	f.Add([]byte{0x01})
	f.Add([]byte{0x06, 0x00, 0x04, 't', 'e', 's', 't'})
	f.Add([]byte{0x40, 0x01})
	f.Add([]byte{0x02, 0x00, 0x00, 0x00, 0x00})
	f.Add([]byte{0x1c, 0x00, 0x00, 0x00})
	f.Add([]byte{0xf0, 0x00, 0x00, 0x00, 0x01, 0x04, 1, 2, 3, 4, 0x04, 5, 6, 7, 8})

	origDCID := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			data = data[:65536]
		}
		if v, n, err := ReadVarint(data); err == nil {
			if n <= 0 || n > len(data) || v > MaxVarint {
				t.Fatalf("invalid ReadVarint result: v=%d n=%d len=%d", v, n, len(data))
			}
		}
		_, _, _ = ParseNextPacket(data)
		_, _ = ParseFramesForPacketType(PacketTypeInitial, data)
		_, _ = ParseFramesForPacketType(PacketTypeHandshake, data)
		_ = VerifyRetryIntegrityTag(origDCID, data)
	})
}
