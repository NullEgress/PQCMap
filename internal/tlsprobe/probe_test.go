package tlsprobe

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NullEgress/PQCMap/internal/detect"
	"github.com/NullEgress/PQCMap/internal/grade"
	"github.com/NullEgress/PQCMap/internal/schema"
	"github.com/NullEgress/PQCMap/internal/x509diag"
)

func makeMLDSAChain(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("GenerateKey MLDSA87 CA: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "PQCMap Test ML-DSA-87 Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SignatureAlgorithm:    x509.MLDSA87,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.PublicKey(), caKey)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate CA: %v", err)
	}

	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("GenerateKey MLDSA87 leaf: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(2),
		Subject:            pkix.Name{CommonName: "localhost"},
		DNSNames:           []string{"localhost"},
		IPAddresses:        []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(24 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: x509.MLDSA87,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.PublicKey(), caKey)
	if err != nil {
		t.Fatalf("CreateCertificate leaf: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}, pool
}

func makeRSACert(t *testing.T) tls.Certificate {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(10),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func makeECDSACert(t *testing.T) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(20),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func TestProbeCNSA2MLDSA87AndSecP384r1MLKEM1024(t *testing.T) {
	// Dual-cipher Go 1.27 server: prefers TLS_AES_128_GCM_SHA256 when offered, but supports
	// TLS_AES_256_GCM_SHA384 when offered exclusively -> HYBRID_NIST_FULL with AES256GCMSupported==true.
	cert, roots := makeMLDSAChain(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.X25519},
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, "localhost", Options{
		ProbePQC: true,
		RootCAs:  roots,
		Timeout:  3 * time.Second,
	})
	if out.Pass1.Status != "ok" {
		t.Fatalf("pass1 failed: %+v", out.Pass1)
	}
	if !out.Pass1.TLS.ChainVerified {
		t.Fatalf("expected ML-DSA-87 chain verified, got err: %s", out.Pass1.TLS.VerifyError)
	}
	if out.Pass2 == nil || out.Pass2.Status != "ok" || !out.Pass2.CNSA2KEXSupported {
		t.Fatalf("expected CNSA2 KEX supported, got %+v", out.Pass2)
	}
	if out.Pass2.AES256GCMSupported == nil || !*out.Pass2.AES256GCMSupported {
		t.Fatalf("expected dual-cipher Go server AES256GCMSupported == true, got %+v", out.Pass2)
	}
	if len(out.Certs) != 2 || out.Certs[0].PublicKeyAlgorithm != "ML-DSA-87" || out.Certs[0].PEM != "" {
		t.Fatalf("unexpected certs (PEM must be omitted by default): %+v", out.Certs)
	}
	g := grade.Evaluate(&schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: detect.ProtocolTLS},
		Pass1Classical: out.Pass1,
		Pass2PQC:       out.Pass2,
		Certificates:   out.Certs,
	})
	if g.PQCReadiness != grade.ReadinessHybridFull || g.CNSA2Compliant {
		t.Fatalf("expected dual-cipher Go server HYBRID_NIST_FULL / non-CNSA2, got %+v", g)
	}
	if !strings.Contains(strings.Join(g.CNSA2Gaps, ";"), "supports TLS_AES_256_GCM_SHA384 but preferred") {
		t.Fatalf("expected explicit dual-cipher cnsa2_gaps note, got %v", g.CNSA2Gaps)
	}
}

func hkdfExpandLabel384(t *testing.T, secret []byte, label string, ctx []byte, length int) []byte {
	t.Helper()
	full := "tls13 " + label
	info := make([]byte, 0, 2+1+len(full)+1+len(ctx))
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, byte(len(ctx)))
	info = append(info, ctx...)
	out, err := hkdf.Expand(sha512.New384, secret, string(info), length)
	if err != nil {
		t.Fatalf("hkdf.Expand(%s): %v", label, err)
	}
	return out
}

func closeWriteAndDrainTLS(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	_, _ = io.Copy(io.Discard, io.LimitReader(conn, 64*1024))
}

func writeMockTLSAlertAndDrain(conn net.Conn, alertLevel, alertDesc byte) {
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, alertLevel, alertDesc})
	closeWriteAndDrainTLS(conn)
}

func serveMockTLSAlert(conn net.Conn, alertLevel, alertDesc byte) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen > 0 && recLen <= 16384 {
		body := make([]byte, recLen)
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		// If a large ClientHello is fragmented across multiple TLS handshake records,
		// read the remaining handshake fragments before emitting the alert.
		if hdr[0] == 0x16 && len(body) >= 4 && body[0] == 0x01 {
			hsTotal := 4 + (int(body[1])<<16 | int(body[2])<<8 | int(body[3]))
			readSoFar := recLen
			for readSoFar < hsTotal && hsTotal <= 64*1024 {
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				nextLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				if hdr[0] != 0x16 || nextLen <= 0 || nextLen > 16384 {
					break
				}
				if _, err := io.CopyN(io.Discard, conn, int64(nextLen)); err != nil {
					return
				}
				readSoFar += nextLen
			}
		}
	}
	writeMockTLSAlertAndDrain(conn, alertLevel, alertDesc)
}

func serveStrict0x1302TLS13Conn(t *testing.T, c net.Conn, cert tls.Certificate) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))

	var hdr [5]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x16 {
		return
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	chMsg := make([]byte, recLen)
	if _, err := io.ReadFull(c, chMsg); err != nil || len(chMsg) < 42 || chMsg[0] != 0x01 {
		return
	}

	// Parse ClientHello session_id, cipher_suites, and key_share (0x0033).
	pos := 4 + 2 + 32
	sidLen := int(chMsg[pos])
	pos++
	if pos+sidLen+2 > len(chMsg) {
		return
	}
	sessionID := chMsg[pos : pos+sidLen]
	pos += sidLen
	csLen := int(binary.BigEndian.Uint16(chMsg[pos : pos+2]))
	pos += 2
	if pos+csLen+1 > len(chMsg) {
		return
	}
	has0x1302 := false
	for i := 0; i+1 < csLen; i += 2 {
		if binary.BigEndian.Uint16(chMsg[pos+i:pos+i+2]) == 0x1302 {
			has0x1302 = true
		}
	}
	if !has0x1302 {
		writeMockTLSAlertAndDrain(c, 0x02, 0x28)
		return
	}
	pos += csLen
	compLen := int(chMsg[pos])
	pos += 1 + compLen
	if pos+2 > len(chMsg) {
		return
	}
	extTotal := int(binary.BigEndian.Uint16(chMsg[pos : pos+2]))
	pos += 2
	end := min(pos+extTotal, len(chMsg))

	shares := make(map[uint16][]byte)
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(chMsg[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(chMsg[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			return
		}
		extData := chMsg[pos : pos+extLen]
		pos += extLen
		if extType == 0x0033 && len(extData) >= 2 {
			listLen := int(binary.BigEndian.Uint16(extData[0:2]))
			p := 2
			lim := min(2+listLen, len(extData))
			for p+4 <= lim {
				grp := binary.BigEndian.Uint16(extData[p : p+2])
				kLen := int(binary.BigEndian.Uint16(extData[p+2 : p+4]))
				p += 4
				if p+kLen > lim {
					break
				}
				shares[grp] = extData[p : p+kLen]
				p += kLen
			}
		}
	}

	var (
		selGroup     uint16
		serverShare  []byte
		sharedSecret []byte
	)
	if ks, ok := shares[uint16(tls.SecP384r1MLKEM1024)]; ok && len(ks) == 97+mlkem.EncapsulationKeySize1024 {
		selGroup = uint16(tls.SecP384r1MLKEM1024)
		peerECDH, err := ecdh.P384().NewPublicKey(ks[:97])
		if err != nil {
			return
		}
		srvECDH, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			return
		}
		ecdhSec, err := srvECDH.ECDH(peerECDH)
		if err != nil {
			return
		}
		peerMLKEM, err := mlkem.NewEncapsulationKey1024(ks[97:])
		if err != nil {
			return
		}
		mlkemSec, mlkemCT := peerMLKEM.Encapsulate()
		sharedSecret = append(ecdhSec, mlkemSec...)
		serverShare = append(srvECDH.PublicKey().Bytes(), mlkemCT...)
	} else if ks, ok := shares[uint16(tls.X25519)]; ok && len(ks) == 32 {
		selGroup = uint16(tls.X25519)
		peerECDH, err := ecdh.X25519().NewPublicKey(ks)
		if err != nil {
			return
		}
		srvECDH, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return
		}
		ecdhSec, err := srvECDH.ECDH(peerECDH)
		if err != nil {
			return
		}
		sharedSecret = ecdhSec
		serverShare = srvECDH.PublicKey().Bytes()
	} else {
		writeMockTLSAlertAndDrain(c, 0x02, 0x28)
		return
	}

	// Build ServerHello selecting cipher 0x1302 (TLS_AES_256_GCM_SHA384) and TLS 1.3.
	var srvRand [32]byte
	_, _ = io.ReadFull(rand.Reader, srvRand[:])
	var shExts []byte
	shExts = appendExt(shExts, 0x002b, []byte{0x03, 0x04})
	ksExt := make([]byte, 4+len(serverShare))
	binary.BigEndian.PutUint16(ksExt[0:2], selGroup)
	binary.BigEndian.PutUint16(ksExt[2:4], uint16(len(serverShare)))
	copy(ksExt[4:], serverShare)
	shExts = appendExt(shExts, 0x0033, ksExt)

	var shBody []byte
	shBody = append(shBody, 0x03, 0x03)
	shBody = append(shBody, srvRand[:]...)
	shBody = append(shBody, byte(len(sessionID)))
	shBody = append(shBody, sessionID...)
	shBody = append(shBody, 0x13, 0x02) // TLS_AES_256_GCM_SHA384
	shBody = append(shBody, 0x00)       // compression none
	shBody = append(shBody, byte(len(shExts)>>8), byte(len(shExts)))
	shBody = append(shBody, shExts...)

	shMsg := make([]byte, 4+len(shBody))
	shMsg[0] = 0x02
	shMsg[1] = byte(len(shBody) >> 16)
	shMsg[2] = byte(len(shBody) >> 8)
	shMsg[3] = byte(len(shBody))
	copy(shMsg[4:], shBody)

	// Send ServerHello + dummy ChangeCipherSpec.
	shRec := make([]byte, 5+len(shMsg))
	shRec[0], shRec[1], shRec[2] = 0x16, 0x03, 0x03
	binary.BigEndian.PutUint16(shRec[3:5], uint16(len(shMsg)))
	copy(shRec[5:], shMsg)
	if _, err := c.Write(shRec); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}); err != nil {
		return
	}

	// RFC 8446 §7.1 SHA-384 key schedule for TLS_AES_256_GCM_SHA384.
	tr := sha512.New384()
	tr.Write(chMsg)
	tr.Write(shMsg)
	chshHash := tr.Sum(nil)

	zeros48 := make([]byte, 48)
	earlySecret, _ := hkdf.Extract(sha512.New384, zeros48, zeros48)
	emptyHash := sha512.Sum384(nil)
	derived := hkdfExpandLabel384(t, earlySecret, "derived", emptyHash[:], 48)
	hsSecret, _ := hkdf.Extract(sha512.New384, sharedSecret, derived)
	sHsTraffic := hkdfExpandLabel384(t, hsSecret, "s hs traffic", chshHash, 48)
	sKey := hkdfExpandLabel384(t, sHsTraffic, "key", nil, 32)
	sIV := hkdfExpandLabel384(t, sHsTraffic, "iv", nil, 12)
	finKey := hkdfExpandLabel384(t, sHsTraffic, "finished", nil, 48)

	// EncryptedExtensions (empty).
	eeMsg := []byte{0x08, 0x00, 0x00, 0x02, 0x00, 0x00}
	tr.Write(eeMsg)

	// Certificate message.
	var certEntries []byte
	for _, der := range cert.Certificate {
		certEntries = append(certEntries, byte(len(der)>>16), byte(len(der)>>8), byte(len(der)))
		certEntries = append(certEntries, der...)
		certEntries = append(certEntries, 0x00, 0x00) // empty cert extensions
	}
	certBody := make([]byte, 0, 1+3+len(certEntries))
	certBody = append(certBody, 0x00) // empty request context
	certBody = append(certBody, byte(len(certEntries)>>16), byte(len(certEntries)>>8), byte(len(certEntries)))
	certBody = append(certBody, certEntries...)
	certMsg := make([]byte, 4+len(certBody))
	certMsg[0] = 0x0b
	certMsg[1] = byte(len(certBody) >> 16)
	certMsg[2] = byte(len(certBody) >> 8)
	certMsg[3] = byte(len(certBody))
	copy(certMsg[4:], certBody)
	tr.Write(certMsg)

	// CertificateVerify signed with ML-DSA-87 (0x0906).
	certHash := tr.Sum(nil)
	signed := make([]byte, 0, 64+len("TLS 1.3, server CertificateVerify\x00")+len(certHash))
	signed = append(signed, bytes.Repeat([]byte{0x20}, 64)...)
	signed = append(signed, "TLS 1.3, server CertificateVerify\x00"...)
	signed = append(signed, certHash...)
	leafKey := cert.PrivateKey.(*mldsa.PrivateKey)
	sig, err := leafKey.Sign(nil, signed, nil)
	if err != nil {
		return
	}
	cvBody := make([]byte, 4+len(sig))
	binary.BigEndian.PutUint16(cvBody[0:2], 0x0906) // MLDSA87
	binary.BigEndian.PutUint16(cvBody[2:4], uint16(len(sig)))
	copy(cvBody[4:], sig)
	cvMsg := make([]byte, 4+len(cvBody))
	cvMsg[0] = 0x0f
	cvMsg[1] = byte(len(cvBody) >> 16)
	cvMsg[2] = byte(len(cvBody) >> 8)
	cvMsg[3] = byte(len(cvBody))
	copy(cvMsg[4:], cvBody)
	tr.Write(cvMsg)

	// Server Finished.
	finMac := hmac.New(sha512.New384, finKey)
	finMac.Write(tr.Sum(nil))
	verifyData := finMac.Sum(nil)
	finMsg := make([]byte, 4+len(verifyData))
	finMsg[0] = 0x14
	finMsg[3] = byte(len(verifyData))
	copy(finMsg[4:], verifyData)

	block, err := aes.NewCipher(sKey)
	if err != nil {
		return
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return
	}

	// Fragment encrypted handshake messages into <=16000-byte TLS 1.3 records.
	hsAll := make([]byte, 0, len(eeMsg)+len(certMsg)+len(cvMsg)+len(finMsg))
	hsAll = append(hsAll, eeMsg...)
	hsAll = append(hsAll, certMsg...)
	hsAll = append(hsAll, cvMsg...)
	hsAll = append(hsAll, finMsg...)
	var seq uint64
	for len(hsAll) > 0 {
		chunkLen := min(len(hsAll), 16000)
		plain := make([]byte, chunkLen+1)
		copy(plain, hsAll[:chunkLen])
		plain[chunkLen] = 0x16 // inner content type: Handshake
		hsAll = hsAll[chunkLen:]

		var nonce [12]byte
		copy(nonce[:], sIV)
		var seqBytes [8]byte
		binary.BigEndian.PutUint64(seqBytes[:], seq)
		for i := range 8 {
			nonce[4+i] ^= seqBytes[i]
		}
		seq++

		ctLen := len(plain) + aead.Overhead()
		aad := [5]byte{0x17, 0x03, 0x03, byte(ctLen >> 8), byte(ctLen)}
		ct := aead.Seal(nil, nonce[:], plain, aad[:])
		rec := append(aad[:], ct...)
		if _, err := c.Write(rec); err != nil {
			return
		}
	}
	// Half-close write side and drain TLS 1.3 dummy CCS + Client Finished + close_notify
	// so defer c.Close() never emits a premature TCP RST on loopback.
	closeWriteAndDrainTLS(c)
}

func TestProbeStrict0x1302CNSA2ReadyAndAES256Capability(t *testing.T) {
	// P1-04: Strict 0x1302-only TLS 1.3 responder achieves CNSA_2_0_READY end-to-end.
	cert, roots := makeMLDSAChain(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go serveStrict0x1302TLS13Conn(t, c, cert)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, "localhost", Options{
		ProbePQC: true,
		RootCAs:  roots,
		Timeout:  3 * time.Second,
	})
	if out.Pass1.Status != "ok" || out.Pass2 == nil || out.Pass2.Status != "ok" {
		t.Fatalf("strict 0x1302 probe failed: pass1=%+v pass2=%+v", out.Pass1, out.Pass2)
	}
	if out.Pass2.NegotiatedCipherSuite != "TLS_AES_256_GCM_SHA384" || !out.Pass2.CNSA2KEXSupported {
		t.Fatalf("expected TLS_AES_256_GCM_SHA384 + CNSA2 KEX, got %+v", out.Pass2)
	}
	if out.Pass2.AES256GCMSupported == nil || !*out.Pass2.AES256GCMSupported {
		t.Fatalf("expected AES256GCMSupported == true, got %+v", out.Pass2)
	}
	g := grade.Evaluate(&schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: detect.ProtocolTLS},
		Pass1Classical: out.Pass1,
		Pass2PQC:       out.Pass2,
		Certificates:   out.Certs,
	})
	if g.PQCReadiness != grade.ReadinessCNSA20 || !g.CNSA2Compliant || len(g.CNSA2Gaps) != 0 {
		t.Fatalf("expected CNSA_2_0_READY with zero gaps, got %+v", g)
	}

	// Verify ProbeAES256Capability returns (false, nil) on TLS fatal alert (AES-256 incapable server).
	alertLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer alertLn.Close()
	go func() {
		for {
			c, aerr := alertLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				serveMockTLSAlert(conn, 0x02, 0x28)
			}(c)
		}
	}()
	ok256, aerr := ProbeAES256Capability(context.Background(), &net.Dialer{}, alertLn.Addr().String(), "localhost", time.Second)
	if aerr != nil || ok256 {
		t.Fatalf("expected (false, nil) on TLS alert, got (%v, %v)", ok256, aerr)
	}
}

func TestProbeMiddleboxMTUDisambiguation(t *testing.T) {
	realCert := makeRSACert(t)
	backend, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{realCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, aerr := backend.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	// MTU middlebox drops any TLS ClientHello > 1200 bytes regardless of extensions.
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	go func() {
		for {
			c, aerr := proxy.Accept()
			if aerr != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				var hdr [5]byte
				if _, rerr := io.ReadFull(client, hdr[:]); rerr != nil {
					return
				}
				recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				if recLen > 1200 {
					time.Sleep(800 * time.Millisecond)
					return
				}
				body := make([]byte, recLen)
				if _, rerr := io.ReadFull(client, body); rerr != nil {
					return
				}
				up, derr := net.Dial("tcp", backend.Addr().String())
				if derr != nil {
					return
				}
				defer up.Close()
				_, _ = up.Write(hdr[:])
				_, _ = up.Write(body)
				go io.Copy(up, client)
				_, _ = io.Copy(client, up)
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(proxy.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, "", Options{
		ProbePQC: true,
		Timeout:  500 * time.Millisecond,
	})
	if out.Pass1.Status != "ok" {
		t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
	}
	if out.Pass2 == nil || out.Pass2.ControlProbe == nil || !out.Pass2.ControlProbe.Executed {
		t.Fatalf("expected RFC 7685 control probe executed, got %+v", out.Pass2)
	}
	if out.Pass2.MiddleboxVerdict != "middlebox_mtu_intolerance" {
		t.Fatalf("expected middlebox_mtu_intolerance, got %s", out.Pass2.MiddleboxVerdict)
	}
}

func TestProbePQCcodepointIntoleranceVsMTU(t *testing.T) {
	realCert := makeECDSACert(t)
	backend, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{realCert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, aerr := backend.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	// DPI middlebox resets ClientHello containing X25519MLKEM768 (0x11ec), allows padded classical.
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	go func() {
		for {
			c, aerr := proxy.Accept()
			if aerr != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				var hdr [5]byte
				if _, rerr := io.ReadFull(client, hdr[:]); rerr != nil {
					return
				}
				recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				body := make([]byte, recLen)
				if _, rerr := io.ReadFull(client, body); rerr != nil {
					return
				}
				for i := 0; i+1 < len(body); i++ {
					if body[i] == 0x11 && body[i+1] == 0xec {
						if tc, ok := client.(*net.TCPConn); ok {
							_ = tc.SetLinger(0)
						}
						return
					}
				}
				up, derr := net.Dial("tcp", backend.Addr().String())
				if derr != nil {
					return
				}
				defer up.Close()
				_, _ = up.Write(hdr[:])
				_, _ = up.Write(body)
				go io.Copy(up, client)
				_, _ = io.Copy(client, up)
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(proxy.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, "", Options{
		ProbePQC: true,
		Timeout:  2 * time.Second,
	})
	if out.Pass2 == nil || out.Pass2.ControlProbe == nil || out.Pass2.ControlProbe.Status != "server_hello" {
		t.Fatalf("expected padded classical server_hello, got %+v (ctrl=%+v)", out.Pass2, out.Pass2.ControlProbe)
	}
	if out.Pass2.MiddleboxVerdict != "pqc_codepoint_intolerance" {
		t.Fatalf("expected pqc_codepoint_intolerance, got %s", out.Pass2.MiddleboxVerdict)
	}
}

func TestBuildPaddedClientHelloOmitsSNIForIP(t *testing.T) {
	rec, err := BuildPaddedClientHello("127.0.0.1", 1800)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec) != 1800 {
		t.Fatalf("expected exact 1800-byte padded record, got %d", len(rec))
	}
	if rec[0] != 0x16 {
		t.Fatalf("expected handshake record 0x16, got 0x%02x", rec[0])
	}
}

func TestExtractTLSAlertTyped(t *testing.T) {
	for _, code := range []uint8{22, 40, 70, 86, 116, 255} {
		err := &net.OpError{Op: "remote error", Err: tls.AlertError(code)}
		got, ok := extractTLSAlert(err)
		if !ok || got != code {
			t.Fatalf("expected alert %d, got (%d, %v)", code, got, ok)
		}
	}
	// Verify real crypto/tls.Client TCP alert decoding (unexported tls.alert wrapped in *net.OpError).
	for _, code := range []uint8{40, 70, 255} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func(alertCode uint8) {
			defer ln.Close()
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			serveMockTLSAlert(c, 0x02, alertCode)
		}(code)
		_, _, _, derr := dialTLS(context.Background(), &net.Dialer{}, ln.Addr().String(), &tls.Config{InsecureSkipVerify: true}, time.Second)
		got, ok := extractTLSAlert(derr)
		if !ok || got != code {
			t.Fatalf("real TCP alert %d failed to extract from %v: got (%d, %v)", code, derr, got, ok)
		}
	}
}

func TestVerifyChainChecksIPLiteral(t *testing.T) {
	// Self-signed cert for unrelated.example (no 127.0.0.1 IP SAN) must fail IP verification (A-01).
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "unrelated.example"},
		DNSNames: []string{"unrelated.example"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	ok, _, _, _ := x509diag.VerifyAndDiagnose([]*x509.Certificate{cert}, "127.0.0.1", pool, time.Now().UTC())
	if ok {
		t.Fatal("expected VerifyAndDiagnose to reject cert lacking IP SAN 127.0.0.1")
	}
}

func TestProbePass2CloseAndExpiredCtxNotMiddlebox(t *testing.T) {
	// P1-05: closing listener before Pass-2 accept must never trigger middlebox_mtu_intolerance / BLOCKED_MIDDLEBOX.
	cert := makeRSACert(t)
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}

	t.Run("listener_closed_before_pass2", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			tc := tls.Server(c, tlsCfg)
			_ = tc.Handshake()
			_ = tc.Close()
			_ = ln.Close()
		}()
		host, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		out := Probe(context.Background(), host, port, "", Options{ProbePQC: true, Timeout: time.Second})
		if out.Pass1.Status != "ok" {
			t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
		}
		if out.Pass2 == nil {
			t.Fatal("expected Pass2 result")
		}
		if out.Pass2.ControlProbe != nil {
			t.Fatalf("expected ControlProbe skipped when helloBytes==0, got %+v", out.Pass2.ControlProbe)
		}
		if out.Pass2.MiddleboxVerdict == "middlebox_mtu_intolerance" {
			t.Fatalf("closed listener must not be middlebox_mtu_intolerance: %+v", out.Pass2)
		}
		g := grade.Evaluate(&schema.ScanRecord{
			Target:         schema.TargetInfo{Protocol: detect.ProtocolTLS},
			Pass1Classical: out.Pass1,
			Pass2PQC:       out.Pass2,
			Certificates:   out.Certs,
		})
		if g.PQCReadiness == grade.ReadinessBlockedMB {
			t.Fatalf("closed listener must not be BLOCKED_MIDDLEBOX: %+v", g)
		}
	})

	t.Run("expired_ctx_during_pass2", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var count atomic.Int32
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				n := count.Add(1)
				go func(conn net.Conn, idx int32) {
					defer conn.Close()
					if idx == 1 {
						tc := tls.Server(conn, tlsCfg)
						_ = tc.Handshake()
						return
					}
					_, _ = conn.Read(make([]byte, 2048))
					cancel()
					_, _ = conn.Read(make([]byte, 256))
				}(c, n)
			}
		}()
		host, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		out := Probe(ctx, host, port, "", Options{ProbePQC: true, Timeout: 2 * time.Second})
		if out.Pass2 != nil && out.Pass2.MiddleboxVerdict == "middlebox_mtu_intolerance" {
			t.Fatalf("expired ctx must not trigger middlebox_mtu_intolerance: %+v", out.Pass2)
		}
		g := grade.Evaluate(&schema.ScanRecord{
			Target:         schema.TargetInfo{Protocol: detect.ProtocolTLS},
			Pass1Classical: out.Pass1,
			Pass2PQC:       out.Pass2,
			Certificates:   out.Certs,
		})
		if g.PQCReadiness == grade.ReadinessBlockedMB {
			t.Fatalf("expired ctx must not trigger BLOCKED_MIDDLEBOX: %+v", g)
		}
	})
}

func TestProbeHRRClientHello2GovernsMTUPadding(t *testing.T) {
	// P2-01: Backend prefers SecP384r1MLKEM1024 (no X25519MLKEM768) so Pass 2 triggers real
	// TLS 1.3 HelloRetryRequest; ClientHello #1 (~1550B) passes MTU=1750B while ClientHello #2 (~1950B)
	// is blackholed. maxWrite must capture ClientHello #2 so RFC 7685 ControlProbe matches its size.
	realCert := makeECDSACert(t)
	backend, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{realCert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, aerr := backend.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	const mtuCutoff = 1750
	go func() {
		for {
			c, aerr := proxy.Accept()
			if aerr != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				_ = client.SetDeadline(time.Now().Add(3 * time.Second))
				up, derr := net.DialTimeout("tcp", backend.Addr().String(), time.Second)
				if derr != nil {
					return
				}
				defer up.Close()
				_ = up.SetDeadline(time.Now().Add(3 * time.Second))
				go io.Copy(client, up)

				for {
					var hdr [5]byte
					if _, rerr := io.ReadFull(client, hdr[:]); rerr != nil {
						return
					}
					recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
					body := make([]byte, recLen)
					if _, rerr := io.ReadFull(client, body); rerr != nil {
						return
					}
					if 5+recLen > mtuCutoff {
						// Blackhole oversized record (ClientHello #2 after HRR or padded ControlProbe).
						var sink [64]byte
						for {
							if _, rerr := client.Read(sink[:]); rerr != nil {
								return
							}
						}
					}
					if _, werr := up.Write(hdr[:]); werr != nil {
						return
					}
					if _, werr := up.Write(body); werr != nil {
						return
					}
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(proxy.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, "", Options{
		ProbePQC: true,
		Timeout:  500 * time.Millisecond,
	})
	if out.Pass1.Status != "ok" {
		t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
	}
	if out.Pass2 == nil || out.Pass2.ControlProbe == nil || !out.Pass2.ControlProbe.Executed {
		t.Fatalf("expected ControlProbe executed after HRR blackhole, got %+v", out.Pass2)
	}
	if out.Pass2.ClientHelloBytes <= mtuCutoff {
		t.Fatalf("expected maxWrite to capture HRR ClientHello #2 (> %d bytes), got %d", mtuCutoff, out.Pass2.ClientHelloBytes)
	}
	if out.Pass2.ControlProbe.PaddedBytes < out.Pass2.ClientHelloBytes {
		t.Fatalf("expected ControlProbe PaddedBytes (%d) >= ClientHello #2 (%d)", out.Pass2.ControlProbe.PaddedBytes, out.Pass2.ClientHelloBytes)
	}
	if out.Pass2.MiddleboxVerdict != "middlebox_mtu_intolerance" {
		t.Fatalf("expected middlebox_mtu_intolerance for HRR MTU blackhole, got %s", out.Pass2.MiddleboxVerdict)
	}
}

func TestProbeVerifiedTrustAnchorWeakRootAndSwappedIntermediate(t *testing.T) {
	// P2-02 Part 1: RSA-2048 leaf signed by RSA-1024 trust anchor (root NOT sent on wire) -> CLASSICAL_WEAK.
	rootKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Weak RSA-1024 Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(101),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(rootCert)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		// Server sends leaf ONLY; trust-anchor root comes from opts.RootCAs.
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, "", Options{
		ProbePQC: false,
		RootCAs:  roots,
		Timeout:  2 * time.Second,
	})
	if out.Pass1.Status != "ok" || !out.Pass1.TLS.ChainVerified {
		t.Fatalf("expected verified chain, got %+v", out.Pass1)
	}
	if len(out.Certs) != 2 || out.Certs[1].PublicKeyBits != 1024 {
		t.Fatalf("expected matched RSA-1024 root appended to out.Certs, got %+v", out.Certs)
	}
	g := grade.Evaluate(&schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: detect.ProtocolTLS},
		Pass1Classical: out.Pass1,
		Certificates:   out.Certs,
	})
	if g.AuthGrade != grade.AuthClassicalStr || g.ChainAuthGrade != grade.AuthClassicalWeak {
		t.Fatalf("expected leaf CLASSICAL_STRONG and chain CLASSICAL_WEAK, got %+v", g)
	}

	// P2-02 Part 2: Swapped intermediate on Pass 2 (same leaf cert) must update out.Certs and ChainVerified.
	intKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root2Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root2Tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(200), Subject: pkix.Name{CommonName: "Trusted ECDSA Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	root2DER, err := x509.CreateCertificate(rand.Reader, root2Tmpl, root2Tmpl, &root2Key.PublicKey, root2Key)
	if err != nil {
		t.Fatal(err)
	}
	root2Cert, _ := x509.ParseCertificate(root2DER)
	pool2 := x509.NewCertPool()
	pool2.AddCert(root2Cert)

	// Intermediate A (self-signed / untrusted) vs Intermediate B (signed by root2Cert / trusted), same Subject+Key.
	intTmplA := &x509.Certificate{
		SerialNumber: big.NewInt(201), Subject: pkix.Name{CommonName: "Shared Intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	intADER, err := x509.CreateCertificate(rand.Reader, intTmplA, intTmplA, &intKey.PublicKey, intKey)
	if err != nil {
		t.Fatal(err)
	}
	intACert, _ := x509.ParseCertificate(intADER)

	intTmplB := &x509.Certificate{
		SerialNumber: big.NewInt(202), Subject: pkix.Name{CommonName: "Shared Intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	intBDER, err := x509.CreateCertificate(rand.Reader, intTmplB, root2Cert, &intKey.PublicKey, root2Key)
	if err != nil {
		t.Fatal(err)
	}
	intBSum := sha256.Sum256(intBDER)
	intBSHA := "sha256:" + hex.EncodeToString(intBSum[:])

	leaf2Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf2Tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(203), Subject: pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:   time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leaf2DER, err := x509.CreateCertificate(rand.Reader, leaf2Tmpl, intACert, &leaf2Key.PublicKey, intKey)
	if err != nil {
		t.Fatal(err)
	}

	certPass1 := &tls.Certificate{Certificate: [][]byte{leaf2DER, intADER}, PrivateKey: leaf2Key}
	certPass2 := &tls.Certificate{Certificate: [][]byte{leaf2DER, intBDER}, PrivateKey: leaf2Key}
	var connIdx atomic.Int32
	lnSwap, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if connIdx.Add(1) == 1 {
				return certPass1, nil
			}
			return certPass2, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer lnSwap.Close()
	go func() {
		for {
			c, aerr := lnSwap.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	sHost, sPortStr, _ := net.SplitHostPort(lnSwap.Addr().String())
	sPort, _ := strconv.Atoi(sPortStr)
	swapOut := Probe(context.Background(), sHost, sPort, "", Options{
		ProbePQC: true,
		RootCAs:  pool2,
		Timeout:  2 * time.Second,
	})
	if swapOut.Pass1.Status != "ok" || !swapOut.Pass1.TLS.ChainVerified {
		t.Fatalf("expected Pass 2 swapped trusted intermediate to flip ChainVerified=true, got %+v", swapOut.Pass1)
	}
	foundIntB := false
	for _, c := range swapOut.Certs {
		if c.SHA256 == intBSHA {
			foundIntB = true
		}
	}
	if !foundIntB {
		t.Fatalf("expected swapped intermediate %s in out.Certs, got %+v", intBSHA, swapOut.Certs)
	}
}

func TestProbePQCOnlyFallbackRunsControlProbe(t *testing.T) {
	// P2-03: Classical Pass 1 gets TLS alert (handshake_failure); all PQC groups AND padded classical
	// >1200B time out -> must preserve transport error, max ClientHello size, and run ControlProbe.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
				var hdr [5]byte
				if _, rerr := io.ReadFull(conn, hdr[:]); rerr != nil {
					return
				}
				recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				body := make([]byte, recLen)
				if _, rerr := io.ReadFull(conn, body); rerr != nil {
					return
				}
				if recLen <= 1200 {
					// Classical Pass 1 rejected with TLS alert handshake_failure (40).
					writeMockTLSAlertAndDrain(conn, 0x02, 0x28)
					return
				}
				// Oversized PQC ClientHello and padded ControlProbe are blackholed.
				var sink [64]byte
				for {
					if _, rerr := conn.Read(sink[:]); rerr != nil {
						return
					}
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, "", Options{
		ProbePQC: true,
		Timeout:  300 * time.Millisecond,
	})
	if out.Pass1.Status != "tls_alert" {
		t.Fatalf("expected Pass1 tls_alert, got %+v", out.Pass1)
	}
	if out.Pass2 == nil || out.Pass2.Status != "timeout" {
		t.Fatalf("expected Pass2 preserved transport timeout, got %+v", out.Pass2)
	}
	if out.Pass2.ClientHelloBytes <= 1600 {
		t.Fatalf("expected preserved max ClientHelloBytes (>1600), got %d", out.Pass2.ClientHelloBytes)
	}
	if out.Pass2.ControlProbe == nil || !out.Pass2.ControlProbe.Executed {
		t.Fatalf("expected ControlProbe executed on PQC-only fallback transport failures, got %+v", out.Pass2)
	}
	if out.Pass2.MiddleboxVerdict != "middlebox_mtu_intolerance" {
		t.Fatalf("expected middlebox_mtu_intolerance, got %s", out.Pass2.MiddleboxVerdict)
	}
	g := grade.Evaluate(&schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: detect.ProtocolTLS},
		Pass1Classical: out.Pass1,
		Pass2PQC:       out.Pass2,
		Certificates:   out.Certs,
	})
	if g.MiddleboxStatus != "middlebox_mtu_intolerance" || g.PQCReadiness != grade.ReadinessBlockedMB {
		t.Fatalf("expected grade MiddleboxStatus=middlebox_mtu_intolerance + BLOCKED_MIDDLEBOX, got %+v", g)
	}
}

func TestProbeSingleGroupTLS13ServersNoFalseMiddleboxAndAES256(t *testing.T) {
	// R3-P1-04: CurveP521-only, CurveP384-only, X25519MLKEM768-only, and MLKEM1024-only TLS 1.3
	// servers must negotiate cleanly with MiddleboxVerdict=="none" and *Pass2.AES256GCMSupported==true.
	cert := makeECDSACert(t)
	cases := []struct {
		name  string
		curve tls.CurveID
	}{
		{"CurveP521_only", tls.CurveP521},
		{"CurveP384_only", tls.CurveP384},
		{"X25519MLKEM768_only", tls.X25519MLKEM768},
		{"MLKEM1024_only", tls.MLKEM1024},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
				Certificates:     []tls.Certificate{cert},
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tc.curve},
			})
			if err != nil {
				t.Fatalf("listen %s: %v", tc.name, err)
			}
			defer ln.Close()
			go func() {
				for {
					c, aerr := ln.Accept()
					if aerr != nil {
						return
					}
					go func(conn net.Conn) {
						defer conn.Close()
						_ = conn.(*tls.Conn).Handshake()
					}(c)
				}
			}()

			host, portStr, _ := net.SplitHostPort(ln.Addr().String())
			port, _ := strconv.Atoi(portStr)
			out := Probe(context.Background(), host, port, "", Options{
				ProbePQC: true,
				Timeout:  3 * time.Second,
			})
			if out.Pass1.Status != "ok" {
				t.Fatalf("%s: expected Pass1 ok, got %+v", tc.name, out.Pass1)
			}
			if out.Pass2 == nil || out.Pass2.Status != "ok" {
				t.Fatalf("%s: expected Pass2 ok, got %+v", tc.name, out.Pass2)
			}
			if out.Pass2.MiddleboxVerdict != "none" {
				t.Fatalf("%s: expected MiddleboxVerdict == 'none', got %q (%+v)", tc.name, out.Pass2.MiddleboxVerdict, out.Pass2)
			}
			if out.Pass2.AES256GCMSupported == nil || !*out.Pass2.AES256GCMSupported {
				t.Fatalf("%s: expected *Pass2.AES256GCMSupported == true, got %+v", tc.name, out.Pass2)
			}
			if tc.curve == tls.CurveP521 {
				// Padded classical ControlProbe must also negotiate ServerHello/HRR with CurveP521-only server.
				ctrl := RunControlProbe(context.Background(), &net.Dialer{}, ln.Addr().String(), "", 1800, 2*time.Second)
				if ctrl.Status != "server_hello" {
					t.Fatalf("CurveP521_only: expected RunControlProbe server_hello, got %+v", ctrl)
				}
			}
		})
	}
}

func TestProbeSecP384MLKEM1024OnlyBehind1700BMTURunsControlProbe(t *testing.T) {
	// R3-P1-05: SecP384r1MLKEM1024-only server behind 1700B MTU proxy:
	// - Pass 1 classical (<1700B) reaches server -> alert 40 (tls_alert)
	// - Pass 2 SecP384r1MLKEM1024 & MLKEM1024 (>1700B) blackholed -> timeout
	// - Pass 2 X25519MLKEM768 & SecP256r1MLKEM768 (<1700B) reach server -> alert 40
	// Must still run ControlProbe (~maxHelloBytes > 1700B -> blackholed) and grade BLOCKED_MIDDLEBOX.
	cert := makeECDSACert(t)
	backend, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, aerr := backend.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	const mtuLimit = 1700
	var forwardedSmallPQC atomic.Int32
	go func() {
		for {
			c, aerr := proxy.Accept()
			if aerr != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				_ = client.SetDeadline(time.Now().Add(2 * time.Second))
				var hdr [5]byte
				if _, rerr := io.ReadFull(client, hdr[:]); rerr != nil {
					return
				}
				recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				body := make([]byte, recLen)
				if _, rerr := io.ReadFull(client, body); rerr != nil {
					return
				}
				if 5+recLen > mtuLimit {
					// Blackhole oversized ClientHello (>1700B) including SecP384r1MLKEM1024 and ControlProbe.
					var sink [64]byte
					for {
						if _, rerr := client.Read(sink[:]); rerr != nil {
							return
						}
					}
				}
				if 5+recLen > 1200 {
					forwardedSmallPQC.Add(1)
				}
				up, derr := net.DialTimeout("tcp", backend.Addr().String(), time.Second)
				if derr != nil {
					return
				}
				defer up.Close()
				_ = up.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = up.Write(hdr[:])
				_, _ = up.Write(body)
				go io.Copy(up, client)
				_, _ = io.Copy(client, up)
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(proxy.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, "", Options{
		ProbePQC: true,
		Timeout:  200 * time.Millisecond,
	})
	if out.Pass1.Status != "tls_alert" {
		t.Fatalf("expected Pass1 tls_alert from SecP384r1MLKEM1024-only server, got %+v", out.Pass1)
	}
	if forwardedSmallPQC.Load() == 0 {
		t.Fatal("expected smaller PQC groups (<1700B) to reach backend and elicit alert 40")
	}
	if out.Pass2 == nil || out.Pass2.ControlProbe == nil || !out.Pass2.ControlProbe.Executed {
		t.Fatalf("expected ControlProbe.Executed == true despite smaller PQC group alert 40, got %+v", out.Pass2)
	}
	if out.Pass2.MiddleboxVerdict != "middlebox_mtu_intolerance" {
		t.Fatalf("expected middlebox_mtu_intolerance, got %q (%+v)", out.Pass2.MiddleboxVerdict, out.Pass2)
	}
	g := grade.Evaluate(&schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: detect.ProtocolTLS},
		Pass1Classical: out.Pass1,
		Pass2PQC:       out.Pass2,
		Certificates:   out.Certs,
	})
	if g.MiddleboxStatus != "middlebox_mtu_intolerance" || g.PQCReadiness != grade.ReadinessBlockedMB {
		t.Fatalf("expected MiddleboxStatus==middlebox_mtu_intolerance and PQCReadiness==BLOCKED_MIDDLEBOX, got %+v", g)
	}
}

func TestProbeSecondaryCNSA2MTUMiddleboxRunsControlProbe(t *testing.T) {
	// R4-P2-04: TLS 1.3 server supporting X25519MLKEM768 + SecP384r1MLKEM1024 + X25519 behind a
	// ~1650B MTU blackhole proxy passes Pass 1 (~300B X25519) and Pass 2 (~1500B X25519MLKEM768),
	// then enters the secondary CNSA 2.0 probe loop where ~1850B SecP384r1MLKEM1024 / ~1750B
	// MLKEM1024 and the padded ControlProbe are dropped -> BLOCKED_MIDDLEBOX.
	cert := makeECDSACert(t)
	backend, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, aerr := backend.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	const mtuLimit = 1650
	var forwardedPass2 atomic.Int32
	var droppedOversized atomic.Int32
	go func() {
		for {
			c, aerr := proxy.Accept()
			if aerr != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				_ = client.SetDeadline(time.Now().Add(2 * time.Second))
				up, derr := net.DialTimeout("tcp", backend.Addr().String(), time.Second)
				if derr != nil {
					return
				}
				defer up.Close()
				_ = up.SetDeadline(time.Now().Add(2 * time.Second))
				go io.Copy(client, up)

				for {
					var hdr [5]byte
					if _, rerr := io.ReadFull(client, hdr[:]); rerr != nil {
						return
					}
					recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
					body := make([]byte, recLen)
					if _, rerr := io.ReadFull(client, body); rerr != nil {
						return
					}
					if 5+recLen > mtuLimit {
						droppedOversized.Add(1)
						var sink [64]byte
						for {
							if _, rerr := client.Read(sink[:]); rerr != nil {
								return
							}
						}
					}
					if hdr[0] == 0x16 && 5+recLen > 1200 {
						forwardedPass2.Add(1)
					}
					if _, werr := up.Write(hdr[:]); werr != nil {
						return
					}
					if _, werr := up.Write(body); werr != nil {
						return
					}
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(proxy.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, "", Options{
		ProbePQC: true,
		Timeout:  250 * time.Millisecond,
	})
	if out.Pass1.Status != "ok" {
		t.Fatalf("expected Pass1 ok, got %+v", out.Pass1)
	}
	if out.Pass2 == nil || out.Pass2.Status != "ok" {
		t.Fatalf("expected Pass2 main handshake ok, got %+v", out.Pass2)
	}
	if out.Pass2.NegotiatedCurveID != "X25519MLKEM768" {
		t.Fatalf("expected Pass2 main handshake to negotiate X25519MLKEM768 before secondary CNSA 2.0 probe, got %q", out.Pass2.NegotiatedCurveID)
	}
	if forwardedPass2.Load() == 0 {
		t.Fatal("expected ~1500B Pass 2 ClientHello to pass 1650B MTU proxy and reach backend")
	}
	if droppedOversized.Load() < 3 {
		t.Fatalf("expected oversized secondary CNSA 2.0 (2 curves) and ControlProbe ClientHellos dropped, got %d", droppedOversized.Load())
	}
	if out.Pass2.ClientHelloBytes <= mtuLimit {
		t.Fatalf("expected ClientHelloBytes updated to blocked secondary probe (>%d), got %d", mtuLimit, out.Pass2.ClientHelloBytes)
	}
	if out.Pass2.ControlProbe == nil || !out.Pass2.ControlProbe.Executed {
		t.Fatalf("expected ControlProbe.Executed == true on secondary CNSA 2.0 transport drop, got %+v", out.Pass2)
	}
	if out.Pass2.ControlProbe.PaddedBytes < out.Pass2.ClientHelloBytes {
		t.Fatalf("expected ControlProbe.PaddedBytes (%d) >= ClientHelloBytes (%d)", out.Pass2.ControlProbe.PaddedBytes, out.Pass2.ClientHelloBytes)
	}
	if out.Pass2.MiddleboxVerdict != "middlebox_mtu_intolerance" {
		t.Fatalf("expected middlebox_mtu_intolerance, got %q (%+v)", out.Pass2.MiddleboxVerdict, out.Pass2)
	}
	g := grade.Evaluate(&schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: detect.ProtocolTLS},
		Pass1Classical: out.Pass1,
		Pass2PQC:       out.Pass2,
		Certificates:   out.Certs,
	})
	if g.MiddleboxStatus != "middlebox_mtu_intolerance" || g.PQCReadiness != grade.ReadinessBlockedMB || g.CNSA2Compliant {
		t.Fatalf("expected MiddleboxStatus==middlebox_mtu_intolerance and PQCReadiness==BLOCKED_MIDDLEBOX, got %+v", g)
	}

	// Negative control: normal TLS 1.3 servers lacking ML-KEM-1024 reply with tls_alert
	// and must NOT execute ControlProbe or mark middlebox interference.
	for _, tc := range []struct {
		name   string
		curves []tls.CurveID
	}{
		{"x25519_only", []tls.CurveID{tls.X25519}},
		{"x25519mlkem768_and_x25519", []tls.CurveID{tls.X25519MLKEM768, tls.X25519}},
	} {
		t.Run("no_false_middlebox_"+tc.name, func(t *testing.T) {
			srv, lerr := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
				Certificates:     []tls.Certificate{cert},
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: tc.curves,
			})
			if lerr != nil {
				t.Fatal(lerr)
			}
			defer srv.Close()
			go func() {
				for {
					c, aerr := srv.Accept()
					if aerr != nil {
						return
					}
					go func(conn net.Conn) {
						defer conn.Close()
						_ = conn.(*tls.Conn).Handshake()
					}(c)
				}
			}()
			cHost, cPortStr, _ := net.SplitHostPort(srv.Addr().String())
			cPort, _ := strconv.Atoi(cPortStr)
			cOut := Probe(context.Background(), cHost, cPort, "", Options{
				ProbePQC: true,
				Timeout:  2 * time.Second,
			})
			if cOut.Pass2 == nil || cOut.Pass2.Status != "ok" {
				t.Fatalf("%s: expected Pass2 ok, got %+v", tc.name, cOut.Pass2)
			}
			if cOut.Pass2.ControlProbe != nil {
				t.Fatalf("%s: server replying with tls_alert must not run ControlProbe, got %+v", tc.name, cOut.Pass2.ControlProbe)
			}
			if cOut.Pass2.MiddleboxVerdict != "none" {
				t.Fatalf("%s: expected MiddleboxVerdict=='none', got %q", tc.name, cOut.Pass2.MiddleboxVerdict)
			}
		})
	}
}

func TestProbePQCOnlyFallbackCNSA2MTUBlackholeRunsControlProbe(t *testing.T) {
	// R5A-P1-04: PQC-only TLS 1.3 server supporting {SecP384r1MLKEM1024, X25519MLKEM768} behind
	// a 1650B MTU blackhole proxy:
	// - Pass 1 classical (~300B) reaches server -> tls_alert (no classical groups)
	// - PQC-only fallback SecP384r1MLKEM1024 (~1850B) & MLKEM1024 (~1750B) -> blackholed (timeout)
	// - PQC-only fallback X25519MLKEM768 (~1500B) -> passes proxy & succeeds
	// Probe must preserve the prior CNSA 2.0 transport failure, mark CNSA2KEXProbeCurveID=="unsupported",
	// execute ControlProbe (~1850B -> blackholed), and classify BLOCKED_MIDDLEBOX.
	cert := makeECDSACert(t)
	backend, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, aerr := backend.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	const mtuLimit = 1650
	var droppedOversized atomic.Int32
	var forwardedHybrid atomic.Int32
	go func() {
		for {
			c, aerr := proxy.Accept()
			if aerr != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				_ = client.SetDeadline(time.Now().Add(2 * time.Second))
				up, derr := net.DialTimeout("tcp", backend.Addr().String(), time.Second)
				if derr != nil {
					return
				}
				defer up.Close()
				_ = up.SetDeadline(time.Now().Add(2 * time.Second))
				go io.Copy(client, up)

				for {
					var hdr [5]byte
					if _, rerr := io.ReadFull(client, hdr[:]); rerr != nil {
						return
					}
					recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
					body := make([]byte, recLen)
					if _, rerr := io.ReadFull(client, body); rerr != nil {
						return
					}
					if 5+recLen > mtuLimit {
						droppedOversized.Add(1)
						var sink [64]byte
						for {
							if _, rerr := client.Read(sink[:]); rerr != nil {
								return
							}
						}
					}
					if hdr[0] == 0x16 && 5+recLen > 1200 {
						forwardedHybrid.Add(1)
					}
					if _, werr := up.Write(hdr[:]); werr != nil {
						return
					}
					if _, werr := up.Write(body); werr != nil {
						return
					}
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(proxy.Addr().String())
	port, _ := strconv.Atoi(portStr)
	out := Probe(context.Background(), host, port, "", Options{
		ProbePQC: true,
		Timeout:  250 * time.Millisecond,
	})
	if out.Pass1.Status != "ok" {
		t.Fatalf("expected Pass1 ok after PQC-only fallback, got %+v", out.Pass1)
	}
	if out.Pass2 == nil || out.Pass2.Status != "ok" {
		t.Fatalf("expected Pass2 ok after X25519MLKEM768 succeeded, got %+v", out.Pass2)
	}
	if out.Pass2.NegotiatedCurveID != "X25519MLKEM768" {
		t.Fatalf("expected NegotiatedCurveID==X25519MLKEM768, got %q", out.Pass2.NegotiatedCurveID)
	}
	if out.Pass2.CNSA2KEXProbeCurveID != "unsupported" {
		t.Fatalf("expected CNSA2KEXProbeCurveID==unsupported, got %q", out.Pass2.CNSA2KEXProbeCurveID)
	}
	if out.Pass2.ClientHelloBytes <= mtuLimit {
		t.Fatalf("expected ClientHelloBytes > %d, got %d", mtuLimit, out.Pass2.ClientHelloBytes)
	}
	if forwardedHybrid.Load() == 0 {
		t.Fatal("expected ~1500B X25519MLKEM768 ClientHello to pass 1650B MTU proxy")
	}
	if droppedOversized.Load() < 3 {
		t.Fatalf("expected oversized CNSA 2.0 (2 curves) and ControlProbe ClientHellos dropped, got %d", droppedOversized.Load())
	}
	if out.Pass2.ControlProbe == nil || !out.Pass2.ControlProbe.Executed {
		t.Fatalf("expected ControlProbe.Executed==true, got %+v", out.Pass2)
	}
	if out.Pass2.MiddleboxVerdict != "middlebox_mtu_intolerance" {
		t.Fatalf("expected middlebox_mtu_intolerance, got %q (%+v)", out.Pass2.MiddleboxVerdict, out.Pass2)
	}
	g := grade.Evaluate(&schema.ScanRecord{
		Target:         schema.TargetInfo{Protocol: detect.ProtocolTLS},
		Pass1Classical: out.Pass1,
		Pass2PQC:       out.Pass2,
		Certificates:   out.Certs,
	})
	if g.MiddleboxStatus != "middlebox_mtu_intolerance" || g.PQCReadiness != grade.ReadinessBlockedMB || g.CNSA2Compliant {
		t.Fatalf("expected MiddleboxStatus==middlebox_mtu_intolerance and PQCReadiness==BLOCKED_MIDDLEBOX, got %+v", g)
	}

	// Negative control: normal PQC-only X25519MLKEM768 server replying with tls_alert to
	// SecP384r1MLKEM1024/MLKEM1024 must NOT execute ControlProbe.
	directSrv, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer directSrv.Close()
	go func() {
		for {
			c, aerr := directSrv.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	dHost, dPortStr, _ := net.SplitHostPort(directSrv.Addr().String())
	dPort, _ := strconv.Atoi(dPortStr)
	dOut := Probe(context.Background(), dHost, dPort, "", Options{
		ProbePQC: true,
		Timeout:  2 * time.Second,
	})
	if dOut.Pass2 == nil || dOut.Pass2.Status != "ok" {
		t.Fatalf("direct X25519MLKEM768-only: expected Pass2 ok, got %+v", dOut.Pass2)
	}
	if dOut.Pass2.CNSA2KEXProbeCurveID != "unsupported" {
		t.Fatalf("direct X25519MLKEM768-only: expected CNSA2KEXProbeCurveID==unsupported, got %q", dOut.Pass2.CNSA2KEXProbeCurveID)
	}
	if dOut.Pass2.ControlProbe != nil {
		t.Fatalf("direct X25519MLKEM768-only replying with tls_alert must not run ControlProbe, got %+v", dOut.Pass2.ControlProbe)
	}
	if dOut.Pass2.MiddleboxVerdict != "none" {
		t.Fatalf("direct X25519MLKEM768-only: expected MiddleboxVerdict=='none', got %q", dOut.Pass2.MiddleboxVerdict)
	}
}

// fragmentingTLSRecordConn embeds net.Conn and, on Write(p) where len(p) > 1029 and p[0] == 0x16,
// splits the single TLS handshake record p[5:5+recLen] into two valid 0x16 TLS records of 1000 bytes
// and recLen-1000 bytes, writing both to the underlying net.Conn.
type fragmentingTLSRecordConn struct {
	net.Conn
	totalBytesWritten int
	fragmentsSent     int
}

func (f *fragmentingTLSRecordConn) Write(p []byte) (n int, err error) {
	if len(p) > 1029 && p[0] == 0x16 {
		recLen := int(binary.BigEndian.Uint16(p[3:5]))
		if 5+recLen == len(p) {
			// Split the handshake payload into two 0x16 records.
			firstBody := p[5 : 5+1000]
			secondBody := p[5+1000 : 5+recLen]

			// Write first record: 5-byte header + 1000 bytes body.
			hdr1 := make([]byte, 5)
			hdr1[0] = 0x16
			hdr1[1] = p[1]
			hdr1[2] = p[2]
			binary.BigEndian.PutUint16(hdr1[3:5], uint16(len(firstBody)))
			_, err = f.Conn.Write(hdr1)
			if err != nil {
				return n, err
			}
			n1, err := f.Conn.Write(firstBody)
			n += n1
			if err != nil {
				return n, err
			}

			// Write second record: 5-byte header + remaining bytes body.
			hdr2 := make([]byte, 5)
			hdr2[0] = 0x16
			hdr2[1] = p[1]
			hdr2[2] = p[2]
			binary.BigEndian.PutUint16(hdr2[3:5], uint16(len(secondBody)))
			_, err = f.Conn.Write(hdr2)
			if err != nil {
				return n, err
			}
			n2, err := f.Conn.Write(secondBody)
			n += n2
			if err != nil {
				return n, err
			}

			f.totalBytesWritten += len(p)
			f.fragmentsSent += 2
			return len(p), nil
		}
	}
	n, err = f.Conn.Write(p)
	f.totalBytesWritten += n
	return n, err
}

func TestServeMockTLSAlertLargeMLKEM1024AndMultiRecord50Iterations(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	alertCodes := []uint8{40, 70, 255}
	alertCh := make(chan uint8, 256)
	defer close(alertCh)

	go func() {
		for code := range alertCh {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveMockTLSAlert(c, 0x02, code)
		}
	}()

	t.Run("mlkem1024_and_multirecord_50_iterations", func(t *testing.T) {
		ctx := context.Background()
		var extractedCodes []uint8

		for iter := 0; iter < 50; iter++ {
			wantCode := alertCodes[iter%3]
			alertCh <- wantCode

			// Subtest a: Single-record >2,000B ML-KEM-1024 ClientHello via dialTLS.
			largeMLKEMCfg := &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
				MaxVersion:         tls.VersionTLS13,
				ServerName:         "cnsa2-" + strings.Repeat("a", 55) + "." + strings.Repeat("b", 55) + ".example",
				NextProtos:         []string{"h2", "http/1.1", "pqcmap-cnsa2-" + strings.Repeat("p", 120)},
				CurvePreferences:   []tls.CurveID{tls.SecP384r1MLKEM1024},
			}
			_, _, chBytes, derr := dialTLS(ctx, &net.Dialer{}, ln.Addr().String(), largeMLKEMCfg, 2*time.Second)

			if chBytes < 2000 {
				t.Fatalf("iter %d: expected chBytes >= 2000, got %d", iter, chBytes)
			}
			if classifyTLSErr(derr) != "tls_alert" {
				t.Fatalf("iter %d: expected classifyTLSErr == 'tls_alert', got %q (%v)", iter, classifyTLSErr(derr), derr)
			}
			gotCode, ok := extractTLSAlert(derr)
			if !ok {
				t.Fatalf("iter %d: expected extractTLSAlert to return true, got false (%v)", iter, derr)
			}
			if gotCode != wantCode {
				t.Fatalf("iter %d: expected alert code %d, got %d", iter, wantCode, gotCode)
			}
			extractedCodes = append(extractedCodes, gotCode)

			// Subtest b: Multi-record >2,000B ML-KEM-1024 ClientHello via fragmentingTLSRecordConn.
			alertCh <- wantCode
			fragConn := &fragmentingTLSRecordConn{}
			var herr error
			func() {
				rawConn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
				if err != nil {
					herr = err
					return
				}
				_ = rawConn.SetDeadline(time.Now().Add(2 * time.Second))
				fragConn.Conn = rawConn

				hctx, hcancel := context.WithTimeout(ctx, 2*time.Second)
				defer hcancel()
				tlsConn := tls.Client(fragConn, largeMLKEMCfg.Clone())
				herr = tlsConn.HandshakeContext(hctx)
				_ = tlsConn.Close()
			}()

			if fragConn.totalBytesWritten < 2000 {
				t.Fatalf("iter %d: expected totalBytesWritten >= 2000, got %d", iter, fragConn.totalBytesWritten)
			}
			if fragConn.fragmentsSent < 2 {
				t.Fatalf("iter %d: expected fragmentsSent >= 2, got %d", iter, fragConn.fragmentsSent)
			}
			if classifyTLSErr(herr) != "tls_alert" {
				t.Fatalf("iter %d: expected classifyTLSErr == 'tls_alert', got %q (%v)", iter, classifyTLSErr(herr), herr)
			}
			gotCode, ok = extractTLSAlert(herr)
			if !ok {
				t.Fatalf("iter %d: expected extractTLSAlert to return true, got false (%v)", iter, herr)
			}
			if gotCode != wantCode {
				t.Fatalf("iter %d: expected alert code %d, got %d", iter, wantCode, gotCode)
			}
			extractedCodes = append(extractedCodes, gotCode)
		}

		// Verify all three codes (40, 70, 255) were extracted across the 50 iterations with 0 resets.
		var codeCounts [256]int
		for _, code := range extractedCodes {
			codeCounts[code]++
		}
		if codeCounts[40] == 0 || codeCounts[70] == 0 || codeCounts[255] == 0 {
			t.Fatalf("expected all alert codes 40, 70, 255 to be extracted, got counts: 40=%d, 70=%d, 255=%d", codeCounts[40], codeCounts[70], codeCounts[255])
		}
	})

	t.Run("peer_keeps_socket_open_bounded_drain", func(t *testing.T) {
		srvLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer srvLn.Close()

		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			c, err := srvLn.Accept()
			if err != nil {
				return
			}
			serveMockTLSAlert(c, 0x02, 40)
		}()

		client, err := net.DialTimeout("tcp", srvLn.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))

		// Build a 2400-byte padded ClientHello.
		helloPayload, err := BuildPaddedClientHello("localhost", 2400)
		if err != nil {
			t.Fatal(err)
		}

		// Split its payload rec[5:] across two 0x16 TLS records (1000B + 1395B).
		payload := helloPayload[5:]
		firstPart := payload[:1000]
		secondPart := payload[1000:]

		// Write first record.
		hdr1 := make([]byte, 5)
		hdr1[0] = 0x16
		hdr1[1] = helloPayload[1]
		hdr1[2] = helloPayload[2]
		binary.BigEndian.PutUint16(hdr1[3:5], uint16(len(firstPart)))
		_, err = client.Write(hdr1)
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Write(firstPart)
		if err != nil {
			t.Fatal(err)
		}

		// Write second record.
		hdr2 := make([]byte, 5)
		hdr2[0] = 0x16
		hdr2[1] = helloPayload[1]
		hdr2[2] = helloPayload[2]
		binary.BigEndian.PutUint16(hdr2[3:5], uint16(len(secondPart)))
		_, err = client.Write(hdr2)
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Write(secondPart)
		if err != nil {
			t.Fatal(err)
		}

		// Read the 7-byte alert record.
		alertBuf := make([]byte, 7)
		_, err = io.ReadFull(client, alertBuf)
		if err != nil {
			t.Fatal(err)
		}
		wantAlert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40}
		if !bytes.Equal(alertBuf, wantAlert) {
			t.Fatalf("expected alert %v, got %v", wantAlert, alertBuf)
		}

		// Measure start while keeping client open; bound wait with a 2s timer so regressions fail fast.
		start := time.Now()
		waitTimer := time.NewTimer(2 * time.Second)
		defer waitTimer.Stop()
		select {
		case <-srvDone:
		case <-waitTimer.C:
			t.Fatal("timed out after 2s waiting for serveMockTLSAlert bounded drain to finish")
		}

		// Assert bounded drain completes well below server/client 2s+ timeouts (< 1500ms margin for CI -race -p 4).
		if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
			t.Fatalf("expected bounded drain completion under 1500ms, got %v", elapsed)
		}

		// Assert a subsequent client.Read(buf[:]) returns (0, io.EOF) within the 2s deadline.
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1)
		n, err := client.Read(buf)
		if n != 0 || err != io.EOF {
			t.Fatalf("expected (0, io.EOF), got (%d, %v)", n, err)
		}
	})
}
type splitTLSRecordsConn struct {
	net.Conn
}

func (s *splitTLSRecordsConn) Write(p []byte) (int, error) {
	if len(p) > 5 && (p[0] == 0x14 || p[0] == 0x17) {
		offset := 0
		for offset < len(p) {
			if offset+5 > len(p) {
				break
			}
			recLen := int(p[offset+3])<<8 | int(p[offset+4])
			if offset+5+recLen > len(p) {
				break
			}
			rec := make([]byte, 5+recLen)
			copy(rec, p[offset:offset+5+recLen])
			if _, err := s.Conn.Write(rec); err != nil {
				return offset, err
			}
			offset += 5 + recLen
		}
		if offset < len(p) {
			n, err := s.Conn.Write(p[offset:])
			return offset + n, err
		}
		return offset, nil
	}
	return s.Conn.Write(p)
}

func TestProbeStrict0x1302CNSA2Ready50IterationsZeroResets(t *testing.T) {
	cert, roots := makeMLDSAChain(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go serveStrict0x1302TLS13Conn(t, c, cert)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	t.Run("live_probe_50_iterations_cnsa2_ready", func(t *testing.T) {
		for iter := 0; iter < 50; iter++ {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			out := Probe(ctx, host, port, "localhost", Options{
				ProbePQC: true,
				RootCAs:  roots,
				Timeout:  3 * time.Second,
			})
			cancel()
			if out.Pass1.Status != "ok" {
				t.Fatalf("iter %d: expected Pass1.Status ok, got %s", iter, out.Pass1.Status)
			}
			if out.Pass2 == nil || out.Pass2.Status != "ok" {
				t.Fatalf("iter %d: expected Pass2.Status ok, got %+v", iter, out.Pass2)
			}
			if out.Pass2.NegotiatedCipherSuite != "TLS_AES_256_GCM_SHA384" {
				t.Fatalf("iter %d: expected TLS_AES_256_GCM_SHA384, got %s", iter, out.Pass2.NegotiatedCipherSuite)
			}
			if !out.Pass2.CNSA2KEXSupported {
				t.Fatalf("iter %d: expected CNSA2KEXSupported true", iter)
			}
			if out.Pass2.AES256GCMSupported == nil || !*out.Pass2.AES256GCMSupported {
				t.Fatalf("iter %d: expected AES256GCMSupported true", iter)
			}
			g := grade.Evaluate(&schema.ScanRecord{
				Target:         schema.TargetInfo{Protocol: detect.ProtocolTLS},
				Pass1Classical: out.Pass1,
				Pass2PQC:       out.Pass2,
				Certificates:   out.Certs,
			})
			if g.PQCReadiness != grade.ReadinessCNSA20 {
				t.Fatalf("iter %d: expected PQCReadiness CNSA2_0_READY, got %v", iter, g.PQCReadiness)
			}
			if !g.CNSA2Compliant {
				t.Fatalf("iter %d: expected CNSA2Compliant true", iter)
			}
			if len(g.CNSA2Gaps) != 0 {
				t.Fatalf("iter %d: expected zero CNSA2Gaps, got %d", iter, len(g.CNSA2Gaps))
			}
		}
	})

	t.Run("split_ccs_finished_closenotify_50_iterations_zero_resets", func(t *testing.T) {
		for iter := 0; iter < 50; iter++ {
			rawConn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatalf("iter %d: dial failed: %v", iter, err)
			}
			_ = rawConn.SetDeadline(time.Now().Add(2 * time.Second))
			splitConn := &splitTLSRecordsConn{Conn: rawConn}
			hctx, hcancel := context.WithTimeout(context.Background(), 2*time.Second)
			tlsConn := tls.Client(splitConn, &tls.Config{
				ServerName:         "localhost",
				RootCAs:            roots,
				MinVersion:         tls.VersionTLS13,
				MaxVersion:         tls.VersionTLS13,
				CipherSuites:       []uint16{tls.TLS_AES_256_GCM_SHA384},
				CurvePreferences:   []tls.CurveID{tls.SecP384r1MLKEM1024},
			})
			err = tlsConn.HandshakeContext(hctx)
			hcancel()
			if err != nil {
				t.Fatalf("iter %d: handshake failed: %v", iter, err)
			}
			buf := make([]byte, 1)
			_ = tlsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, readErr := tlsConn.Read(buf)
			if n != 0 || readErr != io.EOF {
				t.Fatalf("iter %d: expected (0, io.EOF), got (%d, %v)", iter, n, readErr)
			}
			if closeErr := tlsConn.Close(); closeErr != nil {
				t.Fatalf("iter %d: close failed: %v", iter, closeErr)
			}
		}
	})
}
