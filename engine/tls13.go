package main

// tls13.go — the heart of what tshark did: frame TLS records, derive the
// per-direction keys from the logged traffic secrets, and AEAD-decrypt the
// application data. TLS 1.3 only (the protocol every current Chromium/Electron
// app negotiates with these services).
//
// Why this is tractable without a TLS library: the app already did the
// handshake and key exchange for us and wrote the *traffic secrets* to the
// keylog. We never touch Diffie-Hellman or certificates — we just run the
// final, public key-derivation steps (RFC 8446 §7.3) and decrypt.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"

	"golang.org/x/crypto/chacha20poly1305"
)

// TLS record content types.
const (
	recCCS         = 20
	recAlert       = 21
	recHandshake   = 22
	recApplication = 23
)

// TLS 1.3 cipher suites we support, with their AEAD + hash.
const (
	tlsAES128GCM       = 0x1301
	tlsAES256GCM       = 0x1302
	tlsCHACHA20POLY1305 = 0x1303
)

type record struct {
	contentType byte
	header      []byte // the 5 wire bytes — also the AEAD additional data
	fragment    []byte // ciphertext (incl. tag) for encrypted records
}

// frameRecords splits a reassembled byte stream into TLS records. A short tail
// (a record split by a capture gap) is dropped.
func frameRecords(b []byte) []record {
	var recs []record
	for len(b) >= 5 {
		length := int(binary.BigEndian.Uint16(b[3:5]))
		if 5+length > len(b) {
			break
		}
		recs = append(recs, record{
			contentType: b[0],
			header:      b[0:5],
			fragment:    b[5 : 5+length],
		})
		b = b[5+length:]
	}
	return recs
}

// clientRandomOf returns the 32-byte client_random from a ClientHello stream,
// or nil if this stream doesn't open with one.
func clientRandomOf(recs []record) []byte {
	for _, r := range recs {
		if r.contentType != recHandshake {
			continue
		}
		// handshake msg: type(1) len(3) body...; ClientHello body = version(2)
		// random(32) ...  -> random at fragment[6:38].
		if len(r.fragment) >= 38 && r.fragment[0] == 1 {
			return append([]byte(nil), r.fragment[6:38]...)
		}
		return nil // first handshake msg wasn't a ClientHello
	}
	return nil
}

// cipherSuiteOf returns the negotiated suite from a ServerHello stream.
func cipherSuiteOf(recs []record) (uint16, bool) {
	for _, r := range recs {
		if r.contentType != recHandshake {
			continue
		}
		f := r.fragment
		if len(f) < 39 || f[0] != 2 { // 2 = ServerHello
			return 0, false
		}
		sidLen := int(f[38])
		if len(f) < 41+sidLen {
			return 0, false
		}
		return binary.BigEndian.Uint16(f[39+sidLen : 41+sidLen]), true
	}
	return 0, false
}

// --- key derivation (RFC 8446 §7.3, RFC 5869) ---

func newHash(suite uint16) func() hash.Hash {
	if suite == tlsAES256GCM {
		return sha512.New384 // SHA-384
	}
	return sha256.New // SHA-256 for AES-128-GCM and ChaCha20
}

// hkdfExpand is RFC 5869 HKDF-Expand (the traffic secret already is the PRK).
func hkdfExpand(h func() hash.Hash, prk, info []byte, length int) []byte {
	out := make([]byte, 0, length)
	var t []byte
	for i := byte(1); len(out) < length; i++ {
		m := hmac.New(h, prk)
		m.Write(t)
		m.Write(info)
		m.Write([]byte{i})
		t = m.Sum(nil)
		out = append(out, t...)
	}
	return out[:length]
}

// hkdfExpandLabel is the TLS 1.3 wrapper (RFC 8446 §7.1).
func hkdfExpandLabel(h func() hash.Hash, secret []byte, label string, length int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = append(info, byte(length>>8), byte(length)) // uint16 length
	info = append(info, byte(len(full)))               // label length
	info = append(info, full...)
	info = append(info, 0)                             // empty context
	return hkdfExpand(h, secret, info, length)
}

// aeadFor builds the per-direction AEAD and base IV from a traffic secret.
func aeadFor(suite uint16, secret []byte) (cipher.AEAD, []byte, error) {
	h := newHash(suite)
	var keyLen int
	switch suite {
	case tlsAES128GCM:
		keyLen = 16
	case tlsAES256GCM, tlsCHACHA20POLY1305:
		keyLen = 32
	default:
		return nil, nil, errUnsupportedSuite
	}
	key := hkdfExpandLabel(h, secret, "key", keyLen)
	iv := hkdfExpandLabel(h, secret, "iv", 12)

	var aead cipher.AEAD
	var err error
	if suite == tlsCHACHA20POLY1305 {
		aead, err = chacha20poly1305.New(key)
	} else {
		var block cipher.Block
		if block, err = aes.NewCipher(key); err == nil {
			aead, err = cipher.NewGCM(block)
		}
	}
	return aead, iv, err
}

// dirCipher decrypts one direction's records in order, tracking the two
// independent sequence counters (handshake-secret records vs application-secret
// records). The AEAD tag tells us which secret a record belongs to, so we never
// guess. It returns the concatenated application-data plaintext (the HTTP/2
// stream) for the direction.
type dirCipher struct {
	suite           uint16
	hsAEAD, appAEAD cipher.AEAD
	hsIV, appIV     []byte
	hsSeq, appSeq   uint64

	// diagnostics, filled by decryptStream
	nEncRecords int // encrypted (type-23) records seen
	nAppData    int // decrypted to inner application_data
	nHandshake  int // decrypted under the handshake secret
	nFailed     int // couldn't decrypt with either secret (mismatch/gap)
}

func newDirCipher(suite uint16, handshakeSecret, appSecret []byte) (*dirCipher, error) {
	d := &dirCipher{suite: suite}
	if handshakeSecret != nil {
		a, iv, err := aeadFor(suite, handshakeSecret)
		if err != nil {
			return nil, err
		}
		d.hsAEAD, d.hsIV = a, iv
	}
	if appSecret != nil {
		a, iv, err := aeadFor(suite, appSecret)
		if err != nil {
			return nil, err
		}
		d.appAEAD, d.appIV = a, iv
	}
	return d, nil
}

func nonce(iv []byte, seq uint64) []byte {
	n := append([]byte(nil), iv...)
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], seq)
	for i := 0; i < 8; i++ {
		n[4+i] ^= s[i]
	}
	return n
}

// decryptStream walks every record. Cleartext records (the initial handshake,
// ChangeCipherSpec) are skipped; encrypted records (type 23 on the wire) are
// trial-decrypted with the application secret first, then the handshake secret.
// Only inner content type 23 (application_data) is returned.
func (d *dirCipher) decryptStream(recs []record) []byte {
	var app []byte
	for _, r := range recs {
		if r.contentType != recApplication {
			continue // cleartext handshake / CCS / alert — nothing to decrypt
		}
		d.nEncRecords++
		if pt, ok := d.tryDecrypt(d.appAEAD, d.appIV, &d.appSeq, r); ok {
			if inner, ct := splitInner(pt); ct == recApplication {
				d.nAppData++
				app = append(app, inner...)
			}
			continue
		}
		// not application data — must be a handshake-secret record (Finished,
		// Certificate, …). Advance that counter and discard the contents.
		if _, ok := d.tryDecrypt(d.hsAEAD, d.hsIV, &d.hsSeq, r); ok {
			d.nHandshake++
		} else {
			d.nFailed++
		}
	}
	return app
}

func (d *dirCipher) tryDecrypt(aead cipher.AEAD, iv []byte, seq *uint64, r record) ([]byte, bool) {
	if aead == nil || len(r.fragment) < aead.Overhead() {
		return nil, false
	}
	pt, err := aead.Open(nil, nonce(iv, *seq), r.fragment, r.header)
	if err != nil {
		return nil, false // wrong secret or wrong sequence — tag rejected it
	}
	*seq++
	return pt, true
}

// splitInner strips TLS 1.3 inner padding: trailing zero bytes, then the real
// content type byte, leaving the actual payload.
func splitInner(pt []byte) ([]byte, byte) {
	i := len(pt) - 1
	for i >= 0 && pt[i] == 0 {
		i--
	}
	if i < 0 {
		return nil, 0
	}
	return pt[:i], pt[i]
}
