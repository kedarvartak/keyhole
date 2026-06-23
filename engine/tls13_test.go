package main

import (
	"encoding/hex"
	"testing"
)

// Vector from RFC 8448 ("Example Handshake Traces", TLS_AES_128_GCM_SHA256):
// from the server handshake traffic secret, the derived write key and iv. If
// our HKDF-Expand-Label matches these, the whole decryption chain is sound.
func TestHKDFExpandLabel_RFC8448(t *testing.T) {
	secret, _ := hex.DecodeString(
		"b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
	wantKey := "3fce516009c21727d0f2e4e86ee403bc"
	wantIV := "5d313eb2671276ee13000b30"

	h := newHash(tlsAES128GCM)
	gotKey := hex.EncodeToString(hkdfExpandLabel(h, secret, "key", 16))
	gotIV := hex.EncodeToString(hkdfExpandLabel(h, secret, "iv", 12))

	if gotKey != wantKey {
		t.Errorf("key: got %s want %s", gotKey, wantKey)
	}
	if gotIV != wantIV {
		t.Errorf("iv: got %s want %s", gotIV, wantIV)
	}
}

// splitInner must strip TLS 1.3 inner padding and surface the real content type.
func TestSplitInner(t *testing.T) {
	in := append([]byte("hello"), 0x17, 0x00, 0x00) // app_data + 2 pad bytes
	body, ct := splitInner(in)
	if string(body) != "hello" || ct != recApplication {
		t.Fatalf("got %q/%d", body, ct)
	}
}
