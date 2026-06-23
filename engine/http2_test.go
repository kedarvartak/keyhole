package main

import (
	"testing"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/net/http2/hpack"
)

// maybeDecompress must transparently inflate zstd-encoded bodies (used by some
// claude.ai API JSON responses) while leaving the payload identical.
func TestMaybeDecompressZstd(t *testing.T) {
	want := `{"completion":"the quick brown fox"}`
	enc, _ := zstd.NewWriter(nil)
	compressed := enc.EncodeAll([]byte(want), nil)
	enc.Close()

	m := &Message{
		Headers: []hpack.HeaderField{{Name: "content-encoding", Value: "zstd"}},
		Body:    compressed,
	}
	if got := string(maybeDecompress(m)); got != want {
		t.Fatalf("zstd not inflated: got %q want %q", got, want)
	}

	// An identity (uncompressed) body must pass through unchanged.
	plain := &Message{Body: []byte(want)}
	if got := string(maybeDecompress(plain)); got != want {
		t.Fatalf("identity body altered: %q", got)
	}
}
