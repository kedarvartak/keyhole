package main

// http2.go — reassemble the decrypted application_data into HTTP/2 messages.
// This is the last job tshark did: parse HTTP/2 frames, run HPACK to recover the
// headers, and stitch DATA frames back into request/response bodies. HPACK is
// stateful per direction, so each direction gets its own decoder.

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"io"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/net/http2/hpack"
)

const clientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// HTTP/2 frame types we care about.
const (
	frameData         = 0x0
	frameHeaders      = 0x1
	frameContinuation = 0x9
)

// frame flags.
const (
	flagEndStream  = 0x1
	flagEndHeaders = 0x4
	flagPadded     = 0x8
	flagPriority   = 0x20
)

// Message is one reassembled HTTP/2 stream's worth of headers + body.
type Message struct {
	StreamID uint32
	Headers  []hpack.HeaderField
	Body     []byte
}

// parseHTTP2 decodes one direction. isClient controls whether we expect (and
// skip) the connection preface.
func parseHTTP2(stream []byte, isClient bool) []*Message {
	if isClient && bytes.HasPrefix(stream, []byte(clientPreface)) {
		stream = stream[len(clientPreface):]
	}

	dec := hpack.NewDecoder(4096, nil)
	byStream := map[uint32]*Message{}
	var order []uint32
	var headerBuf []byte // accumulates HEADERS+CONTINUATION until END_HEADERS
	var headerStream uint32

	get := func(id uint32) *Message {
		m := byStream[id]
		if m == nil {
			m = &Message{StreamID: id}
			byStream[id] = m
			order = append(order, id)
		}
		return m
	}

	for len(stream) >= 9 {
		length := int(stream[0])<<16 | int(stream[1])<<8 | int(stream[2])
		ftype := stream[3]
		flags := stream[4]
		streamID := binary.BigEndian.Uint32(stream[5:9]) & 0x7fffffff
		if 9+length > len(stream) {
			break // frame truncated by a capture gap
		}
		payload := stream[9 : 9+length]
		stream = stream[9+length:]

		switch ftype {
		case frameHeaders:
			block := payload
			if flags&flagPadded != 0 && len(block) > 0 {
				block = block[1:] // skip pad-length byte (trailing pad ignored)
			}
			if flags&flagPriority != 0 && len(block) >= 5 {
				block = block[5:] // skip stream dependency + weight
			}
			headerBuf = append(headerBuf[:0], block...)
			headerStream = streamID
			if flags&flagEndHeaders != 0 {
				if hf, err := dec.DecodeFull(headerBuf); err == nil {
					get(headerStream).Headers = hf
				}
				headerBuf = headerBuf[:0]
			}

		case frameContinuation:
			headerBuf = append(headerBuf, payload...)
			if flags&flagEndHeaders != 0 {
				if hf, err := dec.DecodeFull(headerBuf); err == nil {
					get(headerStream).Headers = hf
				}
				headerBuf = headerBuf[:0]
			}

		case frameData:
			data := payload
			if flags&flagPadded != 0 && len(data) > 0 {
				padLen := int(data[0])
				data = data[1:]
				if padLen <= len(data) {
					data = data[:len(data)-padLen]
				}
			}
			m := get(streamID)
			m.Body = append(m.Body, data...)
		}
	}

	out := make([]*Message, 0, len(order))
	for _, id := range order {
		m := byStream[id]
		m.Body = maybeDecompress(m)
		out = append(out, m)
	}
	return out
}

// maybeDecompress undoes content-encoding so bodies are readable. SSE streams
// are usually uncompressed, but JSON requests/responses may be gzip/deflate.
func maybeDecompress(m *Message) []byte {
	enc := headerValue(m.Headers, "content-encoding")
	switch enc {
	case "gzip":
		if r, err := gzip.NewReader(bytes.NewReader(m.Body)); err == nil {
			if b, err := io.ReadAll(r); err == nil {
				return b
			}
		}
	case "deflate":
		if r, err := zlib.NewReader(bytes.NewReader(m.Body)); err == nil {
			if b, err := io.ReadAll(r); err == nil {
				return b
			}
		}
	case "br": // Cloudflare serves claude.ai responses brotli-compressed
		if b, err := io.ReadAll(brotli.NewReader(bytes.NewReader(m.Body))); err == nil && len(b) > 0 {
			return b
		}
	case "zstd": // some claude.ai API JSON responses
		if dec, err := zstd.NewReader(nil); err == nil {
			defer dec.Close()
			if b, err := dec.DecodeAll(m.Body, nil); err == nil && len(b) > 0 {
				return b
			}
		}
	}
	return m.Body
}

func headerValue(hs []hpack.HeaderField, name string) string {
	for _, h := range hs {
		if h.Name == name {
			return h.Value
		}
	}
	return ""
}
