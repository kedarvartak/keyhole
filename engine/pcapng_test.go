package main

import (
	"encoding/binary"
	"os"
	"testing"
)

// TestParsePcapng builds a minimal little-endian pcapng (the shape pktmon
// emits): Section Header + Interface Description (Ethernet) + one Enhanced
// Packet wrapping an Ethernet/IPv4/TCP frame, and checks we extract the segment.
func TestParsePcapng(t *testing.T) {
	frame := ethIPv4TCP(0xC000, 443, []byte("hello")) // src port 49152 -> 443

	var buf []byte
	buf = append(buf, shb()...)
	buf = append(buf, idb(1 /* EN10MB */)...)
	buf = append(buf, epb(0, frame)...)

	f, _ := os.CreateTemp("", "kh-*.pcapng")
	defer os.Remove(f.Name())
	f.Write(buf)
	f.Close()

	segs, err := readPcap(f.Name())
	if err != nil {
		t.Fatalf("readPcap: %v", err)
	}
	if len(segs) != 1 {
		t.Fatalf("got %d segments, want 1", len(segs))
	}
	if segs[0].DstPort != 443 || segs[0].SrcPort != 0xC000 || string(segs[0].Payload) != "hello" {
		t.Fatalf("bad segment: %+v", segs[0])
	}
}

// --- minimal pcapng block builders (little-endian) ---

func block(btype uint32, body []byte) []byte {
	for len(body)%4 != 0 { // pad body to 4 bytes
		body = append(body, 0)
	}
	total := uint32(12 + len(body))
	b := make([]byte, 0, total)
	b = le32(b, btype)
	b = le32(b, total)
	b = append(b, body...)
	b = le32(b, total)
	return b
}

func shb() []byte {
	var body []byte
	body = le32(body, 0x1A2B3C4D) // byte-order magic
	body = le16(body, 1)          // major
	body = le16(body, 0)          // minor
	body = append(body, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff) // section length: unknown
	return block(0x0A0D0D0A, body)
}

func idb(linkType uint16) []byte {
	var body []byte
	body = le16(body, linkType)
	body = le16(body, 0)     // reserved
	body = le32(body, 65535) // snaplen
	return block(0x00000001, body)
}

func epb(ifID uint32, frame []byte) []byte {
	var body []byte
	body = le32(body, ifID)
	body = le32(body, 0) // ts high
	body = le32(body, 0) // ts low
	body = le32(body, uint32(len(frame)))
	body = le32(body, uint32(len(frame)))
	body = append(body, frame...)
	return block(0x00000006, body)
}

func ethIPv4TCP(srcPort, dstPort uint16, payload []byte) []byte {
	eth := make([]byte, 14)
	eth[12], eth[13] = 0x08, 0x00
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+20+len(payload)))
	ip[9] = 6 // TCP
	copy(ip[12:16], []byte{10, 0, 0, 1})
	copy(ip[16:20], []byte{10, 0, 0, 2})
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:], srcPort)
	binary.BigEndian.PutUint16(tcp[2:], dstPort)
	tcp[12] = 5 << 4
	return append(append(append(eth, ip...), tcp...), payload...)
}

func le16(b []byte, v uint16) []byte { return binary.LittleEndian.AppendUint16(b, v) }
func le32(b []byte, v uint32) []byte { return binary.LittleEndian.AppendUint32(b, v) }
