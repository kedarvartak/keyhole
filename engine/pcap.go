package main

// pcap.go — read a classic libpcap file and pull out TCP segments, with no
// external capture library. This replaces the "read the .pcap" job that tshark
// did. It understands the link-layer types that `tcpdump -i any` actually
// emits (LINUX_SLL / LINUX_SLL2) plus plain Ethernet and raw IP, so the files
// produced by capture-keylog.sh decode without Wireshark installed.

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
)

// Segment is one TCP payload-bearing packet, normalised to host-independent
// fields. Direction is implied by (Src*, Dst*).
type Segment struct {
	SrcIP   string
	DstIP   string
	SrcPort uint16
	DstPort uint16
	Seq     uint32
	Payload []byte
}

// link-layer types we handle (DLT_* / LINKTYPE_* values).
const (
	dltNull   = 0   // BSD loopback: 4-byte family header
	dltEN10MB = 1   // Ethernet
	dltRaw    = 101 // raw IP
	dltLinuxSLL  = 113 // tcpdump -i any (libpcap < 1.10)
	dltLinuxSLL2 = 276 // tcpdump -i any (libpcap >= 1.10) — the common case now
)

// readPcap parses a classic pcap file into TCP segments. Returns a clear error
// for the formats we don't handle (e.g. pcapng) rather than silent garbage.
func readPcap(path string) ([]Segment, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) < 24 {
		return nil, fmt.Errorf("file too short to be a pcap")
	}

	magic := binary.BigEndian.Uint32(raw[0:4])
	var bo binary.ByteOrder
	switch magic {
	case 0xa1b2c3d4, 0xa1b23c4d: // micro / nano seconds, big-endian
		bo = binary.BigEndian
	case 0xd4c3b2a1, 0x4d3cb2a1: // little-endian variants
		bo = binary.LittleEndian
	case 0x0a0d0d0a:
		return nil, fmt.Errorf("this is a pcapng file; capture to classic pcap " +
			"(tcpdump writes classic by default; on Windows use `pktmon etl2pcap`)")
	default:
		return nil, fmt.Errorf("not a pcap file (magic %08x)", magic)
	}

	linkType := bo.Uint32(raw[20:24])
	var segs []Segment
	off := 24 // past the global header
	for off+16 <= len(raw) {
		inclLen := int(bo.Uint32(raw[off+8 : off+12]))
		off += 16
		if inclLen < 0 || off+inclLen > len(raw) {
			break // truncated final record
		}
		frame := raw[off : off+inclLen]
		off += inclLen
		if seg, ok := parseFrame(linkType, frame); ok {
			segs = append(segs, seg)
		}
	}
	return segs, nil
}

// parseFrame strips the link layer, then IP, then TCP. Returns ok=false for
// anything that isn't a TCP segment (ARP, UDP, etc.) — those are simply skipped.
func parseFrame(linkType uint32, b []byte) (Segment, bool) {
	var l3 []byte
	var etherType uint16
	switch linkType {
	case dltEN10MB:
		if len(b) < 14 {
			return Segment{}, false
		}
		etherType = binary.BigEndian.Uint16(b[12:14])
		l3 = b[14:]
		for etherType == 0x8100 || etherType == 0x88a8 { // VLAN tag(s)
			if len(l3) < 4 {
				return Segment{}, false
			}
			etherType = binary.BigEndian.Uint16(l3[2:4])
			l3 = l3[4:]
		}
	case dltLinuxSLL:
		if len(b) < 16 {
			return Segment{}, false
		}
		etherType = binary.BigEndian.Uint16(b[14:16])
		l3 = b[16:]
	case dltLinuxSLL2:
		if len(b) < 20 {
			return Segment{}, false
		}
		etherType = binary.BigEndian.Uint16(b[0:2])
		l3 = b[20:]
	case dltRaw:
		l3 = b
		etherType = ipVersionEtherType(b)
	case dltNull:
		if len(b) < 4 {
			return Segment{}, false
		}
		l3 = b[4:]
		etherType = ipVersionEtherType(l3)
	default:
		return Segment{}, false
	}
	return parseIP(etherType, l3)
}

func ipVersionEtherType(b []byte) uint16 {
	if len(b) == 0 {
		return 0
	}
	switch b[0] >> 4 {
	case 4:
		return 0x0800
	case 6:
		return 0x86dd
	}
	return 0
}

func parseIP(etherType uint16, b []byte) (Segment, bool) {
	var srcIP, dstIP net.IP
	var l4 []byte
	switch etherType {
	case 0x0800: // IPv4
		if len(b) < 20 || b[0]>>4 != 4 {
			return Segment{}, false
		}
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl || b[9] != 6 { // proto 6 = TCP
			return Segment{}, false
		}
		srcIP, dstIP = net.IP(b[12:16]), net.IP(b[16:20])
		l4 = b[ihl:]
	case 0x86dd: // IPv6 (no extension-header chasing; covers the common case)
		if len(b) < 40 || b[0]>>4 != 6 || b[6] != 6 {
			return Segment{}, false
		}
		srcIP, dstIP = net.IP(b[8:24]), net.IP(b[24:40])
		l4 = b[40:]
	default:
		return Segment{}, false
	}
	return parseTCP(srcIP.String(), dstIP.String(), l4)
}

func parseTCP(srcIP, dstIP string, b []byte) (Segment, bool) {
	if len(b) < 20 {
		return Segment{}, false
	}
	dataOff := int(b[12]>>4) * 4
	if dataOff < 20 || len(b) < dataOff {
		return Segment{}, false
	}
	payload := b[dataOff:]
	if len(payload) == 0 {
		return Segment{}, false // pure ACK / handshake control — no TLS bytes
	}
	return Segment{
		SrcIP:   srcIP,
		DstIP:   dstIP,
		SrcPort: binary.BigEndian.Uint16(b[0:2]),
		DstPort: binary.BigEndian.Uint16(b[2:4]),
		Seq:     binary.BigEndian.Uint32(b[4:8]),
		Payload: payload,
	}, true
}
