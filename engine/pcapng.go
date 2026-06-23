package main

// pcapng.go — read the pcapng capture format, which is what Windows
// `pktmon etl2pcap` produces. This lets the same keyhole binary decode Windows
// captures with no Wireshark and no format conversion step.
//
// pcapng is a sequence of blocks, each: Type(4) Length(4) Body Length(4). We
// only need three block types:
//   Section Header Block  (0x0A0D0D0A) — sets byte order via the magic 0x1A2B3C4D
//   Interface Description (0x00000001) — carries the link type per interface
//   Enhanced/Simple Packet(0x06 / 0x03) — the captured frames

import (
	"encoding/binary"
	"fmt"
)

const (
	blkSectionHeader  = 0x0A0D0D0A
	blkInterfaceDesc  = 0x00000001
	blkSimplePacket   = 0x00000003
	blkEnhancedPacket = 0x00000006
	byteOrderMagic    = 0x1A2B3C4D
)

func parsePcapng(raw []byte) ([]Segment, error) {
	var bo binary.ByteOrder
	var linkTypes []uint32 // indexed by interface id, in order of appearance
	var segs []Segment

	for off := 0; off+12 <= len(raw); {
		// The Section Header Block type (0x0A0D0D0A) is byte-order independent
		// (palindromic), so we can find it before knowing endianness.
		if binary.BigEndian.Uint32(raw[off:off+4]) == blkSectionHeader {
			if off+12 > len(raw) {
				break
			}
			switch binary.BigEndian.Uint32(raw[off+8 : off+12]) {
			case byteOrderMagic:
				bo = binary.BigEndian
			case 0x4D3C2B1A:
				bo = binary.LittleEndian
			default:
				return nil, fmt.Errorf("pcapng: bad byte-order magic")
			}
			linkTypes = linkTypes[:0] // new section resets interfaces
		}
		if bo == nil {
			return nil, fmt.Errorf("pcapng: no section header before data")
		}

		btype := bo.Uint32(raw[off : off+4])
		total := int(bo.Uint32(raw[off+4 : off+8]))
		if total < 12 || off+total > len(raw) {
			break // malformed or truncated tail
		}
		body := raw[off+8 : off+total-4] // strip the trailing redundant length

		switch btype {
		case blkInterfaceDesc:
			if len(body) >= 2 {
				linkTypes = append(linkTypes, uint32(bo.Uint16(body[0:2])))
			}
		case blkEnhancedPacket:
			// Interface ID(4) TS_hi(4) TS_lo(4) CapLen(4) OrigLen(4) Data...
			if len(body) >= 20 {
				ifID := int(bo.Uint32(body[0:4]))
				capLen := int(bo.Uint32(body[12:16]))
				if capLen >= 0 && 20+capLen <= len(body) && ifID < len(linkTypes) {
					if seg, ok := parseFrame(linkTypes[ifID], body[20:20+capLen]); ok {
						segs = append(segs, seg)
					}
				}
			}
		case blkSimplePacket:
			// OrigLen(4) Data... ; uses interface 0's link type.
			if len(body) >= 4 && len(linkTypes) > 0 {
				if seg, ok := parseFrame(linkTypes[0], body[4:]); ok {
					segs = append(segs, seg)
				}
			}
		}

		off += total // blocks are padded to a multiple of 4
	}
	return segs, nil
}
