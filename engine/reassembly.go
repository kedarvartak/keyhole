package main

// reassembly.go — turn a bag of TCP segments into ordered byte streams, one per
// direction, then pair the two directions into a connection. This is the "follow
// the TCP stream" job tshark did for us.
//
// It is deliberately a simple offline reassembler: sort each direction by
// sequence number (wrap-aware), drop pure retransmits, and stop a stream at the
// first real gap (a missing segment means the TLS framing after it can't be
// trusted). For a clean single-conversation capture that is exactly right; it is
// not a hardened reassembler for adversarial reordering, and it says so.

import "sort"

type dirKey struct {
	srcIP, dstIP   string
	srcPort, dstPort uint16
}

func (d dirKey) reverse() dirKey {
	return dirKey{d.dstIP, d.srcIP, d.dstPort, d.srcPort}
}

// connKey is the direction-independent identity of a connection: the two
// endpoints in a canonical order so both directions hash to the same key.
type connKey struct{ a, b string }

func endpoint(ip string, port uint16) string {
	return ip + ":" + itoa(port)
}

func canonical(d dirKey) connKey {
	s, c := endpoint(d.srcIP, d.srcPort), endpoint(d.dstIP, d.dstPort)
	if s < c {
		return connKey{s, c}
	}
	return connKey{c, s}
}

// Connection holds the assembled bytes of both directions. Which one is the
// client is decided later, by whichever side opens with a ClientHello.
type Connection struct {
	dirA   dirKey
	bytesA []byte
	dirB   dirKey
	bytesB []byte
}

// reassemble groups segments by direction, assembles each, and pairs directions.
func reassemble(segs []Segment) []*Connection {
	byDir := map[dirKey][]Segment{}
	for _, s := range segs {
		k := dirKey{s.SrcIP, s.DstIP, s.SrcPort, s.DstPort}
		byDir[k] = append(byDir[k], s)
	}

	assembled := map[dirKey][]byte{}
	for k, list := range byDir {
		assembled[k] = assembleDir(list)
	}

	conns := map[connKey]*Connection{}
	for k, b := range assembled {
		ck := canonical(k)
		c := conns[ck]
		if c == nil {
			c = &Connection{}
			conns[ck] = c
		}
		if c.bytesA == nil && c.dirA == (dirKey{}) {
			c.dirA, c.bytesA = k, b
		} else {
			c.dirB, c.bytesB = k, b
		}
	}

	out := make([]*Connection, 0, len(conns))
	for _, c := range conns {
		out = append(out, c)
	}
	return out
}

// assembleDir orders one direction's segments by TCP sequence number and
// concatenates them, skipping overlaps and stopping at the first gap.
func assembleDir(list []Segment) []byte {
	if len(list) == 0 {
		return nil
	}
	sort.Slice(list, func(i, j int) bool {
		// wrap-aware "less": treat the 32-bit difference as signed.
		return int32(list[i].Seq-list[j].Seq) < 0
	})

	var buf []byte
	next := list[0].Seq
	for _, s := range list {
		end := s.Seq + uint32(len(s.Payload))
		switch {
		case int32(end-next) <= 0:
			// fully behind us — a retransmit; ignore.
			continue
		case int32(s.Seq-next) > 0:
			// gap: a segment is missing. Stop here; downstream framing would
			// desync if we stitched across the hole.
			return buf
		default:
			// overlap or exact fit: append only the new tail.
			skip := next - s.Seq
			buf = append(buf, s.Payload[skip:]...)
			next = end
		}
	}
	return buf
}

func itoa(p uint16) string {
	if p == 0 {
		return "0"
	}
	var b [5]byte
	i := len(b)
	for p > 0 {
		i--
		b[i] = byte('0' + p%10)
		p /= 10
	}
	return string(b[i:])
}
