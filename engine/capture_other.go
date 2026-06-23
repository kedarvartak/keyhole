//go:build !linux

package main

import "fmt"

// liveCapture is Linux-only (it uses a raw AF_PACKET socket). On Windows/macOS,
// capture to a classic pcap with a built-in tool and decode with -pcap:
//   Windows: pktmon start --capture ... ; pktmon etl2pcap
//   macOS:   tcpdump -i any -w out.pcap
func liveCapture(iface string, child []string, keylogPath, filter, savePath string, red *Redactor) error {
	return fmt.Errorf("live -capture is Linux-only; capture to a .pcap " +
		"(Windows: pktmon etl2pcap, macOS: tcpdump) and re-run with -pcap FILE")
}
