//go:build linux

package main

// capture_linux.go — live packet capture with no tcpdump and no libpcap, using a
// raw AF_PACKET socket directly (via the vendored x/sys/unix). This removes the
// last external runtime dependency: one binary captures *and* decrypts.
//
// It still needs root (the kernel gates raw sockets), so run under sudo. When a
// child command is given, we set SSLKEYLOGFILE in its environment and — if we
// were started via sudo — drop the child back to the invoking user, so a browser
// runs unprivileged while the socket stays root.

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func htons(v uint16) uint16 { return (v << 8) | (v >> 8) }

// liveCapture opens the socket, optionally runs a child command with
// SSLKEYLOGFILE set, captures until the child exits (or Ctrl-C), then decrypts.
func liveCapture(iface string, child []string, keylogPath, filter, savePath string, red *Redactor) error {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return fmt.Errorf("opening raw socket (run with sudo): %w", err)
	}

	// Always keep the raw capture so it can be re-analysed offline without
	// re-capturing (the thing the old tshark script threw away).
	var pcap *os.File
	if savePath != "" {
		if pcap, err = os.Create(savePath); err == nil {
			writePcapHeader(pcap)
			defer pcap.Close()
		}
	}

	if iface != "" && iface != "any" {
		ifi, err := net.InterfaceByName(iface)
		if err != nil {
			unix.Close(fd)
			return fmt.Errorf("interface %q: %w", iface, err)
		}
		ll := &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifi.Index}
		if err := unix.Bind(fd, ll); err != nil {
			unix.Close(fd)
			return fmt.Errorf("bind %s: %w", iface, err)
		}
	}

	var mu sync.Mutex
	var segs []Segment
	var quic int // UDP/443 frames = QUIC/HTTP-3 we can't decode yet
	stop := make(chan struct{})

	go func() {
		buf := make([]byte, 65536)
		for {
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				select {
				case <-stop:
					return // fd closed on shutdown — expected
				default:
					return
				}
			}
			if n <= 0 {
				continue
			}
			if pcap != nil {
				writePcapRecord(pcap, buf[:n])
			}
			// AF_PACKET delivers full link-layer frames; on Ethernet/Wi-Fi NICs
			// that's EN10MB. Copy the payload — buf is reused next read.
			if seg, ok := parseFrame(dltEN10MB, buf[:n]); ok {
				p := make([]byte, len(seg.Payload))
				copy(p, seg.Payload)
				seg.Payload = p
				mu.Lock()
				segs = append(segs, seg)
				mu.Unlock()
			} else if udp443(buf[:n]) {
				mu.Lock()
				quic++
				mu.Unlock()
			}
		}
	}()

	if len(child) > 0 {
		fmt.Fprintf(os.Stderr, "capturing while running: %v\n", child)
		runChild(child, keylogPath)
		time.Sleep(300 * time.Millisecond) // drain in-flight packets after a fast child
	} else {
		fmt.Fprintln(os.Stderr, "capturing… run your app now (with SSLKEYLOGFILE="+keylogPath+"), then press Ctrl-C")
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt)
		<-sig
	}

	close(stop)
	unix.Close(fd) // unblocks Recvfrom
	mu.Lock()
	defer mu.Unlock()
	fmt.Fprintf(os.Stderr, "captured %d TCP segments", len(segs))
	if quic > 0 {
		fmt.Fprintf(os.Stderr, " (+%d UDP/443 QUIC frames — NOT decoded; relaunch the app with --disable-quic)", quic)
	}
	fmt.Fprintln(os.Stderr, "; decrypting…")
	if pcap != nil {
		fmt.Fprintf(os.Stderr, "saved pcap → %s  (re-run offline: ./oximy-decrypt -pcap %s -keylog %s -v)\n",
			savePath, savePath, keylogPath)
	}
	decodeAndPrint(segs, keylogPath, filter, red)
	return nil
}

// classic-pcap writers (EN10MB), so a live capture can be re-analysed via -pcap.
func writePcapHeader(f *os.File) {
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], 65535)
	binary.LittleEndian.PutUint32(h[20:], uint32(dltEN10MB))
	f.Write(h)
}

func writePcapRecord(f *os.File, frame []byte) {
	now := time.Now()
	rec := make([]byte, 16)
	binary.LittleEndian.PutUint32(rec[0:], uint32(now.Unix()))
	binary.LittleEndian.PutUint32(rec[4:], uint32(now.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(rec[8:], uint32(len(frame)))
	binary.LittleEndian.PutUint32(rec[12:], uint32(len(frame)))
	f.Write(rec)
	f.Write(frame)
}

// udp443 reports whether an Ethernet frame is UDP to/from :443 (a QUIC packet).
func udp443(b []byte) bool {
	if len(b) < 14+20+8 || b[12] != 0x08 || b[13] != 0x00 { // not IPv4
		return false
	}
	ip := b[14:]
	if ip[0]>>4 != 4 || ip[9] != 17 { // not UDP
		return false
	}
	ihl := int(ip[0]&0x0f) * 4
	if len(ip) < ihl+4 {
		return false
	}
	l4 := ip[ihl:]
	sp := uint16(l4[0])<<8 | uint16(l4[1])
	dp := uint16(l4[2])<<8 | uint16(l4[3])
	return sp == 443 || dp == 443
}

// daemonCapture runs as a persistent system-wide capture daemon.
// It opens the same raw AF_PACKET socket as liveCapture but never launches a
// child process and never exits until SIGTERM/SIGINT (i.e., systemd stop).
//
// Every `interval` it snapshots the segment buffer, calls decodeAndPrintSeen,
// and records which connections have already been printed — so the same TLS
// handshake is never printed twice across ticks.
//
// The pcap file (savePath) is opened in append mode so that prior captures
// survive a daemon restart without being overwritten.
func daemonCapture(iface, keylogPath, filter, savePath string, interval time.Duration, red *Redactor) error {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return fmt.Errorf("opening raw socket (run with sudo): %w", err)
	}

	var pcap *os.File
	if savePath != "" {
		f, err := os.OpenFile(savePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err == nil {
			// Write the pcap global header only when creating a new file.
			if info, _ := f.Stat(); info.Size() == 0 {
				writePcapHeader(f)
			}
			pcap = f
			defer pcap.Close()
		}
	}

	if iface != "" && iface != "any" {
		ifi, err := net.InterfaceByName(iface)
		if err != nil {
			unix.Close(fd)
			return fmt.Errorf("interface %q: %w", iface, err)
		}
		ll := &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifi.Index}
		if err := unix.Bind(fd, ll); err != nil {
			unix.Close(fd)
			return fmt.Errorf("bind %s: %w", iface, err)
		}
	}

	var mu sync.Mutex
	var segs []Segment
	stop := make(chan struct{})

	// Packet capture goroutine — identical to liveCapture's goroutine.
	go func() {
		buf := make([]byte, 65536)
		for {
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				select {
				case <-stop:
					return
				default:
					return
				}
			}
			if n <= 0 {
				continue
			}
			if pcap != nil {
				writePcapRecord(pcap, buf[:n])
			}
			if seg, ok := parseFrame(dltEN10MB, buf[:n]); ok {
				p := make([]byte, len(seg.Payload))
				copy(p, seg.Payload)
				seg.Payload = p
				mu.Lock()
				segs = append(segs, seg)
				mu.Unlock()
			}
		}
	}()

	fmt.Fprintf(os.Stderr, "oximy daemon running — decoding every %v (SIGTERM to stop)\n", interval)

	seen := map[string]bool{}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	decode := func() {
		mu.Lock()
		snapshot := segs
		// Keep segs rather than clearing it: in-flight HTTP/2 connections whose
		// ClientHello arrived in this window but whose response hasn't yet will
		// get another shot on the next tick. The seen map prevents reprinting
		// completed connections, so we don't pay a correctness cost for keeping them.
		mu.Unlock()
		if len(snapshot) > 0 {
			decodeAndPrintSeen(snapshot, keylogPath, filter, red, seen)
		}
	}

	for {
		select {
		case <-ticker.C:
			decode()
		case <-sig:
			close(stop)
			unix.Close(fd)
			decode() // final pass on whatever was in flight at shutdown
			return nil
		}
	}
}

// runChild launches the app with SSLKEYLOGFILE set, dropping to the sudo-invoking
// user if we're root, and waits for it (or Ctrl-C, which kills it).
func runChild(child []string, keylogPath string) {
	if f, err := os.Create(keylogPath); err == nil {
		f.Close()
		// make it writable by the dropped-privilege child
		os.Chmod(keylogPath, 0o666)
	}

	cmd := exec.Command(child[0], child[1:]...)
	cmd.Env = append(os.Environ(), "SSLKEYLOGFILE="+keylogPath)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr // keep our stdout clean for output

	if uidStr := os.Getenv("SUDO_UID"); uidStr != "" {
		uid, _ := strconv.Atoi(uidStr)
		gid, _ := strconv.Atoi(os.Getenv("SUDO_GID"))
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)},
		}
		if home := sudoUserHome(); home != "" {
			cmd.Env = append(cmd.Env, "HOME="+home)
		}
	}

	done := make(chan struct{})
	go func() { cmd.Run(); close(done) }()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	select {
	case <-done:
	case <-sig:
		if cmd.Process != nil {
			cmd.Process.Kill()
		}
	}
}

func sudoUserHome() string {
	if u := os.Getenv("SUDO_USER"); u != "" {
		return "/home/" + u
	}
	return ""
}
