package main

// oximy-decrypt — capture-then-decrypt with no Wireshark/tshark dependency.
//
//   oximy-decrypt -pcap traffic.pcap -keylog keys.txt [-filter claude]
//
// It reads a classic pcap (e.g. from `tcpdump -i any` or Windows `pktmon`),
// matches each TLS 1.3 connection to the session secrets the app logged via
// SSLKEYLOGFILE, decrypts the application data, and prints the HTTP/2 requests
// and responses. Build once, ship the single binary — nothing else required.

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

var errUnsupportedSuite = errors.New("unsupported cipher suite (TLS 1.3 AES-GCM / ChaCha20 only)")

// verboseDiag turns on per-connection diagnostics (set by -v).
var verboseDiag bool

func main() {
	pcapPath := flag.String("pcap", "", "decode an existing .pcap file")
	capture := flag.Bool("capture", false, "capture live (Linux, needs sudo) instead of -pcap; "+
		"args after -- are run as the app, e.g. -capture -- curl https://claude.ai")
	daemon := flag.Bool("daemon", false, "run as a persistent background daemon (no child process, no exit on Ctrl-C; use with systemd)")
	iface := flag.String("iface", "any", "interface to capture on (with -capture or -daemon)")
	savePath := flag.String("save", "/tmp/ai-capture.pcap", "in -capture mode, also write the raw pcap here for re-analysis")
	keylogPath := flag.String("keylog", "/tmp/ai-sslkeys.log", "path to the SSLKEYLOGFILE")
	filter := flag.String("filter", "", "only print messages whose :authority/host contains this substring")
	noRedact := flag.Bool("no-redact", false, "print auth tokens & cookies in full (DANGER)")
	verbose := flag.Bool("v", false, "per-connection diagnostics (why nothing decoded)")
	interval := flag.Duration("interval", 30*time.Second, "how often to decode and print in -daemon mode")
	flag.Parse()
	verboseDiag = *verbose

	if *pcapPath == "" && !*capture && !*daemon {
		fmt.Fprintln(os.Stderr, "usage:")
		fmt.Fprintln(os.Stderr, "  oximy-decrypt -pcap FILE [-keylog FILE] [-filter STR] [-no-redact]")
		fmt.Fprintln(os.Stderr, "  sudo oximy-decrypt -capture [-filter STR] -- <app> [args...]   (Linux, no tcpdump)")
		fmt.Fprintln(os.Stderr, "  sudo oximy-decrypt -daemon [-interval 30s] [-keylog FILE]       (system-wide, runs until SIGTERM)")
		os.Exit(2)
	}

	red := NewRedactor(*noRedact)

	if *daemon {
		if err := daemonCapture(*iface, *keylogPath, *filter, *savePath, *interval, red); err != nil {
			fatal("%v", err)
		}
		return
	}

	if *capture {
		if err := liveCapture(*iface, flag.Args(), *keylogPath, *filter, *savePath, red); err != nil {
			fatal("%v", err)
		}
		return
	}

	segs, err := readPcap(*pcapPath)
	if err != nil {
		fatal("reading pcap: %v", err)
	}
	decodeAndPrint(segs, *keylogPath, *filter, red)
}

// decodeAndPrintSeen is the daemon variant of decodeAndPrint. It skips any
// connection whose client_random is already in seen (already printed), and adds
// newly printed connections to seen. This prevents the same HTTP/2 connection
// from being printed twice across consecutive decode ticks.
//
// Limitation: only the first decode of each long-lived connection is printed.
// Subsequent requests on the same TLS session are missed until the connection
// closes and a new one opens. Acceptable for v1; a stream-ID watermark would
// fix it in a future iteration.
func decodeAndPrintSeen(segs []Segment, keylogPath, filter string, red *Redactor, seen map[string]bool) {
	kl, err := loadKeylog(keylogPath)
	if err != nil || len(kl) == 0 {
		return // keylog not ready yet — app hasn't started or written keys
	}
	conns := reassemble(segs)
	for _, c := range conns {
		// Identify the connection by its client_random before decrypting.
		recsA, recsB := frameRecords(c.bytesA), frameRecords(c.bytesB)
		cr := clientRandomOf(recsA)
		if cr == nil {
			cr = clientRandomOf(recsB)
		}
		if cr == nil {
			continue
		}
		key := hexEncode(cr)
		if seen[key] {
			continue
		}
		n, _, _ := decryptConnection(c, kl, filter, red)
		if n > 0 {
			seen[key] = true
		}
	}
}

// decodeAndPrint is the shared back half: match the captured segments to the
// logged keys, decrypt, and print. Used by both -pcap and -capture.
func decodeAndPrint(segs []Segment, keylogPath, filter string, red *Redactor) {
	kl, err := loadKeylog(keylogPath)
	if err != nil {
		fatal("reading keylog: %v", err)
	}
	if len(kl) == 0 {
		fatal("keylog %s has no TLS 1.3 secrets — was SSLKEYLOGFILE set before the app started?", keylogPath)
	}

	conns := reassemble(segs)
	printed, withKeys, decoded := 0, 0, 0
	for _, c := range conns {
		n, ok, dec := decryptConnection(c, kl, filter, red)
		printed += n
		if ok {
			withKeys++
		}
		if dec {
			decoded++
		}
	}

	if verboseDiag {
		fmt.Fprintf(os.Stderr,
			"\n[diag] %d TLS connections, %d matched logged keys, %d yielded HTTP/2, %d messages printed; %d keylog entries\n",
			len(conns), withKeys, decoded, printed, len(kl))
	}

	if printed == 0 {
		hintNothing(len(conns), withKeys, decoded)
	}
}

// hintNothing turns "nothing printed" into a specific diagnosis.
func hintNothing(conns, withKeys, decoded int) {
	switch {
	case conns == 0:
		fmt.Fprintln(os.Stderr, "\n(no TCP connections in the capture — was it captured on the right interface? "+
			"if the app used QUIC/HTTP-3, that's UDP and isn't decoded yet — relaunch with --disable-quic)")
	case withKeys == 0:
		fmt.Fprintln(os.Stderr, "\n(captured TCP, but NO connection matched a logged key — the app likely started "+
			"before SSLKEYLOGFILE was set, or reused a running instance. Relaunch with a fresh --user-data-dir)")
	case decoded == 0:
		fmt.Fprintln(os.Stderr, "\n(keys matched and records decrypted, but no HTTP/2 application data — "+
			"the interesting traffic may have been QUIC/HTTP-3 (UDP, not yet decoded); rerun the app with --disable-quic)")
	default:
		fmt.Fprintln(os.Stderr, "\n(decoded HTTP/2, but every message was hidden by -filter — drop or widen -filter)")
	}
	if !verboseDiag {
		fmt.Fprintln(os.Stderr, "  re-run with -v for per-connection detail.")
	}
}

// decryptConnection figures out which direction is the client, looks up the
// secrets by client_random, decrypts both directions, and prints the messages.
// Returns (messages printed, keys-matched, produced-HTTP/2).
func decryptConnection(c *Connection, kl keylog, filter string, red *Redactor) (int, bool, bool) {
	recsA, recsB := frameRecords(c.bytesA), frameRecords(c.bytesB)

	// The side that opens with a ClientHello is the client.
	var cr []byte
	clientRecs, serverRecs := recsA, recsB
	if cr = clientRandomOf(recsA); cr == nil {
		if cr = clientRandomOf(recsB); cr == nil {
			diag("conn %s↔%s: no ClientHello (partial capture)", c.dirA.srcIP, c.dirA.dstIP)
			return 0, false, false
		}
		clientRecs, serverRecs = recsB, recsA
	}

	sec := kl[hexEncode(cr)]
	if sec == nil || sec.empty() {
		diag("conn cr=%s…: no logged keys for this client_random (app started before SSLKEYLOGFILE, or reused instance)", hexEncode(cr)[:16])
		return 0, false, false
	}
	suite, ok := cipherSuiteOf(serverRecs)
	if !ok {
		diag("conn cr=%s…: keys matched but no ServerHello/cipher suite found", hexEncode(cr)[:16])
		return 0, true, false
	}

	clientDir, err := newDirCipher(suite, sec.clientHandshake, sec.clientApp)
	if err != nil {
		diag("conn cr=%s…: %v", hexEncode(cr)[:16], err)
		return 0, true, false
	}
	serverDir, err := newDirCipher(suite, sec.serverHandshake, sec.serverApp)
	if err != nil {
		return 0, true, false
	}

	reqStream := clientDir.decryptStream(clientRecs)
	respStream := serverDir.decryptStream(serverRecs)

	requests := parseHTTP2(reqStream, true)
	responses := parseHTTP2(respStream, false)
	produced := len(reqStream) > 0 || len(respStream) > 0

	diag("conn cr=%s… suite=0x%04x keys=ok | client: %dB %d/%d app-records, %d fail → %d msgs | server: %dB %d/%d app-records, %d fail → %d msgs",
		hexEncode(cr)[:16], suite,
		len(c.bytesA), clientDir.nAppData, clientDir.nEncRecords, clientDir.nFailed, len(requests),
		len(c.bytesB), serverDir.nAppData, serverDir.nEncRecords, serverDir.nFailed, len(responses))

	// Pair responses to requests by HTTP/2 stream id. -filter applies to the
	// REQUEST's :authority; the paired response inherits that decision (a
	// response carries :status, never :authority, so it can't be filtered alone).
	respByID := map[uint32]*Message{}
	for _, m := range responses {
		respByID[m.StreamID] = m
	}

	count := 0
	for _, m := range requests {
		if filter != "" && !hostMatches(m, filter) {
			delete(respByID, m.StreamID) // hide its response too
			continue
		}
		if printMessage(">>> REQUEST", m, red) {
			count++
		}
		if resp := respByID[m.StreamID]; resp != nil {
			printMessage("<<< RESPONSE", resp, red)
			count++
			delete(respByID, m.StreamID)
		}
	}
	// Responses with no matching request in this connection: show only when
	// unfiltered (we have no host to match them against).
	if filter == "" {
		for _, m := range responses {
			if respByID[m.StreamID] != nil {
				if printMessage("<<< RESPONSE", m, red) {
					count++
				}
				delete(respByID, m.StreamID)
			}
		}
	}
	return count, true, produced
}

func hostMatches(m *Message, filter string) bool {
	hay := headerValue(m.Headers, ":authority") + headerValue(m.Headers, "host")
	return strings.Contains(strings.ToLower(hay), strings.ToLower(filter))
}

func diag(format string, a ...any) {
	if verboseDiag {
		fmt.Fprintf(os.Stderr, "[diag] "+format+"\n", a...)
	}
}

func printMessage(tag string, m *Message, red *Redactor) bool {
	if len(m.Headers) == 0 && len(m.Body) == 0 {
		return false
	}

	fmt.Printf("\n%s  (stream %d)\n", tag, m.StreamID)
	for _, h := range m.Headers {
		fmt.Printf("  %s: %s\n", h.Name, red.Header(h.Name, h.Value))
	}
	if len(m.Body) > 0 {
		fmt.Printf("  --- body (%d bytes) ---\n", len(m.Body))
		fmt.Println(indent(string(red.Body(m.Body))))
	}
	return true
}

func indent(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = "    " + l
	}
	return strings.Join(lines, "\n")
}

const hexDigits = "0123456789abcdef"

func hexEncode(b []byte) string {
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[2*i] = hexDigits[c>>4]
		out[2*i+1] = hexDigits[c&0x0f]
	}
	return string(out)
}

func itoaInt(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", a...)
	os.Exit(1)
}
