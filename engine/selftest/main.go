// selftest generates a REAL TLS 1.3 + HTTP/2 exchange, captures the on-wire
// ciphertext by teeing the TCP connection, writes a classic pcap and the
// SSLKEYLOGFILE the client logged, then leaves both on disk so the omixy-decrypt
// binary can be run against them. It proves the decode path end to end without
// needing root/tcpdump.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

type teeConn struct {
	net.Conn
	mu     *sync.Mutex
	cs, sc *bytes.Buffer // client->server (reads), server->client (writes)
}

func (t *teeConn) Read(b []byte) (int, error) {
	n, err := t.Conn.Read(b)
	if n > 0 {
		t.mu.Lock()
		t.cs.Write(b[:n])
		t.mu.Unlock()
	}
	return n, err
}

func (t *teeConn) Write(b []byte) (int, error) {
	t.mu.Lock()
	t.sc.Write(b)
	t.mu.Unlock()
	return t.Conn.Write(b)
}

type teeListener struct {
	net.Listener
	mu     *sync.Mutex
	cs, sc *bytes.Buffer
}

func (l *teeListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &teeConn{Conn: c, mu: l.mu, cs: l.cs, sc: l.sc}, nil
}

func main() {
	cert := genCert()
	var mu sync.Mutex
	cs, sc := &bytes.Buffer{}, &bytes.Buffer{}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	addr := ln.Addr().String()

	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}
	tl := tls.NewListener(&teeListener{Listener: ln, mu: &mu, cs: cs, sc: sc}, srvTLS)

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "data: {\"echo\":%q}\n\ndata: [DONE]\n\n", string(body))
	})}
	must(http2.ConfigureServer(srv, &http2.Server{}))
	go srv.Serve(tl)

	keyFile, err := os.Create("/tmp/e2e.keys")
	must(err)
	client := &http.Client{Transport: &http2.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2"},
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			KeyLogWriter:       keyFile, // <-- exactly what SSLKEYLOGFILE does
		},
	}}

	req, _ := http.NewRequest("POST", "https://"+addr+"/v1/messages",
		bytes.NewBufferString(`{"model":"claude","prompt":"say hello in three words","access_token":"ya29.super-secret-oauth-value-12345"}`))
	req.Header.Set("authorization", "Bearer sk-ant-secret-token-should-be-redacted")
	req.Header.Set("content-type", "application/json")
	resp, err := client.Do(req)
	must(err)
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	time.Sleep(100 * time.Millisecond)
	keyFile.Close()

	mu.Lock()
	defer mu.Unlock()
	writePcap("/tmp/e2e.pcap", cs.Bytes(), sc.Bytes())
	fmt.Println("wrote /tmp/e2e.pcap and /tmp/e2e.keys")
	fmt.Println("now run:  ./engine -pcap /tmp/e2e.pcap -keylog /tmp/e2e.keys -no-redact")
}

// writePcap emits a classic Ethernet/IPv4/TCP pcap with two directions.
func writePcap(path string, cs, sc []byte) {
	f, err := os.Create(path)
	must(err)
	defer f.Close()

	// global header: magic, ver 2.4, zone/sig 0, snaplen, linktype EN10MB(1)
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:], 2)
	binary.LittleEndian.PutUint16(hdr[6:], 4)
	binary.LittleEndian.PutUint32(hdr[16:], 65535)
	binary.LittleEndian.PutUint32(hdr[20:], 1)
	f.Write(hdr)

	client := ep{ip: net.IPv4(10, 0, 0, 1), port: 50000, seq: 1000}
	server := ep{ip: net.IPv4(10, 0, 0, 2), port: 443, seq: 9000}
	emit(f, &client, &server, cs) // client -> server
	emit(f, &server, &client, sc) // server -> client
}

type ep struct {
	ip   net.IP
	port uint16
	seq  uint32
}

func emit(f *os.File, src, dst *ep, data []byte) {
	const mss = 1400
	for off := 0; off < len(data); off += mss {
		end := off + mss
		if end > len(data) {
			end = len(data)
		}
		writeFrame(f, src, dst, data[off:end])
		src.seq += uint32(end - off)
	}
}

func writeFrame(f *os.File, src, dst *ep, payload []byte) {
	eth := make([]byte, 14)
	eth[12], eth[13] = 0x08, 0x00 // IPv4

	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:], src.port)
	binary.BigEndian.PutUint16(tcp[2:], dst.port)
	binary.BigEndian.PutUint32(tcp[4:], src.seq)
	tcp[12] = 5 << 4 // data offset 20 bytes
	tcp[13] = 0x18   // PSH+ACK

	ip := make([]byte, 20)
	ip[0] = 0x45
	total := 20 + 20 + len(payload)
	binary.BigEndian.PutUint16(ip[2:], uint16(total))
	ip[8] = 64
	ip[9] = 6 // TCP
	copy(ip[12:16], src.ip.To4())
	copy(ip[16:20], dst.ip.To4())

	frame := append(append(append(eth, ip...), tcp...), payload...)

	rec := make([]byte, 16)
	binary.LittleEndian.PutUint32(rec[8:], uint32(len(frame)))
	binary.LittleEndian.PutUint32(rec[12:], uint32(len(frame)))
	f.Write(rec)
	f.Write(frame)
}

func genCert() tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
