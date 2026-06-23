package main

// keylog.go — parse an SSLKEYLOGFILE (the file the app wrote when we flipped the
// switch). For TLS 1.3 the lines we care about are keyed by the connection's
// client_random:
//
//   CLIENT_HANDSHAKE_TRAFFIC_SECRET <client_random> <secret>
//   SERVER_HANDSHAKE_TRAFFIC_SECRET <client_random> <secret>
//   CLIENT_TRAFFIC_SECRET_0         <client_random> <secret>
//   SERVER_TRAFFIC_SECRET_0         <client_random> <secret>
//
// (TLS 1.2's `CLIENT_RANDOM <client_random> <master_secret>` is a different
// derivation and is not handled here — see README/limits.)

import (
	"bufio"
	"encoding/hex"
	"os"
	"strings"
)

// secrets holds, for one connection (one client_random), the four TLS 1.3
// traffic secrets. Any may be nil if the app didn't log it.
type secrets struct {
	clientHandshake []byte
	serverHandshake []byte
	clientApp       []byte
	serverApp       []byte
}

func (s secrets) empty() bool {
	return s.clientHandshake == nil && s.serverHandshake == nil &&
		s.clientApp == nil && s.serverApp == nil
}

// keylog maps client_random (32 bytes, as a hex string) -> its secrets.
type keylog map[string]*secrets

func loadKeylog(path string) (keylog, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	kl := keylog{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		cr := strings.ToLower(f[1])
		secret, err := hex.DecodeString(f[2])
		if err != nil {
			continue
		}
		s := kl[cr]
		if s == nil {
			s = &secrets{}
			kl[cr] = s
		}
		switch f[0] {
		case "CLIENT_HANDSHAKE_TRAFFIC_SECRET":
			s.clientHandshake = secret
		case "SERVER_HANDSHAKE_TRAFFIC_SECRET":
			s.serverHandshake = secret
		case "CLIENT_TRAFFIC_SECRET_0":
			s.clientApp = secret
		case "SERVER_TRAFFIC_SECRET_0":
			s.serverApp = secret
		}
	}
	return kl, sc.Err()
}
