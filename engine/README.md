# Keyhole engine

A single static Go binary that captures and decrypts the traffic of an application
that logs its TLS keys via `SSLKEYLOGFILE`. It replaces the entire Wireshark/`tshark`
decode pipeline in code, with no runtime dependency and no cgo.

## Pipeline

```mermaid
flowchart LR
  P[pcap or live AF_PACKET] --> R[reassembly.go<br/>TCP streams]
  R --> T[tls13.go<br/>frame + HKDF + AEAD]
  K[keylog.go<br/>SSLKEYLOGFILE] --> T
  T --> H[http2.go<br/>frames + HPACK + decompress]
  H --> M[main.go<br/>pair, redact, print]
```

| File | Responsibility |
|------|----------------|
| `pcap.go` | Read classic pcap; Ethernet, Linux SLL/SLL2, raw, null link types |
| `capture_linux.go` | Live capture via raw AF_PACKET; optional pcap save; QUIC counter |
| `reassembly.go` | Order TCP segments into per-direction streams; pair into connections |
| `keylog.go` | Parse `SSLKEYLOGFILE` into secrets keyed by `client_random` |
| `tls13.go` | Frame TLS records; derive keys (HKDF-Expand-Label); AEAD-decrypt |
| `http2.go` | Parse HTTP/2 frames and HPACK; decompress bodies |
| `redact.go` | Credential redaction with stable fingerprints |
| `main.go` | Orchestration, request/response pairing, output, diagnostics |

## Build

```bash
go build -mod=vendor -o keyhole .
```

Cross-compile (static, cgo disabled; no libpcap, no Wireshark):

```bash
CGO_ENABLED=0 GOOS=linux   go build -o keyhole      .
CGO_ENABLED=0 GOOS=windows go build -o keyhole.exe  .
CGO_ENABLED=0 GOOS=darwin  go build -o keyhole-mac  .
```

## Usage

```bash
# decode a saved capture
keyhole -pcap traffic.pcap -keylog keys.txt -filter claude

# live capture on Linux (no tcpdump), running the app as a child
sudo keyhole -capture -keylog keys.txt -save traffic.pcap -filter claude -- \
  brave-browser --user-data-dir=/tmp/p --disable-quic https://claude.ai
```

| Flag | Meaning |
|------|---------|
| `-pcap FILE` | Decode an existing classic pcap |
| `-capture` | Live capture (Linux); arguments after `--` are run as the application |
| `-iface NAME` | Interface for live capture (default `any`) |
| `-save FILE` | In capture mode, also write the raw pcap for re-analysis |
| `-keylog FILE` | Path to the `SSLKEYLOGFILE` (default `/tmp/ai-sslkeys.log`) |
| `-filter STR` | Print only messages whose request `:authority` contains the substring |
| `-v` | Per-connection diagnostics |
| `-no-redact` | Reveal credentials (off by default) |

## Self-test

`selftest/` performs a real TLS 1.3 + HTTP/2 exchange in process, tees the on-wire
ciphertext into a pcap, and writes the key log the client logged.

```bash
go run ./selftest                                         # writes /tmp/e2e.pcap, /tmp/e2e.keys
go build -mod=vendor -o keyhole . && \
  ./keyhole -pcap /tmp/e2e.pcap -keylog /tmp/e2e.keys     # prints the request and response
go test -mod=vendor .                                     # RFC 8448 key-derivation vector + redaction
rm -f /tmp/e2e.pcap /tmp/e2e.keys
```

## Credential redaction

Output never prints a secret in clear text by default. Three rules apply, in the order
secrets leak:

1. Sensitive header names (`authorization`, `cookie`, `x-api-key`, and similar): the
   whole value is masked.
2. Token-shaped values in any header or body (JWT, `Bearer`, `sk-ant-`, `sk-`, `ghp_`,
   `AKIA`, `AIza`, `ya29.`, `xox`): only the match is masked.
3. Credential JSON fields (`"token":"..."`, `"access_token":"..."`), including the
   escaped form inside SSE frames.

Each secret is replaced by a truncated SHA-256 fingerprint, for example
`<redacted:credential sha256=929c5830 len=45>`. The same secret yields the same
fingerprint, so traffic remains correlatable and the output is safe to store.
`-no-redact` discloses everything for authorized debugging.

## Scope

| Layer | Supported | Not yet |
|-------|-----------|---------|
| TLS | 1.3: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | TLS 1.2 |
| HTTP | HTTP/2 with HPACK | HTTP/1.1 |
| Body encoding | gzip, deflate, brotli, zstd | — |
| Capture file | classic pcap and pcapng; Ethernet, Linux SLL/SLL2, raw, null | — |
| Transport | TCP | QUIC / HTTP-3 (counted, not decoded) |
| Reassembly | clean single-conversation streams | adversarial reordering, lost-segment recovery |

When nothing decodes, the cause (QUIC, key mismatch, partial capture, or filtering) is
reported rather than failing silently.

## Capture without Wireshark on other platforms

| Platform | Capture to classic pcap | Decode |
|----------|-------------------------|--------|
| Linux | built-in (`-capture`) or `tcpdump` | `keyhole -pcap` |
| Windows | `pktmon start --capture`, then `pktmon etl2pcap` | `keyhole -pcap` |
| macOS | `tcpdump -i any -w out.pcap` | `keyhole -pcap` |
