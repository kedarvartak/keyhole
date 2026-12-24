# Keyhole

Passive capture and decryption of HTTPS traffic from sealed desktop applications,
using the `SSLKEYLOGFILE` debug switch that Chromium and other TLS stacks already
honor. No man-in-the-middle, no certificate, no proxy. Certificate pinning and QUIC
do not apply, because the handshake is never touched: the application writes its own
session keys, and Keyhole records the ciphertext and decrypts it offline.

A single self-contained Go binary performs capture and decryption. There is no
runtime dependency on Wireshark, `tshark`, or `tcpdump`.

## Method

```mermaid
flowchart LR
  A["Set SSLKEYLOGFILE<br/>before the app starts"] --> B["Application runs normally"]
  B --> K["Writes its own<br/>TLS session keys"]
  B --> W["Encrypted packets<br/>on the wire"]
  K --> KF[("keys.txt")]
  W --> C["Passive capture<br/>(raw AF_PACKET)"]
  C --> P[("traffic.pcap")]
  KF --> D["keyhole: decrypt + reassemble"]
  P --> D
  D --> O["Plaintext HTTP/2<br/>requests and responses"]
  PIN["Pinning / QUIC<br/>guard the wire"] -. "never triggered;<br/>no fake handshake" .-> W
```

The handshake completes normally against the real server, so pinning sees nothing
wrong. The session key is obtained through a separate channel — the application's own
TLS library, which writes it to a file when `SSLKEYLOGFILE` is set before launch.

## Quick start

| Goal | Command |
|------|---------|
| Build the binary | `cd engine && go build -mod=vendor -o ../keyhole .` |
| Verify the pipeline (no browser, ~5 s) | `./scripts/smoke-test.sh` |
| Capture a real session | `HOSTFILTER=claude ./scripts/capture-engine.sh brave-browser --user-data-dir=/tmp/brave-capture --disable-quic https://claude.ai` |
| Decode a saved capture offline | `./keyhole -pcap /tmp/ai-capture.pcap -keylog /tmp/ai-sslkeys.log -filter claude` |

`smoke-test.sh` and `capture-engine.sh` require `sudo` once, for the raw capture
socket. The launched application runs as the invoking user, not as root.

On Windows, live capture uses the built-in `pktmon` instead of a raw socket; run
`scripts/capture-windows.ps1` from an elevated PowerShell (see [docs/demo-windows.md](docs/demo-windows.md)).

## Audit a program for key exposure

`engine/audit` checks whether a program contains the switch and whether it writes keys
when asked. It needs no `sudo` and never prints a secret.

```bash
(cd engine && go build -mod=vendor -o ../keyhole-audit ./audit)
./keyhole-audit scan /usr/bin/curl
./keyhole-audit probe -- curl -sS -o /dev/null https://example.com
```

Results from a first pilot are in [study/README.md](study/README.md).

## Capture surface

| Stage | Linux | Windows | macOS |
|-------|-------|---------|-------|
| Key logging | `SSLKEYLOGFILE` (built into the app) | same | same |
| Packet capture | built into `keyhole` (AF_PACKET) | `pktmon` then `keyhole -pcap` | `tcpdump` then `keyhole -pcap` |
| Decrypt + reassemble | `keyhole` | `keyhole` | `keyhole` |

## Decoding scope

| Layer | Supported | Not yet |
|-------|-----------|---------|
| TLS | 1.3 (AES-128/256-GCM, ChaCha20-Poly1305) | TLS 1.2, QUIC / HTTP-3 |
| HTTP | HTTP/2 with HPACK | HTTP/1.1 framing |
| Body encoding | gzip, deflate, brotli, zstd | — |
| Capture file | classic pcap and pcapng (Ethernet, Linux SLL/SLL2, raw, null) | — |

Validated end to end against `claude.ai` over Brave: the prompt and the streamed
assistant response were both recovered from pinned, fully encrypted HTTP/2 traffic.

## Documentation

| Document | Purpose |
|----------|---------|
| [study/README.md](study/README.md) | Pilot study: which clients still expose TLS session keys |
| [docs/Q1-approach.md](docs/Q1-approach.md) | Technical method |
| [docs/Q2-cert-pinning.md](docs/Q2-cert-pinning.md) | Why certificate pinning does not apply |
| [docs/Q3-process-attribution.md](docs/Q3-process-attribution.md) | Matching traffic to a process |
| [docs/Q4-coverage-matrix.md](docs/Q4-coverage-matrix.md) | Which TLS stacks honor the switch |
| [docs/RUNBOOK.md](docs/RUNBOOK.md) | Step-by-step live capture |
| [engine/README.md](engine/README.md) | Engine internals, build, and flags |

## Handling note

Captures and key logs contain live session tokens and prompts. Credentials are
fingerprint-redacted in output by default. Delete the artifacts when finished:

```bash
sudo rm -f /tmp/ai-sslkeys.log /tmp/ai-capture.pcap
```
