# Boundaries

What the method captures cleanly, what it cannot, and the fallbacks. The objective is a
clear edge for each technique, not a claim that one technique covers everything. Keyhole
implements the `SSLKEYLOGFILE` family; a complete product is a dispatcher that classifies
each binary by its TLS linkage and routes it accordingly, with explicit no-capture zones.

A premise that underpins the rest: `SSLKEYLOGFILE` is a convention, not a library feature.
A TLS library exposes a key-log callback; the application must wire the environment
variable to it. Chromium, Firefox, curl, and GnuTLS do. Node, Go, Python `requests`, Java,
and .NET do not, even on the same OpenSSL. "Honors the switch" therefore cuts across
linkage, not along it.

## 1. Reach of the environment variable, and routing the rest

The switch works only where the TLS library has a key-log callback and the application
wired the variable to it:

| Honors `SSLKEYLOGFILE` | Notes |
|------------------------|-------|
| Chromium (Chrome, Brave, Edge), all Electron apps | BoringSSL, callback wired |
| Firefox | NSS, wired |
| curl / libcurl | Wired since 7.58 |
| GnuTLS consumers (wget, some apt tooling) | GnuTLS reads the variable natively |

It stops at every runtime that owns its TLS stack or never wired the callback: Node, Go,
Python, Java, .NET, Rust without opt-in, and native OS TLS. There, setting the variable is
a silent no-op, not an error — which is the trap, because it appears that it should work.

The fallback ladder is decided per binary, by static inspection of the executable:

```mermaid
flowchart TD
    Q{Static inspection of the binary} --> A[Chromium/Electron, or curl/NSS/GnuTLS]
    Q --> B[Dynamic OpenSSL/GnuTLS]
    Q --> C[Static OpenSSL, symbols present]
    Q --> D[Go crypto/tls]
    Q --> E[Native OS TLS, pinned]
    Q --> F[Server-side SaaS]
    A --> A1[SSLKEYLOGFILE + passive pcap]
    B --> B1[LD_PRELOAD interpose SSL_write]
    C --> C1[eBPF uprobe on SSL_write]
    D --> D1[Go-aware eBPF]
    E --> E1[No endpoint read; metadata only]
    F --> F1[Vendor / billing API]
```

| Detected linkage | Detection | Mechanism | What it yields |
|------------------|-----------|-----------|----------------|
| Honors `SSLKEYLOGFILE` | Electron resources, or known-wired (curl/NSS/GnuTLS) | `SSLKEYLOGFILE` + passive pcap | Ciphertext + keys, decrypted offline |
| Dynamic OpenSSL/GnuTLS | `ldd` / `otool -L` shows `libssl`/`libgnutls` | `LD_PRELOAD` interpose | Plaintext at the API boundary |
| Static OpenSSL, symbols | symbol table / BuildID present | eBPF uprobe (Linux) | Plaintext at the API boundary |
| Go `crypto/tls` | `.go.buildinfo` present | Go-aware eBPF | Plaintext at the API boundary |
| Native OS TLS, pinned | Apple-signed / SChannel import | none | Metadata only |
| Server-side SaaS | known host | Vendor / billing API | Off-device record |

Two distinctions matter. First, `SSLKEYLOGFILE` and the interpose/uprobe paths capture
different things: the former yields ciphertext plus keys decrypted offline, including
HTTP/2 framing; the latter yields plaintext at the `SSL_write` boundary, in real time, but
from inside the process. Second, the dispatcher is the product. Each binary is classified
once and routed; unknown or hardened binaries fall to the bottom of the ladder — unpinned
to optional consented MITM, pinned to metadata only.

## 2. Not breaking certificate-pinned applications

None of the endpoint methods can break pinning. `SSLKEYLOGFILE`, `LD_PRELOAD`, and eBPF
never touch the handshake; the application completes its normal, pinned handshake to the
real server. Only active MITM breaks pinning. The rule therefore reduces to: never route a
pinned flow through the MITM path.

Apple Music is the worst case, stacked three deep: native Secure Transport (no
`SSLKEYLOGFILE`), SIP protection (macOS strips `DYLD_*` from signed binaries, so no
interpose), and pinning (MITM fails). The correct outcome is to pass it through untouched
and record metadata only.

Detecting a pinned flow, in priority order:

| Order | Method | Property |
|-------|--------|----------|
| 1 | Pre-classification by binary/reputation | Decided before any connection; never breaks anything; requires upkeep |
| 2 | SNI-based routing before TLS termination | Reads cleartext SNI in the ClientHello; splices pinned hosts as raw TCP. ECH hides SNI, so fall back to IP/ASN reputation |
| 3 | Failure-signature detection | A `certificate_unknown` alert or immediate RST after the injected cert; that flow is already broken, so drop out, let it reconnect directly, and add the host to the pass-through set |

The governing principle when a flow cannot be read safely: fail closed on capture, fail
open on connectivity. Availability on the user's machine takes precedence; capture is
best-effort. A flow that cannot be decrypted is still recorded as honest metadata — SNI,
JA3/JA4 fingerprint, destination IP/ASN, byte counts, timing — and labelled, for example:

```
app=Music.app host=*.apple.com bytes=1.2MB ja4=t13d... status=ENCRYPTED_NOT_CAPTURED reason=PINNED
```

## 3. Attributing each flow to its process and binary

A key log provides keys but no identity; a pcap provides 4-tuples but no identity. Three
indexes must be joined: `client_random` to 4-tuple to PID to signed binary.

| Join | Basis |
|------|-------|
| key log to flow | `client_random` (present in both the key-log line and the ClientHello) |
| flow to process | `(PID, comm, 4-tuple)` recorded at socket creation |
| process to binary | `/proc/<pid>/exe` plus hash/signature; `SecCodeCopySigningInformation` on macOS; Authenticode signer on Windows |

Failure modes that defeat naive implementations:

| Problem | Why naive code fails | Correct approach |
|---------|----------------------|------------------|
| Short-lived connections | Polling `/proc/net/tcp` misses sockets opened and closed between polls | Event-driven capture at `tcp_connect` |
| 4-tuple reuse | The same 4-tuple maps to different processes over time | Key on `(4-tuple, time window)`; match handshake time to the socket epoch |
| PID recycling | PIDs wrap; a PID aliases two binaries | Key on `(PID, process start time)` |
| Read-after-exit | The process exits before `/proc/<pid>/exe` is read | Resolve and hash the binary at the connect event |
| Broker processes | Chromium's network service or a VPN client owns the socket for others | The socket reports the broker, not the originator; state this ceiling rather than overclaim |
| Local-proxy chains | The egress PID is the proxy | Stitch proxy-inbound to proxy-outbound to recover the origin |
| QUIC / UDP | Not in `/proc/net/tcp` | eBPF on `udp_sendmsg`; match QUIC connection IDs |

The durable design is event-driven attribution at socket creation, keyed on
`(4-tuple, timestamp, PID, process-start-time)`, with binary identity captured and
signature-verified at that moment, and explicit when the best available identity is a
broker rather than the originator.

## 4. Coverage matrix, by TLS linkage

`SSLKEYLOGFILE` column: Yes (honors), Partial (only with opt-in/config), No (ignores it).

| Category | Example | TLS stack | `SSLKEYLOGFILE` | Fallback | Trap |
|----------|---------|-----------|-----------------|----------|------|
| Chromium browser | Chrome, Brave, Edge | static BoringSSL | Yes | — | If already running, a new launch hands off and ignores the variable. Network-service process shares one PID across tabs. |
| Firefox | Firefox | NSS | Yes | — | Same variable; not BoringSSL. |
| Electron desktop app | Claude/ChatGPT desktop, Slack, Discord, VS Code | bundled BoringSSL | Yes | eBPF if hardened | Single-instance apps hand off to the running instance. A hardened build can strip the callback. |
| curl / libcurl | curl | dynamic OpenSSL | Yes | — | Works because curl wired it; other TLS backends behave per-backend. |
| GnuTLS CLIs | wget, apt tooling | GnuTLS | Yes | — | Version-dependent. |
| Node CLIs | Claude Code, npm | OpenSSL static in node | No | eBPF uprobe on `SSL_write`; or `--tls-keylog`/`NODE_OPTIONS`; or local transcripts | Main trap: "OpenSSL, so the switch works" is false; Node never wired it. |
| Python SDKs | openai, httpx, requests | CPython `ssl` over OpenSSL | No | `ssl.SSLContext.keylog_filename`; `LD_PRELOAD`; eBPF | `keylog_filename` exists but is not read from the environment. |
| Go CLIs | docker, kubectl, gh, ollama | pure-Go `crypto/tls` | No | Go-aware eBPF; or `KeyLogWriter` if building the app | Not OpenSSL. Register ABI, moving stacks, no libc make uprobes hard. |
| Rust CLIs | rustls-based tools | rustls | Partial | eBPF | `rustls::KeyLogFile` reads the variable only if the app constructs it. |
| Java / JVM | Gradle, JetBrains | JSSE | No | Java agent; `-Djavax.net.debug` | Own stack; ignores the variable. |
| .NET | desktop / services | SChannel (Win), OpenSSL (Linux) | No | Linux: `LD_PRELOAD`. Windows: no clean key log | SChannel has no portable key log; Windows support is version-gated — verify per build. |
| Native macOS apps | Apple Music, Mail, App Store | Secure Transport | No | none on-device; metadata only | SIP blocks injection; apps pin. Pass through. |
| Native Windows apps | Store apps | SChannel | No | ETW metadata | No portable in-process key log. |
| Static OpenSSL, stripped, env not wired | hardened custom binary | static OpenSSL/BoringSSL | No | eBPF by address via BTF, else none | No symbol and no env hook; may be uncapturable. |
| Server-side SaaS | Notion AI, Einstein | off-device | No | vendor / billing API | The model call never reaches the device. |

## 5. Summary

| Class | Examples | Method | Cost |
|-------|----------|--------|------|
| Clean capture | Chromium, Electron, Firefox, curl | `SSLKEYLOGFILE`, passive | None; pinning-proof, cross-OS |
| Capture with cost | Node, Python, Go, dynamic OpenSSL | `LD_PRELOAD` / eBPF | In-process; real-time; Go is hard |
| Deliberately no capture | pinned native OS apps, server-side SaaS | metadata only / vendor API | Visibility traded for not breaking the app |

The strength of the design is not that one technique reads everything, but that it knows
which flows it cannot read, refuses to break them, and records why — so that "not
captured" remains an auditable fact.
