# Approach

## Problem

Measuring AI usage requires reading what an application sends. The hardest targets are
sealed desktop applications built on Electron (for example ChatGPT desktop, Claude
desktop, Slack). They route through Chromium's BoringSSL, which is statically linked
and symbol-stripped, and they pin certificates. This defeats the usual techniques:

| Technique | Why it fails on a sealed Electron app |
|-----------|---------------------------------------|
| MITM proxy | The pinned app rejects the proxy certificate; the app breaks instead of being read. QUIC has no seam to proxy. |
| In-process hooking of `SSL_write` | The crypto symbol is static and stripped; there is nothing to attach to. |

## Capture families

The applicable technique is determined by how the application links its TLS library.

| TLS linkage | Example | Technique |
|-------------|---------|-----------|
| Dynamic OpenSSL / GnuTLS | curl, many CLIs | `LD_PRELOAD` interpose on `SSL_write` |
| Static OpenSSL, symbols present | Node-based tools | eBPF uprobe by address (Linux) |
| Static BoringSSL, stripped | Electron desktop apps | `SSLKEYLOGFILE` |
| Native OS TLS (Secure Transport, SChannel) | Apple Music, system apps | none on-device; metadata only |

Keyhole implements the `SSLKEYLOGFILE` family: the only one that reads sealed Electron
applications and is identical across Linux, Windows, and macOS. See
[BOUNDARIES.md](BOUNDARIES.md) for the full dispatch model and fallbacks.

## Mechanism

Rather than reading plaintext in transit, obtain the key. Chromium honors a built-in
debug switch: when `SSLKEYLOGFILE` is set, the application writes its own TLS session
secrets to that file.

```mermaid
sequenceDiagram
    participant Launcher
    participant App as Application (BoringSSL)
    participant Server
    participant File as keys.txt
    participant Keyhole
    Launcher->>App: start with SSLKEYLOGFILE set
    App->>Server: normal TLS 1.3 handshake (pinned, succeeds)
    App-->>File: write CLIENT/SERVER traffic secrets
    App->>Server: encrypted HTTP/2 (captured passively)
    File->>Keyhole: secrets
    Keyhole->>Keyhole: derive keys (HKDF), decrypt, reassemble
```

## Key derivation

The key log records traffic secrets keyed by the connection's `client_random`. Keyhole
runs the public, post-handshake steps of RFC 8446 only; it never participates in the
key exchange.

```
key = HKDF-Expand-Label(secret, "key", "", key_len)
iv  = HKDF-Expand-Label(secret, "iv",  "", 12)
nonce_n = iv XOR seq_n
plaintext = AEAD-Decrypt(key, nonce_n, record_header, ciphertext)
```

The AEAD authentication tag validates each record. Keyhole therefore trial-decrypts a
record against the application secret first and the handshake secret second; the tag,
not a state machine, decides which secret applies.

## Why pinning and QUIC do not apply

| Defense | Purpose | Why it does not trigger |
|---------|---------|--------------------------|
| Certificate pinning | Authenticate the peer | No peer is impersonated; the real handshake succeeds. Pinning does not hide keys from the machine owner. |
| QUIC / HTTP-3 | Resist in-path tampering | Capture is passive; the key is held, not derived from the wire. (HTTP-3 payload decoding is not yet implemented.) |

## Constraints

| Constraint | Detail |
|------------|--------|
| Launch control | The launcher must set the environment variable; suitable for a managed, consented fleet, not a personal device. |
| Timing | The application must start after `SSLKEYLOGFILE` is set, and the handshake must be captured. Forensic, not real-time blocking. |
| Honoring the switch | Chromium honors it today; a hardened build could strip the callback. |
| Out of scope | CLI/Node tools (different linkage) and server-side SaaS (the model call never reaches the device). |

## Validation

Run against `claude.ai` over Brave (the same Chromium/BoringSSL stack as the desktop
applications, which have no Linux build): the application wrote real session secrets,
and Keyhole recovered the prompt and the streamed response from pinned HTTP/2 traffic
with no certificate and no MITM.
