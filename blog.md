# Concept and rationale

## The reframe

The governing idea is simple:

> Do not break the lock. Obtain a copy of the key.

If the application encrypts and sends its traffic entirely normally, but a copy of the
session key is also available, then the encrypted traffic can be recorded as it leaves
and decrypted later. Nothing in transit is interfered with. Both the ciphertext and the
key are simply held.

This raises the question of why the application would surrender its key.

## The mechanism

The TLS library inside these applications contains a built-in debugging feature,
provided so developers can troubleshoot their own encrypted traffic:

> When the `SSLKEYLOGFILE` setting is enabled, the application writes a copy of every
> TLS session key it uses to a file.

This is not an exploit. It is a switch that ships inside the application. Because the
setting is an environment variable — read at process start — a managed launcher can
enable it before the application starts. The application then writes its keys to the
designated file as part of normal operation.

## The four steps

```mermaid
flowchart TD
    A["1. Set SSLKEYLOGFILE before launch"] --> B["2. Application runs;<br/>writes its session keys"]
    B --> C["3. Passive recorder copies<br/>the encrypted packets"]
    B --> K[("keys.txt")]
    C --> P[("traffic.pcap")]
    K --> D["4. Decryptor matches keys to packets,<br/>derives keys, reassembles"]
    P --> D
    D --> O["Plaintext request and response"]
```

## Why pinning and QUIC do not apply

Certificate pinning verifies the identity of the peer the application connects to. The
application here connects directly to the real server and completes a normal handshake,
so pinning is satisfied. The key is obtained by a separate route — the application's own
library wrote it down. Pinning was never designed to conceal keys from the owner of the
machine.

QUIC is a newer transport built to resist in-path tampering. It is irrelevant for the
same reason: the lock is not picked; the key is held. (Decoding of HTTP-3 payloads over
QUIC is not yet implemented.)

## Where this applies

Any application whose TLS library honors the switch — which includes all Chromium and
Electron applications, the sealed desktop applications that defeat every other method,
as well as Chromium browsers and Firefox. The same environment variable behaves
identically on Windows, macOS, and Linux.

## On tooling

The demonstration once used Wireshark/`tshark` to decrypt. That dependency has been
removed: the decrypt-and-reassemble work — reading the capture, matching each
connection to its key, running the TLS key derivation, decrypting every record, and
reassembling HTTP/2 — is now implemented directly in the Keyhole binary. A production
agent embeds this rather than shipping Wireshark, so it runs silently in the
background. See [engine/README.md](engine/README.md).
