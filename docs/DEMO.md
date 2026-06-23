# Demonstration script

## Preparation

From the repository root:

```bash
( cd engine && go build -mod=vendor -o ../keyhole . )   # build once
./smoke-test.sh                                          # confirm the pipeline works
```

`smoke-test.sh` captures and decrypts a single HTTP/2 request using curl, with no
browser and no login. A decrypted request and response confirm the full pipeline.

## Live demonstration

```bash
HOSTFILTER=claude ./capture-engine.sh \
  brave-browser --user-data-dir=/tmp/brave-capture --disable-quic https://claude.ai
```

Log in, send a short message, wait for the reply, and press Ctrl-C. Keyhole prints the
decrypted request (the prompt) and the streamed response (the reply), recovered from
traffic that was fully encrypted and certificate-pinned on the wire.

## Narrative

| Point | Statement |
|-------|-----------|
| The hard target | Sealed Electron desktop applications use static, stripped BoringSSL and pin certificates. MITM breaks them; in-process hooking has no symbol to attach to. |
| The reframe | Do not fight the lock; obtain the key. Chromium's `SSLKEYLOGFILE` switch makes the application write its own session keys. Record the ciphertext and decrypt offline. |
| Why it holds | Passive: no certificate, no MITM. Pinning never applies, and the same switch works on Windows, macOS, and Linux. |
| The boundary | This covers the sealed desktop and browser category. CLI and Node tools use different linkage; server-side SaaS requires vendor integration. See BOUNDARIES.md. |

## Anticipated questions

| Question | Answer |
|----------|--------|
| Does this work on the real desktop app? | Same Chromium/BoringSSL stack. Validated on Brave because the desktop app has no Linux build; identical on macOS and Windows. |
| What if an app ignores `SSLKEYLOGFILE`? | Fall back to in-process hooking or eBPF. Most Chromium applications honor it today. |
| Is this a wiretap? | It runs on a consented, organization-owned device, on the same basis as EDR or DLP. Legality is a property of the deployment, not the technique. |
| What about CLI tools? | Different linkage; interception or local-transcript territory, not this method. |

## Handling

The key log and capture contain a session token and prompt.

```bash
sudo rm -f /tmp/ai-sslkeys.log /tmp/ai-capture*.pcap
```
