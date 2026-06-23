# Runbook

Capture and decrypt a live `claude.ai` session with no external tools. Brave uses the
same Chromium/BoringSSL stack as the Claude and ChatGPT desktop applications, so this
is a faithful stand-in; the identical procedure applies to those applications on macOS
and Windows.

## Prerequisites

| Requirement | Note |
|-------------|------|
| Go toolchain | To build the binary once |
| `sudo` access | For the raw capture socket only |
| Brave (or any Chromium browser) | The application under capture |

## Procedure

```mermaid
flowchart TD
    B["Build keyhole (once)"] --> C["Run capture-engine.sh"]
    C --> L["Browser launches as you,<br/>capture runs as root"]
    L --> M["Send one message, await reply"]
    M --> S["Press Ctrl-C"]
    S --> D["Decrypt + print; pcap and keys kept"]
    D --> R["Re-analyse offline with -pcap"]
```

All commands run from the repository root.

### 1. Build

```bash
cd engine && go build -mod=vendor -o ../keyhole . && cd ..
```

### 2. Capture

```bash
HOSTFILTER=claude ./capture-engine.sh \
  brave-browser --user-data-dir=/tmp/brave-capture --disable-quic https://claude.ai
```

`--user-data-dir` forces a fresh browser instance; a reused instance ignores
`SSLKEYLOGFILE`. `--disable-quic` forces TCP/TLS, which is currently required for
decoding.

### 3. In the browser

1. Log in (the fresh profile requires one login).
2. Send one short message and wait for the reply to finish.

### 4. Stop

Return to the terminal and press Ctrl-C. Keyhole decrypts the capture and prints the
HTTP/2 requests and responses. Credentials are fingerprint-redacted by default.

## Re-analysis without re-capturing

The capture is retained at `/tmp/ai-capture.pcap` with keys at `/tmp/ai-sslkeys.log`.

```bash
./keyhole -pcap /tmp/ai-capture.pcap -keylog /tmp/ai-sslkeys.log -filter claude     # filtered
./keyhole -pcap /tmp/ai-capture.pcap -keylog /tmp/ai-sslkeys.log -v                 # diagnostics, all hosts
./keyhole -pcap /tmp/ai-capture.pcap -keylog /tmp/ai-sslkeys.log -no-redact         # reveal credentials
```

## Diagnostics

`-v` reports, per connection, whether keys matched and how many records and messages
were decoded. When nothing is printed, the cause is stated explicitly.

| Message | Cause | Action |
|---------|-------|--------|
| `no logged keys for this client_random` | App started before logging, or reused an instance | Use a fresh `--user-data-dir` |
| `no ClientHello (partial capture)` | Connection predates capture start | Start capture before the app |
| `UDP/443 QUIC frames ... NOT decoded` | Traffic used HTTP-3 | Add `--disable-quic` |
| Decoded but a body is unreadable | Body uses `zstd` (not yet supported) | Known limitation |

## Windows

Windows has no raw-socket live capture; it uses the built-in `pktmon` to record and
`keyhole` to decode. No Wireshark is required. `pktmon etl2pcap` produces pcapng, which
`keyhole` reads directly.

```mermaid
flowchart TD
    S["Set SSLKEYLOGFILE"] --> P["pktmon start --capture"]
    P --> A["Launch a fresh Chrome/Edge<br/>(inherits the variable)"]
    A --> U["Use the app, then press ENTER"]
    U --> T["pktmon stop"]
    T --> C["pktmon etl2pcap -> capture.pcapng"]
    C --> D["keyhole.exe -pcap capture.pcapng -keylog ..."]
```

Build (on Windows with Go installed, or cross-compile from Linux):

```powershell
cd engine; go build -o ..\keyhole.exe .          # on Windows
```
```bash
CGO_ENABLED=0 GOOS=windows go build -o keyhole.exe .   # cross-compile from Linux
```

Capture, from an elevated PowerShell at the repository root:

```powershell
.\capture-windows.ps1 -HostFilter claude `
  "C:\Program Files\Google\Chrome\Application\chrome.exe" `
  --user-data-dir=$env:TEMP\kh-capture --disable-quic https://claude.ai
```

Send one message, press ENTER, and the decrypted requests and responses print. The
capture is kept at `%TEMP%\ai-capture.pcapng` for offline re-analysis:

```powershell
.\keyhole.exe -pcap $env:TEMP\ai-capture.pcapng -keylog $env:TEMP\ai-sslkeys.log -v
```

The same procedure applies to the Claude and ChatGPT desktop applications: quit any
running instance first (they are single-instance and otherwise ignore the variable),
then launch the application from the script so it inherits `SSLKEYLOGFILE`.

## Cleanup

The capture and key log contain a live session token and prompt.

```bash
sudo rm -f /tmp/ai-sslkeys.log /tmp/ai-capture.pcap          # Linux
```
```powershell
Remove-Item $env:TEMP\ai-sslkeys.log, $env:TEMP\ai-capture.etl, $env:TEMP\ai-capture.pcapng   # Windows
```
