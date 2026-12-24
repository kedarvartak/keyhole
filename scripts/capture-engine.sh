#!/usr/bin/env bash
# Faithful equivalent of capture-keylog.sh, but with ZERO external tools — the
# bundled binary captures (raw AF_PACKET) and decrypts (own TLS 1.3 + HTTP/2),
# so no tcpdump and no tshark/Wireshark. Passive (SSLKEYLOGFILE) — pinning
# doesn't apply.
#
# Usage: HOSTFILTER=claude ./capture-engine.sh \
#          brave-browser --user-data-dir=/tmp/brave-capture --disable-quic https://claude.ai
#
# The browser is launched as YOU (privileges dropped from sudo via SUDO_UID), so
# only the capture socket is root. Send one message in the window, then Ctrl-C
# here to stop and decrypt.
set -uo pipefail
cd "$(dirname "$0")/.."

if [ $# -eq 0 ]; then echo "usage: $0 <app-command> [args...]"; exit 1; fi

KEY=/tmp/ai-sslkeys.log
PCAP=/tmp/ai-capture.pcap
HOSTFILTER="${HOSTFILTER:-claude}"

if [ ! -x ./keyhole ]; then
  echo "Building the engine (one-time)…"
  ( cd engine && go build -mod=vendor -o ../keyhole . ) || { echo "go build failed"; exit 1; }
fi

echo "Launching the app under live capture (sudo for the raw socket; app runs as you)."
echo "→ send ONE message in the app window, wait for the reply, then press Ctrl-C here."
echo "──────────────────────────────────────────────────────────────────────"
sudo ./keyhole -capture -keylog "$KEY" -save "$PCAP" -filter "$HOSTFILTER" -v -- "$@"
echo "──────────────────────────────────────────────────────────────────────"
echo "The capture is KEPT at $PCAP (+ keys at $KEY). Re-analyse without re-capturing, e.g.:"
echo "  ./keyhole -pcap $PCAP -keylog $KEY -v            # all hosts, full diagnostics"
echo "  ./keyhole -pcap $PCAP -keylog $KEY -no-redact    # reveal tokens"
echo "When done (they hold a session token + prompt):  sudo rm -f $KEY $PCAP"
