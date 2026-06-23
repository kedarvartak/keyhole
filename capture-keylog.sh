#!/usr/bin/env bash
# Capture + decrypt a Chromium/Electron app's HTTPS traffic via SSLKEYLOGFILE.
# Passive (no MITM/cert) so pinning doesn't apply; covers QUIC.
# Usage: HOSTFILTER=claude ./capture-keylog.sh brave-browser --disable-quic https://claude.ai
set -uo pipefail
cd "$(dirname "$0")"

if [ $# -eq 0 ]; then echo "usage: $0 <app-command> [args...]"; exit 1; fi

KEY=/tmp/ai-sslkeys.log
PCAP="/tmp/ai-capture-$(date +%s).pcap"          # fresh file every run — no stale mismatch
HOSTFILTER="${HOSTFILTER:-anthropic|openai|claude}"
: > "$KEY"

command -v tshark >/dev/null || echo "note: tshark missing — sudo apt install -y tshark"

echo "1) Starting packet capture on :443 …"
sudo pkill -f 'tcpdump.*ai-capture' 2>/dev/null; sleep 1   # clear any stale capture
sudo tcpdump -i any -s 0 -U -w "$PCAP" 'tcp port 443' >/tmp/tcpdump-err.log 2>&1 &
sleep 2
if ! pgrep -f "tcpdump.*$(basename "$PCAP")" >/dev/null; then
  echo "   tcpdump did NOT start:"; sed 's/^/     /' /tmp/tcpdump-err.log; exit 1
fi
echo "   capturing → $PCAP"

echo "2) Use the app now: send ONE message in the app window, wait for the reply,"
echo "   then come back here and press ENTER. (Type in the APP, not this terminal.)"
SSLKEYLOGFILE="$KEY" "$@" >/tmp/app-err.log 2>&1 &
APP_PID=$!
read -r _

echo "3) Stopping capture…"
sudo pkill -f "tcpdump.*$(basename "$PCAP")" 2>/dev/null
kill "$APP_PID" 2>/dev/null
sleep 1
echo "   keylog : $KEY  ($(grep -c TRAFFIC_SECRET "$KEY" 2>/dev/null) secrets)"
echo "   pcap   : $PCAP ($(du -h "$PCAP" 2>/dev/null | cut -f1))"

command -v tshark >/dev/null || { echo "install tshark to decrypt."; exit 0; }

echo "4) Decrypting…"
hits=$(tshark -r "$PCAP" -o "tls.keylog_file:$KEY" -Y 'http2' 2>/dev/null | wc -l)
echo "   decrypted HTTP/2 packets: $hits  (0 = key/packet mismatch, or app used QUIC)"
echo "   ⚠ output below contains auth tokens / prompts — do not share."
echo "──────────────────────────────────────────────────────────────────────"
tshark -r "$PCAP" -o "tls.keylog_file:$KEY" -2 -Y 'http2.data.data' \
  -T fields -e http2.data.data 2>/dev/null \
| while read -r hx; do [ -n "$hx" ] && { printf '%s' "$hx" | xxd -r -p 2>/dev/null; echo; }; done \
| grep -aiE "data:|\"completion\"|\"text\"|content|$HOSTFILTER" || echo "  (no readable AI bodies matched)"
echo "──────────────────────────────────────────────────────────────────────"
