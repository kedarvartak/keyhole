#!/usr/bin/env bash
# Fastest end-to-end check — NO tcpdump, NO tshark, NO browser login.
# The single bundled binary captures live (raw AF_PACKET) AND decrypts. It runs
# curl (which honors SSLKEYLOGFILE like Chromium) as the app, captures the one
# request, and prints it back decrypted. One sudo, no background race.
set -uo pipefail
cd "$(dirname "$0")/.."

URL="${1:-https://www.anthropic.com/}"
KEY=/tmp/ai-sslkeys.log

if [ ! -x ./keyhole ]; then
  ( cd engine && go build -mod=vendor -o ../keyhole . ) || { echo "go build failed"; exit 1; }
fi

echo "Capturing + decrypting one HTTP/2 request to $URL (needs sudo for the raw socket)…"
echo "──────────────────────────────────────────────────────────────────────"
sudo ./keyhole -capture -keylog "$KEY" -- \
  curl -s --http2 --tlsv1.3 -o /dev/null "$URL"
echo "──────────────────────────────────────────────────────────────────────"
sudo rm -f "$KEY"
echo "If you see a decrypted REQUEST + RESPONSE above, the pipeline works with zero external deps."
