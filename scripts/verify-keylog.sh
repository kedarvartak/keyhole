#!/usr/bin/env bash
# Proof (no sudo): a Chromium/Electron app writes its own TLS session keys via
# SSLKEYLOGFILE — the crux of the method. Usage: ./verify-keylog.sh [url]
set -uo pipefail

BRAVE="$(command -v brave-browser || command -v brave || echo /opt/brave.com/brave/brave)"
URL="${1:-https://claude.ai}"
KEY=/tmp/keylog-proof.log
: > "$KEY"

echo "Fetching $URL through Chromium with TLS key logging (headless, no sudo)…"
SSLKEYLOGFILE="$KEY" "$BRAVE" --headless=new --disable-gpu --no-sandbox --disable-quic \
  --dump-dom "$URL" >/dev/null 2>&1 || true

n=$(grep -c CLIENT_HANDSHAKE_TRAFFIC_SECRET "$KEY" 2>/dev/null || echo 0)
echo
echo "TLS sessions whose keys we captured : $n"
echo "secret lines written                : $(wc -l < "$KEY")"
echo "--- sample (these decrypt the real $URL traffic) ---"
grep TRAFFIC_SECRET "$KEY" | cut -c1-55 | head -4
echo
echo "↑ the app wrote its OWN session keys to our file. We never touched the handshake"
echo "  or any certificate, so pinning never applied. Next: ./capture-keylog.sh"
