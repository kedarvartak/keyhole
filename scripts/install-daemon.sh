#!/usr/bin/env bash
# Install oximy as a systemd daemon that starts on boot.
# Run once as root (or with sudo).
set -euo pipefail
cd "$(dirname "$0")/.."

# ── 1. Build ──────────────────────────────────────────────────────────────────
echo "Building keyhole binary…"
( cd engine && go build -mod=vendor -o ../keyhole . )

# ── 2. Install binary ─────────────────────────────────────────────────────────
echo "Installing /usr/local/bin/keyhole"
install -m 755 keyhole /usr/local/bin/keyhole

# ── 3. Log directory ──────────────────────────────────────────────────────────
echo "Creating /var/log/oximy"
mkdir -p /var/log/oximy
chmod 750 /var/log/oximy
# Pre-create the keylog file so apps can write to it before the daemon first
# runs its decode tick.
touch /var/log/oximy/sslkeys.log
chmod 666 /var/log/oximy/sslkeys.log

# ── 4. Install and enable the systemd unit ────────────────────────────────────
echo "Installing oximy.service"
cp scripts/oximy.service /etc/systemd/system/oximy.service
systemctl daemon-reload
systemctl enable oximy
systemctl start oximy

echo ""
echo "Done. Daemon is running."
echo "  Status : systemctl status oximy"
echo "  Logs   : journalctl -u oximy -f"
echo "  Stop   : systemctl stop oximy"
echo "  Uninstall: systemctl disable --now oximy && rm /etc/systemd/system/oximy.service"
