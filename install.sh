#!/usr/bin/env bash
# Installs NetSentry to /opt/netsentry (Kali / Debian / Ubuntu).
# Usage: sudo ./install.sh
set -euo pipefail

INSTALL_DIR=/opt/netsentry

if [[ $EUID -ne 0 ]]; then
  echo "Run this with sudo: sudo ./install.sh"
  exit 1
fi

echo "[1/5] Installing system packages..."
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip libpcap0.8 >/dev/null

echo "[2/5] Copying files to $INSTALL_DIR ..."
mkdir -p "$INSTALL_DIR"
cp -r netsentry requirements.txt config.example.yaml "$INSTALL_DIR/"
[[ -f "$INSTALL_DIR/config.yaml" ]] || cp config.example.yaml "$INSTALL_DIR/config.yaml"

echo "[3/5] Creating the Python virtualenv..."
python3 -m venv "$INSTALL_DIR/.venv"
"$INSTALL_DIR/.venv/bin/pip" install -q -r "$INSTALL_DIR/requirements.txt"

echo "[4/5] Installing the systemd service..."
cp systemd/netsentry.service /etc/systemd/system/netsentry.service
systemctl daemon-reload

echo "[5/5] Adding the 'netsentry' command..."
cat > /usr/local/bin/netsentry <<EOF
#!/usr/bin/env bash
cd $INSTALL_DIR && exec $INSTALL_DIR/.venv/bin/python -m netsentry "\$@"
EOF
chmod +x /usr/local/bin/netsentry

echo
echo "Done."
echo "  1) edit the config:   sudo nano $INSTALL_DIR/config.yaml"
echo "  2) try it by hand:    sudo netsentry -c $INSTALL_DIR/config.yaml"
echo "  3) run as a service:  sudo systemctl enable --now netsentry"
echo "  4) follow the logs:   sudo journalctl -u netsentry -f"
