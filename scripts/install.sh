#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_USER="${SUDO_USER:-$USER}"
USER_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
USER_CFG="$USER_HOME/.config/proximity-lock/config.json"
SYS_CFG="/etc/proximity-lock/config.json"

if [[ $EUID -ne 0 ]]; then
    echo "Installing system service requires sudo. Re-running with sudo..."
    exec sudo "$0" "$@"
fi

echo "==> Installing CLI wrapper to /usr/local/bin/proximity-lock"
cat >/usr/local/bin/proximity-lock <<EOF
#!/usr/bin/env bash
export PYTHONPATH="$ROOT_DIR/linux\${PYTHONPATH:+:\$PYTHONPATH}"
exec /usr/bin/python3 -m proximity_lock.cli "\$@"
EOF
chmod 0755 /usr/local/bin/proximity-lock

echo "==> Setting up /etc/proximity-lock/config.json"
mkdir -p /etc/proximity-lock
chmod 0700 /etc/proximity-lock

if [[ ! -f "$SYS_CFG" ]]; then
    if [[ -f "$USER_CFG" ]]; then
        cp "$USER_CFG" "$SYS_CFG"
        echo "Copied existing user config from $USER_CFG"
    else
        PYTHONPATH="$ROOT_DIR/linux" /usr/bin/python3 -m proximity_lock.cli init --config "$SYS_CFG" --user "$TARGET_USER"
    fi
fi
chmod 0600 "$SYS_CFG"
chown root:root "$SYS_CFG"

echo "==> Installing and enabling proximity-lock.service"
sed "s|PYTHONPATH=.*|PYTHONPATH=$ROOT_DIR/linux|" "$ROOT_DIR/systemd/proximity-lock.service" \
    >/etc/systemd/system/proximity-lock.service
chmod 0644 /etc/systemd/system/proximity-lock.service

systemctl daemon-reload
systemctl enable --now proximity-lock.service
systemctl --no-pager status proximity-lock.service || true

echo ""
echo "Done! Useful commands:"
echo "  proximity-lock status"
echo "  proximity-lock provision    # push APK & key to Moto G via USB"
echo "  proximity-lock calibrate    # tune exact 1-foot threshold"
echo "  journalctl -u proximity-lock -f"
