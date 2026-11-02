#!/usr/bin/env bash
# Install or upgrade don-watcher inside a Debian/Ubuntu LXC container. Run as root.
# Safe to re-run: data, config and the admin password are kept on upgrade.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR=/opt/don-watcher
DATA_DIR=/var/lib/don-watcher

[[ $EUID -eq 0 ]] || { echo "Please run as root" >&2; exit 1; }

echo "==> Installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 iputils-ping ca-certificates >/dev/null

# Carry over an install made under the project's old name (upwatch): data, settings and password.
if [[ -d /var/lib/upwatch && ! -d "$DATA_DIR" ]]; then
  echo "==> Migrating the existing upwatch install to don-watcher"
  systemctl disable --now upwatch >/dev/null 2>&1 || true
  mv /var/lib/upwatch "$DATA_DIR"
  if [[ -f /etc/upwatch.env ]]; then
    sed 's/^UPWATCH_/DON_WATCHER_/; s/upwatch/don-watcher/g' /etc/upwatch.env > /etc/don-watcher.env
    rm -f /etc/upwatch.env
  fi
  rm -f /etc/systemd/system/upwatch.service
  rm -rf /opt/upwatch
  userdel upwatch >/dev/null 2>&1 || true
fi

echo "==> Creating service user"
id don-watcher &>/dev/null || useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin don-watcher

echo "==> Installing application to $APP_DIR"
mkdir -p "$APP_DIR"
rm -rf "$APP_DIR/don_watcher"
cp -r "$SRC/don_watcher" "$APP_DIR/"
find "$APP_DIR" -name __pycache__ -prune -exec rm -rf {} +
chown -R root:root "$APP_DIR"
chmod -R u=rwX,go=rX "$APP_DIR"

mkdir -p "$DATA_DIR"
chown -R don-watcher:don-watcher "$DATA_DIR"
chmod 750 "$DATA_DIR"

if [[ ! -f /etc/don-watcher.env ]]; then
  cat > /etc/don-watcher.env <<EOF
# don-watcher settings - apply with: systemctl restart don-watcher
DON_WATCHER_HOST=0.0.0.0
DON_WATCHER_PORT=${DON_WATCHER_PORT:-8888}
DON_WATCHER_RETENTION_DAYS=30
DON_WATCHER_LOG_LEVEL=INFO
EOF
elif [[ -n "${DON_WATCHER_PORT:-}" ]]; then
  # Upgrade with an explicit port: switch the existing install to it.
  if grep -q '^DON_WATCHER_PORT=' /etc/don-watcher.env; then
    sed -i "s/^DON_WATCHER_PORT=.*/DON_WATCHER_PORT=$DON_WATCHER_PORT/" /etc/don-watcher.env
  else
    echo "DON_WATCHER_PORT=$DON_WATCHER_PORT" >> /etc/don-watcher.env
  fi
fi

install -m 644 "$SRC/deploy/don-watcher.service" /etc/systemd/system/don-watcher.service

PASSWORD="$(cd "$APP_DIR" && runuser -u don-watcher -- env DON_WATCHER_DATA="$DATA_DIR" \
  python3 -m don_watcher set-password --random --if-unset)"

if ! runuser -u don-watcher -- ping -n -c 1 -W 2 127.0.0.1 >/dev/null 2>&1; then
  echo "warning: the don-watcher user cannot send ICMP pings - Ping monitors will report down." >&2
  echo "         Try: setcap cap_net_raw+ep \$(command -v ping)" >&2
fi

echo "==> Starting service"
systemctl daemon-reload
systemctl enable don-watcher >/dev/null 2>&1
systemctl restart don-watcher

PORT="$(. /etc/don-watcher.env; echo "${DON_WATCHER_PORT:-8888}")"
IP="$(hostname -I | awk '{print $1}')"
echo
echo "don-watcher is running at  http://${IP:-<container-ip>}:${PORT}"
if [[ -n "$PASSWORD" ]]; then
  echo "Admin password:        $PASSWORD"
  echo "(change it under Settings; reset any time with: cd $APP_DIR && runuser -u don-watcher -- env DON_WATCHER_DATA=$DATA_DIR python3 -m don_watcher set-password)"
else
  echo "Existing admin password kept."
fi
