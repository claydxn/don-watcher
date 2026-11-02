#!/usr/bin/env bash
# Push this copy of don-watcher into an existing container and (re)run the installer.
# Run on the Proxmox host as root:  ./deploy/update-ct.sh <ctid> [--port 8888]
# Without --port an existing install keeps its current port.
set -euo pipefail

CTID="${1:-}"
[[ -n "$CTID" ]] || { echo "usage: $0 <ctid> [--port N]" >&2; exit 1; }
shift
PORT=""
[[ "${1:-}" == "--port" ]] && PORT="$2"

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARBALL="$(mktemp --suffix=.tgz)"
trap 'rm -f "$TARBALL"' EXIT

echo "==> Copying don-watcher into container $CTID"
tar -C "$SRC" --exclude=__pycache__ -czf "$TARBALL" don_watcher deploy
pct push "$CTID" "$TARBALL" /root/don-watcher.tgz

pct exec "$CTID" -- bash -c "
  set -e
  rm -rf /root/don-watcher-src && mkdir -p /root/don-watcher-src
  tar -xzf /root/don-watcher.tgz -C /root/don-watcher-src && rm /root/don-watcher.tgz
  sed -i 's/\r$//' /root/don-watcher-src/deploy/*.sh /root/don-watcher-src/deploy/*.service
  DON_WATCHER_PORT=$PORT bash /root/don-watcher-src/deploy/install.sh
"
