#!/usr/bin/env bash
# Create an unprivileged Debian LXC on a Proxmox VE host and install don-watcher in it.
# Run on the Proxmox host as root from a copy of this repository:
#
#   ./deploy/create-ct.sh                                  # next free ID, DHCP on vmbr0
#   ./deploy/create-ct.sh --id 120 --ip 192.168.1.50/24 --gw 192.168.1.1
#
# Options (defaults in brackets):
#   --id N                container ID [next free]
#   --hostname NAME       [don-watcher]
#   --storage NAME        rootfs storage [local-lvm]
#   --template-storage N  storage for the OS template [local]
#   --bridge NAME         [vmbr0]
#   --vlan TAG            VLAN tag [none]
#   --ip CIDR|dhcp        [dhcp]
#   --gw ADDRESS          gateway, required with a static --ip
#   --memory MB           [256]
#   --disk GB             [2]
#   --cores N             [1]
#   --port N              web UI port inside the container [8888]
#   --no-proxmox          don't create a read-only API token for the Proxmox tab
set -euo pipefail

CTID="" CT_HOSTNAME="don-watcher" STORAGE="local-lvm" TSTORAGE="local" BRIDGE="vmbr0" VLAN=""
IP="dhcp" GW="" MEMORY=256 DISK=2 CORES=1 PORT=8888 PROXMOX=1

die() { echo "error: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --id) CTID="$2"; shift 2 ;;
    --hostname) CT_HOSTNAME="$2"; shift 2 ;;
    --storage) STORAGE="$2"; shift 2 ;;
    --template-storage) TSTORAGE="$2"; shift 2 ;;
    --bridge) BRIDGE="$2"; shift 2 ;;
    --vlan) VLAN="$2"; shift 2 ;;
    --ip) IP="$2"; shift 2 ;;
    --gw) GW="$2"; shift 2 ;;
    --memory) MEMORY="$2"; shift 2 ;;
    --disk) DISK="$2"; shift 2 ;;
    --cores) CORES="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --no-proxmox) PROXMOX=0; shift ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

command -v pct >/dev/null || die "pct not found - run this on a Proxmox VE host"
[[ $EUID -eq 0 ]] || die "run as root"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ -f "$SRC/don_watcher/__main__.py" ]] || die "cannot find the don-watcher sources next to this script"
[[ -n "$CTID" ]] || CTID="$(pvesh get /cluster/nextid)"
[[ "$IP" == "dhcp" || -n "$GW" ]] || die "--gw is required with a static --ip"

echo "==> Looking up the latest Debian template"
pveam update >/dev/null || echo "   (template index update failed, using cached list)"
TEMPLATE="$(pveam available --section system | awk '{print $2}' | grep -E '^debian-1[2-9]-standard' | sort -V | tail -1)"
[[ -n "$TEMPLATE" ]] || die "no Debian template found in 'pveam available'"
if ! pveam list "$TSTORAGE" | grep -q "$TEMPLATE"; then
  echo "==> Downloading $TEMPLATE to $TSTORAGE"
  pveam download "$TSTORAGE" "$TEMPLATE"
fi

NET="name=eth0,bridge=$BRIDGE,ip=$IP"
[[ -n "$GW" ]] && NET+=",gw=$GW"
[[ -n "$VLAN" ]] && NET+=",tag=$VLAN"

echo "==> Creating container $CTID ($CT_HOSTNAME)"
pct create "$CTID" "$TSTORAGE:vztmpl/$TEMPLATE" \
  --hostname "$CT_HOSTNAME" \
  --cores "$CORES" --memory "$MEMORY" --swap 256 \
  --rootfs "$STORAGE:$DISK" \
  --net0 "$NET" \
  --unprivileged 1 --features nesting=1 \
  --onboot 1 --start 1 \
  --description "don-watcher - self-hosted uptime monitor"

echo "==> Waiting for the network"
for _ in $(seq 1 30); do
  pct exec "$CTID" -- getent hosts deb.debian.org >/dev/null 2>&1 && break
  sleep 2
done
pct exec "$CTID" -- getent hosts deb.debian.org >/dev/null 2>&1 || die "container $CTID has no working network/DNS"

bash "$SRC/deploy/update-ct.sh" "$CTID" --port "$PORT"

if [[ $PROXMOX -eq 1 ]]; then
  bash "$SRC/deploy/proxmox-token.sh" "$CTID" --bridge "$BRIDGE" \
    || echo "warning: Proxmox integration not configured - run deploy/proxmox-token.sh $CTID later" >&2
fi
