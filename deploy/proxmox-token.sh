#!/usr/bin/env bash
# Create a read-only Proxmox API token for don-watcher and, optionally, load it into the don-watcher container.
# Run on the Proxmox host as root:
#
#   bash deploy/proxmox-token.sh 120            # configure don-watcher running in CT 120
#   bash deploy/proxmox-token.sh                # just print the token details to paste into the UI
#
# Options: --bridge vmbr0 (whose IP don-watcher should connect to)  --url https://x:8006 (override)
# Re-running replaces the token (the old secret stops working).
set -euo pipefail

CTID="" BRIDGE="vmbr0" URL=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --bridge) BRIDGE="$2"; shift 2 ;;
    --url) URL="$2"; shift 2 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) CTID="$1"; shift ;;
  esac
done

die() { echo "error: $*" >&2; exit 1; }
command -v pveum >/dev/null || die "pveum not found - run this on the Proxmox VE host"
[[ $EUID -eq 0 ]] || die "run as root"

USER_ID="don-watcher@pve"
TOKEN="monitor"

echo "==> Creating read-only user $USER_ID (role PVEAuditor on /)"
pveum user list --output-format json | grep -q "\"$USER_ID\"" \
  || pveum user add "$USER_ID" --comment "don-watcher monitoring (read-only)"
pveum acl modify / --users "$USER_ID" --roles PVEAuditor

# Proxmox VE 9 has a read-only privilege for guest-agent queries (VM disk usage). Older versions
# only offer VM.Monitor, which can do far more than read, so it is deliberately not granted there.
if pveum role add DonWatcherGuestAgent --privs VM.GuestAgent.Audit >/dev/null 2>&1 \
   || pveum role list --output-format json | grep -q '"DonWatcherGuestAgent"'; then
  pveum acl modify / --users "$USER_ID" --roles DonWatcherGuestAgent
  echo "    + guest-agent read access (VM disk usage)"
else
  echo "    (VM disk usage needs Proxmox VE 9+; containers are unaffected)"
fi

echo "==> Creating API token $USER_ID!$TOKEN"
pveum user token remove "$USER_ID" "$TOKEN" >/dev/null 2>&1 || true
OUT="$(pveum user token add "$USER_ID" "$TOKEN" --privsep 0 --comment "don-watcher" --output-format json)"
SECRET="$(printf '%s' "$OUT" | sed -n 's/.*"value"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
[[ -n "$SECRET" ]] || die "could not read the token secret from pveum output"

if [[ -z "$URL" ]]; then
  IP="$(ip -4 -o addr show "$BRIDGE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1)"
  [[ -n "$IP" ]] || IP="$(hostname -I | awk '{print $1}')"
  URL="https://$IP:8006"
fi

if [[ -n "$CTID" ]]; then
  echo "==> Configuring don-watcher in container $CTID"
  printf '{"url":"%s","token_id":"%s","secret":"%s","verify_tls":false}' "$URL" "$USER_ID!$TOKEN" "$SECRET" \
    | pct exec "$CTID" -- bash -c 'cd /opt/don-watcher && runuser -u don-watcher -- env DON_WATCHER_DATA=/var/lib/don-watcher python3 -m don_watcher set-integration proxmox'
  echo "Done - open the Proxmox tab in don-watcher."
  # The container now uses the new token, so the read-only user from before the rebrand can go.
  if pveum user list --output-format json | grep -q '"upwatch@pve"'; then
    pveum user delete upwatch@pve && echo "    removed the old upwatch@pve user"
    pveum role delete UpwatchGuestAgent >/dev/null 2>&1 || true
  fi
else
  echo
  echo "Enter these under don-watcher → Proxmox → Connect:"
  echo "  API URL:      $URL"
  echo "  Token ID:     $USER_ID!$TOKEN"
  echo "  Token secret: $SECRET"
fi
