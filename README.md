# don-watcher

A small self-hosted uptime monitor - think UptimeRobot, running in a 256 MB LXC on your Proxmox box.

- **Monitor types:** HTTP(S) (status code, keyword / inverted keyword, TLS expiry), TCP port (one monitor per port: 80, 443, 25565…), ICMP ping, and DNS. A DNS monitor sends a test lookup straight to a server you name, such as your AdGuard Home or Pi-hole, and alerts if it doesn't answer, returns an error or returns an unexpected IP
- **Dashboard:** live status, 40-check heartbeat bar, 24h / 7d / 30d uptime, response-time charts, incident history
- **Public status page** at `/status` with 90-day uptime bars - only monitors you mark *public* appear, and targets are never shown
- **Alerts:** Discord, Slack, Telegram, ntfy, Gotify, email (SMTP) and generic JSON webhooks, on down / recovery / certificate expiring within 14 days
- **Retries:** a monitor must fail `retries + 1` checks in a row (re-tried every 20 s) before it is marked down, which stops flapping alerts
- **Proxmox integration:** node, container, VM and storage health with CPU / memory / disk charts, plus the SMART health of every physical disk. Alerts when a guest stops or restarts, usage crosses a threshold (adjustable per guest), a storage pool fills up, a backup job fails, or a disk reports errors, runs hot, wears out or disappears
- **UniFi integration:** alerts when an unknown device joins, several join at once, a known device turns up on the wrong network/VLAN, a watched device drops off, a device is active at an hour it never normally is, or a gateway / switch / AP goes offline
- **AdGuard Home integration:** per-device DNS activity on the Network tab: what each device looks up, what gets blocked, and the live query log. Alerts if protection is turned off or a device suddenly starts hitting blocked domains
- **IPAM tab:** your VLANs and subnets with gateway, DNS and DHCP range, and every address in them: static, DHCP reservation, leased, free or in conflict, merged from UniFi, Proxmox, AdGuard and optional ping scans
- **Optimise tab:** ranked, explained recommendations across Proxmox sizing, storage, disk replacement, backups, VLANs, Wi-Fi, UniFi devices and DNS, each with how to fix it
- **No dependencies:** Python 3.9+ standard library and SQLite. Nothing to `pip install`.

## Deploy to Proxmox

Clone the repo onto the Proxmox host, then run the create script as root:

```bash
apt install -y git
```

```bash
git clone git@github.com:<you>/don-watcher.git /root/don-watcher
```

```bash
bash /root/don-watcher/deploy/create-ct.sh
```

For a private repo, give the host a read-only deploy key instead of your own login. Run `ssh-keygen -t ed25519` on the host and add `~/.ssh/id_ed25519.pub` under the repo's **Settings → Deploy keys**. Without Git, `scp -r don-watcher root@<proxmox-host>:/root/` works too.

This grabs the latest Debian template, creates an unprivileged container (next free ID, 1 core, 256 MB, 2 GB disk, DHCP on `vmbr0`, starts on boot), installs don-watcher as a systemd service, and prints the URL and a generated admin password. It also creates a read-only Proxmox API token (`don-watcher@pve!monitor`, role `PVEAuditor`) and connects the **Proxmox** tab. Use `--no-proxmox` to skip that.

Common options:

```bash
bash deploy/create-ct.sh --id 120 --ip 192.168.1.50/24 --gw 192.168.1.1 --storage local-zfs --vlan 20
```

Run `bash deploy/create-ct.sh --help` for the full list.

### Upgrading

Pull the new version on the host and push it into the existing container. Data, settings and the password are kept.

```bash
cd /root/don-watcher && git pull && bash deploy/update-ct.sh 120
```

Take a Proxmox snapshot or backup of the container first if you want a way back for the data as well as the code.

To roll back, check out an earlier release tag and push that instead. Database changes only ever add columns, so older code runs against a newer database:

```bash
cd /root/don-watcher && git checkout v1.0.0 && bash deploy/update-ct.sh 120
```

Run `git checkout main` to return to the latest version.

**Coming from `upwatch`** (the project's earlier name)? The same command migrates it. The installer stops the old `upwatch` service, moves its data to `/var/lib/don-watcher`, converts `/etc/upwatch.env`, and removes the old service, app folder and user. Your monitors, history, channels and password come across. You'll need to sign in once more.

Then re-run the token script, which switches to a `don-watcher@pve` token and deletes the old `upwatch@pve` user:

```bash
bash /root/don-watcher/deploy/proxmox-token.sh 120
```

### Installing into an existing container or VM

Any Debian/Ubuntu machine works. Copy the folder in and run, as root:

```bash
bash deploy/install.sh
```

## Proxmox integration

The **Proxmox** tab shows the node, every container and VM, and storage pools, with live usage and 7 days of history.

- **Already installed without the token?** Run this on the Proxmox host. It creates the token and loads it into the container:

  ```bash
  bash /root/don-watcher/deploy/proxmox-token.sh 120
  ```

- **Permissions:** the token is read-only (`PVEAuditor`). don-watcher can't start, stop or change anything.
- **VM disk usage:** Proxmox can only see inside a VM's disk through the QEMU guest agent. Install `qemu-guest-agent` in the VM and enable *QEMU Guest Agent* in its Options. On Proxmox VE 9 the token script also grants the read-only `VM.GuestAgent.Audit` privilege for this. Container disk usage always works.
- **Default alerts:** CPU above 90% for 5 minutes, memory above 90%, disk above 90%, storage pool above 85%. You also get alerts when a running guest stops, when a guest or node restarts unexpectedly, and when a backup job fails or finishes with warnings. Change the thresholds globally under Settings in the tab, or per guest by clicking it. You can also mute a guest there.

### Physical disks

The **Physical disks** table on the Proxmox tab lists every drive in the node: its SMART health, temperature, SSD life left and any error counts. Click a disk to see everything else: power-on hours, serial, WWN, the full SMART attribute table (or the NVMe health log), and its alert history.

- **No extra setup:** the read-only `PVEAuditor` token can already read the disk list and SMART data.
- **Error counts shown on the main table:**
  - SATA/SAS: reallocated, pending and offline-uncorrectable sectors, reported uncorrectable errors, and interface CRC errors. CRC errors usually mean a bad cable rather than a bad disk.
  - NVMe: media errors, a critical warning, and available spare at or below its threshold.
  - Any SMART attribute the disk itself marks as failing.
- **Alerts:**
  - **SMART health check FAILED:** a down alert.
  - **Any error count above 0:** a warning. You're notified again whenever a count keeps climbing.
  - **Too hot:** 60°C by default.
  - **SSD rated life left at or below a threshold:** 10% by default.
  - **A disk disappears from the node:** if you removed it on purpose, open it and click *Forget this disk*.
- **Polling:** SMART data is read every 15 minutes, separately from the rest of Proxmox. Change it under Settings on the Proxmox tab. If your HDDs spin down when idle, a longer interval is kinder to them, since reading SMART can wake a sleeping disk.
- **Disks without SMART:** some USB enclosures and hardware RAID controllers hide SMART, and those disks show as *No SMART*.

## UniFi integration

1. In UniFi Network, go to **Settings → Control Plane → Integrations → Create API key**. This needs UniFi Network 9.0 or newer, on a UniFi OS gateway or console.
2. In don-watcher, go to **Network → Connect UniFi Network**. Enter your gateway's address (e.g. `https://192.168.1.1`) and the key, then click *Test connection*.

Devices that are online at the first sync are treated as **known**. After that, anything new is flagged:

| Pattern | What it means |
|---|---|
| New device | A MAC address never seen before has joined. Approve it, give it a name, or forget it. Randomised "private" MACs (phones) are labelled. |
| Burst | 3 or more new devices within 10 minutes (adjustable). Could mean a leaked Wi-Fi password or a rogue switch. |
| Unexpected network | A known device appears on a different network/VLAN than usual, e.g. an IoT plug on your main LAN. |
| Watched device offline | Click the bell on any device (NAS, cameras, a kid's tablet) to be alerted when it drops off. |
| Unusual hours | Off by default. After learning for 14 days, flags a known device that's online at an hour of the week it never normally is. Set the container's timezone first (`timedatectl set-timezone Europe/London`). |
| UniFi device offline | Your gateway, a switch or an access point stops responding. |

Vendor, hostname and VLAN details come from UniFi's classic API. don-watcher tries that API with the same key; if it isn't available, everything else still works, but the unexpected-network pattern can't run.

### UniFi devices

Each gateway, switch and access point card shows what kind of device it is, its firmware (with *update available* when there is one), uptime, client count and temperature. On top of that:

- **Gateways:** WAN IP addresses and the last speed test.
- **Switches:** how many ports are up, and PoE used against the switch's budget.
- **Access points:** which radios it has.

Click a card for the full live view:

- **Every device:** firmware, uptime, clients, uplink (speed, and the switch and port it plugs into), current traffic, CPU and memory, temperature, MAC and serial.
- **Gateways:** each WAN's IP, link speed, live download and upload, gateway and DNS, and the last speed test.
- **Switches** (and gateway ports):
  - a port map coloured by link speed, marking PoE and the uplink
  - a port table: link speed and duplex, what's plugged in (clients by name, plus other UniFi devices), PoE watts, live traffic and error counts
- **Access points:** each radio's channel, width, power, how busy the channel is, and its clients; the SSIDs it broadcasts with their client experience; and every Wi-Fi client on it, weakest signal first.

The cards update every 10 minutes and the detail view is read live. Both need the classic API. Without it, the cards show the basic name, model and IP.

## AdGuard Home integration

Connect it from the **Network** tab with the URL you open AdGuard Home on (for example `http://192.168.1.53`, plus the port if you changed it) and your AdGuard username and password. don-watcher only reads from AdGuard.

The **DNS** section of the Network tab shows:

- **Overview:** queries, blocked count and percentage, average response time and whether protection is on, from AdGuard's own statistics, with a 24-hour chart.
- **Domains:** the most blocked and most looked-up domains over the last 7 days, with how many devices asked for each.
- **DNS by device:** lookups and blocked lookups per device for the last 24 hours and 7 days. Click a device for:
  - its hourly chart, over 24 hours, 3 days or 7 days
  - its top blocked and allowed domains
  - its latest 100 queries, live from AdGuard: the rule that blocked each one, response time, and an option to show blocked only
- **On each UniFi device's details:** its DNS count, with a link to the same view.

How it works:

- **Collection:** don-watcher reads AdGuard's query log each poll and keeps hourly and daily counts per device, for 7 days by default (up to 30). It doesn't keep a copy of every query.
- **Device names:** when UniFi is connected, devices are matched by IP to their UniFi name and MAC address, so history follows a device when its DHCP address changes.
- **Alerts:**
  - AdGuard stops running, or protection is turned off.
  - A device makes at least 5× its usual number of blocked lookups in an hour, and at least 300 by default. That can point to adware, malware or a misbehaving app.
- **Optimise checks:**
  - protection off
  - slow DNS answers
  - every lookup arriving from one address (your devices use the router for DNS, so AdGuard can't tell them apart)
  - devices that never query AdGuard (hard-coded DNS or DNS-over-HTTPS skipping your filtering)
  - devices with most of their lookups blocked
- **Per-device stats need devices to ask AdGuard directly.** If your UniFi network hands out the router as the DNS server, set each network's DHCP DNS server to the AdGuard address.

## IPAM tab

Keeps track of your VLANs, subnets and every address in them. What you record is combined with what the network reports, so you can see what's used, what's free and what's wrong.

- **Subnets:** CIDR, name, VLAN, gateway, DNS servers, domain, DHCP range, location and notes. Each one shows how many addresses are used and free, and how full the DHCP pool is.
- **VLANs:** ID, name, description and the subnets on each.
- **Every address:** each address in a subnet (up to 4,096; larger subnets list only the used ones) has one state:
  - *gateway*
  - *static*, *infrastructure* or *reserved*: recorded by you
  - *DHCP reservation*: from UniFi or AdGuard
  - *DHCP (in use)*
  - *in use, not recorded*: an undocumented static device
  - *recently used*: seen in the last 30 days
  - *free*, with free addresses inside the DHCP pool marked separately
  - Each address also shows the device name, MAC, DNS names, which sources saw it, and when it was last seen.
- **Address map:** a colour-coded grid of the whole subnet. Click any address to see what's known about it and to record it.
- **Where the data comes from:**
  - UniFi: clients, UniFi devices, DHCP reservations and their local DNS records, and each network's gateway, DNS and domain
  - Proxmox: container IPs from their config, VM IPs from the guest agent, and the node's bridge address
  - AdGuard Home: DNS rewrites (local DNS records), DHCP leases if AdGuard runs DHCP, and the devices making DNS queries
  - Ping scans: reverse DNS for the addresses that answer
- **UniFi sync:** your UniFi networks become subnets and VLANs automatically, updated every 10 minutes. The addressing (CIDR, gateway, DNS, DHCP range, VLAN) follows UniFi. Names, notes and location you add are kept. Turn automatic sync off on the IPAM tab if you'd rather manage everything by hand.
- **Problems flagged:**
  - an address used by more than one device
  - a recorded MAC that differs from the device actually using the address
  - a static address inside the DHCP pool
  - overlapping subnets
  - DHCP pools or subnets over 90% full
  - recorded devices not seen for 30 days
  - devices seen on the network outside any recorded subnet
- **Other tools:**
  - **Next free address,** outside the DHCP pool, ready to record.
  - **Record all:** documents every in-use but unrecorded address from what was discovered. UniFi gear and Proxmox hosts are recorded as infrastructure, everything else as static.
  - **Global search** by IP, MAC, hostname or DNS name.
  - **CSV export** per subnet.
  - **Ping scan** on demand, or every 6 hours per subnet, for subnets up to /22. The scan runs from the don-watcher container, so it only reaches subnets the container can route to.

Recording an address only documents it in don-watcher. It never changes the device, the DHCP server or DNS.

## Optimise tab

The **Optimise** tab reads what don-watcher already collects and turns it into a ranked list of recommendations. Each one comes with a short explanation and a *How to fix* with the exact place to click or the command to run. Every area gets a score out of 100, and the overall score is their average. *Snooze* hides a recommendation for 30 days and *Dismiss* hides it for good. Hidden ones stay listed under *Dismissed*.

Each area checks:

- **Compute:**
  - Guests sized against their busiest 5% of the last 7 days. It suggests more memory or cores where a guest is maxed out, and less where most of the allocation sits idle. Sizing advice starts after 24 hours of data.
  - Disks that are nearly full, or growing fast enough to fill within weeks.
  - Running guests that won't start after a host reboot, and VMs without the guest agent.
  - Stopped guests holding disk space.
  - Per node: CPU and memory pressure, memory overcommitment, swap use, and long uptimes that mean updates are waiting.
- **Storage:**
  - Storage pools forecast to fill up.
  - ZFS pool health, errors, redundancy (single-disk pools), fullness above 80%, fragmentation, and when it was last scrubbed.
  - LVM-thin data and metadata usage.
- **Physical disks:** a replacement outlook for every drive.
  - Each drive is graded *Replace now*, *Replace soon*, *Plan replacement*, *Watch* or *Good*.
  - The grade comes from SMART health, unreadable or reallocated sectors, SSD life left with an estimated remaining lifetime, and HDD age.
  - It also flags cable faults (CRC errors) and drives running warm.
- **Backups:**
  - No scheduled jobs.
  - Guests outside every job.
  - Guests in a job but never backed up, with the reason the last attempt failed.
  - No backup in over a week.
  - Recent failures.
  - Backups kept only on the host's system disk. A drive attached to the host (like a USB disk mounted as backup storage) gets a gentler reminder to keep an off-site copy.
  - **Where backup times come from:** Proxmox hides backup files from a read-only token unless it also has `VM.Backup` and `Datastore.AllocateSpace`, and those rights would let it create backups and use storage space. So don-watcher reads the last successful backup of each guest from Proxmox's backup task history, which the read-only token can see.
- **Network & VLANs:**
  - A single flat network.
  - IoT devices and IP cameras on your main network.
  - Guest Wi-Fi that isn't isolated.
  - DHCP pools nearly used up.
  - Devices you haven't reviewed yet.
- **Wi-Fi:**
  - Too many SSIDs.
  - Open, WPA2-only, PMF-off and hidden SSIDs.
  - 2.4 GHz channels other than 1/6/11, and 40 MHz width on 2.4 GHz.
  - Busy channels, and APs sharing a channel.
  - Mesh backhaul.
  - Weak, legacy and high-retry clients.
  - Phones and laptops stuck on 2.4 GHz.
  - Missing fast-roaming settings, when you have more than one AP.
- **UniFi devices:**
  - Firmware updates.
  - Switch ports at 100 Mb/s or half duplex.
  - Port errors.
  - PoE budget.
  - AP uplinks below gigabit.
  - Overloaded devices.
- **Monitoring:**
  - No notification channel.
  - Monitors down for over a week.
  - No monitor for the Proxmox or UniFi web interface itself.

Data sources and permissions:

- **Proxmox:** the extra data (ZFS and LVM-thin pools, backup jobs and backup files) is read every 30 minutes with the same read-only token.
- **UniFi:** the radio, SSID, network and Wi-Fi client details are read every 10 minutes from UniFi's classic API. This needs an API key that can use it, which is the same requirement as the hostname, vendor and VLAN details on the Network tab. Without it, the Wi-Fi, VLAN and device checks are skipped.

## Placement tip

Put the container where it can reach the things you want to watch - e.g. on the same bridge or VLAN as your internal services. For public sites, it checks over the container's normal internet route, so it can't detect an outage of your own WAN link. If that matters, run a second copy off-site (a small VPS) watching your public endpoints.

## Configuration

Settings live in `/etc/don-watcher.env` inside the container. Run `systemctl restart don-watcher` after changing them.

| Variable | Default | |
|---|---|---|
| `DON_WATCHER_PORT` | `8888` | Web UI port |
| `DON_WATCHER_HOST` | `0.0.0.0` | Bind address |
| `DON_WATCHER_RETENTION_DAYS` | `30` | Raw check history to keep (daily uptime totals are kept forever) |
| `DON_WATCHER_LOG_LEVEL` | `INFO` | `DEBUG` logs every HTTP request |

Data is a single SQLite file at `/var/lib/don-watcher/don-watcher.db`. Back it up with the container (vzdump) or copy the file.

### HTTPS

don-watcher serves plain HTTP. To expose it (or just the status page) beyond your LAN, put it behind your existing reverse proxy - Caddy, nginx, Traefik or Nginx Proxy Manager. Set `X-Forwarded-Proto: https` so the session cookie is marked `Secure`.

### Reset the admin password

```bash
pct exec 120 -- bash -c "cd /opt/don-watcher && runuser -u don-watcher -- env DON_WATCHER_DATA=/var/lib/don-watcher python3 -m don_watcher set-password"
```

## Running locally (development)

```bash
python3 -m don_watcher
```

Data goes to `./data`. The generated admin password is printed in the log on first start. Open http://localhost:8888.

The integration tests run the Proxmox and UniFi pollers against a built-in mock of both APIs. They need no network or real hardware:

```bash
python3 tests/test_integrations.py
```

To try the UI against fake Proxmox and UniFi data, run `python3 tests/mock_apis.py` and point both integrations at `http://127.0.0.1:8091`. Use token `don-watcher@pve!monitor` with secret `11111111-2222-3333-4444-555555555555`, and UniFi key `test-unifi-key`.

### Releasing

1. Bump `__version__` in `don_watcher/__init__.py`.
2. Commit, then tag the commit: `git tag -a v1.1.0 -m v1.1.0`. `--follow-tags` only pushes annotated tags, which is why the tag uses `-a`.
3. Push with tags: `git push --follow-tags`.

## Logs

```bash
journalctl -u don-watcher -f
```
