# Surveillance Command Center for macOS

[![Tests](https://github.com/CaptinNebula/surveillance-command-center-macos/actions/workflows/tests.yml/badge.svg)](https://github.com/CaptinNebula/surveillance-command-center-macos/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A self-hosted dashboard that shows what is on your home or lab network, tells you when something changes, and helps you look up addresses and domains. It runs on your own computer and stores its data in a local SQLite file.

![The System Status page, shown with sample data](docs/screenshot.png)

## Features

| Area | What it does |
|---|---|
| **LAN Monitor** | Finds devices and shows name, manufacturer, open ports and response time. Records devices that join, leave or change. |
| **Discord alerts** | Reports new devices, and can send a scheduled status report with a full device list attached. |
| **Intelligence** | Looks up an IP address or domain: location, network owner, DNS, WHOIS, open ports and optional threat scores. |
| **Traffic** | Shows this computer's throughput and connections: metadata only, never packet contents.  |
| **Investigations** | Keeps cases, audits and numbered incident reports, and drafts reports from scan results. |
| **Tools** | MAC address lookup, photo GPS check, camera stream viewer and an activity log. |

## Requirements

- macOS 14 or newer, on Apple silicon or Intel
- Python 3.11 or newer
- Optional: `nmap`, `arp-scan`, `bettercap`

## Install

If you use [Homebrew](https://brew.sh) and do not have a recent Python yet:

```bash
brew install git python
```

```bash
git clone https://github.com/CaptinNebula/surveillance-command-center-macos.git
cd surveillance-command-center-macos
./setup.sh
./run.sh
```

`setup.sh` creates a private Python environment inside the folder, installs the packages and creates your `.env` file. Press `Ctrl+C` to stop the app.

## First login

Open <http://localhost:8000> and sign in with the stock login:

| Username | Password |
|---|---|
| `admin` | `changeme` |

**Change the password before anything else.** Open the `.env` file in the project folder, set your own `DASHBOARD_USER` and `DASHBOARD_PASS`, and restart the app.

The stock password is public, so it only works on the computer running the app. If `DASHBOARD_HOST` or `TRUST_PROXY` is set while the stock password is still in use, the app refuses to start.

## Optional tools

```bash
brew install nmap arp-scan bettercap
```

`arp-scan` and `bettercap` need administrator rights. The dashboard only uses them if they can run without a password prompt:

```bash
for tool in arp-scan bettercap; do
    echo "$USER ALL=(root) NOPASSWD: $(which $tool)" | sudo tee "/etc/sudoers.d/command-center-$tool"
    sudo chmod 440 "/etc/sudoers.d/command-center-$tool"
done
```

This is a real trade-off: anyone who gets into your account, or into the dashboard, can then run these tools as root. Bettercap can intercept traffic, so skip it unless you need it. Everything else works without this step.

## Settings

All settings live in `.env`. Restart the app after changing them.

| Setting | Default | Purpose |
|---|---|---|
| `DASHBOARD_USER` | `admin` | Login name |
| `DASHBOARD_PASS` | `changeme` | Login password |
| `DASHBOARD_HOST` | `127.0.0.1` | Address to listen on. The default allows this computer only |
| `DASHBOARD_PORT` | `8000` | Port to listen on |
| `TRUST_PROXY` | off | Set to `1` only when a reverse proxy on this computer is in front of the app |
| `LAN_SUBNET_OVERRIDE` | automatic | Your network, for example `192.168.1.0/24`. Useful when a VPN is on |
| `LAN_MONITOR_AUTOSTART` | off | `1` starts the live LAN monitor with the app |
| `DISCORD_WEBHOOK_URL` | none | Discord channel for alerts. Can also be set in the dashboard |
| `STATUS_REPORT_MINUTES` | off | Sends a status report this often, for example `60` |
| `BETTERCAP_IFACE` | automatic | Network interface for bettercap, for example `en0` |
| `SCAN_TIMEOUT` | `0.3` | Seconds to wait for each port |
| `SCAN_WORKERS` | `40` | Number of addresses scanned at the same time |
| `NMAP_TIMEOUT` | `120` | Seconds before an nmap scan is stopped |
| `DATABASE_PATH` | `command_center.db` | Where the data is stored |
| `ABUSEIPDB_KEY`, `SHODAN_KEY`, `GREYNOISE_KEY`, `VIRUSTOTAL_KEY`, `IPINFO_TOKEN`, `URLSCAN_KEY` | none | Optional keys for extra lookups. Sources without a key are skipped |

## Discord alerts

1. In Discord, open **Edit Channel > Integrations > Webhooks**, create a webhook and copy its URL.
2. In the dashboard, open **System Status > Discord Webhook**, paste the URL and select **Save**.
3. Select **Send Test Report** to check it.
4. Set `LAN_MONITOR_AUTOSTART=1` so monitoring starts with the app. For scheduled reports, also set `STATUS_REPORT_MINUTES`.

Anyone who has the webhook URL can post to your channel, so treat it like a password.

## Use it from another device

1. Set your own password in `.env`.
2. Set `DASHBOARD_HOST` to this computer's network address, for example `192.168.1.10`.
3. If the macOS firewall is on, choose **Allow** when it asks about Python.
4. Restart the app and open `http://192.168.1.10:8000` on the other device.

The connection is plain HTTP, so do this only on a network you trust. For access from outside your home, use a VPN. Do not forward the port on your router.

## Good to know on macOS

- **Local Network permission:** on newer versions, macOS asks before the first scan. If scans find nothing, allow your terminal app under **System Settings > Privacy & Security > Local Network** and restart the app.
- **Wi-Fi scan:** not available, because macOS no longer lets command-line tools list Wi-Fi networks.
- **Active connections:** macOS shows other programs' connections only to administrators, so these lists can be empty.
- **Sleep:** monitoring pauses while the Mac sleeps.

## Privacy

There is no telemetry, and your scan results stay in the local database. The app contacts these outside services:

| Service | When | What it receives |
|---|---|---|
| ip-api.com (plain HTTP) | An IP address or domain is looked up. Private addresses are never sent | The address or domain |
| macvendors.com | A new manufacturer prefix is seen | The first half of a MAC address |
| rdap.org, crt.sh and your DNS server | A domain is looked up, including names found by an nmap scan | The domain name |
| RIPEstat, and services you added a key for | You run a lookup | The address or domain |
| OpenStreetMap and Open-Meteo | You check a photo's location | The photo's coordinates, never the photo |
| Discord | Only if you add a webhook | Device names, addresses, ports and reports |

`.env` and the database hold private information. Git ignores both. Do not attach them to issues.

## Troubleshooting

| Problem | What to do |
|---|---|
| `The stock password only works on this computer` | Set your own `DASHBOARD_PASS` before changing `DASHBOARD_HOST` |
| `Too many failed login attempts` | Wait five minutes, or restart the app |
| Port 8000 is already in use | Set another `DASHBOARD_PORT` |
| The wrong network is scanned | Set `LAN_SUBNET_OVERRIDE`. A VPN is the usual cause |
| Scans find nothing | Check the Local Network permission described above |

## Development

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest
.venv/bin/ruff check .
```

The code is split by task: `app.py` starts everything, `config.py` reads the settings, `netutils.py` talks to the network, `background.py` runs the monitors, `notify.py` handles Discord, and `routes/` holds the endpoints for each tab. The API is described in [docs/API.md](docs/API.md). To report a security problem, see [SECURITY.md](SECURITY.md).

## Other editions

- [Linux](https://github.com/CaptinNebula/surveillance-command-center-linux)
- [Windows](https://github.com/CaptinNebula/surveillance-command-center-windows)

## Responsible use

Scan only networks and devices that you own or have written permission to test. Unauthorized scanning or traffic interception can be illegal. You are responsible for how you use this software.

## License

Released under the [MIT License](LICENSE).
