# API

Every endpoint needs the dashboard login (HTTP Basic). Every `/api/` call except `/api/lan/export` also needs the header `X-Command-Center: 1`, which stops other websites from using your login.

```bash
curl -u admin:changeme -H "X-Command-Center: 1" http://localhost:8000/api/status
```

## System

| Endpoint | Purpose |
|---|---|
| `GET /` | The dashboard |
| `GET /api/status` | Address, network, router and installed tools |
| `GET /api/status/feed` | Counts, listening ports and queue state |
| `GET /api/system/metrics` | CPU, memory, disk and GPU load |
| `GET /api/debug` | Threads, tools and the last errors |
| `GET /api/settings/discord` | Whether a webhook is saved |
| `POST /api/settings/discord` | Check and save a webhook: `{"url": "..."}` |
| `DELETE /api/settings/discord` | Remove the webhook |
| `POST /api/report/send` | Send the status report now. `?test=1` marks it as a test |

## LAN

| Endpoint | Purpose |
|---|---|
| `GET /api/lan/scan` | Scan the network once |
| `GET /api/lan/live` | Latest results from the live monitor |
| `POST /api/lan/toggle` | `{"enabled": true}` or `false`. Without a body it switches to the other state |
| `POST /api/lan/interval` | Seconds between scans, at least 10: `{"interval": 30}` |
| `POST /api/lan/mode` | `{"mode": "active"}`, or `"passive"` to send nothing |
| `GET /api/lan/known` | Every device seen so far |
| `GET /api/lan/arp` | ARP scan |
| `GET /api/lan/ports/<ip>` | Check one device's common ports |
| `POST /api/lan/discover` | Find device names through mDNS, UPnP and IPv6 |
| `GET /api/lan/events` | Recent changes. `?limit=60` |
| `POST /api/lan/baseline` | Save the current devices as a baseline |
| `GET /api/lan/baseline` | Compare the network with the baseline |
| `GET /api/lan/export` | Download the device list. `?format=csv` or `json` |
| `POST /api/lan/audit` | Draft an audit report for selected devices |
| `GET /api/mac/<mac>` | Manufacturer of a MAC address |

## Lookups

| Endpoint | Purpose |
|---|---|
| `GET /api/ip/lookup/<target>` | Location, network owner and reverse DNS |
| `GET /api/ip/threat/<ip>` | AbuseIPDB score |
| `GET /api/ip/shodan/<ip>` | Shodan record |
| `GET /api/ip/ports/<ip>` | Check a short list of ports |
| `GET /api/enrich/ip/<ip>` | GreyNoise, VirusTotal, IPinfo and RIPEstat |
| `GET /api/enrich/domain/<domain>` | VirusTotal and urlscan.io |
| `GET /api/osint/dns/<domain>` | DNS records, with DMARC and DKIM |
| `GET /api/osint/subdomains/<domain>` | Subdomains from public certificates |
| `GET /api/osint/whois/<domain>` | Registration data |
| `POST /api/osint/image` | GPS position stored in a photo |
| `POST /api/osint/auto/enqueue` | Queue a target for automatic lookup |
| `GET /api/osint/auto/live` | State of the automatic lookups |
| `GET /api/osint/auto/queue` | Waiting targets |
| `GET /api/osint/auto/results` | Finished lookups |
| `POST /api/osint/auto/toggle` | Turn automatic lookups on or off |
| `POST /api/osint/auto/clear` | Delete the results |

## Traffic

| Endpoint | Purpose |
|---|---|
| `GET /api/traffic/live` | Latest snapshot |
| `GET /api/traffic/history` | Recent snapshots, oldest first |
| `GET /api/traffic/connections` | Active connections |
| `GET /api/traffic/endpoints` | Every remote address seen since the start |
| `POST /api/traffic/refresh` | Take a snapshot now |
| `POST /api/traffic/interval` | Seconds between snapshots, 10 to 600 |
| `POST /api/traffic/toggle` | `{"enabled": true}` or `false`. Without a body it switches to the other state |
| `GET /api/traffic/wifi` | Nearby Wi-Fi networks and whether the scan is on |
| `POST /api/traffic/wifi/toggle` | `{"enabled": true}` or `false` |

## Cameras and diagnostics

| Endpoint | Purpose |
|---|---|
| `GET /api/stream/start/<ip>/<port>` | Open a camera stream |
| `GET /api/stream/stop/<feed_id>` | Close it |
| `GET /stream/<feed_id>` | The video (MJPEG) |
| `GET /api/feeds` | Open streams |
| `GET /api/diagnose/<ip>` | nmap and bettercap results. `?mode=active&confirm=yes` intercepts traffic, so use it only with permission |

## Investigations and activity

| Endpoint | Purpose |
|---|---|
| `GET /api/cases` | List cases |
| `POST /api/cases/create` | Create a case |
| `POST /api/cases/<id>/delete` | Delete a case |
| `GET /api/cases/<id>/entries` | List a case's entries |
| `POST /api/cases/<id>/entries/add` | Add an entry |
| `GET /api/audits` | List audits |
| `POST /api/audits/create` | Create an audit |
| `GET /api/incidents` | List incident reports. Filter with `?audit_id=` and `?q=` |
| `POST /api/incidents/create` | Create a report |
| `GET /api/incidents/<id>` | One report in full |
| `POST /api/incidents/<id>/osint` | Attach a public-source lookup |
| `POST /api/incidents/draft` | Draft a report from an existing result |
| `POST /api/incidents/draft/toolkit` | Draft a report from lookup results |
| `GET /api/activity` | The activity log |
| `POST /api/activity/clear` | Delete the activity log |
