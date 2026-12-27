"""Discord alerts: new devices, alert-level LAN changes, and a regular status report.

netutils.reconcile_devices() puts what changed on state._alert_queue. The worker here looks each
device up, saves a report under Investigations, and posts a summary plus the report file to the
webhook in DISCORD_WEBHOOK_URL. That URL is a secret (anyone holding it can post to the channel),
so it is only ever read from the environment and never logged.
"""

import json
import os
import platform
import re
import socket
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network

import psutil
import requests

from activity import log_activity
from config import (
    COMMON_PORTS,
    INCIDENT_DESC_MAX,
    LAN_EVENT_LABELS,
    PORT_PROTOCOLS,
    logger,
)
from db import get_db
from netutils import (
    _json_or_none,
    _mac_is_random_or_multicast,
    cpu_per_core,
    default_iface,
    get_gateway,
    get_latest_ip_reports_map,
    get_local_ip,
    get_subnet,
    get_top_talkers,
    lookup_mac_vendor,
    mdns_discover,
    reconcile_devices,
    ssdp_describe,
    ssdp_discover,
)
from reports import _draft_lan_audit, _lan_display_name, save_report
from state import (
    _alert_queue,
    _last_errors,
    _live_lan_lock,
    _live_lan_state,
    _traffic_state,
)

_WEBHOOK_RE = re.compile(r"https://(?:\w+\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/[\w-]+", re.ASCII)
_MAX_EMBEDS = 8  # Discord caps a message at 10 embeds and 6000 characters
_REPEAT_AFTER = 6 * 3600  # don't repeat an identical change alert within this many seconds
_COLOR_NEW, _COLOR_ALERT, _COLOR_GOOD, _COLOR_PROBLEM = 0x2D8FCE, 0xE0A800, 0x2E9E5B, 0xD03B3B
_STATUS_ACTION = "Status Report"
_recent_alerts = {}
_ENV_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
_env_lock = threading.Lock()
_PORT_NAMES = {**PORT_PROTOCOLS, 23: "Telnet", 554: "camera video", 1723: "PPTP VPN", 3389: "Remote Desktop"}
PORT_NOTES = {
    21: "FTP, which sends logins unencrypted",
    23: "Telnet, which sends logins unencrypted. Turn it off if you can",
    445: "file sharing, open to your network",
    554: "a camera video stream",
    1723: "PPTP, an outdated VPN type",
    3306: "a database (MySQL), open to your network",
    3389: "Remote Desktop, open to your network",
    5432: "a database (PostgreSQL), open to your network",
    6379: "a database (Redis), open to your network",
}


def webhook_url():
    url = os.getenv("DISCORD_WEBHOOK_URL", "").strip()
    return url if _WEBHOOK_RE.fullmatch(url) else ""


def webhook_hint():
    """Enough to recognise the saved webhook, never enough to use it."""
    url = webhook_url()
    return f"...{url[-4:]}" if url else ""


def check_webhook(url):
    """Ask Discord about a webhook without posting to it. Returns (name, error)."""
    if not _WEBHOOK_RE.fullmatch(url):
        return "", "That isn't a Discord webhook URL. It should start with https://discord.com/api/webhooks/"
    try:
        resp = requests.get(url, timeout=10, allow_redirects=False)
        if resp.status_code == 200:
            return str(resp.json().get("name") or "webhook")[:80], ""
    except (requests.RequestException, ValueError, AttributeError):
        return "", "Could not reach Discord to check it. Nothing was saved, try again"
    if resp.status_code in (401, 403, 404):
        return "", "Discord says this webhook doesn't exist or was deleted. Nothing was saved"
    return "", f"Discord answered with HTTP {resp.status_code}. Nothing was saved, try again"


def store_webhook(url):
    """Write the webhook to .env, or remove it when url is empty, and use it from now on."""
    with _env_lock:
        try:
            with open(_ENV_PATH, encoding="utf-8") as fh:
                lines = [x for x in fh.read().splitlines() if not re.match(r"\s*(export\s+)?DISCORD_WEBHOOK_URL\s*=", x)]
        except FileNotFoundError:
            lines = []
        if url:
            lines.append(f"DISCORD_WEBHOOK_URL={url}")
        temp = _ENV_PATH + ".new"
        # Written privately to a second file first, so a crash can't leave .env half written.
        with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(temp, 0o600)
        os.replace(temp, _ENV_PATH)
        if url:
            os.environ["DISCORD_WEBHOOK_URL"] = url
        else:
            os.environ.pop("DISCORD_WEBHOOK_URL", None)


def _code(value, limit=80):
    """Device names come off the network, so show them as inert code text: no links, no mentions."""
    text = re.sub(r"[\x00-\x1f\x7f`]", " ", str(value or "")).strip()[:limit]
    return f"`{text}`" if text else "unknown"


def _plain(value, limit=50):
    """Same idea as _code() for normal text: drop everything Discord could treat as formatting or a link."""
    return re.sub(r"\s+", " ", re.sub(r"[^\w .,'()&+-]|_", " ", str(value or ""))).strip()[:limit] or "unnamed"


def _short_service(name):
    return name.replace("._tcp.local.", "").replace("._udp.local.", "").lstrip("_")


def send_discord(payload, report_text=None, filename="report.txt"):
    """Post one message. Returns True once Discord accepts it."""
    url = webhook_url()
    if not url:
        return False
    payload = {"username": "Command Center", "allowed_mentions": {"parse": []}, **payload}
    error = ""
    for attempt in range(4):
        files = {"payload_json": (None, json.dumps(payload), "application/json")}
        if report_text:
            files["files[0]"] = (filename, report_text.encode("utf-8"), "text/plain")
        wait = 5 * 2**attempt
        try:
            resp = requests.post(url, params={"wait": "true"}, files=files, timeout=15, allow_redirects=False)
        except requests.RequestException as e:
            error = type(e).__name__  # the exception text contains the webhook URL
        else:
            if resp.status_code in (200, 204):
                return True
            error = f"HTTP {resp.status_code}"
            if resp.status_code == 429:
                try:
                    wait = min(float(resp.json().get("retry_after", wait)) + 0.5, 60)
                except (ValueError, TypeError, AttributeError):
                    pass
            elif resp.status_code < 500:
                break  # bad or deleted webhook: retrying won't help
        if attempt < 3:
            time.sleep(wait)
    logger.error("Discord alert not delivered: %s", error)
    log_activity("Discord Alert", "discord", f"Error: not delivered ({error})", "")
    return False


def _device_rows(ips):
    marks = ",".join("?" * len(ips))
    db = get_db()
    rows = {
        r["ip"]: dict(r)
        for r in db.execute(f"SELECT * FROM known_devices WHERE ip IN ({marks}) ORDER BY last_seen ASC", list(ips)).fetchall()
    }
    db.close()
    return rows


def _look_up(ips):
    """Fill in name, maker, Bonjour and UPnP details for devices that were just seen."""
    with _live_lan_lock:
        passive = _live_lan_state["mode"] == "passive"
    mdns, ssdp = {}, {}
    if not passive:
        with ThreadPoolExecutor(max_workers=2) as pool:
            mdns_future, ssdp_future = pool.submit(mdns_discover, 4), pool.submit(ssdp_discover, 3)
            mdns, _ = mdns_future.result()
            ssdp = ssdp_future.result()
    found, lookups = [], 0
    for ip, row in _device_rows(ips).items():
        mac = row.get("mac") or ""
        if mac and not row.get("vendor") and not _mac_is_random_or_multicast(mac) and lookups < 8:
            if lookups:
                time.sleep(1.1)  # macvendors.com allows about one request a second
            lookup_mac_vendor(mac)  # cached, so reconcile_devices picks it up
            lookups += 1
        upnp = None
        if ip in ssdp:
            upnp = {
                "server": ssdp[ip]["server"],
                "location": ssdp[ip]["location"],
                **(ssdp_describe(ip, ssdp[ip]["location"]) or {}),
            }
        names = mdns.get(ip, {}).get("names", [])
        found.append(
            {
                "ip": ip,
                "mac": mac,
                "scanned": False,
                "upnp": upnp,
                "hostname": row.get("hostname") or (names[0] if names else ""),
                "services": {"names": names, "types": mdns[ip].get("types", [])} if ip in mdns else None,
            }
        )
    if found:
        reconcile_devices(found, sweep=False)


def _ports_text(row):
    ports = _json_or_none(row.get("open_ports")) or []
    return ", ".join(f"{p} ({_PORT_NAMES[p]})" if p in _PORT_NAMES else str(p) for p in ports) or "none found"


def _osint_text(row, report):
    """What can be learned about a LAN device: who made it, what it announces, any threat result."""
    parts = []
    mac = row.get("mac") or ""
    if row.get("vendor"):
        parts.append(f"Made by {row['vendor'].rstrip('.')}")
    elif mac and _mac_is_random_or_multicast(mac):
        parts.append("Private (randomized) MAC, so the maker is hidden. Common on phones and laptops")
    else:
        parts.append("Maker unknown")
    upnp = _json_or_none(row.get("upnp")) or {}
    model = " ".join(x for x in (upnp.get("manufacturer"), upnp.get("model")) if x)
    if model:
        parts.append(f"Model: {model}")
    types = (_json_or_none(row.get("services")) or {}).get("types") or []
    if types:
        parts.append("Announces: " + ", ".join(_short_service(t) for t in types))
    if not ip_address(row["ip"]).is_private and report.get("classification"):
        parts.append(f"Threat check: {report['classification']} (score {report.get('threat_score') or 0})")
    return ". ".join(parts)


def _embed(ip, row, report, heading, color, note=""):
    fields = [
        ("Name", _code(_lan_display_name(row)) if row else "unknown"),
        ("IP", _code(ip)),
        ("MAC", _code(row.get("mac"))),
        ("Open ports", _code(_ports_text(row), 150)),
        ("OSINT", _code(_osint_text(row, report), 250) if row else "unknown"),
    ]
    if note:
        fields.append(("What changed", _code(note, 200)))
    return {
        "title": heading,
        "color": color,
        "fields": [{"name": n, "value": v, "inline": n in ("Name", "IP", "MAC")} for n, v in fields],
    }


def send_device_alert(items, title, color, save=True):
    """items: {ip: note}. Builds the report, saves it, then posts the summary with the report attached."""
    ips = list(items)[:200]
    rows, reports = _device_rows(ips), get_latest_ip_reports_map()
    draft = _draft_lan_audit(ips)
    now = datetime.now()
    profiles = "\n\n".join(_device_profile(rows[ip], reports.get(ip, {}), None, now) for ip in ips if ip in rows)
    changes = "\n".join(f"  {ip}: {note}" for ip, note in items.items() if note)
    text = "\n\n".join(
        s
        for s in (draft["description"], profiles and "Full device details:\n" + profiles, changes and "What changed:\n" + changes)
        if s
    )[:INCIDENT_DESC_MAX]
    number = save_report(f"{title}: {draft['title']}"[:200], draft["severity"], draft["target_ip"], text) if save else ""
    content = f"**{title}**" + (f" - report {number}" if number else "")
    if len(ips) > _MAX_EMBEDS:
        content += f"\nShowing {_MAX_EMBEDS} of {len(ips)}. The attached report lists them all."
    embeds = [_embed(ip, rows.get(ip, {}), reports.get(ip, {}), title, color, items[ip]) for ip in ips[:_MAX_EMBEDS]]
    sent = send_discord(
        {"content": content, "embeds": embeds}, f"{title}\n\n{text}\n", f"report-{datetime.now():%Y%m%d-%H%M%S}.txt"
    )
    if sent:
        log_activity("Discord Alert", ", ".join(ips[:5]), f"{title} sent", number)
    return sent


def handle_events(events):
    """Turn one scan's changes into at most two messages: new devices, and other alerts."""
    if not webhook_url():
        return
    moved = {e["ip"] for e in events if e["event"] == "ip_moved"}  # a known device on a new address
    new = {e["ip"]: "" for e in events if e["event"] == "device_new" and e["ip"] not in moved}
    changed, now = {}, time.time()
    for e in events:
        if e["severity"] != "alert" or e["ip"] in new:
            continue
        key = (e["event"], e["ip"], e["detail"])
        if now - _recent_alerts.get(key, 0) < _REPEAT_AFTER:
            continue
        _recent_alerts[key] = now
        changed[e["ip"]] = "; ".join(x for x in (changed.get(e["ip"]), e["detail"]) if x)
    for key in [k for k, t in _recent_alerts.items() if now - t >= _REPEAT_AFTER]:
        del _recent_alerts[key]
    if not new and not changed:
        return
    try:
        _look_up([*new, *changed])
    except Exception:
        logger.exception("Device lookup failed, alerting with what is already known")
    if new:
        send_device_alert(
            new, "New device on your network" if len(new) == 1 else f"{len(new)} new devices on your network", _COLOR_NEW
        )
    if changed:
        send_device_alert(changed, "Device change worth checking", _COLOR_ALERT)


def alert_worker_loop():
    logger.info("Discord alert thread starting")
    while True:
        events = _alert_queue.get()
        try:
            handle_events(events)
        except Exception:
            logger.exception("Discord alert failed")


def report_minutes():
    """How often to send the status report. 0 means never."""
    try:
        minutes = int(os.getenv("STATUS_REPORT_MINUTES", "0"))
    except ValueError:
        return 0
    return max(5, minutes) if minutes > 0 else 0


def _last_report_time():
    """When the last status report went out. Stored, so a restart neither repeats nor skips one."""
    db = get_db()
    row = db.execute(
        "SELECT timestamp FROM activity_log WHERE action = ? AND result LIKE 'Sent%' ORDER BY id DESC LIMIT 1", (_STATUS_ACTION,)
    ).fetchone()
    db.close()
    return datetime.fromisoformat(row["timestamp"]) if row else None


def _clock(when, now):
    return f"{when:%H:%M}" if when.date() == now.date() else f"{when:%b %d %H:%M}"


def _problems(since, now):
    """Reasons not to say 'all good'. No news only counts if the scans really ran."""
    found = []
    with _live_lan_lock:
        enabled, last, interval = (_live_lan_state[k] for k in ("enabled", "last_scan", "interval"))
    if not enabled:
        found.append("Live monitoring is switched off, so changes are not being detected")
    elif not last:
        found.append("No network scan has finished since the app started")
    elif now - datetime.fromisoformat(last) > timedelta(seconds=interval + 600):
        found.append(f"The last network scan finished at {_clock(datetime.fromisoformat(last), now)}, which is too long ago")
    error = _last_errors.get("lan_monitor") or ""
    try:
        if error and datetime.fromisoformat(error[:26]) > since:
            found.append("A network scan failed: " + error[28:200])
    except ValueError:
        pass
    disk = psutil.disk_usage("/").percent
    if disk >= 90:
        found.append(f"The server's disk is {disk:.0f}% full")
    return found


def _when(iso, now):
    try:
        return _clock(datetime.fromisoformat(iso), now)
    except (TypeError, ValueError):
        return "unknown"


def _device_profile(row, report, events, now):
    """Everything stored about one device, as an indented text block."""
    mac = row.get("mac") or ""
    services = _json_or_none(row.get("services")) or {}
    upnp = _json_or_none(row.get("upnp")) or {}
    ports = _json_or_none(row.get("open_ports")) or []
    history = [r for r in (_json_or_none(row.get("rtt_history")) or []) if isinstance(r, (int, float))]
    mac_kind = "" if not mac else " (randomized for privacy)" if _mac_is_random_or_multicast(mac) else " (hardware address)"
    pairs = [
        ("Status", row.get("status")),
        ("Your note", row.get("notes")),
        ("MAC", (mac or "not captured") + mac_kind),
        ("Maker", row.get("vendor") or "unknown"),
        ("Model", " ".join(x for x in (upnp.get("manufacturer"), upnp.get("model"), upnp.get("model_number")) if x)),
        ("Open ports", _ports_text(row)),
        ("Announces", ", ".join(_short_service(t) for t in services.get("types") or [])),
        (
            "Response time",
            f"{row['rtt_ms']} ms now, {sum(history) / len(history):.1f} ms average over {len(history)} scans"
            if row.get("rtt_ms") is not None and history
            else "",
        ),
        ("IPv6", ", ".join(_json_or_none(row.get("ipv6")) or [])),
        ("First seen", _when(row.get("first_seen"), now)),
        ("Last seen", _when(row.get("last_seen"), now)),
        ("OSINT", _osint_text(row, report)),
    ]
    lines = [f"  {row['ip']}  {_lan_display_name(row) or 'unnamed device'}"]
    lines += [f"      {k}: {v}" for k, v in pairs if v]
    lines += [f"      Worth knowing: port {p} is {PORT_NOTES[p]}" for p in ports if p in PORT_NOTES]
    if events:
        lines.append(
            "      Last 24 hours: "
            + "; ".join(
                f"{_when(e['timestamp'], now)} {LAN_EVENT_LABELS.get(e['event'], e['event']).lower()}" for e in events[-6:]
            )
        )
    return "\n".join(lines)


def _server_health(now):
    """(label, value) pairs about the machine running this app."""
    memory, disk, cores = psutil.virtual_memory(), psutil.disk_usage("/"), cpu_per_core()
    pairs = [
        ("Name", f"{platform.node()} ({platform.system()} {platform.release()})"),
        (
            "Address",
            f"{get_local_ip()} on {default_iface() or 'unknown'}, router {get_gateway() or 'unknown'}, network {get_subnet()}",
        ),
        ("CPU", f"{sum(cores) / len(cores):.0f}% (per core: {', '.join(f'{c:.0f}%' for c in cores)})" if cores else "unknown"),
        ("Memory", f"{memory.percent:.0f}% ({(memory.total - memory.available) / 1e9:.1f} of {memory.total / 1e9:.1f} GB)"),
        ("Disk", f"{disk.percent:.0f}% full ({disk.free / 1e9:.0f} GB free)"),
        ("Up for", str(timedelta(seconds=int(now.timestamp() - psutil.boot_time())))),
    ]
    try:
        temps = [t.current for group in psutil.sensors_temperatures().values() for t in group if t.current and t.current > 0]
        if temps:
            pairs.append(("Hottest sensor", f"{max(temps):.0f} C"))
    except (AttributeError, OSError):
        pass  # not available on this system
    try:
        battery = psutil.sensors_battery()
        if battery:
            pairs.append(("Power", f"{'plugged in' if battery.power_plugged else 'ON BATTERY'}, {battery.percent:.0f}%"))
    except (AttributeError, OSError):
        pass
    # An interface can exist while its VPN is stopped, so only count those holding an IPv4 address.
    vpn = [
        n
        for n, addrs in psutil.net_if_addrs().items()
        if re.match(r"(proton|wg|tun|tailscale)", n) and any(a.family == socket.AF_INET for a in addrs)
    ]
    pairs.append(("VPN connected", ", ".join(vpn) or "none"))
    return pairs


def build_status(since, now):
    """Return (headline, color, short device list, summary fields, full report) since the last report."""
    lan = ip_network(get_subnet(), strict=False)
    day_ago = min(since, now - timedelta(hours=24))
    db = get_db()
    # Only this network: a VPN's own addresses can end up in known_devices.
    devices = [d for d in map(dict, db.execute("SELECT * FROM known_devices").fetchall()) if ip_address(d["ip"]) in lan]
    recent = [
        dict(r)
        for r in db.execute("SELECT * FROM lan_events WHERE timestamp > ? ORDER BY id", (day_ago.isoformat(),)).fetchall()
        if ip_address(r["ip"]) in lan
    ]
    scans = db.execute(
        "SELECT COUNT(*) FROM activity_log WHERE action = 'LAN Scan' AND timestamp > ?", (since.isoformat(),)
    ).fetchone()[0]
    db.close()
    devices.sort(key=lambda d: (d["status"] != "online", ip_address(d["ip"])))
    events = [e for e in recent if e["timestamp"] > since.isoformat()]
    online, reports = [d for d in devices if d["status"] == "online"], get_latest_ip_reports_map()
    problems, alerts = _problems(since, now), [e for e in events if e["severity"] == "alert"]
    noted = {d["ip"] for d in devices if d.get("notes")}  # devices the owner has identified
    new = [e for e in events if e["event"] == "device_new" and e["ip"] not in noted]
    start = _clock(since, now)
    if problems:
        headline, color = "Needs attention: the monitor has a problem", _COLOR_PROBLEM
    elif alerts or new:
        headline, color = f"Worth a look: {len(new)} new device(s), {len(alerts)} alert(s) since {start}", _COLOR_ALERT
    elif events:
        headline, color = f"System is good. Only routine changes since {start}", _COLOR_GOOD
    else:
        headline, color = f"System is good. Nothing has changed since {start}", _COLOR_GOOD

    label = {d["ip"]: d.get("notes") or _lan_display_name(d) for d in devices}
    changes = [
        f"{_when(e['timestamp'], now)}  {LAN_EVENT_LABELS.get(e['event'], e['event'])}: {e['ip']}"
        + (f" ({label[e['ip']]})" if label.get(e["ip"]) else "")
        + f" - {e['detail']}"
        for e in events
    ]
    counts = Counter(LAN_EVENT_LABELS.get(e["event"], e["event"]) for e in recent)
    watch = [
        f"{d['ip']} ({label[d['ip']] or 'unnamed'}): port {p} is {PORT_NOTES[p]}"
        for d in online
        for p in _json_or_none(d.get("open_ports")) or []
        if p in PORT_NOTES
    ]
    unnamed = [d["ip"] for d in online if not label[d["ip"]]]
    if unnamed:
        watch.append(f"No name found for {', '.join(unnamed)}. Check they are yours")
    with _live_lan_lock:
        monitoring, last, mode, every = (_live_lan_state[k] for k in ("enabled", "last_scan", "mode", "interval"))
    last = _when(last, now) if last else "none yet"
    server = _server_health(now)
    talkers = list(get_top_talkers(_traffic_state.get("connections") or []).items())[:8]

    def section(title, lines, empty="None"):
        return f"{title}\n{'-' * len(title)}\n" + ("\n".join(lines) if lines else f"  {empty}")

    by_ip = {}
    for e in recent:
        by_ip.setdefault(e["ip"], []).append(e)
    profiles = "\n\n".join(_device_profile(d, reports.get(d["ip"], {}), by_ip.get(d["ip"]), now) for d in devices)
    text = "\n\n".join(
        [
            section(
                "STATUS REPORT",
                [
                    f"  {headline}",
                    f"  Covers {since:%Y-%m-%d %H:%M} to {now:%Y-%m-%d %H:%M}",
                    f"  {len(online)} devices online, {len(devices)} known, {scans} scans finished",
                ],
            ),
            section("PROBLEMS", ["  " + p for p in problems]),
            section("CHANGES IN THIS PERIOD", ["  " + c for c in changes]),
            section("WORTH KNOWING", ["  " + w for w in watch], "Nothing stands out"),
            section("LAST 24 HOURS", [f"  {name}: {n}" for name, n in counts.most_common()], "No changes recorded"),
            section(
                "MONITORING",
                [
                    f"  Status: {'on' if monitoring else 'OFF'}",
                    f"  Last scan: {last}",
                    f"  Mode: {mode}, {every} seconds between scans",
                    f"  Ports checked per device: {len(COMMON_PORTS)}",
                ],
            ),
            section("SERVER", [f"  {k}: {v}" for k, v in server]),
            section(
                "SERVER'S BUSIEST CONNECTIONS (this machine only)",
                [f"  {ip}: {count} connection(s)" for ip, count in talkers],
                "None recorded yet",
            ),
            section(f"DEVICES ({len(online)} online, {len(devices)} known)", [profiles] if profiles else []),
        ]
    )

    listing, hidden = [], 0
    for d in online:
        ports = _json_or_none(d.get("open_ports")) or []
        line = (
            f"{_code(d['ip'], 40)} **{_plain(label[d['ip']] or 'unnamed')}** - {_plain(d.get('vendor') or 'maker unknown')}"
            + (f" - ports {', '.join(map(str, ports[:8]))}" if ports else "")
        )
        if sum(map(len, listing)) + len(line) > 2200:
            hidden += 1
        else:
            listing.append(line)
    if hidden:
        listing.append(f"...and {hidden} more in the attached report")
    health = dict(server)
    summary = {
        "Devices": f"{len(online)} online, {len(devices)} known",
        "Changes": f"{len(events)} ({len(new)} new, {len(alerts)} alert)" if events else "none",
        "Scans": f"{scans} finished, last at {last}",
        "Server": "\n".join(
            f"{k}: {health[k]}" for k in ("CPU", "Memory", "Disk", "Hottest sensor", "Power", "Up for") if k in health
        ),
    }
    if problems:
        summary["Problem"] = "\n".join(_code(x, 150) for x in problems)
    if changes:
        summary["Latest changes"] = "\n".join(_code(x, 130) for x in changes[-5:])
    if watch:
        summary["Worth knowing"] = "\n".join(_code(x, 130) for x in watch[:5])
    return headline, color, "\n".join(listing), summary, text


def send_status_report(since, now=None, test=False):
    now = now or datetime.now()
    db = get_db()
    ips = [r["ip"] for r in db.execute("SELECT ip FROM known_devices WHERE status = 'online'").fetchall()]
    db.close()
    try:
        if ips:
            _look_up(ips)  # fill in missing names, makers and services first
    except Exception:
        logger.exception("Device lookup failed, reporting what is already known")
    headline, color, listing, summary, text = build_status(since, now)
    if test:
        headline, text = f"TEST: {headline}", "THIS IS A TEST REPORT, sent on request. The data in it is real.\n\n" + text
    fields = [{"name": k, "value": v[:700], "inline": k in ("Devices", "Changes", "Scans")} for k, v in summary.items()]
    sent = send_discord(
        {
            "embeds": [
                {
                    "title": headline[:250],
                    "color": color,
                    "fields": fields,
                    "description": "**Online now**\n" + (listing or "none"),
                    "footer": {"text": "Full details are in the attached report"},
                }
            ]
        },
        text + "\n",
        f"status-{now:%Y%m%d-%H%M}.txt",
    )
    if sent:
        # Tests start with a different word so _last_report_time() ignores them and the schedule holds.
        log_activity(_STATUS_ACTION, "discord", f"{'Test sent' if test else 'Sent'}: {headline}", text[:4000])
    return sent


def send_status_report_now(test=False):
    now = datetime.now()
    since = now - timedelta(hours=1) if test else min(_last_report_time() or now - timedelta(hours=1), now)
    return send_status_report(since, now, test)


def status_report_loop():
    logger.info("Status report thread starting, every %s minutes", report_minutes() or "(off)")
    started = datetime.now()
    # Give the first scan time to finish, so a restart never reports a problem that isn't there.
    retry_at = started + timedelta(minutes=3)
    while True:
        time.sleep(20)  # short naps and wall-clock checks, so it catches up after the laptop sleeps
        minutes = report_minutes()
        if not minutes or not webhook_url():
            continue
        try:
            now, last = datetime.now(), _last_report_time()
            if now < retry_at or (last and timedelta(0) <= now - last < timedelta(minutes=minutes)):
                continue
            retry_at = now + timedelta(minutes=5)  # if Discord is unreachable, try again then
            send_status_report(min(last, now) if last else started, now)
        except Exception:
            logger.exception("Status report failed")


if __name__ == "__main__":
    # python notify.py --test 192.168.1.20  -> sends a labelled test alert about a known device
    if len(sys.argv) != 3 or sys.argv[1] != "--test":
        sys.exit("Usage: python notify.py --test DEVICE_IP")
    if not webhook_url():
        sys.exit("DISCORD_WEBHOOK_URL is missing from .env or is not a Discord webhook URL")
    ok = send_device_alert({sys.argv[2]: ""}, "TEST alert (not a new device)", _COLOR_NEW, save=False)
    sys.exit(0 if ok else "Not delivered, see the error above")
