import json
import re
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from ipaddress import ip_address

from activity import classify_activity, log_activity
from config import GENERAL_AUDIT_NAME, INCIDENT_SEVERITIES
from db import get_db
from netutils import (
    _json_or_none,
    enrich_greynoise,
    enrich_ipinfo,
    enrich_ripestat,
    enrich_virustotal,
    get_known_devices_map,
    get_latest_ip_reports_map,
    lookup_mac_vendor,
    normalize_mac,
)
from state import _osint_state, _traffic_state


def _default_audit_id(db):
    """Id of the General audit, created on first use, for reports saved without choosing an audit."""
    row = db.execute("SELECT id FROM audits WHERE name = ?", (GENERAL_AUDIT_NAME,)).fetchone()
    if row:
        return row["id"]
    cur = db.execute(
        "INSERT INTO audits (name, scope_ref, created, notes) VALUES (?, ?, ?, ?)",
        (
            GENERAL_AUDIT_NAME,
            "unassigned",
            datetime.now().isoformat(),
            "Created automatically for reports saved without an audit.",
        ),
    )
    db.commit()
    log_activity("Audit Created", GENERAL_AUDIT_NAME, "unassigned", "auto-created")
    return cur.lastrowid


def _incident_no(seq):
    return f"IN#:{datetime.now().strftime('%d%m%Y')}-{seq:03d}"


def save_report(title, severity, target_ip, description, audit_id=None):
    """Store a report under Investigations and return its number."""
    db = get_db()
    try:
        audit_id = audit_id or _default_audit_id(db)
        for attempt in range(3):
            seq = db.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM incidents").fetchone()[0]
            number = _incident_no(seq)
            try:
                db.execute(
                    "INSERT INTO incidents (seq, incident_no, audit_id, created, title, severity, status, target_ip, description) "
                    "VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?)",
                    (seq, number, audit_id, datetime.now().isoformat(), title, severity, target_ip, description),
                )
                db.commit()
                break
            except sqlite3.IntegrityError:  # another report took this number first
                if attempt == 2:
                    raise
    finally:
        db.close()
    log_activity("Incident Created", number, title, f"severity {severity}")
    return number


def ip_osint_snapshot(ip):
    """Read-only public-source lookups for one public IP, the same sources as the Intelligence tab."""
    with ThreadPoolExecutor(max_workers=4) as ex:
        futures = {
            "greynoise": ex.submit(enrich_greynoise, ip),
            "virustotal": ex.submit(enrich_virustotal, "ip_addresses", ip),
            "ipinfo": ex.submit(enrich_ipinfo, ip),
            "ripestat": ex.submit(enrich_ripestat, ip),
        }
        return {k: f.result() for k, f in futures.items()}


class DraftError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def _valid_ip(value):
    try:
        return str(ip_address(str(value or "").strip()))
    except ValueError:
        return ""


def _threat_severity(classification, threat_score):
    score = threat_score or 0
    if classification == "malicious" or score > 50:
        return "high"
    if classification == "suspicious" or score > 20:
        return "medium"
    return "info"


def _max_severity(*levels):
    return max(levels, key=INCIDENT_SEVERITIES.index)


def _lan_event_severity(events):
    level = "info"
    for e in events:
        sev = (e["severity"] or "").lower()
        if sev in ("alert", "critical"):
            level = _max_severity(level, "high")
        elif sev in ("warn", "warning"):
            level = _max_severity(level, "medium")
    return level


def _fmt_block(heading, pairs):
    """Plain-text section: a heading, then 'label: value' lines. Empty values are skipped."""
    lines = [f"  {label}: {value}" for label, value in pairs if value not in (None, "", [], {})]
    return (heading + ":\n" + "\n".join(lines)) if lines else ""


def _latest_osint(target):
    key = str(target or "").strip().lower()
    return next((r for r in reversed(_osint_state["results"]) if str(r.get("target", "")).lower() == key), None)


def _draft_lan(ref):
    ip = _valid_ip(ref)
    if not ip:
        raise DraftError("Not a valid device IP")
    db = get_db()
    dev = db.execute("SELECT * FROM known_devices WHERE ip = ? ORDER BY last_seen DESC LIMIT 1", (ip,)).fetchone()
    events = db.execute(
        "SELECT timestamp, event, severity, detail FROM lan_events WHERE ip = ? ORDER BY id DESC LIMIT 20", (ip,)
    ).fetchall()
    db.close()
    if not dev and not events:
        raise DraftError("No LAN record for that IP", 404)
    dev = dict(dev) if dev else {}
    report = get_latest_ip_reports_map().get(ip, {})
    services = _json_or_none(dev.get("services"))
    services = services if isinstance(services, dict) else {}
    svc = list(services.get("types", [])) + list(services.get("names", []))
    upnp = _json_or_none(dev.get("upnp"))
    upnp = upnp if isinstance(upnp, dict) else {}
    upnp_text = " ".join(str(v) for v in (upnp.get("friendly_name"), upnp.get("manufacturer"), upnp.get("model")) if v)
    ports = ", ".join(str(p) for p in (_json_or_none(dev.get("open_ports")) or []))
    hostname = dev.get("hostname") or ""
    event_lines = [f"  {e['timestamp']}  {e['event']}  {e['detail'] or ''}".rstrip() for e in events]
    severity = _max_severity(
        _threat_severity(report.get("classification"), report.get("threat_score")), _lan_event_severity(events)
    )
    description = "\n\n".join(
        filter(
            None,
            [
                _fmt_block(
                    "Device",
                    [
                        ("IP", ip),
                        ("MAC", dev.get("mac")),
                        ("Vendor", dev.get("vendor")),
                        ("Hostname", hostname),
                        ("Status", dev.get("status")),
                        ("Last seen", dev.get("last_seen")),
                        ("Open ports", ports),
                        ("Services", ", ".join(svc)),
                        ("UPnP", upnp_text),
                    ],
                ),
                _fmt_block(
                    "Threat check",
                    [
                        ("Classification", report.get("classification")),
                        ("Score", report.get("threat_score")),
                        ("Country", report.get("country")),
                        ("ASN", report.get("asn")),
                    ],
                ),
                ("Recent LAN events:\n" + "\n".join(event_lines)) if event_lines else "",
            ],
        )
    )
    title = f"LAN device {ip}" + (f" ({hostname})" if hostname else "")
    return {"title": title, "severity": severity, "target_ip": ip, "description": description}


def _draft_osint(ref):
    hit = _latest_osint(ref)
    if not hit:
        raise DraftError("No completed investigation for that target. Run Full Investigation first.", 404)
    classification = hit.get("classification") or "unknown"
    geo = hit.get("geo") or {}
    geo_text = ", ".join(str(x) for x in (geo.get("city"), geo.get("country"), geo.get("isp")) if x)
    dns = hit.get("dns_records") or {}
    dns_text = "; ".join(f"{k}: {', '.join(str(x) for x in v)}" for k, v in dns.items() if v)
    whois = (hit.get("whois") or "").strip()[:1500]
    resolved = _valid_ip(hit.get("resolved_ip"))
    description = "\n\n".join(
        filter(
            None,
            [
                _fmt_block(
                    "Investigation",
                    [
                        ("Target", hit.get("target")),
                        ("Type", hit.get("type")),
                        ("Resolved IP", resolved),
                        ("Classification", classification),
                        ("Threat score", hit.get("threat_score")),
                        ("Investigated", hit.get("timestamp")),
                    ],
                ),
                _fmt_block(
                    "Infrastructure",
                    [
                        ("Geolocation", geo_text),
                        ("ASN", hit.get("asn")),
                        ("Reverse DNS", hit.get("reverse_dns")),
                        ("DNS records", dns_text),
                    ],
                ),
                _fmt_block("Flags", [("Notes", "; ".join(hit.get("notes") or []))]),
                ("WHOIS (excerpt):\n" + whois) if whois else "",
            ],
        )
    )
    return {
        "title": f"OSINT {classification}: {hit.get('target')}",
        "severity": _threat_severity(classification, hit.get("threat_score")),
        # An IP target is itself; a domain contributes the address it resolved to.
        "target_ip": _valid_ip(hit.get("target")) or resolved,
        "description": description,
    }


def _activity_item(ref):
    db = get_db()
    try:
        if ref.startswith("lan-"):
            if not ref[4:].isdigit():
                raise DraftError("Not a valid activity id")
            row = db.execute(
                "SELECT id, timestamp, event, severity, ip, mac, detail FROM lan_events WHERE id = ?", (int(ref[4:]),)
            ).fetchone()
            if not row:
                raise DraftError("Event not found", 404)
            # Same shape the Activity Log feed builds for LAN events (see _activity_feed).
            return {
                "id": f"lan-{row['id']}",
                "timestamp": row["timestamp"],
                "action": "LAN " + (row["event"] or ""),
                "target": row["ip"] or "",
                "result": row["detail"] or "",
                "details": row["mac"] or "",
                "source": "lan_event",
                "event": row["event"],
                "sev": row["severity"],
            }
        if not ref.isdigit():
            raise DraftError("Not a valid activity id")
        row = db.execute("SELECT * FROM activity_log WHERE id = ?", (int(ref),)).fetchone()
        if not row:
            raise DraftError("Activity entry not found", 404)
        return dict(row)
    finally:
        db.close()


def _draft_activity(ref):
    item = _activity_item(ref)
    info = classify_activity(item)
    severity = {"alert": "high", "error": "medium", "warn": "low"}.get(info["severity"], "info")
    target = item.get("target") or ""
    details = item.get("details") or ""
    description = "\n\n".join(
        filter(
            None,
            [
                _fmt_block(
                    "Event",
                    [
                        ("Time", item.get("timestamp")),
                        ("Action", item.get("action")),
                        ("Category", info["label"]),
                        ("Target", target),
                        ("Result", info["summary"]),
                    ],
                ),
                ("Details:\n" + details) if details else "",
            ],
        )
    )
    return {
        "title": f"{info['label']}: {target or item.get('action') or 'event'}",
        "severity": severity,
        "target_ip": _valid_ip(target),
        "description": description,
    }


def _draft_case(ref):
    if not ref.isdigit():
        raise DraftError("Not a valid case id")
    case_id = int(ref)
    db = get_db()
    case = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    entries = db.execute(
        "SELECT timestamp, entry_type, content FROM case_entries WHERE case_id = ? ORDER BY timestamp ASC", (case_id,)
    ).fetchall()
    db.close()
    if not case:
        raise DraftError("Case not found", 404)
    text = " ".join([case["summary"] or ""] + [e["content"] or "" for e in entries])
    target_ip = next((ip for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text) if _valid_ip(ip)), "")
    entry_lines = [f"  {e['timestamp']}  [{e['entry_type']}]  {(e['content'] or '')[:500]}" for e in entries[-20:]]
    description = "\n\n".join(
        filter(
            None,
            [
                _fmt_block(
                    "Case",
                    [
                        ("Case", f"#{case_id}"),
                        ("Title", case["title"]),
                        ("Status", case["status"]),
                        ("Created", case["created"]),
                        ("Entries", len(entries)),
                    ],
                ),
                ("Summary:\n" + case["summary"]) if case["summary"] else "",
                ("Recent entries:\n" + "\n".join(entry_lines)) if entry_lines else "",
            ],
        )
    )
    return {"title": f"Case #{case_id}: {case['title']}", "severity": "info", "target_ip": target_ip, "description": description}


def _draft_traffic(ref):
    ip = _valid_ip(ref)
    if not ip:
        raise DraftError("Not a valid IP address")
    recs = [r for r in list(_traffic_state.get("endpoints", {}).values()) if r.get("ip") == ip]
    conns = [c for c in list(_traffic_state.get("connections", [])) if (c.get("raddr") or "").rsplit(":", 1)[0] == ip]
    if not recs and not conns:
        raise DraftError("No traffic seen for that IP", 404)
    recs.sort(key=lambda r: r.get("count", 0), reverse=True)
    dev = get_known_devices_map().get(ip, {})
    hit = _latest_osint(ip)
    ep_lines = []
    for r in recs[:20]:
        procs = ", ".join(r.get("processes", [])[:5]) or "-"
        ep_lines.append(
            f"  {ip}:{r.get('port')} {r.get('protocol', '')}  x{r.get('count', 0)}  "
            f"first {r.get('first_seen', '')}  last {r.get('last_seen', '')}  procs: {procs}"
        )
    conn_lines = []
    for c in conns[:20]:
        conn_lines.append(f"  {c.get('process') or '-'}  {c.get('laddr', '')} -> {c.get('raddr', '')}  {c.get('status', '')}")
    description = "\n\n".join(
        filter(
            None,
            [
                _fmt_block("Device", [("IP", ip), ("MAC", dev.get("mac")), ("Name", dev.get("hostname"))]),
                ("Endpoints seen (ledger):\n" + "\n".join(ep_lines)) if ep_lines else "",
                ("Live connections:\n" + "\n".join(conn_lines)) if conn_lines else "",
                _fmt_block(
                    "Threat check",
                    [
                        ("Classification", hit.get("classification") if hit else None),
                        ("Score", hit.get("threat_score") if hit else None),
                    ],
                ),
            ],
        )
    )
    severity = _threat_severity(hit.get("classification"), hit.get("threat_score")) if hit else "info"
    return {"title": f"Network traffic with {ip}", "severity": severity, "target_ip": ip, "description": description}


def _draft_mac(ref):
    mac = normalize_mac(ref)
    if not mac:
        raise DraftError("Not a valid MAC address. Use 12 hex digits.")
    first_octet = int(mac[:2], 16)
    local = bool(first_octet & 0x02)
    multicast = bool(first_octet & 0x01)
    # Local cache only: drafting should not make outside requests.
    vendor = None if (local or multicast) else lookup_mac_vendor(mac, allow_online=False)
    if multicast:
        note = "Multicast address; not a device's hardware address."
    elif local:
        note = "Randomized/locally administered address; it does not identify a manufacturer."
    else:
        note = "" if vendor else "Vendor not in local cache."
    db = get_db()
    dev = db.execute(
        "SELECT ip, hostname, status FROM known_devices WHERE upper(mac) = ? ORDER BY last_seen DESC LIMIT 1", (mac,)
    ).fetchone()
    events = db.execute(
        "SELECT timestamp, event, severity, ip, detail FROM lan_events WHERE upper(mac) = ? ORDER BY id DESC LIMIT 20", (mac,)
    ).fetchall()
    db.close()
    dev_ip = _valid_ip(dev["ip"]) if dev else ""
    event_lines = [f"  {e['timestamp']}  {e['event']}  {e['ip'] or ''}  {e['detail'] or ''}".rstrip() for e in events]
    description = "\n\n".join(
        filter(
            None,
            [
                _fmt_block(
                    "Hardware address",
                    [
                        ("MAC", mac),
                        ("Vendor", vendor or ""),
                        ("Note", note),
                        ("Known IP", dev_ip),
                        ("Hostname", dev["hostname"] if dev else ""),
                        ("Status", dev["status"] if dev else ""),
                    ],
                ),
                ("Recent LAN events:\n" + "\n".join(event_lines)) if event_lines else "",
            ],
        )
    )
    title = f"MAC {mac}" + (f" ({vendor})" if vendor else "")
    return {"title": title, "severity": _lan_event_severity(events), "target_ip": dev_ip, "description": description}


DRAFT_BUILDERS = {
    "lan": _draft_lan,
    "osint": _draft_osint,
    "activity": _draft_activity,
    "case": _draft_case,
    "traffic": _draft_traffic,
    "mac": _draft_mac,
}


TOOLKIT_CHECK_LABELS = {
    "lookup": "Geolocation and network",
    "threat": "Threat score",
    "ports": "Port check",
    "shodan": "Shodan",
    "enrich": "Enrichment sources",
    "dns": "DNS records",
    "whois": "WHOIS / RDAP",
    "subdomains": "Subdomains",
}


def _as_text(value):
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, default=str)[:300]
    return str(value)


def _scalar_pairs(data):
    return [(k.replace("_", " "), _as_text(v)) for k, v in data.items() if v not in (None, "", [], {})]


def _toolkit_section(check, data):
    label = TOOLKIT_CHECK_LABELS[check]
    if data.get("error"):
        return _fmt_block(label, [("Error", data["error"])])
    if check == "lookup":
        if data.get("private"):
            return _fmt_block(label, [("Note", data.get("message"))])
        info = data.get("ip_info") if data.get("domain") else data
        info = info if isinstance(info, dict) else {}
        coords = ""
        if info.get("lat") is not None and info.get("lon") is not None:
            coords = f"{info['lat']}, {info['lon']}"
        hosting = "yes: the location is the provider's, not the site owner's" if data.get("shared_hosting") else ""
        return _fmt_block(
            label,
            [
                ("Domain", data.get("domain")),
                ("Resolved IP", data.get("resolved_ip")),
                ("Country", info.get("country")),
                ("Region", info.get("region")),
                ("City", info.get("city")),
                ("ISP", info.get("isp")),
                ("Organization", info.get("org")),
                ("ASN", info.get("as")),
                ("Reverse DNS", info.get("reverse_dns")),
                ("Coordinates", coords),
                ("Timezone", info.get("timezone")),
                ("Hosting or CDN", hosting),
            ],
        )
    if check == "ports":
        ports = [p for p in (data.get("ports") or []) if isinstance(p, dict)]
        opened = [f"{p.get('port')} ({p.get('service') or 'unknown'})" for p in ports if p.get("open")]
        return _fmt_block(label, [("Open", ", ".join(opened) or "none"), ("Checked", f"{len(ports)} ports")])
    if check == "enrich":
        sources = data.get("sources", data)
        lines = []
        for name, src in sources.items() if isinstance(sources, dict) else []:
            if not isinstance(src, dict):
                continue
            detail = ", ".join(
                f"{k.replace('_', ' ')}: {_as_text(v)}"
                for k, v in src.items()
                if k not in ("source", "status", "message") and v not in (None, "", [], {})
            )
            lines.append(f"  {src.get('source') or name} [{src.get('status') or 'unknown'}]" + (f" {detail}" if detail else ""))
        return (label + ":\n" + "\n".join(lines)) if lines else ""
    if check == "dns":
        records = data.get("records") if isinstance(data.get("records"), dict) else data
        pairs = [
            (rtype, ", ".join(_as_text(r) for r in recs)) for rtype, recs in records.items() if isinstance(recs, list) and recs
        ]
        return _fmt_block(label, pairs)
    if check == "whois":
        raw = str(data.get("raw") or "")[:1500].strip()
        return (label + ":\n" + raw) if raw else ""
    if check == "subdomains":
        subs = [str(s) for s in (data.get("subdomains") or [])]
        if not subs:
            return _fmt_block(label, [("Found", 0)])
        shown = "\n".join("  " + s for s in subs[:50])
        more = f"\n  ...and {len(subs) - 50} more" if len(subs) > 50 else ""
        return _fmt_block(label, [("Found", len(subs))]) + "\n" + shown + more
    if check == "threat":
        score = data.get("abuse_score")
        return _fmt_block(
            label,
            [
                ("Abuse score", f"{score}/100" if score is not None else ""),
                ("Total reports", data.get("total_reports")),
                ("Usage type", data.get("usage_type")),
                ("ISP", data.get("isp")),
            ],
        )
    return _fmt_block(label, _scalar_pairs(data))


def _toolkit_severity(checks):
    level = "info"
    score = (checks.get("threat") or {}).get("abuse_score")
    if isinstance(score, (int, float)):
        level = _max_severity(level, _threat_severity(None, score))
    if (checks.get("shodan") or {}).get("vulns"):
        level = _max_severity(level, "medium")
    enrich = checks.get("enrich") or {}
    sources = enrich.get("sources", enrich)
    for src in sources.values() if isinstance(sources, dict) else []:
        if not isinstance(src, dict):
            continue
        for v in src.values():
            if v == "malicious":
                level = _max_severity(level, "high")
            elif v == "suspicious":
                level = _max_severity(level, "medium")
    return level


def _draft_toolkit(payload):
    target = str(payload.get("target") or "").strip().lower()
    if not target or len(target) > 253:
        raise DraftError("No target to report on")
    raw_checks = payload.get("checks")
    if not isinstance(raw_checks, dict):
        raw_checks = {}
    checks = {k: v for k, v in raw_checks.items() if k in TOOLKIT_CHECK_LABELS and isinstance(v, dict)}
    if not checks:
        raise DraftError("Run a lookup first, then create the report")
    lookup = checks.get("lookup") or {}
    ip = _valid_ip(target) or _valid_ip(lookup.get("resolved_ip")) or _valid_ip(lookup.get("ip"))
    kind = "IP" if _valid_ip(target) else "domain"
    ran = [TOOLKIT_CHECK_LABELS[k] for k in TOOLKIT_CHECK_LABELS if k in checks]
    header = _fmt_block(
        "Investigation",
        [
            ("Target", target),
            ("Type", kind),
            ("Checks run", ", ".join(ran)),
            ("Collected", datetime.now().strftime("%Y-%m-%d %H:%M")),
        ],
    )
    sections = [_toolkit_section(k, checks[k]) for k in TOOLKIT_CHECK_LABELS if k in checks]
    description = "\n\n".join(s for s in [header] + sections if s)
    return {
        "title": f"OSINT investigation: {target}"[:200],
        "severity": _toolkit_severity(checks),
        "target_ip": ip,
        "description": description,
    }


def _lan_display_name(row):
    services = _json_or_none(row.get("services")) or {}
    upnp = _json_or_none(row.get("upnp")) or {}
    names = services.get("names") if isinstance(services, dict) else None
    friendly = upnp.get("friendly_name") if isinstance(upnp, dict) else ""
    return row.get("hostname") or (names[0] if names else "") or friendly or ""


def _draft_lan_audit(ips):
    chosen = []
    for raw in ips:
        ip = _valid_ip(raw)
        if ip and ip not in chosen:
            chosen.append(ip)
    if not chosen:
        raise DraftError("Select at least one device with a valid IP address")
    if len(chosen) > 200:
        raise DraftError("Audit at most 200 devices in one report")
    marks = ",".join("?" * len(chosen))
    db = get_db()
    rows = {}
    # Ordered oldest to newest, so the latest record for each IP wins.
    for r in db.execute(f"SELECT * FROM known_devices WHERE ip IN ({marks}) ORDER BY last_seen ASC", chosen).fetchall():
        rows[r["ip"]] = dict(r)
    events = db.execute(
        f"SELECT timestamp, event, severity, ip, detail FROM lan_events WHERE ip IN ({marks}) ORDER BY id DESC LIMIT 500", chosen
    ).fetchall()
    db.close()
    reports = get_latest_ip_reports_map()
    devices = []
    for ip in chosen:
        row = rows.get(ip, {})
        report = reports.get(ip, {})
        ports = _json_or_none(row.get("open_ports")) or []
        devices.append(
            {
                "ip": ip,
                "name": _lan_display_name(row) if row else "",
                "host": row.get("hostname") or "",
                "mac": row.get("mac") or "",
                "vendor": row.get("vendor") or "",
                "status": row.get("status") or ("" if row else "no stored record: run a scan first"),
                "ports": ports if isinstance(ports, list) else [],
                "classification": report.get("classification"),
                "score": report.get("threat_score"),
                "events": [e for e in events if e["ip"] == ip],
            }
        )

    severity = "info"
    for d in devices:
        severity = _max_severity(severity, _threat_severity(d["classification"], d["score"]), _lan_event_severity(d["events"]))

    summary = ["  Name | Host | IP | MAC"] + [
        f"  {d['name'] or '-'} | {d['host'] or '-'} | {d['ip']} | {d['mac'] or 'unknown'}" for d in devices
    ]
    sections = [
        _fmt_block(
            "Audit",
            [
                ("Scope", f"{len(devices)} device(s)"),
                ("Collected", datetime.now().strftime("%Y-%m-%d %H:%M")),
            ],
        ),
        "Devices audited:\n" + "\n".join(summary),
    ]
    for i, d in enumerate(devices, 1):
        threat = d["classification"] or "not checked"
        if d["score"] is not None:
            threat += f" (score {d['score']})"
        block = _fmt_block(
            f"Device {i} of {len(devices)}: {d['ip']}",
            [
                ("Name", d["name"]),
                ("Host", d["host"]),
                ("IP", d["ip"]),
                ("MAC", d["mac"] or "unknown"),
                ("Vendor", d["vendor"]),
                ("Status", d["status"]),
                ("Open ports", ", ".join(str(p) for p in d["ports"])),
                ("Threat", threat),
            ],
        )
        if d["events"]:
            lines = [f"    {e['timestamp']}  {e['event']}  {e['detail'] or ''}".rstrip() for e in d["events"][:10]]
            block += "\n  Recent changes:\n" + "\n".join(lines)
        sections.append(block)

    if len(devices) == 1:
        only = devices[0]
        title = f"LAN audit: {only['name'] or only['ip']} ({only['ip']})"
        target_ip = only["ip"]
    else:
        title = f"LAN audit: {len(devices)} devices"
        target_ip = ""
    return {
        "title": title[:200],
        "severity": severity,
        "target_ip": target_ip,
        "description": "\n\n".join(s for s in sections if s),
    }
