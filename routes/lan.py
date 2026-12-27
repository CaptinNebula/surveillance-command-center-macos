import csv
import io
import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from ipaddress import ip_address, ip_network

from flask import Blueprint, Response, jsonify, request

from activity import log_activity
from auth import requires_auth
from config import COMMON_PORTS, LAN_EXPORT_FIELDS, LAN_MODES
from db import get_db
from netutils import (
    _json_or_none,
    _mac_is_random_or_multicast,
    _update_live_lan_state,
    arp_scan,
    get_latest_ip_reports_map,
    get_subnet,
    lookup_mac_vendor,
    mdns_discover,
    normalize_mac,
    read_arp_table,
    read_ndp_table,
    reconcile_devices,
    scan_lan,
    scan_port,
    ssdp_describe,
    ssdp_discover,
    zeroconf_status,
)
from state import _live_lan_lock, _live_lan_state, requested_state

bp = Blueprint("lan", __name__)


def _enrich_devices(devices):
    """Scan results joined with the stored row for each IP, as the LAN tab shows them."""
    db = get_db()
    rows = {r["ip"]: dict(r) for r in db.execute("SELECT * FROM known_devices").fetchall()}
    db.close()
    out = []
    for d in devices:
        row = rows.get(d["ip"], {})
        services = _json_or_none(row.get("services")) or {}
        upnp = _json_or_none(row.get("upnp")) or {}
        rtt = d.get("rtt_ms")
        out.append(
            {
                "ip": d["ip"],
                "mac": d.get("mac") or row.get("mac") or "",
                "vendor": row.get("vendor") or "",
                "name": (row.get("hostname") or (services.get("names") or [""])[0] or upnp.get("friendly_name") or ""),
                "services": services.get("types", []),
                "ports": d.get("ports", []),
                "scanned": bool(d.get("scanned")),
                "rtt_ms": rtt if rtt is not None else row.get("rtt_ms"),
                "status": row.get("status") or "online",
                "source": d.get("source", "probe"),
            }
        )
    return out


@bp.route("/api/lan/scan")
@requires_auth
def api_lan_scan():
    mode = request.args.get("mode", "active")
    if mode not in LAN_MODES:
        return jsonify({"error": "mode must be active or passive"}), 400
    devices = scan_lan(mode)
    _update_live_lan_state(devices)
    return jsonify({"devices": _enrich_devices(devices), "count": len(devices), "mode": mode})


@bp.route("/api/lan/live")
@requires_auth
def api_lan_live():
    with _live_lan_lock:
        raw = list(_live_lan_state["devices"])
        payload = {
            "enabled": _live_lan_state["enabled"],
            "scanning": _live_lan_state["scanning"],
            "last_scan": _live_lan_state["last_scan"],
            "mode": _live_lan_state["mode"],
            "ipv6": list(_live_lan_state.get("ipv6", [])),
        }
    payload["devices"] = _enrich_devices(raw)
    payload["zeroconf"] = zeroconf_status()
    return jsonify(payload)


@bp.route("/api/lan/toggle", methods=["POST"])
@requires_auth
def api_lan_toggle():
    try:
        with _live_lan_lock:
            enabled = _live_lan_state["enabled"] = requested_state(_live_lan_state["enabled"])
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    state = "enabled" if enabled else "disabled"
    log_activity("Config", "lan_monitor", f"Toggled {state}", "")
    return jsonify({"ok": True, "enabled": enabled})


@bp.route("/api/lan/mode", methods=["POST"])
@requires_auth
def api_lan_mode():
    mode = (request.get_json(silent=True) or {}).get("mode")
    if mode not in LAN_MODES:
        return jsonify({"error": "mode must be active or passive"}), 400
    with _live_lan_lock:
        _live_lan_state["mode"] = mode
    log_activity("Config", "lan_mode", f"Set to {mode}", "")
    return jsonify({"ok": True, "mode": mode})


@bp.route("/api/lan/known")
@requires_auth
def api_lan_known():
    db = get_db()
    rows = db.execute("SELECT * FROM known_devices ORDER BY last_seen DESC").fetchall()
    db.close()
    reports = get_latest_ip_reports_map()
    devices = []
    for r in rows:
        d = dict(r)
        d["open_ports"] = _json_or_none(d.get("open_ports")) or []
        d["rtt_history"] = _json_or_none(d.get("rtt_history")) or []
        d["services"] = _json_or_none(d.get("services")) or {}
        d["upnp"] = _json_or_none(d.get("upnp")) or {}
        d["ipv6"] = _json_or_none(d.get("ipv6")) or []
        report = reports.get(d["ip"])
        d["classification"] = report["classification"] if report else None
        d["threat_score"] = report["threat_score"] if report else None
        devices.append(d)
    return jsonify({"devices": devices})


@bp.route("/api/lan/interval", methods=["POST"])
@requires_auth
def api_lan_interval():
    data = request.json or {}
    try:
        interval = max(10, int(data.get("interval", 30)))
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid interval"}), 400
    with _live_lan_lock:
        _live_lan_state["interval"] = interval
    return jsonify({"ok": True, "interval": interval})


@bp.route("/api/lan/arp")
@requires_auth
def api_lan_arp():
    devices = arp_scan()
    reconcile_devices(devices, sweep=False)
    return jsonify({"devices": _enrich_devices(devices), "count": len(devices)})


@bp.route("/api/lan/discover", methods=["POST"])
@requires_auth
def api_lan_discover():
    with _live_lan_lock:
        mode = _live_lan_state["mode"]
    if mode == "passive":
        return jsonify({"error": "Passive mode is on. Switch to Active sweep to run discovery probes."}), 409
    subnet = ip_network(get_subnet(), strict=False)
    with ThreadPoolExecutor(max_workers=2) as pool:
        mdns_future = pool.submit(mdns_discover, 4)
        ssdp_future = pool.submit(ssdp_discover, 3)
        mdns, mdns_error = mdns_future.result()
        ssdp = ssdp_future.result()
    upnp = {}
    for ip, info in list(ssdp.items())[:25]:
        described = ssdp_describe(ip, info["location"]) or {}
        upnp[ip] = {"server": info["server"], "location": info["location"], **described}
    ndp = read_ndp_table()
    arp = read_arp_table(subnet)
    v6_by_mac = {}
    for row in ndp:
        v6_by_mac.setdefault(row["mac"], []).append(row["ip"])
    targets = set(mdns) | set(upnp) | {ip for ip, mac in arp.items() if mac in v6_by_mac}
    devices = []
    for ip in sorted(targets, key=lambda x: ip_address(x)):
        names = mdns.get(ip, {}).get("names", [])
        types = mdns.get(ip, {}).get("types", [])
        mac = arp.get(ip, "")
        devices.append(
            {
                "ip": ip,
                "mac": mac,
                "hostname": names[0] if names else ((upnp.get(ip) or {}).get("friendly_name") or ""),
                "services": {"names": names, "types": types} if ip in mdns else None,
                "upnp": upnp.get(ip),
                "ipv6": v6_by_mac.get(mac) if mac else None,
                "vendor": "",
                "scanned": False,
                "source": "discover",
            }
        )
    lookups = 0
    for entry in devices:
        mac = entry["mac"]
        if mac and not _mac_is_random_or_multicast(mac) and lookups < 8 and not lookup_mac_vendor(mac, allow_online=False):
            if lookups:
                time.sleep(1.1)  # macvendors.com allows about one request a second
            entry["vendor"] = lookup_mac_vendor(mac) or ""
            lookups += 1
    reconcile_devices(devices, sweep=False)
    with _live_lan_lock:
        _live_lan_state["ipv6"] = ndp
    log_activity("LAN Discover", str(subnet), f"mDNS {len(mdns)}, UPnP {len(upnp)}, IPv6 {len(ndp)}", "")
    return jsonify(
        {
            "devices": [
                {
                    "ip": e["ip"],
                    "mac": e["mac"],
                    "name": e["hostname"],
                    "services": (e["services"] or {}).get("types", []),
                    "upnp": e["upnp"],
                    "ipv6": e["ipv6"] or [],
                }
                for e in devices
            ],
            "mdns_error": mdns_error,
            "ssdp_responders": len(ssdp),
            "ipv6": ndp,
        }
    )


@bp.route("/api/lan/events")
@requires_auth
def api_lan_events():
    try:
        limit = min(max(int(request.args.get("limit", 60)), 1), 500)
    except ValueError:
        return jsonify({"error": "limit must be a number"}), 400
    db = get_db()
    rows = db.execute("SELECT * FROM lan_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    db.close()
    return jsonify({"events": [dict(r) for r in rows]})


def _lan_device_key(d):
    mac = (d.get("mac") or "").upper()
    return mac if mac else f"ip:{d.get('ip')}"


@bp.route("/api/lan/baseline", methods=["GET"])
@requires_auth
def api_lan_baseline_diff():
    db = get_db()
    base = db.execute("SELECT * FROM lan_baselines ORDER BY id DESC LIMIT 1").fetchone()
    current = [dict(r) for r in db.execute("SELECT * FROM known_devices").fetchall()]
    db.close()
    if not base:
        return jsonify({"baseline": None})
    snapshot = _json_or_none(base["snapshot"]) or []
    before = {_lan_device_key(d): d for d in snapshot}
    now_map = {_lan_device_key(d): d for d in current}
    new = [
        {"ip": d["ip"], "mac": d.get("mac") or "", "name": d.get("hostname") or ""}
        for k, d in now_map.items()
        if k not in before and d.get("status") != "offline"
    ]
    gone = [
        {"ip": d["ip"], "mac": d.get("mac") or ""}
        for k, d in before.items()
        if k not in now_map or now_map[k].get("status") == "offline"
    ]
    port_changes, unchanged = [], 0
    for k, old in before.items():
        cur = now_map.get(k)
        if not cur or cur.get("status") == "offline":
            continue
        old_ports = old.get("open_ports")
        new_ports = _json_or_none(cur.get("open_ports"))
        if old_ports is not None and new_ports is not None and sorted(old_ports) != sorted(new_ports):
            port_changes.append({"ip": cur["ip"], "before": old_ports, "after": new_ports})
        else:
            unchanged += 1
    return jsonify(
        {
            "baseline": {"id": base["id"], "name": base["name"], "created": base["created"], "devices": len(snapshot)},
            "new": new,
            "gone": gone,
            "port_changes": port_changes,
            "unchanged": unchanged,
        }
    )


@bp.route("/api/lan/baseline", methods=["POST"])
@requires_auth
def api_lan_baseline_save():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()[:80] or f"Baseline {datetime.now():%Y-%m-%d %H:%M}"
    db = get_db()
    rows = [dict(r) for r in db.execute("SELECT ip, mac, hostname, vendor, status, open_ports FROM known_devices").fetchall()]
    for r in rows:
        r["open_ports"] = _json_or_none(r.get("open_ports"))
    cur = db.execute(
        "INSERT INTO lan_baselines (created, name, snapshot) VALUES (?, ?, ?)",
        (datetime.now().isoformat(), name, json.dumps(rows)),
    )
    db.commit()
    baseline_id = cur.lastrowid
    db.close()
    log_activity("LAN Baseline", name, f"{len(rows)} device(s) saved", "")
    return jsonify({"ok": True, "id": baseline_id, "name": name, "devices": len(rows)})


def _csv_safe(value):
    """Stop spreadsheets from running values that came off the network as formulas."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@"):
        return "'" + value
    return "" if value is None else value


def _export_records():
    db = get_db()
    rows = db.execute("SELECT * FROM known_devices ORDER BY ip").fetchall()
    db.close()
    records = []
    for r in rows:
        svc = _json_or_none(r["services"]) or {}
        up = _json_or_none(r["upnp"]) or {}
        records.append(
            {
                "ip": r["ip"],
                "mac": r["mac"] or "",
                "vendor": r["vendor"] or "",
                "hostname": r["hostname"] or "",
                "status": r["status"] or "",
                "open_ports": " ".join(str(p) for p in (_json_or_none(r["open_ports"]) or [])),
                "rtt_ms": r["rtt_ms"],
                "mdns_names": "; ".join(svc.get("names", [])),
                "mdns_services": " ".join(svc.get("types", [])),
                "upnp_name": up.get("friendly_name") or "",
                "upnp_model": " ".join(x for x in [up.get("manufacturer"), up.get("model")] if x),
                "ipv6": " ".join(_json_or_none(r["ipv6"]) or []),
                "first_seen": r["first_seen"],
                "last_seen": r["last_seen"],
                "last_change": r["last_change"] or "",
            }
        )
    return records


@bp.route("/api/lan/export")
@requires_auth
def api_lan_export():
    fmt = request.args.get("format", "csv")
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    records = _export_records()
    if fmt == "json":
        return Response(
            json.dumps(records, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": f"attachment; filename=lan-devices-{stamp}.json"},
        )
    if fmt != "csv":
        return jsonify({"error": "format must be csv or json"}), 400
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=LAN_EXPORT_FIELDS)
    writer.writeheader()
    for rec in records:
        writer.writerow({k: _csv_safe(v) for k, v in rec.items()})
    return Response(
        buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename=lan-devices-{stamp}.csv"}
    )


@bp.route("/api/lan/ports/<ip>")
@requires_auth
def api_lan_ports(ip):
    try:
        ip_address(ip)
    except ValueError:
        return jsonify({"error": "Invalid IP"}), 400
    ports = []
    for port in COMMON_PORTS:
        if scan_port(ip, port, timeout=1.0):
            ports.append(port)
    result = {"ip": ip, "open_ports": ports}
    log_activity("Port Scan", ip, f"Open: {ports}", json.dumps(result))
    return jsonify(result)


@bp.route("/api/mac/<path:raw>")
@requires_auth
def api_mac_lookup(raw):
    mac = normalize_mac(raw)
    if not mac:
        return jsonify({"error": "Not a valid MAC address. Use 12 hex digits, e.g. 00:1a:2b:3c:4d:5e"}), 400
    first_octet = int(mac[:2], 16)
    locally_administered = bool(first_octet & 0x02)  # 2nd-lowest bit of first byte
    multicast = bool(first_octet & 0x01)
    result = {
        "mac": mac,
        "oui": mac[:8],
        "locally_administered": locally_administered,
        "multicast": multicast,
        "vendor": None,
        "note": "",
    }
    if multicast:
        result["note"] = "Multicast address; not a device's hardware address."
    elif locally_administered:
        result["note"] = (
            "Randomized/locally administered address (common on phones and laptops "
            "with private Wi-Fi). It doesn't identify a manufacturer."
        )
    else:
        result["vendor"] = lookup_mac_vendor(mac)
        if not result["vendor"]:
            result["note"] = "No manufacturer found for this prefix (or the lookup service is unavailable)."
    log_activity("MAC Lookup", mac, result["vendor"] or result["note"][:60], "")
    return jsonify(result)
