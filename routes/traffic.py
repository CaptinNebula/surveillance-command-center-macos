import time

from flask import Blueprint, jsonify, request

from activity import log_activity
from auth import requires_auth
from netutils import get_known_devices_map
from state import _traffic_state, _traffic_wake, _wifi_state, _wifi_wake, requested_state

bp = Blueprint("traffic", __name__)


@bp.route("/api/traffic/live")
@requires_auth
def api_traffic_live():
    snap = _traffic_state.get("current")
    if not snap:
        return jsonify(
            {
                "status": "waiting",
                "message": "First snapshot pending...",
                "interval": _traffic_state["interval"],
                "enabled": _traffic_state["enabled"],
            }
        )
    devices = get_known_devices_map()
    result = {**snap, "interval": _traffic_state["interval"], "enabled": _traffic_state["enabled"]}
    result["top_talkers"] = [
        {
            "ip": ip,
            "count": count,
            "mac": devices.get(ip, {}).get("mac", ""),
            "device_name": devices.get(ip, {}).get("hostname", ""),
        }
        for ip, count in snap.get("top_talkers", {}).items()
    ]
    return jsonify(result)


@bp.route("/api/traffic/history")
@requires_auth
def api_traffic_history():
    limit = request.args.get("limit", 60, type=int)
    snaps = _traffic_state["snapshots"][-limit:]
    return jsonify(
        {
            "history": [
                {
                    "timestamp": s["timestamp"],
                    "bytes_sent": s["total_bytes_sent"],
                    "bytes_recv": s["total_bytes_recv"],
                    "connections": s["connection_count"],
                }
                for s in snaps
            ],
            "count": len(snaps),
        }
    )


@bp.route("/api/traffic/endpoints")
@requires_auth
def api_traffic_endpoints():
    """Running ledger of remote endpoints this host has contacted / been contacted by."""
    limit = request.args.get("limit", 500, type=int)
    sort = request.args.get("sort", "last_seen")
    ledger = list(_traffic_state.get("endpoints", {}).values())
    if sort == "count":
        ledger.sort(key=lambda r: r["count"], reverse=True)
    elif sort == "first_seen":
        ledger.sort(key=lambda r: r["first_seen"])
    else:
        ledger.sort(key=lambda r: r["last_seen"], reverse=True)
    devices = get_known_devices_map()
    out = []
    for r in ledger[:limit]:
        info = devices.get(r["ip"], {})
        out.append({**r, "mac": info.get("mac", ""), "device_name": info.get("hostname", "")})
    return jsonify({"endpoints": out, "count": len(out), "total_tracked": len(ledger)})


@bp.route("/api/traffic/connections")
@requires_auth
def api_traffic_connections():
    limit = request.args.get("limit", 50, type=int)
    conns = _traffic_state.get("connections", [])[:limit]
    devices = get_known_devices_map()
    enriched = []
    for c in conns:
        ip = c["raddr"].rsplit(":", 1)[0] if ":" in c["raddr"] else ""
        info = devices.get(ip, {})
        enriched.append({**c, "mac": info.get("mac", ""), "device_name": info.get("hostname", "")})
    return jsonify({"connections": enriched, "count": len(enriched)})


@bp.route("/api/traffic/wifi")
@requires_auth
def api_traffic_wifi():
    return jsonify(
        {
            **{k: _wifi_state[k] for k in ("enabled", "scanning", "networks", "last_scan", "error")},
            "count": len(_wifi_state["networks"]),
        }
    )


@bp.route("/api/traffic/wifi/toggle", methods=["POST"])
@requires_auth
def api_traffic_wifi_toggle():
    data = request.get_json(silent=True)
    enabled = data.get("enabled") if isinstance(data, dict) else None
    if not isinstance(enabled, bool):
        return jsonify({"error": "enabled must be true or false"}), 400
    if enabled != _wifi_state["enabled"]:
        _wifi_state["enabled"] = enabled
        _wifi_state["error"] = ""
        _wifi_wake.set()
        log_activity("Config", "wifi_scan", f"Turned {'on' if enabled else 'off'}", "")
    return jsonify({"ok": True, "enabled": enabled})


@bp.route("/api/traffic/refresh", methods=["POST"])
@requires_auth
def api_traffic_refresh():
    """Take a traffic snapshot now, and answer once it is ready."""
    before = (_traffic_state.get("current") or {}).get("timestamp")
    _traffic_wake.set()
    for _ in range(50):
        time.sleep(0.1)
        if (_traffic_state.get("current") or {}).get("timestamp") != before:
            return jsonify({"ok": True})
    return jsonify({"ok": False, "error": "No new snapshot yet"}), 504


@bp.route("/api/traffic/interval", methods=["POST"])
@requires_auth
def api_traffic_interval():
    try:
        new_interval = min(600, max(10, int((request.get_json(silent=True) or {}).get("interval", 60))))
    except (TypeError, ValueError, AttributeError):
        return jsonify({"error": "Invalid interval"}), 400
    _traffic_state["interval"] = new_interval
    log_activity("Config", "traffic_interval", f"Set to {new_interval}s", "")
    return jsonify({"ok": True, "interval": new_interval})


@bp.route("/api/traffic/toggle", methods=["POST"])
@requires_auth
def api_traffic_toggle():
    try:
        _traffic_state["enabled"] = requested_state(_traffic_state["enabled"])
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    state = "enabled" if _traffic_state["enabled"] else "disabled"
    log_activity("Config", "traffic_monitor", f"Toggled {state}", "")
    return jsonify({"ok": True, "enabled": _traffic_state["enabled"]})
