import importlib.util
import os
import platform
import shutil
import socket
from datetime import datetime

from flask import (
    Blueprint,
    jsonify,
    render_template,
    request,
)

import background
import notify
from activity import (
    log_activity,
)
from auth import requires_auth
from config import (
    HAS_SUDO,
    SYSTEM,
    USING_STOCK_PASSWORD,
)
from db import get_db
from netutils import (
    cpu_per_core,
    default_iface,
    get_gateway,
    get_local_ip,
    get_subnet,
    gpu_metrics,
    listening_ports,
)
from state import (
    _last_errors,
    _live_lan_state,
    _osint_state,
    _traffic_state,
)

bp = Blueprint("core", __name__)


@bp.route("/")
@requires_auth
def index():
    return render_template("index.html", stock_password=USING_STOCK_PASSWORD)


@bp.route("/api/status")
@requires_auth
def api_status():
    local_ip = get_local_ip()
    subnet = get_subnet()
    gateway = get_gateway()
    iface = default_iface()
    has_nmap = shutil.which("nmap") is not None
    has_bettercap = SYSTEM != "Windows" and shutil.which("bettercap") is not None
    has_opencv = importlib.util.find_spec("cv2") is not None
    has_sudo = HAS_SUDO

    return jsonify(
        {
            "local_ip": local_ip,
            "subnet": subnet,
            "gateway": gateway,
            "interface": iface,
            "platform": SYSTEM,
            "capabilities": {
                "nmap": has_nmap,
                "bettercap": has_bettercap,
                "opencv": has_opencv,
                "sudo": has_sudo,
                "sudo_bettercap": has_sudo and has_bettercap,
            },
            "tools": {
                "abuseipdb": bool(os.getenv("ABUSEIPDB_KEY")),
                "shodan": bool(os.getenv("SHODAN_KEY")),
            },
            "timestamp": datetime.now().isoformat(),
        }
    )


@bp.route("/api/status/feed")
@requires_auth
def api_status_feed():
    """Facts about this machine and the dashboard, used by the status line."""
    db = get_db()
    known = db.execute("SELECT COUNT(*) AS n FROM known_devices").fetchone()["n"]
    cases = db.execute("SELECT COUNT(*) AS n FROM cases").fetchone()["n"]
    acts = db.execute("SELECT COUNT(*) AS n FROM activity_log").fetchone()["n"]
    last = db.execute("SELECT action, target FROM activity_log ORDER BY id DESC LIMIT 1").fetchone()
    db.close()
    conns = _traffic_state.get("connections") or []
    peers = set()
    for c in conns:
        raddr = c.get("raddr") or ""
        if ":" in raddr:
            peers.add(raddr.rpartition(":")[0])
    last_action = None
    if last:
        last_action = f"{last['action']} {last['target'] or ''}".strip()
    return jsonify(
        {
            "local_ip": get_local_ip(),
            "subnet": get_subnet(),
            "gateway": get_gateway(),
            "interface": default_iface(),
            "known_devices": known,
            "cases": cases,
            "activity": acts,
            "last_action": last_action,
            "connections": len(conns),
            "remote_peers": len(peers),
            "endpoints": len(_traffic_state.get("endpoints") or {}),
            "listening_ports": listening_ports(),
            "lan": {
                "enabled": bool(_live_lan_state.get("enabled")),
                "devices": len(_live_lan_state.get("devices") or []),
            },
            "osint": {
                "enabled": bool(_osint_state.get("enabled")),
                "queue": len(_osint_state.get("queue") or []),
                "results": len(_osint_state.get("results") or []),
            },
        }
    )


@bp.route("/api/system/metrics")
@requires_auth
def api_system_metrics():
    """Live CPU, RAM, disk and GPU load for the System Status graphics. Read-only."""
    import psutil

    per_core = cpu_per_core()
    cpu = round(sum(per_core) / len(per_core), 1) if per_core else 0.0
    vm = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    try:
        load = [round(x, 2) for x in os.getloadavg()]
    except (AttributeError, OSError):  # Windows has no load average
        load = None
    return jsonify(
        {
            "cpu": {"percent": cpu, "per_core": per_core, "cores": len(per_core), "load_avg": load},
            "ram": {
                "percent": vm.percent,
                "used_gb": round((vm.total - vm.available) / 1e9, 2),
                "total_gb": round(vm.total / 1e9, 2),
            },
            "disk": {"percent": disk.percent},
            "gpu": gpu_metrics(),
            "timestamp": datetime.now().isoformat(),
        }
    )


@bp.route("/api/settings/discord", methods=["GET"])
@requires_auth
def api_discord_settings():
    # The URL itself is never sent back: anyone who has it can post to the channel.
    return jsonify(
        {"configured": bool(notify.webhook_url()), "hint": notify.webhook_hint(), "report_minutes": notify.report_minutes()}
    )


@bp.route("/api/settings/discord", methods=["POST"])
@requires_auth
def api_discord_settings_save():
    data = request.get_json(silent=True)
    url = data.get("url") if isinstance(data, dict) else None
    url = url.strip() if isinstance(url, str) else ""
    name, error = notify.check_webhook(url)
    if error:
        return jsonify({"ok": False, "error": error}), 400
    try:
        notify.store_webhook(url)
    except OSError as e:
        return jsonify({"ok": False, "error": f"Could not write .env: {e.strerror}"}), 500
    log_activity("Config", "discord_webhook", "Webhook saved", "")
    return jsonify({"ok": True, "name": name, "hint": notify.webhook_hint()})


@bp.route("/api/settings/discord", methods=["DELETE"])
@requires_auth
def api_discord_settings_remove():
    try:
        notify.store_webhook("")
    except OSError as e:
        return jsonify({"ok": False, "error": f"Could not write .env: {e.strerror}"}), 500
    log_activity("Config", "discord_webhook", "Webhook removed", "")
    return jsonify({"ok": True})


@bp.route("/api/report/send", methods=["POST"])
@requires_auth
def api_report_send():
    """Send the status report to Discord now. With ?test=1 it is labelled TEST and leaves the schedule alone."""
    if not notify.webhook_url():
        return jsonify({"ok": False, "error": "Save a Discord webhook first"}), 400
    if not notify.send_status_report_now(test=request.args.get("test") == "1"):
        return jsonify({"ok": False, "error": "Discord did not accept the report. See the Activity Log"}), 502
    return jsonify({"ok": True})


@bp.route("/api/debug")
@requires_auth
def api_debug():
    try:
        import psutil

        interfaces = {
            name: [addr.address for addr in addrs if addr.family in (socket.AF_INET, socket.AF_INET6)]
            for name, addrs in psutil.net_if_addrs().items()
        }
    except Exception as e:
        interfaces = {"error": str(e)}

    tools = {}
    for tool in ("nmap", "bettercap", "arp-scan", "arp", "ip", "nmcli", "whois", "dig"):
        tools[tool] = shutil.which(tool) is not None

    return jsonify(
        {
            "system": {
                "platform": platform.system(),
                "platform_release": platform.release(),
                "python_version": platform.python_version(),
            },
            "network": {
                "local_ip": get_local_ip(),
                "subnet": get_subnet(),
                "gateway": get_gateway(),
                "default_interface": default_iface(),
                "subnet_override_active": bool(os.getenv("LAN_SUBNET_OVERRIDE")),
                "bettercap_iface_override_active": bool(os.getenv("BETTERCAP_IFACE")),
                "all_interfaces": interfaces,
            },
            "tools": tools,
            "threads": {
                "lan_monitor": {
                    "alive": bool(background._live_lan_thread and background._live_lan_thread.is_alive()),
                    "state": _live_lan_state,
                    "last_error": _last_errors["lan_monitor"],
                },
                "traffic_monitor": {
                    "alive": bool(background._traffic_thread and background._traffic_thread.is_alive()),
                    "enabled": _traffic_state["enabled"],
                    "scanning": _traffic_state["scanning"],
                    "interval": _traffic_state["interval"],
                    "snapshot_count": len(_traffic_state["snapshots"]),
                    "last_error": _last_errors["traffic_monitor"],
                },
                "osint_engine": {
                    "alive": bool(background._osint_thread and background._osint_thread.is_alive()),
                    "enabled": _osint_state["enabled"],
                    "processing": _osint_state["processing"],
                    "current_target": _osint_state["current_target"],
                    "queue_size": len(_osint_state["queue"]),
                    "results_count": len(_osint_state["results"]),
                    "stats": _osint_state["stats"],
                    "last_error": _last_errors["osint"],
                },
            },
            "api_keys": {
                "abuseipdb_configured": bool(os.getenv("ABUSEIPDB_KEY")),
                "shodan_configured": bool(os.getenv("SHODAN_KEY")),
            },
            "timestamp": datetime.now().isoformat(),
        }
    )
