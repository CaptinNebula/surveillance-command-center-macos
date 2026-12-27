import queue
import threading

from flask import request

_active_feeds = {}


_failed_logins = {}


_live_lan_state = {
    "scanning": False,
    "last_scan": None,
    "devices": [],
    "interval": 30,
    "enabled": False,
    "mode": "active",
    "ipv6": [],
}


_live_lan_lock = threading.Lock()


_alert_queue = queue.Queue(maxsize=100)  # LAN changes waiting for notify.py


_last_errors = {"lan_monitor": None, "traffic_monitor": None, "osint": None}


_traffic_state = {
    "snapshots": [],  # Ring buffer of traffic data points
    "max_snapshots": 1440,  # 24 hours at 1-min intervals
    "current": None,
    "connections": [],
    "scanning": False,
    "interval": 60,
    "enabled": True,
    "endpoints": {},  # remote endpoint ledger: key -> aggregated record
    "max_endpoints": 5000,
}


_traffic_wake = threading.Event()  # set to take a traffic snapshot now instead of at the next interval


# Nearby Wi-Fi scan. Always starts off: it only runs after someone turns it on in the dashboard.
_wifi_state = {"enabled": False, "scanning": False, "networks": [], "last_scan": None, "error": "", "interval": 30}


_wifi_wake = threading.Event()


_osint_state = {
    "queue": [],  # Pending investigations
    "results": [],  # Completed investigations
    "max_results": 500,  # Ring buffer
    "processing": False,
    "current_target": None,
    "enabled": True,
    "stats": {
        "total_processed": 0,
        "ips_investigated": 0,
        "domains_investigated": 0,
        "threats_found": 0,
        "errors": 0,
    },
}


def requested_state(current):
    """On or off, as asked for by a toggle request.

    The dashboard says which one it wants, so pressing Stop on an out-of-date page can never turn a
    monitor on. A request without a body flips the current state."""
    data = request.get_json(silent=True)
    if data is None:
        return not current
    if not isinstance(data, dict) or not isinstance(data.get("enabled"), bool):
        raise ValueError("enabled must be true or false")
    return data["enabled"]
