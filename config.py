import logging
import os
import platform
import re
import secrets
import subprocess
import sys

from dotenv import load_dotenv

load_dotenv()


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stderr,
)


logger = logging.getLogger("surveillance_command_center")


# The stock login is published in the README, so it only works on this computer (see check_login_is_safe).
STOCK_USER, STOCK_PASS = "admin", "changeme"
DASHBOARD_USER = os.getenv("DASHBOARD_USER") or STOCK_USER
DASHBOARD_PASS = os.getenv("DASHBOARD_PASS") or STOCK_PASS
DASHBOARD_HOST = os.getenv("DASHBOARD_HOST", "").strip() or "127.0.0.1"
DASHBOARD_PORT = int(os.getenv("DASHBOARD_PORT", "").strip() or 8000)
USING_STOCK_PASSWORD = DASHBOARD_PASS == STOCK_PASS

# Nothing is kept in Flask sessions, so a new random key at each start is fine.
SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_hex(32)


def check_login_is_safe():
    """Refuse to run with the published password anywhere other people could reach the dashboard."""
    shared = DASHBOARD_HOST not in ("127.0.0.1", "::1", "localhost") or os.getenv("TRUST_PROXY", "") == "1"
    if USING_STOCK_PASSWORD and shared:
        raise SystemExit(
            "The stock password only works on this computer. Set your own DASHBOARD_PASS in .env "
            "before using DASHBOARD_HOST or TRUST_PROXY."
        )


check_login_is_safe()


LAN_SCAN_TIMEOUT = float(os.getenv("SCAN_TIMEOUT", "0.3"))


SCAN_WORKERS = int(os.getenv("SCAN_WORKERS", "40"))


NMAP_TIMEOUT = int(os.getenv("NMAP_TIMEOUT", "120"))


SSDP_ADDR = ("239.255.255.250", 1900)


SSDP_SEARCH = (
    'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n'
).encode()


MDNS_TYPES = [
    "_airplay._tcp.local.",
    "_raop._tcp.local.",
    "_companion-link._tcp.local.",
    "_hap._tcp.local.",
    "_googlecast._tcp.local.",
    "_spotify-connect._tcp.local.",
    "_ipp._tcp.local.",
    "_printer._tcp.local.",
    "_ssh._tcp.local.",
    "_sftp-ssh._tcp.local.",
    "_smb._tcp.local.",
    "_afpovertcp._tcp.local.",
    "_http._tcp.local.",
    "_https._tcp.local.",
    "_workstation._tcp.local.",
    "_device-info._tcp.local.",
]


LAN_MODES = ("active", "passive")


LAN_EXPORT_FIELDS = [
    "ip",
    "mac",
    "vendor",
    "hostname",
    "status",
    "open_ports",
    "rtt_ms",
    "mdns_names",
    "mdns_services",
    "upnp_name",
    "upnp_model",
    "ipv6",
    "first_seen",
    "last_seen",
    "last_change",
]


CAMERA_PORTS = [554, 8554, 80, 8080, 8000, 8060]


COMMON_PORTS = [
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    143,
    443,
    445,
    554,
    587,
    993,
    995,
    1723,
    3306,
    3389,
    5432,
    6379,
    8000,
    8080,
    8443,
    8888,
    9000,
]


STREAM_TEMPLATES = [
    "rtsp://{ip}:554/stream1",
    "rtsp://{ip}:554/live/0",
    "rtsp://{ip}:554/h264",
    "rtsp://{ip}:554/cam/realmonitor?channel=1&subtype=0",
    "rtsp://{ip}:554/Streaming/Channels/101",
    "rtsp://{ip}:554/axis-media/media.amp",
    "rtsp://{ip}:8554/stream1",
    "http://{ip}:{port}/video/mjpg.cgi",
    "http://{ip}:{port}/mjpg/video.mjpg",
    "http://{ip}:{port}/videostream.cgi",
    "http://{ip}:{port}/stream1",
    "http://{ip}:{port}/snapshot.jpg",
    "http://{ip}:{port}/image/jpeg.cgi",
]


ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")


_LOGIN_LOCKOUT_THRESHOLD = 5


_LOGIN_LOCKOUT_WINDOW = 300  # 5 minutes


PORT_PROTOCOLS = {
    80: "HTTP",
    443: "HTTPS",
    22: "SSH",
    21: "FTP",
    25: "SMTP",
    53: "DNS",
    110: "POP3",
    143: "IMAP",
    993: "IMAPS",
    995: "POP3S",
    587: "SMTPS",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    9092: "Kafka",
    5672: "AMQP",
    1883: "MQTT",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    8000: "HTTP-Alt",
    67: "DHCP",
    68: "DHCP",
    123: "NTP",
    161: "SNMP",
    162: "SNMP-Trap",
    389: "LDAP",
    636: "LDAPS",
    137: "NetBIOS",
    138: "NetBIOS",
    139: "NetBIOS",
    445: "SMB",
    1900: "SSDP",
    5353: "mDNS",
    3000: "Dev-Server",
}


SYSTEM = platform.system()  # "Linux", "Darwin" (macOS) or "Windows"


def _has_admin_rights():
    try:
        if SYSTEM == "Windows":
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0 or subprocess.run(["sudo", "-n", "true"], capture_output=True, timeout=5).returncode == 0
    except Exception:
        return False


HAS_SUDO = _has_admin_rights()


PORT_CHECK_LIST = [
    (554, "RTSP"),
    (8554, "RTSP-Alt"),
    (80, "HTTP"),
    (443, "HTTPS"),
    (8080, "HTTP-Alt"),
    (8443, "HTTPS-Alt"),
    (22, "SSH"),
    (21, "FTP"),
]


ACTIVITY_CATEGORIES = {
    "scan": {"label": "Scan", "color": "purple"},
    "osint": {"label": "OSINT", "color": "green"},
    "lan": {"label": "LAN", "color": "yellow"},
    "traffic": {"label": "Traffic", "color": "gray"},
    "camera": {"label": "Camera", "color": "gray"},
    "case": {"label": "Case", "color": "gray"},
    "config": {"label": "Config", "color": "gray"},
    "other": {"label": "Other", "color": "gray"},
}


ACTIVITY_ACTIONS = {
    "Nmap Scan": ("scan", "Nmap scan"),
    "Port Scan": ("scan", "Port scan"),
    "Port Check": ("scan", "Port check"),
    "LAN Scan": ("scan", "LAN scan"),
    "ARP Scan": ("scan", "ARP scan"),
    "Socket Scan": ("scan", "Socket scan"),
    "LAN Discover": ("scan", "Discovery (mDNS, UPnP, IPv6)"),
    "Bettercap Recon": ("scan", "Bettercap recon"),
    "Bettercap Active": ("scan", "Bettercap active (MITM)"),
    "IP Lookup": ("osint", "IP lookup"),
    "RDAP Lookup": ("osint", "RDAP lookup"),
    "WHOIS": ("osint", "WHOIS"),
    "DNS Lookup": ("osint", "DNS lookup"),
    "Subdomain Enum": ("osint", "Subdomain enumeration"),
    "Threat Check": ("osint", "Threat check"),
    "Shodan Lookup": ("osint", "Shodan lookup"),
    "Auto-OSINT": ("osint", "Auto-OSINT"),
    "MAC Lookup": ("osint", "MAC vendor lookup"),
    "Enrich": ("osint", "Enrichment"),
    "Image Geo": ("osint", "Photo GPS check"),
    "LAN Monitor": ("lan", "LAN monitor"),
    "LAN Baseline": ("lan", "Baseline saved"),
    "Discord Alert": ("lan", "Discord alert"),
    "Status Report": ("lan", "Status report sent to Discord"),
    "Traffic Monitor": ("traffic", "Traffic monitor"),
    "Camera Stream": ("camera", "Camera stream"),
    "Case Created": ("case", "Case created"),
    "Case Entry": ("case", "Case entry"),
    "Case Deleted": ("case", "Case deleted"),
    "Config": ("config", "Setting changed"),
    "NEW DEVICE DETECTED": ("lan", "New device"),
    "Audit Created": ("case", "Audit created"),
    "Incident Created": ("case", "Incident report created"),
    "Incident OSINT": ("osint", "Incident IP OSINT snapshot"),
}


LAN_EVENT_LABELS = {
    "device_new": "New device",
    "device_returned": "Device came back",
    "device_left": "Device left",
    "ip_moved": "IP address changed",
    "mac_changed": "MAC address changed",
    "hostname_changed": "Hostname changed",
    "ports_changed": "Open ports changed",
}


ERROR_PREFIXES = ("error", "bettercap is not", "nmap is not", "bettercap timed out", "passwordless")


SEVERITY_RANK = {"alert": 0, "error": 1, "warn": 2, "info": 3}


INCIDENT_SEVERITIES = ("info", "low", "medium", "high", "critical")


INCIDENT_DESC_MAX = 20000  # drafts built from scan data are long; the old 4000 cap cut them off


GENERAL_AUDIT_NAME = "General"
