import csv
import errno
import importlib.util
import json
import os
import queue
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from ipaddress import ip_address, ip_network
from urllib.parse import urlparse

import requests

from activity import (
    log_activity,
    nmap_result_summary,
)
from config import (
    ANSI_ESCAPE,
    COMMON_PORTS,
    LAN_SCAN_TIMEOUT,
    MDNS_TYPES,
    NMAP_TIMEOUT,
    PORT_PROTOCOLS,
    SCAN_WORKERS,
    SSDP_ADDR,
    SSDP_SEARCH,
    SYSTEM,
    logger,
)
from db import DB_PATH, get_db
from state import (
    _alert_queue,
    _live_lan_lock,
    _live_lan_state,
    _osint_state,
)


def get_network_io():
    """Get network I/O counters using psutil (cross-platform)."""
    try:
        import psutil

        io = psutil.net_io_counters(pernic=True)
        stats = {}
        for nic, counters in io.items():
            if re.match(r"lo\d*$", nic.lower()) or "loopback" in nic.lower():
                continue
            stats[nic] = {
                "bytes_sent": counters.bytes_sent,
                "bytes_recv": counters.bytes_recv,
                "packets_sent": counters.packets_sent,
                "packets_recv": counters.packets_recv,
                "errin": counters.errin,
                "errout": counters.errout,
                "dropin": counters.dropin,
                "dropout": counters.dropout,
            }
        return stats
    except ImportError:
        return {}
    except Exception:
        return {}


def get_active_connections():
    """Get active network connections (cross-platform)."""
    try:
        import psutil

        conns = psutil.net_connections(kind="inet")
        results = []
        for c in conns:
            if c.status == "NONE":
                continue
            laddr = ""
            if c.laddr:
                laddr = f"{c.laddr.ip}:{c.laddr.port}"
            raddr = ""
            if c.raddr:
                raddr = f"{c.raddr.ip}:{c.raddr.port}"
            proc_name = ""
            if c.pid:
                try:
                    proc_name = psutil.Process(c.pid).name()
                except Exception:
                    pass
            results.append(
                {
                    "family": "IPv4" if c.family.name == "AF_INET" else "IPv6",
                    "laddr": laddr,
                    "raddr": raddr,
                    "status": c.status,
                    "pid": c.pid or 0,
                    "process": proc_name,
                }
            )
        return results
    except ImportError:
        return []
    except Exception:
        return []


def infer_protocols(connections):
    """Infer protocol distribution from remote ports."""
    protocols = {}
    for conn in connections:
        raddr = conn.get("raddr", "")
        if ":" in raddr:
            try:
                port = int(raddr.rsplit(":", 1)[1])
                proto = PORT_PROTOCOLS.get(port, f"Other ({port})")
            except (ValueError, IndexError):
                proto = "Other"
        else:
            proto = "Local"
        protocols[proto] = protocols.get(proto, 0) + 1
    return dict(sorted(protocols.items(), key=lambda x: x[1], reverse=True))


def get_top_talkers(connections):
    """Find IPs with most active connections."""
    talkers = {}
    for conn in connections:
        raddr = conn.get("raddr", "")
        if ":" in raddr:
            ip = raddr.rsplit(":", 1)[0]
            talkers[ip] = talkers.get(ip, 0) + 1
    return dict(sorted(talkers.items(), key=lambda x: x[1], reverse=True)[:10])


def _split_nmcli(line):
    """Split one line of `nmcli -t` output. Colons inside a value, as in every BSSID, arrive with a backslash before them."""
    fields, current, escaped = [], "", False
    for ch in line:
        if escaped:
            current, escaped = current + ch, False
        elif ch == "\\":
            escaped = True
        elif ch == ":":
            fields.append(current)
            current = ""
        else:
            current += ch
    return fields + [current]


def _nmcli(*args, timeout=30):
    return subprocess.run(["nmcli", "-t", *args], capture_output=True, text=True, timeout=timeout)


def parse_netsh_wifi(text):
    """Parse `netsh wlan show networks mode=bssid`. Goes by position and value, because labels are translated."""
    networks, ssid, security, since_ssid, current = [], "Hidden", "", 0, None
    for line in text.splitlines():
        label, sep, value = line.partition(":")
        label, value = label.strip(), value.strip()
        if not sep:
            continue
        if re.match(r"SSID \d+$", label):
            ssid, security, since_ssid, current = value or "Hidden", "", 0, None
        elif re.match(r"BSSID \d+$", label):
            current = {"ssid": ssid, "bssid": value.upper(), "signal": 0, "freq": "", "security": security, "channel": ""}
            networks.append(current)
        elif current is None:
            since_ssid += 1  # after each SSID come: network type, authentication, encryption
            if since_ssid == 2:
                security = value
        elif value.endswith("%") and value[:-1].isdigit() and not current["signal"]:
            current["signal"] = int(value[:-1])
        elif value.endswith("GHz"):
            current["freq"] = value
        elif value.isdigit() and not current["channel"]:
            current["channel"] = value
    return sorted(networks, key=lambda n: -n["signal"])


def _windows_wifi():
    try:
        result = subprocess.run(
            ["netsh", "wlan", "show", "networks", "mode=bssid"], capture_output=True, text=True, errors="replace", timeout=20
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return [], f"The Wi-Fi scan could not run: {e}"
    networks = parse_netsh_wifi(result.stdout)
    if networks:
        return networks, ""
    if result.returncode:
        reason = " ".join((result.stdout + result.stderr).split())[:200]
        return [], f"Windows could not list Wi-Fi networks. Check that Wi-Fi and Location services are on. {reason}".strip()
    return [], "No networks in range."


def get_wifi_survey():
    """Nearby Wi-Fi networks as (networks, error). error explains an empty list in plain words."""
    if SYSTEM == "Windows":
        return _windows_wifi()
    if shutil.which("nmcli") is None:
        if SYSTEM == "Darwin":
            return [], "macOS no longer lets command-line tools list Wi-Fi networks. Run the dashboard on Linux for this."
        return [], "nmcli is not installed. Run: sudo apt install network-manager"
    problem = ""
    try:
        for rescan in ("yes", "no"):  # "no" still lists what the system saw recently, if a new scan isn't allowed
            result = _nmcli("-f", "SSID,BSSID,SIGNAL,FREQ,SECURITY,CHAN", "device", "wifi", "list", "--rescan", rescan)
            networks = []
            for line in result.stdout.splitlines():
                parts = _split_nmcli(line)
                if len(parts) != 6:
                    continue
                ssid, bssid, signal, freq, security, channel = parts
                networks.append(
                    {
                        "ssid": ssid or "Hidden",
                        "bssid": bssid,
                        "signal": int(signal) if signal.isdigit() else 0,
                        "freq": freq,
                        "security": security or "Open",
                        "channel": channel,
                    }
                )
            if networks:
                return sorted(networks, key=lambda n: -n["signal"]), ""
            problem = problem or result.stderr.strip()[:200]
        if "wifi" not in _nmcli("-f", "TYPE", "device", timeout=5).stdout.split():
            return [], "This machine has no Wi-Fi adapter that Linux can use."
        if _nmcli("radio", "wifi", timeout=5).stdout.strip() != "enabled":
            return [], "Wi-Fi is switched off on this machine. Turn it on with: nmcli radio wifi on"
    except subprocess.TimeoutExpired:
        return [], "The Wi-Fi scan took too long. It will try again."
    except OSError as e:
        return [], f"The Wi-Fi scan could not run: {e}"
    return [], problem or "No networks in range."


def format_bytes(num):
    """Format bytes into human-readable string."""
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if abs(num) < 1024.0:
            return f"{num:.1f} {unit}"
        num /= 1024.0
    return f"{num:.1f} PB"


def enqueue_osint(target, source="lan_scan", target_type=None):
    """Add an IP or domain to the OSINT investigation queue."""
    target = target.strip()
    if not target:
        return
    try:
        ip_address(target)
    except ValueError:
        target = normalize_domain(target)
        if not target:
            return
        if target_type is None:
            target_type = "domain"

    # Auto-detect type if not specified
    if target_type is None:
        try:
            ip_address(target)
            target_type = "ip"
        except ValueError:
            target_type = "domain"

    # Deduplicate — don't re-queue if already processed or already queued
    existing_queued = any(q["target"] == target for q in _osint_state["queue"])
    existing_done = any(r["target"] == target for r in _osint_state["results"])
    if existing_queued or existing_done:
        return

    _osint_state["queue"].append(
        {
            "target": target,
            "type": target_type,
            "source": source,
            "queued_at": datetime.now().isoformat(),
        }
    )


def parse_nmap_for_hosts(nmap_output):
    """Extract IPs and hostnames from nmap output."""
    hosts = []
    for line in nmap_output.splitlines():
        line = line.strip()
        # Match: "Nmap scan report for hostname (192.168.1.50)"
        if line.startswith("Nmap scan report for"):
            parts = line.replace("Nmap scan report for", "").strip()
            if "(" in parts and ")" in parts:
                # hostname (ip) format
                hostname = parts.split("(")[0].strip()
                ip = parts.split("(")[1].replace(")", "").strip()
                if hostname and hostname != ip:
                    hosts.append({"target": hostname, "type": "domain"})
                hosts.append({"target": ip, "type": "ip"})
            else:
                # Just IP or just hostname
                try:
                    ip_address(parts)
                    hosts.append({"target": parts, "type": "ip"})
                except ValueError:
                    if parts:
                        hosts.append({"target": parts, "type": "domain"})

        # Match rDNS lines: "rDNS record for 192.168.1.50: hostname.local"
        if "rDNS record for" in line:
            try:
                ip_part = line.split("rDNS record for")[1].split(":")[0].strip()
                hostname_part = line.split(":", 2)[2].strip() if line.count(":") >= 2 else ""
                if hostname_part:
                    hosts.append({"target": hostname_part, "type": "domain"})
                if ip_part:
                    hosts.append({"target": ip_part, "type": "ip"})
            except Exception:
                pass

        # Match: "|_hostname: example.com" from host scripts
        if "|_hostname:" in line or "| hostname:" in line:
            hostname = line.split("hostname:")[1].strip()
            if hostname:
                hosts.append({"target": hostname, "type": "domain"})

    # Deduplicate
    seen = set()
    unique = []
    for h in hosts:
        if h["target"] not in seen:
            seen.add(h["target"])
            unique.append(h)
    return unique


def _route_target():
    """Address used to pick our interface. With a VPN up, the default route is the VPN, so when the
    LAN is named in LAN_SUBNET_OVERRIDE, look at the route to that network instead."""
    override = os.getenv("LAN_SUBNET_OVERRIDE")
    return str(ip_network(override, strict=False)[1]) if override else "8.8.8.8"


def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((_route_target(), 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def get_subnet():
    override = os.getenv("LAN_SUBNET_OVERRIDE")
    if override:
        return str(ip_network(override, strict=False))
    local_ip = get_local_ip()
    return str(ip_network(f"{local_ip}/24", strict=False))


def parse_gateway(text):
    """Router address from `ip route show default`, macOS `route -n get default` or Windows `route print`."""
    best = None
    for line in text.splitlines():
        fields = line.split()
        if fields[:1] == ["default"] and "via" in fields[:-1]:
            return fields[fields.index("via") + 1]
        if fields[:1] == ["gateway:"] and len(fields) > 1:
            return fields[1] if _IPV4_IN_LINE.fullmatch(fields[1]) else None
        if fields[:2] == ["0.0.0.0", "0.0.0.0"] and len(fields) >= 5 and _IPV4_IN_LINE.fullmatch(fields[2]):
            metric = int(fields[4]) if fields[4].isdigit() else 9999
            if best is None or metric < best[0]:
                best = (metric, fields[2])
    return best[1] if best else None


def get_gateway():
    cmd = {"Windows": ["route", "print", "-4", "0.0.0.0"], "Darwin": ["route", "-n", "get", "default"]}.get(
        SYSTEM, ["ip", "route", "show", "default"]
    )
    try:
        return parse_gateway(subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=5).stdout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def get_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def get_known_devices_map():
    """Build an ip -> {mac, hostname} lookup from the known_devices table."""
    db = get_db()
    rows = db.execute("SELECT ip, mac, hostname FROM known_devices").fetchall()
    db.close()
    return {r["ip"]: {"mac": r["mac"] or "", "hostname": r["hostname"] or ""} for r in rows}


def get_latest_ip_reports_map():
    """Latest ip_reports row per IP, as {ip: {classification, threat_score, country, asn, timestamp}}."""
    db = get_db()
    rows = db.execute("""
        SELECT ip, threat_score, classification, country, asn, timestamp
        FROM ip_reports
        WHERE id IN (SELECT MAX(id) FROM ip_reports GROUP BY ip)
    """).fetchall()
    db.close()
    return {r["ip"]: dict(r) for r in rows}


def default_iface():
    """Name of the network interface that holds our LAN address."""
    import psutil

    local_ip = get_local_ip()
    for name, addresses in psutil.net_if_addrs().items():
        if any(a.address == local_ip for a in addresses):
            return name if local_ip != "127.0.0.1" else None
    return None


def scan_port(ip, port, timeout=None):
    if timeout is None:
        timeout = LAN_SCAN_TIMEOUT
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((ip, port)) == 0
    except Exception:
        return False


def _tcp_probe(ip, port, timeout):
    """One TCP connect. Returns ("open", rtt_ms) or ("closed", rtt_ms).

    A refused connection still means the host answered, so it counts as alive.
    Returns (None, None) when the probe was filtered or the host did not answer."""
    start = time.perf_counter()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            code = sock.connect_ex((ip, port))
    except OSError:
        return None, None
    rtt = (time.perf_counter() - start) * 1000
    if code == 0:
        return "open", rtt
    if code == errno.ECONNREFUSED:
        return "closed", rtt
    return None, None


def probe_host(ip, ports=None):
    if ports is None:
        ports = COMMON_PORTS
    open_ports, rtts = [], []
    for port in ports:
        state, rtt = _tcp_probe(str(ip), port, LAN_SCAN_TIMEOUT)
        if state == "open":
            open_ports.append(port)
        if state:
            rtts.append(rtt)
    return {
        "ip": str(ip),
        "ports": open_ports,
        "alive": bool(rtts),
        "rtt_ms": round(min(rtts), 1) if rtts else None,
        "scanned": True,
        "source": "probe",
    }


_IPV4_IN_LINE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")


_MAC_FIELD = re.compile(r"^(?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}$")


_HEX = set("0123456789abcdefABCDEF")


def _norm_mac_loose(text):
    """'a:b:c:d:e:f' or 'aa-bb-...' -> 'AA:BB:...' (macOS drops leading zeros, Windows uses dashes). None if not a MAC."""
    parts = text.replace("-", ":").split(":")
    if len(parts) != 6 or not all(0 < len(p) <= 2 and set(p) <= _HEX for p in parts):
        return None
    return ":".join(p.zfill(2).upper() for p in parts)


def parse_arp_text(text, subnet=None):
    """Parse `arp -an` (macOS/BSD), `ip neigh show` (Linux) or `arp -a` (Windows) output into {ip: mac}."""
    table = {}
    for line in text.splitlines():
        fields = line.split()
        mac = None
        for i, field in enumerate(fields[:-1]):
            if field in ("at", "lladdr"):
                mac = _norm_mac_loose(fields[i + 1])
                break
        else:
            if len(fields) == 3 and "-" in fields[1]:  # Windows: address, MAC, type
                mac = _norm_mac_loose(fields[1])
        if not mac or mac == "FF:FF:FF:FF:FF:FF" or mac.startswith("01:00:5E"):
            continue
        match = _IPV4_IN_LINE.search(line)
        if not match:
            continue
        ip = match.group(1)
        try:
            addr = ip_address(ip)
        except ValueError:
            continue
        if subnet is not None and addr not in subnet:
            continue
        table[ip] = mac
    return table


def read_arp_table(subnet=None):
    """{ip: mac} from the OS neighbour cache. Sends nothing on the network."""
    for cmd in [["arp", "-a"]] if SYSTEM == "Windows" else [["arp", "-an"], ["ip", "neigh", "show"]]:
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=5).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        table = parse_arp_text(out, subnet)
        if table:
            return table
    return {}


def parse_ndp_text(text):
    """Parse `ndp -an` (macOS), `ip -6 neigh show` (Linux) or `netsh ... show neighbors` (Windows) into [{ip, mac}]."""
    rows, seen = [], set()
    for line in text.splitlines():
        fields = line.split()
        if not fields:
            continue
        addr = fields[0].split("%")[0]
        try:
            addr6 = ip_address(addr)
        except ValueError:
            continue
        if addr6.version != 6 or addr6.is_multicast or addr6.is_unspecified:
            continue
        mac = None
        for field in fields[1:]:
            if _MAC_FIELD.match(field.replace("-", ":")):
                mac = _norm_mac_loose(field)
                break
        if not mac or (addr, mac) in seen:
            continue
        seen.add((addr, mac))
        rows.append({"ip": addr, "mac": mac})
    return rows


def read_ndp_table():
    """IPv6 neighbour cache as [{ip, mac}]. Sends nothing on the network."""
    windows = [["netsh", "interface", "ipv6", "show", "neighbors"]]
    for cmd in windows if SYSTEM == "Windows" else [["ndp", "-an"], ["ip", "-6", "neigh", "show"]]:
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=5).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        rows = parse_ndp_text(out)
        if rows:
            return rows
    return []


def passive_devices(subnet):
    """Hosts from the ARP cache only, so nothing is sent to the network."""
    table = read_arp_table(subnet)
    return [
        {"ip": ip, "mac": mac, "ports": [], "alive": True, "rtt_ms": None, "scanned": False, "source": "arp"}
        for ip, mac in sorted(table.items(), key=lambda kv: ip_address(kv[0]))
    ]


def scan_lan(mode="active"):
    subnet = ip_network(get_subnet(), strict=False)
    if mode == "passive":
        found = passive_devices(subnet)
    else:
        with ThreadPoolExecutor(max_workers=SCAN_WORKERS) as pool:
            results = list(pool.map(probe_host, list(subnet.hosts())))
        macs = read_arp_table(subnet)
        found = []
        for host in results:
            # Windows retries refused connections for longer than the probe waits, so a device with no open
            # port looks silent there. It still had to answer the ARP request the probe caused.
            if SYSTEM == "Windows" and host["ip"] in macs:
                host["alive"] = True
            if host["alive"]:
                host["mac"] = macs.get(host["ip"], "")
                found.append(host)
    log_activity("LAN Scan", str(subnet), f"{mode}: {len(found)} responding host(s)", json.dumps(found))
    return found


def _mac_is_random_or_multicast(mac):
    first = int(mac[:2], 16)
    return bool(first & 0x02) or bool(first & 0x01)


def _json_or_none(text):
    if text in (None, ""):
        return None
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


def _dump(value):
    return None if value is None else json.dumps(value)


def zeroconf_status():
    if importlib.util.find_spec("zeroconf"):
        return {"available": True, "hint": ""}
    return {"available": False, "hint": "Install with: pip3 install zeroconf"}


def mdns_discover(seconds=4):
    """Browse common Bonjour service types for a few seconds.

    Returns ({ip: {"names": [...], "types": [...]}}, error_or_None)."""
    status = zeroconf_status()
    if not status["available"]:
        return {}, status["hint"]
    from zeroconf import ServiceBrowser, ServiceStateChange, Zeroconf

    found = {}
    lock = threading.Lock()

    def on_change(zeroconf, service_type, name, state_change):
        if state_change is not ServiceStateChange.Added:
            return
        try:
            info = zeroconf.get_service_info(service_type, name, timeout=1500)
            addresses = info.parsed_addresses() if info else []
        except Exception:
            return
        label = name[: -len(service_type)].rstrip(".") if name.endswith(service_type) else name
        kind = service_type.split(".")[0]
        with lock:
            for ip in addresses:
                if ":" in ip:
                    continue
                entry = found.setdefault(ip, {"names": [], "types": []})
                if label and label not in entry["names"]:
                    entry["names"].append(label)
                if kind not in entry["types"]:
                    entry["types"].append(kind)

    zc = Zeroconf()
    try:
        browser = ServiceBrowser(zc, MDNS_TYPES, handlers=[on_change])
        time.sleep(seconds)
        browser.cancel()
    except Exception as exc:
        logger.exception("mDNS browse failed")
        return {}, f"mDNS failed: {exc}"
    finally:
        zc.close()
    with lock:
        return dict(found), None


def ssdp_discover(wait=3):
    """One UPnP M-SEARCH on the local network. Returns {ip: {"location", "server"}}."""
    responders = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.settimeout(0.5)
        for _ in range(2):
            sock.sendto(SSDP_SEARCH, SSDP_ADDR)
        deadline = time.time() + wait
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            headers = {}
            for line in data.decode("utf-8", "replace").split("\r\n")[1:]:
                if ":" in line:
                    key, value = line.split(":", 1)
                    headers[key.strip().upper()] = value.strip()
            location = headers.get("LOCATION")
            if location and addr[0] not in responders:
                responders[addr[0]] = {"location": location, "server": headers.get("SERVER", "")[:160]}
    except OSError:
        logger.exception("SSDP discovery failed")
    finally:
        sock.close()
    return responders


def ssdp_describe(ip, location):
    """Read a device's UPnP description with one GET. Only private, same-host URLs are fetched."""
    try:
        if not ip_address(ip).is_private:
            return None
        parsed = urlparse(location)
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or parsed.hostname != ip:
        return None
    try:
        with requests.get(
            location, timeout=2, allow_redirects=False, stream=True, headers={"User-Agent": "surveillance-command-center/1.0"}
        ) as resp:
            if resp.status_code != 200:
                return None
            body = b""
            for chunk in resp.iter_content(4096):
                body += chunk
                if len(body) > 65536:
                    break
    except requests.RequestException:
        return None
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return None

    def field(tag):
        for el in root.iter():
            if el.tag.split("}")[-1] == tag and el.text and el.text.strip():
                return el.text.strip()[:120]
        return None

    return {
        "friendly_name": field("friendlyName"),
        "manufacturer": field("manufacturer"),
        "model": field("modelName"),
        "model_number": field("modelNumber"),
        "device_type": field("deviceType"),
    }


def reconcile_devices(devices, sweep=True):
    """Store a scan's results and record what changed since the previous scan.

    sweep=True means the list covers the whole subnet, so a known device missing from it has left.
    Discovery and the ARP route pass sweep=False because they only see some hosts."""
    now = datetime.now().isoformat()
    db = get_db()
    events = []  # (event, severity, ip, mac, detail)
    seen = set()
    for d in devices:
        ip = d["ip"]
        seen.add(ip)
        mac = (d.get("mac") or "").upper()
        local_vendor = d.get("vendor") or ""
        if mac and not _mac_is_random_or_multicast(mac) and not local_vendor:
            local_vendor = lookup_mac_vendor(mac, allow_online=False) or ""
        hostname = d.get("hostname") or get_hostname(ip) or ""
        ports = d.get("ports") if d.get("scanned") else None
        rtt = d.get("rtt_ms")
        services = d.get("services")
        upnp = d.get("upnp")
        ipv6 = d.get("ipv6")
        before = len(events)
        row = db.execute("SELECT * FROM known_devices WHERE ip = ?", (ip,)).fetchone()
        if row is None:
            if mac:
                moved = db.execute(
                    "SELECT ip FROM known_devices WHERE mac = ? AND ip != ? ORDER BY last_seen DESC LIMIT 1", (mac, ip)
                ).fetchone()
                if moved:
                    events.append(("ip_moved", "info", ip, mac, f"MAC was last seen at {moved['ip']} (DHCP change likely)"))
            events.append(("device_new", "info", ip, mac, "Unknown device joined network"))
            history = [rtt] if rtt is not None else []
            db.execute(
                """INSERT INTO known_devices (ip, mac, hostname, first_seen, last_seen, notes, vendor, status,
                       open_ports, rtt_ms, rtt_history, services, upnp, ipv6, last_change)
                   VALUES (?, ?, ?, ?, ?, '', ?, 'online', ?, ?, ?, ?, ?, ?, ?)""",
                (
                    ip,
                    mac,
                    hostname,
                    now,
                    now,
                    local_vendor,
                    _dump(ports),
                    rtt,
                    _dump(history),
                    _dump(services),
                    _dump(upnp),
                    _dump(ipv6),
                    now,
                ),
            )
            if _osint_state["enabled"]:
                enqueue_osint(ip, source="lan_scan_new_device", target_type="ip")
        else:
            old_mac = (row["mac"] or "").upper()
            if mac and old_mac and mac != old_mac:
                events.append(
                    ("mac_changed", "alert", ip, mac, f"MAC was {old_mac}. Possible ARP spoofing or a replaced device.")
                )
            old_name = row["hostname"] or ""
            if hostname and old_name and hostname != old_name:
                events.append(("hostname_changed", "info", ip, mac, f"{old_name} -> {hostname}"))
            old_ports = _json_or_none(row["open_ports"])
            if ports is not None and old_ports is not None and sorted(ports) != sorted(old_ports):
                opened = sorted(set(ports) - set(old_ports))
                closed = sorted(set(old_ports) - set(ports))
                events.append(
                    (
                        "ports_changed",
                        "alert" if opened else "info",
                        ip,
                        mac,
                        f"opened {opened or 'none'}, closed {closed or 'none'}",
                    )
                )
            if row["status"] == "offline":
                events.append(("device_returned", "info", ip, mac, "Back on the network"))
            history = _json_or_none(row["rtt_history"]) or []
            if rtt is not None:
                history = (history + [rtt])[-30:]
            db.execute(
                """UPDATE known_devices SET
                       mac = CASE WHEN ? != '' THEN ? ELSE mac END,
                       hostname = CASE WHEN ? != '' THEN ? ELSE hostname END,
                       vendor = CASE WHEN ? != '' THEN ? ELSE vendor END,
                       status = 'online',
                       last_seen = ?,
                       open_ports = COALESCE(?, open_ports),
                       rtt_ms = COALESCE(?, rtt_ms),
                       rtt_history = ?,
                       services = COALESCE(?, services),
                       upnp = COALESCE(?, upnp),
                       ipv6 = COALESCE(?, ipv6)
                   WHERE id = ?""",
                (
                    mac,
                    mac,
                    hostname,
                    hostname,
                    local_vendor,
                    local_vendor,
                    now,
                    _dump(ports),
                    rtt,
                    _dump(history),
                    _dump(services),
                    _dump(upnp),
                    _dump(ipv6),
                    row["id"],
                ),
            )
        if len(events) > before:
            db.execute("UPDATE known_devices SET last_change = ? WHERE ip = ?", (now, ip))
    if sweep and devices:
        for gone in db.execute("SELECT id, ip, mac FROM known_devices WHERE status = 'online'").fetchall():
            if gone["ip"] not in seen:
                db.execute("UPDATE known_devices SET status = 'offline', last_change = ? WHERE id = ?", (now, gone["id"]))
                events.append(("device_left", "info", gone["ip"], gone["mac"] or "", "No longer answering on the subnet"))
    for event, severity, ip, mac, detail in events:
        db.execute(
            "INSERT INTO lan_events (timestamp, event, severity, ip, mac, detail) VALUES (?, ?, ?, ?, ?, ?)",
            (now, event, severity, ip, mac, detail),
        )
        if event == "device_new":
            db.execute(
                "INSERT INTO activity_log (timestamp, action, target, result, details) VALUES (?, ?, ?, ?, ?)",
                (now, "NEW DEVICE DETECTED", ip, "Unknown device joined network", mac),
            )
        elif severity == "alert":
            db.execute(
                "INSERT INTO activity_log (timestamp, action, target, result, details) VALUES (?, ?, ?, ?, ?)",
                (now, f"LAN {event}", ip, detail, mac),
            )
    db.execute("DELETE FROM lan_events WHERE id NOT IN (SELECT id FROM lan_events ORDER BY id DESC LIMIT 2000)")
    db.commit()
    db.close()
    changes = [{"event": e, "severity": s, "ip": i, "mac": m, "detail": x} for e, s, i, m, x in events]
    if any(c["event"] == "device_new" or c["severity"] == "alert" for c in changes):
        try:
            _alert_queue.put_nowait(changes)
        except queue.Full:
            pass  # no alert worker running, or it is far behind: the events are stored above either way
    return changes


def _update_live_lan_state(devices):
    now = datetime.now().isoformat()
    with _live_lan_lock:
        _live_lan_state["devices"] = devices
        _live_lan_state["last_scan"] = now
        _live_lan_state["scanning"] = False
    reconcile_devices(devices, sweep=True)


def arp_scan():
    """Use arp-scan if available, fall back to socket probing."""
    try:
        if SYSTEM == "Windows":
            raise FileNotFoundError("arp-scan")
        result = subprocess.run(["sudo", "-n", "arp-scan", "--localnet", "--quiet"], capture_output=True, text=True, timeout=30)
        if result.returncode == 0:
            devices = []
            for line in result.stdout.strip().splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        ip_address(parts[0])
                        devices.append(
                            {
                                "ip": parts[0],
                                "mac": parts[1] if len(parts) > 1 else "",
                                "vendor": " ".join(parts[2:]) if len(parts) > 2 else "",
                            }
                        )
                    except ValueError:
                        continue
            log_activity("ARP Scan", "localnet", f"Found {len(devices)} devices", json.dumps(devices))
            return devices
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    except Exception:
        pass

    # Without arp-scan: knock on every address, then read who answered from the neighbour table.
    subnet = ip_network(get_subnet(), strict=False)
    hosts = [str(host) for host in subnet.hosts()]
    with ThreadPoolExecutor(max_workers=SCAN_WORKERS) as pool:
        answered = pool.map(lambda host: scan_port(host, 80, timeout=0.1) or scan_port(host, 443, timeout=0.1), hosts)
        found = {host for host, ok in zip(hosts, answered) if ok}
    macs = read_arp_table(subnet)
    devices = [{"ip": ip, "mac": macs.get(ip, ""), "vendor": ""} for ip in sorted(found | set(macs), key=ip_address)]
    log_activity("Socket Scan", str(subnet), f"Found {len(devices)} devices", json.dumps(devices))
    return devices


def ip_lookup(ip):
    """Geolocation + ASN via free ip-api.com"""
    try:
        if not ip_address(ip).is_global:  # a home address means nothing to a public service, so never send it
            return {"error": f"{ip} is a private address, so there is no public record of it"}
    except ValueError:
        pass  # a domain name
    try:
        resp = requests.get(f"http://ip-api.com/json/{ip}", timeout=10)
        data = resp.json()
        if data.get("status") == "success":
            result = {
                "ip": ip,
                "country": data.get("country", ""),
                "region": data.get("regionName", ""),
                "city": data.get("city", ""),
                "lat": data.get("lat", 0),
                "lon": data.get("lon", 0),
                "timezone": data.get("timezone", ""),
                "isp": data.get("isp", ""),
                "org": data.get("org", ""),
                "as": data.get("as", ""),
                "reverse_dns": reverse_dns(ip),
                "query_time": datetime.now().isoformat(),
            }
            log_activity("IP Lookup", ip, "Success", json.dumps(result))
            return result
    except Exception as e:
        log_activity("IP Lookup", ip, f"Error: {e}", "")
    return {"error": f"Could not look up {ip}"}


def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "No PTR record"


def normalize_domain(raw):
    """Reduce a pasted URL/host to a bare hostname: strips scheme, path, port, creds, trailing dot."""
    from urllib.parse import urlsplit

    v = (raw or "").strip()
    if "://" not in v:
        v = "http://" + v
    host = urlsplit(v).hostname or ""
    return host.strip(".").lower()


_TWO_PART_SLDS = {"co", "com", "org", "net", "gov", "edu", "ac", "ne", "or", "go"}


def registrable_domain(host):
    """Root registered domain for a hostname: sub.example.co.uk -> example.co.uk."""
    parts = [p for p in (host or "").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts[-1]) == 2 and parts[-2] in _TWO_PART_SLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def rdap_summary(data):
    """Turn an RDAP domain record into readable text."""
    lines = [f"Domain: {data.get('ldhName', '')}"]
    status = data.get("status") or []
    if status:
        lines.append("Status: " + ", ".join(status))
    for ev in data.get("events", []):
        lines.append(f"{ev.get('eventAction', 'event').capitalize()}: {ev.get('eventDate', '')}")
    for ent in data.get("entities", []):
        roles = ", ".join(ent.get("roles", []))
        name = ""
        for item in (ent.get("vcardArray") or [None, []])[1]:
            if item[0] == "fn":
                name = item[3]
                break
        if name:
            lines.append(f"{roles.capitalize() or 'Entity'}: {name}")
    ns = [n.get("ldhName", "") for n in data.get("nameservers", []) if n.get("ldhName")]
    if ns:
        lines.append("Nameservers: " + ", ".join(ns))
    return "\n".join(lines)


def whois_lookup(domain):
    """Registrable-domain WHOIS: RDAP first (structured registrar data), then the whois CLI."""
    domain = registrable_domain(domain)

    # 1) RDAP: returns registrar, dates and nameservers
    try:
        resp = requests.get(
            f"https://rdap.org/domain/{domain}", timeout=10, headers={"Accept": "application/rdap+json, application/json"}
        )
        if resp.status_code == 200:
            data = resp.json()
            output = rdap_summary(data)
            log_activity("RDAP Lookup", domain, "Success", output[:500])
            return {"domain": domain, "raw": output, "source": "RDAP"}
    except Exception as e:
        log_activity("RDAP Lookup", domain, f"Error: {e}", "")

    # 2) whois CLI. Ignore output that is only the registry referral (no registrar data).
    try:
        result = subprocess.run(["whois", domain], capture_output=True, text=True, timeout=15)
        out = result.stdout.strip()
        only_referral = "IANA WHOIS server" in out and "Registrar:" not in out and "Registry Domain" not in out
        if result.returncode == 0 and out and not only_referral:
            output = result.stdout[:5000]
            log_activity("WHOIS", domain, "Success", output[:500])
            return {"domain": domain, "raw": output, "source": "whois"}
        log_activity("WHOIS", domain, "No registrar data returned", out[:200])
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    except Exception as e:
        log_activity("WHOIS", domain, f"Error: {e}", "")

    return {
        "error": f"No WHOIS/RDAP registration data found for {domain}. The registry may not publish it, or the lookup service is unreachable."
    }


def dns_lookup(domain):
    """DNS record enumeration using dnspython."""
    records = {}
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    try:
        import dns.resolver

        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 5
        for rtype in record_types:
            try:
                answers = resolver.resolve(domain, rtype)
                records[rtype] = [str(r) for r in answers]
            except Exception:
                records[rtype] = []
    except ImportError:
        # Fallback to dig
        for rtype in record_types:
            try:
                result = subprocess.run(["dig", "+short", domain, rtype], capture_output=True, text=True, timeout=5)
                records[rtype] = [l for l in result.stdout.strip().splitlines() if l]
            except Exception:
                records[rtype] = []
    # Mail-authentication records that live at subdomain names
    try:
        import dns.resolver

        resolver = dns.resolver.Resolver()
        resolver.timeout = 3
        resolver.lifetime = 4

        def txt_at(name):
            try:
                return [str(r).strip('"') for r in resolver.resolve(name, "TXT")]
            except Exception:
                return []

        dmarc = [t for t in txt_at(f"_dmarc.{domain}") if t.lower().startswith("v=dmarc1")]
        records["DMARC"] = dmarc
        dkim_found = []
        for sel in [
            "default",
            "google",
            "selector1",
            "selector2",
            "k1",
            "s1",
            "s2",
            "mail",
            "dkim",
            "smtp",
            "mandrill",
            "mxvault",
        ]:
            for t in txt_at(f"{sel}._domainkey.{domain}"):
                if "v=dkim1" in t.lower() or "p=" in t.lower():
                    dkim_found.append(f"{sel}: {t[:80]}{'...' if len(t) > 80 else ''}")
        records["DKIM (common selectors)"] = dkim_found
    except Exception:
        pass

    log_activity("DNS Lookup", domain, "Success", json.dumps(records))
    return records


def subdomain_enum(domain):
    """Enumerate subdomains via crt.sh certificate transparency logs."""
    subdomains = set()
    try:
        resp = requests.get(f"https://crt.sh/?q=%.{domain}&output=json", timeout=20, headers={"User-Agent": "Mozilla/5.0"})
        if resp.status_code == 200:
            data = resp.json()
            for entry in data:
                name = entry.get("name_value", "")
                for sub in name.split("\n"):
                    sub = sub.strip().lower()
                    if sub and domain in sub:
                        subdomains.add(sub)
    except Exception:
        pass

    result = sorted(list(subdomains))
    log_activity("Subdomain Enum", domain, f"Found {len(result)} subdomains", json.dumps(result[:100]))
    return result


def threat_check(ip):
    """Check IP against AbuseIPDB (requires free API key)."""
    api_key = os.getenv("ABUSEIPDB_KEY", "")
    if not api_key:
        return {"error": "Set ABUSEIPDB_KEY environment variable for threat scoring"}
    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": api_key, "Accept": "application/json"},
            timeout=10,
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            result = {
                "ip": ip,
                "abuse_score": data.get("abuseConfidenceScore", 0),
                "country": data.get("countryCode", ""),
                "usage_type": data.get("usageType", ""),
                "isp": data.get("isp", ""),
                "domain": data.get("domain", ""),
                "total_reports": data.get("totalReports", 0),
                "last_reported": data.get("lastReportedAt", ""),
            }
            log_activity("Threat Check", ip, f"Score: {result['abuse_score']}", json.dumps(result))
            return result
    except Exception as e:
        log_activity("Threat Check", ip, f"Error: {e}", "")
    return {"error": f"Could not check threat score for {ip}"}


def shodan_lookup(ip):
    """Look up IP on Shodan (requires free API key)."""
    api_key = os.getenv("SHODAN_KEY", "")
    if not api_key:
        return {"error": "Set SHODAN_KEY environment variable for Shodan lookups"}
    try:
        resp = requests.get(f"https://api.shodan.io/shodan/host/{ip}", params={"key": api_key}, timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            result = {
                "ip": ip,
                "ports": data.get("ports", []),
                "hostnames": data.get("hostnames", []),
                "country": data.get("country_name", ""),
                "city": data.get("city", ""),
                "org": data.get("org", ""),
                "os": data.get("os", ""),
                "vulns": data.get("vulns", []),
                "tags": data.get("tags", []),
            }
            log_activity("Shodan Lookup", ip, "Success", json.dumps(result)[:500])
            return result

        # Non-200: surface the real reason instead of a generic message
        if resp.status_code == 401:
            msg = "Shodan rejected the API key (401). Check that SHODAN_KEY in .env is correct."
        elif resp.status_code == 403:
            msg = "Shodan denied access (403). Host lookups require a paid Shodan membership; a free key can't query them."
        elif resp.status_code == 404:
            msg = f"Shodan has no information on {ip} (404)."
        elif resp.status_code == 429:
            msg = "Shodan rate limit reached (429). Wait a moment and try again."
        else:
            try:
                detail = resp.json().get("error", "")
            except Exception:
                detail = (resp.text or "")[:200]
            msg = f"Shodan returned HTTP {resp.status_code}" + (f": {detail}" if detail else "")
        log_activity("Shodan Lookup", ip, f"HTTP {resp.status_code}", msg)
        return {"error": msg}
    except Exception as e:
        log_activity("Shodan Lookup", ip, f"Error: {e}", "")
        return {"error": f"Shodan request failed: {e}"}


def _is_lan_host(value):
    try:
        addr = ip_address(value)
    except ValueError:
        return False
    return (
        addr.version == 4
        and not (addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_link_local)
        and not str(addr).endswith(".255")
    )


def bettercap_result_summary(output, target_ip):
    hosts = {m for m in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", output or "") if m != target_ip and _is_lan_host(m)}
    return f"{len(hosts)} host(s) seen on the network"


def run_nmap(ip, ports=None):
    port_arg = ",".join(str(p) for p in ports) if ports else ""
    cmd = ["nmap", "-sV", "--version-intensity", "2", "-sC", "--script-timeout", "10s", "-T4", "-Pn", "--host-timeout", "90s"]
    if port_arg:
        cmd.extend(["-p", port_arg])
    cmd.append(ip)
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=NMAP_TIMEOUT)
        output = ANSI_ESCAPE.sub("", result.stdout.strip())
        log_activity("Nmap Scan", ip, nmap_result_summary(output), output[:4000])

        # Parse nmap output for hosts and enqueue for OSINT
        hosts = parse_nmap_for_hosts(output)
        for host in hosts:
            if _osint_state["enabled"]:
                enqueue_osint(host["target"], source=f"nmap:{ip}", target_type=host["type"])

        return {"ok": True, "output": output}
    except subprocess.TimeoutExpired:
        return {"ok": False, "output": "nmap timed out"}
    except FileNotFoundError:
        return {"ok": False, "output": "nmap is not installed. The README explains how to add it."}
    except Exception as e:
        return {"ok": False, "output": str(e)}


def run_bettercap(ip, mode="recon"):
    if SYSTEM == "Windows":
        return {"ok": False, "output": "bettercap is not supported in the Windows edition"}
    if shutil.which("bettercap") is None:
        return {"ok": False, "output": "bettercap is not installed. The README explains how to add it."}

    iface = os.getenv("BETTERCAP_IFACE") or default_iface()
    if not iface:
        return {"ok": False, "output": "Could not determine network interface"}

    if mode == "active":
        eval_cmd = (
            f"net.probe on; "
            f"set arp.spoof.targets {ip}; "
            f"set arp.spoof.internal false; "
            f"set arp.spoof.fullduplex true; "
            f"set net.sniff.verbose true; "
            f"set net.sniff.output {os.path.join(tempfile.gettempdir(), 'command_center_capture.pcap')}; "
            f"arp.spoof on; "
            f"net.sniff on; "
            f"sleep 10; "
            f"arp.spoof off; "
            f"net.sniff off; "
            f"net.show; "
            f"exit"
        )
        timeout = 30
    else:
        eval_cmd = "net.probe on; net.recon on; sleep 5; net.show; exit"
        timeout = 20

    try:
        result = subprocess.run(
            ["sudo", "-n", "bettercap", "-iface", iface, "-eval", eval_cmd], capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "output": "bettercap timed out"}
    except FileNotFoundError:
        return {"ok": False, "output": "sudo is not available, and bettercap needs it"}
    if result.returncode and "password is required" in result.stderr:
        return {"ok": False, "output": "bettercap needs passwordless sudo. The README explains how to set it up."}

    output = ANSI_ESCAPE.sub("", result.stdout + result.stderr)
    lines = [l for l in output.splitlines() if ip in l or "spoof" in l.lower() or "sniff" in l.lower()]

    if mode == "active":
        return {
            "ok": True,
            "output": "\n".join(lines) if lines else output.strip(),
            "warning": "ARP spoofing was active. Verify restoration: run 'arp -a'",
        }
    return {"ok": True, "output": "\n".join(lines) if lines else output.strip()}


def listening_ports():
    """Local listening TCP ports on this machine (metadata only), or None if unreadable."""
    ports = {}
    try:
        import psutil

        for c in psutil.net_connections(kind="inet"):
            if c.status == psutil.CONN_LISTEN and c.laddr:
                ports[str(c.laddr.port)] = PORT_PROTOCOLS.get(c.laddr.port, "")
    except Exception:
        return None
    return ports


def _src(source, status, **fields):
    out = {"source": source, "status": status}
    out.update(fields)
    return out


def enrich_greynoise(ip):
    key = os.getenv("GREYNOISE_KEY", "")
    if not key:
        return _src("GreyNoise", "no_key", message="Set GREYNOISE_KEY in .env")
    try:
        r = requests.get(
            f"https://api.greynoise.io/v3/community/{ip}", headers={"key": key, "Accept": "application/json"}, timeout=8
        )
        if r.status_code == 404:
            return _src("GreyNoise", "ok", seen=False, message="Not seen scanning the internet")
        if r.status_code != 200:
            return _src("GreyNoise", "error", message=f"HTTP {r.status_code}")
        d = r.json()
        return _src(
            "GreyNoise",
            "ok",
            seen=True,
            noise=d.get("noise"),
            riot=d.get("riot"),
            classification=d.get("classification"),
            name=d.get("name"),
            last_seen=d.get("last_seen"),
        )
    except Exception as e:
        return _src("GreyNoise", "error", message=str(e)[:120])


def enrich_virustotal(kind, target):
    """kind is 'ip_addresses' or 'domains'."""
    key = os.getenv("VIRUSTOTAL_KEY", "")
    if not key:
        return _src("VirusTotal", "no_key", message="Set VIRUSTOTAL_KEY in .env")
    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/{kind}/{target}", headers={"x-apikey": key}, timeout=10)
        if r.status_code == 404:
            return _src("VirusTotal", "ok", message="No VirusTotal record")
        if r.status_code != 200:
            return _src("VirusTotal", "error", message=f"HTTP {r.status_code}")
        attrs = r.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {}) or {}
        return _src(
            "VirusTotal",
            "ok",
            malicious=stats.get("malicious", 0),
            suspicious=stats.get("suspicious", 0),
            harmless=stats.get("harmless", 0),
            owner=attrs.get("as_owner") or attrs.get("registrar"),
            country=attrs.get("country"),
        )
    except Exception as e:
        return _src("VirusTotal", "error", message=str(e)[:120])


def enrich_ipinfo(ip):
    token = os.getenv("IPINFO_TOKEN", "")
    params = {"token": token} if token else {}
    try:
        r = requests.get(f"https://ipinfo.io/{ip}/json", params=params, timeout=8)
        if r.status_code == 429:
            return _src("IPinfo", "error", message="Rate limited. Set IPINFO_TOKEN in .env")
        if r.status_code != 200:
            return _src("IPinfo", "error", message=f"HTTP {r.status_code}")
        d = r.json()
        return _src(
            "IPinfo",
            "ok",
            city=d.get("city"),
            region=d.get("region"),
            country=d.get("country"),
            org=d.get("org"),
            loc=d.get("loc"),
            hostname=d.get("hostname"),
        )
    except Exception as e:
        return _src("IPinfo", "error", message=str(e)[:120])


def enrich_ripestat(ip):
    try:
        r = requests.get("https://stat.ripe.net/data/prefix-overview/data.json", params={"resource": ip}, timeout=8)
        if r.status_code != 200:
            return _src("RIPEstat", "error", message=f"HTTP {r.status_code}")
        d = r.json().get("data", {}) or {}
        asns = [{"asn": x.get("asn"), "holder": x.get("holder")} for x in (d.get("asns") or [])][:5]
        return _src(
            "RIPEstat",
            "ok",
            prefix=d.get("resource"),
            announced=d.get("announced"),
            block=(d.get("block") or {}).get("name"),
            asns=asns,
        )
    except Exception as e:
        return _src("RIPEstat", "error", message=str(e)[:120])


def enrich_urlscan(domain):
    """Reads existing public scans only. Never submits a new scan."""
    key = os.getenv("URLSCAN_KEY", "")
    if not key:
        return _src("urlscan.io", "no_key", message="Set URLSCAN_KEY in .env")
    try:
        r = requests.get(
            "https://urlscan.io/api/v1/search/", params={"q": f"domain:{domain}", "size": 5}, headers={"API-Key": key}, timeout=10
        )
        if r.status_code != 200:
            return _src("urlscan.io", "error", message=f"HTTP {r.status_code}")
        results = r.json().get("results", []) or []
        if not results:
            return _src("urlscan.io", "ok", found=False, message="No public scans for this domain")
        top = results[0]
        page = top.get("page", {}) or {}
        verdict = (top.get("verdicts") or {}).get("overall", {}) or {}
        return _src(
            "urlscan.io",
            "ok",
            found=True,
            scans=len(results),
            last_scan=(top.get("task") or {}).get("time"),
            page_ip=page.get("ip"),
            page_country=page.get("country"),
            malicious=verdict.get("malicious"),
        )
    except Exception as e:
        return _src("urlscan.io", "error", message=str(e)[:120])


_cpu_lock = threading.Lock()
_cpu_last = {"at": 0.0, "times": None, "per_core": []}


def cpu_per_core():
    """Percent busy for each core of the machine running this app.

    psutil.cpu_percent(interval=None) remembers its previous reading per thread, and the web server
    uses a new thread for each request, so simultaneous requests got zeros or very old baselines.
    Here all requests share one reading, refreshed at most once a second."""
    import psutil

    def busy_and_total(t):
        total = sum(t) - getattr(t, "guest", 0) - getattr(t, "guest_nice", 0)  # already in user/nice
        return total - t.idle - getattr(t, "iowait", 0), total

    with _cpu_lock:
        age = time.monotonic() - _cpu_last["at"]
        if _cpu_last["times"] is None or age > 10:  # nobody was watching: measure right now
            _cpu_last["times"] = psutil.cpu_times(percpu=True)
            time.sleep(0.5)
        elif age < 1:
            return list(_cpu_last["per_core"])
        times, cores = psutil.cpu_times(percpu=True), []
        for old, new in zip(_cpu_last["times"], times):
            (busy0, total0), (busy1, total1) = busy_and_total(old), busy_and_total(new)
            span = total1 - total0
            cores.append(round(min(100.0, max(0.0, (busy1 - busy0) / span * 100)), 1) if span > 0 else 0.0)
        _cpu_last.update(at=time.monotonic(), times=times, per_core=cores)
        return list(cores)


def gpu_metrics():
    """GPU load from nvidia-smi when installed. None when this machine does not report it (e.g. Apple Silicon)."""
    try:
        r = subprocess.run(
            ["nvidia-smi", "--query-gpu=utilization.gpu,memory.used,memory.total", "--format=csv,noheader,nounits"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if r.returncode != 0 or not r.stdout.strip():
            return None
        util, used, total = [float(x) for x in r.stdout.strip().splitlines()[0].split(",")[:3]]
        return {"percent": util, "vram_percent": round(used / total * 100, 1) if total else None, "source": "nvidia-smi"}
    except Exception:
        return None


_mac_cache = {}


def normalize_mac(raw):
    """Return 'AA:BB:CC:DD:EE:FF' or None if it isn't a 48-bit MAC."""
    import re

    hexonly = re.sub(r"[^0-9a-fA-F]", "", raw or "")
    if len(hexonly) != 12:
        return None
    return ":".join(hexonly[i : i + 2].upper() for i in range(0, 12, 2))


_oui_file_cache = None


def _oui_file_map():
    """Optional IEEE OUI list. Save the IEEE CSV as oui.csv next to app.py; it loads once."""
    global _oui_file_cache
    if _oui_file_cache is None:
        table = {}
        path = os.path.join(os.path.dirname(DB_PATH), "oui.csv")
        if os.path.exists(path):
            try:
                with open(path, newline="", encoding="utf-8", errors="replace") as fh:
                    for row in csv.reader(fh):
                        if len(row) >= 3:
                            key = row[1].strip().upper()
                            if len(key) == 6 and set(key) <= _HEX:
                                table[key] = row[2].strip()
            except OSError:
                logger.exception("could not read oui.csv")
        _oui_file_cache = table
    return _oui_file_cache


def lookup_mac_vendor(mac, allow_online=True):
    """Manufacturer for a MAC: memory, then oui.csv, then the stored OUI cache, then macvendors.com."""
    if not mac:
        return None
    if _mac_cache.get(mac):
        return _mac_cache[mac]
    prefix = mac.replace(":", "").upper()[:6]
    vendor = _oui_file_map().get(prefix)
    if not vendor:
        db = get_db()
        row = db.execute("SELECT vendor FROM oui_cache WHERE prefix = ?", (prefix,)).fetchone()
        db.close()
        vendor = row["vendor"] if row else None
    if not vendor and allow_online:
        try:
            resp = requests.get(f"https://api.macvendors.com/{mac[:8]}", timeout=8)
            vendor = resp.text.strip() if resp.status_code == 200 else None
        except Exception:
            vendor = None
        if vendor:
            db = get_db()
            db.execute(
                "INSERT OR REPLACE INTO oui_cache (prefix, vendor, fetched) VALUES (?, ?, ?)",
                (prefix, vendor, datetime.now().isoformat()),
            )
            db.commit()
            db.close()
    if vendor:
        _mac_cache[mac] = vendor
    return vendor
