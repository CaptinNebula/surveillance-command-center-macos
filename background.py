import json
import os
import socket
import threading
import time
from datetime import datetime

import notify
from activity import (
    log_activity,
    trim_activity_log,
)
from config import (
    PORT_PROTOCOLS,
    logger,
)
from db import get_db
from netutils import (
    _update_live_lan_state,
    dns_lookup,
    enqueue_osint,
    format_bytes,
    get_active_connections,
    get_network_io,
    get_top_talkers,
    get_wifi_survey,
    infer_protocols,
    ip_lookup,
    read_ndp_table,
    scan_lan,
    subdomain_enum,
    threat_check,
    whois_lookup,
)
from state import (
    _last_errors,
    _live_lan_lock,
    _live_lan_state,
    _osint_state,
    _traffic_state,
    _traffic_wake,
    _wifi_state,
    _wifi_wake,
)


def update_endpoint_ledger(connections):
    """Aggregate this host's remote endpoints into a persistent ledger.

    Metadata only (remote IP/port, process, protocol, direction, counts) from
    the local socket table — no packet contents are captured.
    """
    now = datetime.now().isoformat()
    ledger = _traffic_state["endpoints"]
    for c in connections:
        raddr = c.get("raddr") or ""
        if not raddr or ":" not in raddr:
            continue  # no remote peer (e.g. a LISTEN socket) -> nothing visited
        rip, _, rport = raddr.rpartition(":")
        try:
            rport = int(rport)
        except ValueError:
            continue
        proto = PORT_PROTOCOLS.get(rport, f"port {rport}")
        key = f"{rip}:{rport}"
        rec = ledger.get(key)
        if rec is None:
            rec = {
                "ip": rip,
                "port": rport,
                "protocol": proto,
                "first_seen": now,
                "last_seen": now,
                "count": 0,
                "processes": [],
                "statuses": [],
            }
            ledger[key] = rec
        rec["last_seen"] = now
        rec["count"] += 1
        proc = c.get("process") or ""
        if proc and proc not in rec["processes"]:
            rec["processes"].append(proc)
        st = c.get("status") or ""
        if st and st not in rec["statuses"]:
            rec["statuses"].append(st)

    # cap the ledger: drop the least-recently-seen endpoints
    maxn = _traffic_state["max_endpoints"]
    if len(ledger) > maxn:
        for k in sorted(ledger, key=lambda k: ledger[k]["last_seen"])[: len(ledger) - maxn]:
            ledger.pop(k, None)


def traffic_monitor_loop():
    """Background thread — captures traffic stats every interval."""
    logger.info("Traffic monitor thread starting")
    prev_io = get_network_io()

    while True:
        asked = _traffic_wake.wait(_traffic_state["interval"])
        _traffic_wake.clear()

        if not _traffic_state["enabled"] and not asked:
            continue

        _traffic_state["scanning"] = True
        try:
            current_io = get_network_io()
            connections = get_active_connections()
            protocols = infer_protocols(connections)
            top_talkers = get_top_talkers(connections)

            # Calculate throughput delta
            delta = {}
            total_sent = 0
            total_recv = 0
            for nic in current_io:
                if nic in prev_io:
                    sent_delta = current_io[nic]["bytes_sent"] - prev_io[nic]["bytes_sent"]
                    recv_delta = current_io[nic]["bytes_recv"] - prev_io[nic]["bytes_recv"]
                    if sent_delta < 0:
                        sent_delta = 0
                    if recv_delta < 0:
                        recv_delta = 0
                    delta[nic] = {
                        "bytes_sent": sent_delta,
                        "bytes_recv": recv_delta,
                        "packets_sent": current_io[nic]["packets_sent"] - prev_io[nic]["packets_sent"],
                        "packets_recv": current_io[nic]["packets_recv"] - prev_io[nic]["packets_recv"],
                    }
                    total_sent += sent_delta
                    total_recv += recv_delta

            # Count connection states
            conn_states = {}
            for c in connections:
                state = c["status"]
                conn_states[state] = conn_states.get(state, 0) + 1

            snapshot = {
                "timestamp": datetime.now().isoformat(),
                "total_bytes_sent": total_sent,
                "total_bytes_recv": total_recv,
                "total_sent_formatted": format_bytes(total_sent),
                "total_recv_formatted": format_bytes(total_recv),
                "packets_sent": sum(d.get("packets_sent", 0) for d in delta.values()),
                "packets_recv": sum(d.get("packets_recv", 0) for d in delta.values()),
                "connection_count": len(connections),
                "conn_states": conn_states,
                "protocols": protocols,
                "top_talkers": top_talkers,
                "per_nic": delta,
                "interfaces": list(delta.keys()),
            }

            _traffic_state["current"] = snapshot
            _traffic_state["connections"] = connections
            update_endpoint_ledger(connections)

            # Append to ring buffer
            _traffic_state["snapshots"].append(snapshot)
            if len(_traffic_state["snapshots"]) > _traffic_state["max_snapshots"]:
                _traffic_state["snapshots"].pop(0)

            prev_io = current_io

            log_activity(
                "Traffic Monitor",
                "snapshot",
                f"↑{format_bytes(total_sent)} ↓{format_bytes(total_recv)} | {len(connections)} conns",
                json.dumps({"protocols": protocols, "talkers": top_talkers}),
            )

            trim_activity_log()

        except Exception as e:
            logger.exception("Traffic monitor cycle failed")
            _last_errors["traffic_monitor"] = f"{datetime.now().isoformat()}: {e}"
            log_activity("Traffic Monitor", "error", str(e), "")
        finally:
            _traffic_state["scanning"] = False


def wifi_scan_loop():
    """Scans for nearby Wi-Fi networks, but only while it is turned on in the dashboard."""
    while True:
        _wifi_wake.wait(_wifi_state["interval"] if _wifi_state["enabled"] else None)
        _wifi_wake.clear()
        if not _wifi_state["enabled"]:
            continue
        _wifi_state["scanning"] = True
        try:
            networks, error = get_wifi_survey()
            _wifi_state.update(networks=networks, error=error, last_scan=datetime.now().isoformat())
        except Exception as e:
            logger.exception("Wi-Fi scan failed")
            _wifi_state["error"] = f"The Wi-Fi scan failed: {e}"
        finally:
            _wifi_state["scanning"] = False


def run_osint_investigation(target, target_type):
    """Run full OSINT investigation on an IP or domain. Returns structured results."""
    result = {
        "target": target,
        "type": target_type,
        "timestamp": datetime.now().isoformat(),
        "geo": None,
        "asn": None,
        "reverse_dns": None,
        "threat_score": None,
        "dns_records": None,
        "whois": None,
        "subdomains": None,
        "open_ports": None,
        "classification": "unknown",
        "notes": [],
    }

    # Resolve domain to IP if needed
    resolved_ip = target
    if target_type == "domain":
        try:
            resolved_ip = socket.gethostbyname(target)
            result["resolved_ip"] = resolved_ip
        except Exception:
            result["notes"].append("Could not resolve domain to IP")
            resolved_ip = None

    # IP Intelligence (geolocation + ASN)
    if resolved_ip:
        ip_data = ip_lookup(resolved_ip)
        if "error" not in ip_data:
            result["geo"] = {
                "country": ip_data.get("country", ""),
                "region": ip_data.get("region", ""),
                "city": ip_data.get("city", ""),
                "lat": ip_data.get("lat", 0),
                "lon": ip_data.get("lon", 0),
                "isp": ip_data.get("isp", ""),
                "org": ip_data.get("org", ""),
            }
            result["asn"] = ip_data.get("as", "")
            result["reverse_dns"] = ip_data.get("reverse_dns", "")

            # Threat check if API key is available
            if os.getenv("ABUSEIPDB_KEY"):
                threat = threat_check(resolved_ip)
                if "error" not in threat:
                    result["threat_score"] = threat.get("abuse_score", 0)
                    if result["threat_score"] > 50:
                        result["classification"] = "malicious"
                        _osint_state["stats"]["threats_found"] += 1
                    elif result["threat_score"] > 20:
                        result["classification"] = "suspicious"
                    else:
                        result["classification"] = "clean"
        else:
            result["notes"].append("IP lookup failed")
            _osint_state["stats"]["errors"] += 1

    # Domain-specific OSINT
    if target_type == "domain":
        # DNS records
        try:
            dns_data = dns_lookup(target)
            if dns_data:
                result["dns_records"] = dns_data
                # Check for suspicious DNS configs
                a_records = dns_data.get("A", [])
                if a_records and resolved_ip and resolved_ip not in a_records:
                    result["notes"].append(f"DNS A record mismatch: expected {resolved_ip}")
        except Exception as e:
            result["notes"].append(f"DNS lookup failed: {e}")

        # Subdomain enumeration
        try:
            subs = subdomain_enum(target)
            if subs:
                result["subdomains"] = subs
                # Queue subdomains for investigation too
                for sub in subs[:10]:  # Limit to first 10 to avoid flooding
                    enqueue_osint(sub, source=f"subdomain:{target}", target_type="domain")
        except Exception:
            pass

        # WHOIS
        try:
            whois_data = whois_lookup(target)
            if whois_data and "error" not in whois_data:
                result["whois"] = whois_data.get("raw", "")[:2000]
        except Exception:
            pass

    # Classify if not already classified
    if result["classification"] == "unknown":
        if result["reverse_dns"] and "No PTR" not in result["reverse_dns"]:
            result["classification"] = "identified"
        elif result["geo"]:
            result["classification"] = "located"
        else:
            result["classification"] = "unknown"

    return result


def osint_worker_loop():
    """Background thread — processes the OSINT queue."""
    logger.info("OSINT worker thread starting")
    while True:
        if not _osint_state["enabled"] or not _osint_state["queue"]:
            time.sleep(5)
            continue

        item = _osint_state["queue"].pop(0)
        target = item["target"]
        target_type = item["type"]

        _osint_state["processing"] = True
        _osint_state["current_target"] = target

        try:
            result = run_osint_investigation(target, target_type)
            _osint_state["results"].append(result)

            # Trim ring buffer
            if len(_osint_state["results"]) > _osint_state["max_results"]:
                _osint_state["results"].pop(0)

            # Update stats
            _osint_state["stats"]["total_processed"] += 1
            if target_type == "ip":
                _osint_state["stats"]["ips_investigated"] += 1
            else:
                _osint_state["stats"]["domains_investigated"] += 1

            # Log to activity
            classification = result["classification"]
            threat = result.get("threat_score", 0)
            country = result.get("geo", {}).get("country", "") if result.get("geo") else ""
            summary = f"{classification} | threat={threat} | {country}"
            log_activity("Auto-OSINT", target, summary, json.dumps(result)[:500])

            # Store in database
            db = get_db()
            db.execute(
                "INSERT OR REPLACE INTO ip_reports (ip, timestamp, threat_score, country, asn, raw_data, classification) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    target,
                    result["timestamp"],
                    threat or 0,
                    country,
                    result.get("asn", ""),
                    json.dumps(result)[:5000],
                    classification,
                ),
            )
            db.commit()
            db.close()

        except Exception as e:
            logger.exception("OSINT investigation of %s failed", target)
            _last_errors["osint"] = f"{datetime.now().isoformat()}: {e}"
            _osint_state["stats"]["errors"] += 1
            log_activity("Auto-OSINT", target, f"Error: {e}", "")
        finally:
            _osint_state["processing"] = False
            _osint_state["current_target"] = None

        # Small delay between investigations to avoid rate limiting
        time.sleep(3)


def _live_lan_worker():
    logger.info("LAN monitor thread starting")
    while True:
        if not _live_lan_state["enabled"]:
            time.sleep(5)
            continue
        with _live_lan_lock:
            _live_lan_state["scanning"] = True
            mode = _live_lan_state["mode"]
        try:
            devices = scan_lan(mode)
            _update_live_lan_state(devices)
            ndp = read_ndp_table()
            with _live_lan_lock:
                _live_lan_state["ipv6"] = ndp
        except Exception as e:
            logger.exception("LAN scan cycle failed")
            _last_errors["lan_monitor"] = f"{datetime.now().isoformat()}: {e}"
            log_activity("LAN Monitor", "error", str(e), "")
            with _live_lan_lock:
                _live_lan_state["scanning"] = False
        with _live_lan_lock:
            interval = _live_lan_state["interval"]
        time.sleep(interval)


# None until start_background_threads() runs. Real module attributes (not locals),
# so other modules -- e.g. routes/core.py's /api/debug -- can read their current,
# live value as `background._traffic_thread` etc., instead of a stale import-time copy.
_traffic_thread = None
_osint_thread = None
_live_lan_thread = None


def start_background_threads():
    """Start the LAN, traffic and OSINT background threads. Call this once, only
    from the real entrypoint (app.py's __main__ block) -- never at import time, so
    importing this module (e.g. for tests) never starts scanning the network."""
    global _traffic_thread, _osint_thread, _live_lan_thread
    _traffic_thread = threading.Thread(target=traffic_monitor_loop, daemon=True)
    _osint_thread = threading.Thread(target=osint_worker_loop, daemon=True)
    _live_lan_thread = threading.Thread(target=_live_lan_worker, daemon=True)
    if os.getenv("LAN_MONITOR_AUTOSTART", "") == "1":
        _live_lan_state["enabled"] = True
    if os.getenv("DISCORD_WEBHOOK_URL") and not notify.webhook_url():
        logger.error("DISCORD_WEBHOOK_URL is not a Discord webhook URL, so alerts are off")
    # Always running, because a webhook can be added later from the System Status tab.
    for loop in (notify.alert_worker_loop, notify.status_report_loop, wifi_scan_loop):
        threading.Thread(target=loop, daemon=True).start()
    _traffic_thread.start()
    _osint_thread.start()
    _live_lan_thread.start()
    return _traffic_thread, _osint_thread, _live_lan_thread
