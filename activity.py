import re
from datetime import datetime

from config import ACTIVITY_ACTIONS, ERROR_PREFIXES, LAN_EVENT_LABELS, logger
from db import get_db


def log_activity(action, target="", result="", details=""):
    try:
        db = get_db()
        db.execute(
            "INSERT INTO activity_log (timestamp, action, target, result, details) VALUES (?, ?, ?, ?, ?)",
            (datetime.now().isoformat(), action, target, result, details),
        )
        db.commit()
        db.close()
    except Exception:
        # Never let a logging failure (e.g. "database is locked") escape and
        # kill the caller — this is called from inside worker except-blocks,
        # and an uncaught exception here would silently terminate that thread.
        logger.exception("log_activity failed for action=%s target=%s", action, target)


def trim_activity_log(max_rows=5000):
    db = get_db()
    db.execute(
        "DELETE FROM activity_log WHERE id NOT IN (SELECT id FROM activity_log ORDER BY id DESC LIMIT ?)",
        (max_rows,),
    )
    db.commit()
    db.close()


NMAP_OPEN_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)", re.MULTILINE)


def nmap_open_ports(text):
    return [(int(p), proto, svc) for p, proto, svc in NMAP_OPEN_RE.findall(text or "")]


def nmap_result_summary(output):
    found = nmap_open_ports(output)
    if not found:
        return "No open ports found"
    parts = [f"{p}/{proto} {svc}" for p, proto, svc in found[:8]]
    extra = f" (+{len(found) - 8} more)" if len(found) > 8 else ""
    return f"{len(found)} open: " + ", ".join(parts) + extra


def classify_activity(row):
    action = row.get("action") or ""
    result = row.get("result") or ""
    details = row.get("details") or ""
    if row.get("source") == "lan_event":
        event = row.get("event") or ""
        category = "lan"
        label = LAN_EVENT_LABELS.get(event, event.replace("_", " ").capitalize() or "LAN event")
        sev = (row.get("sev") or "info").lower()
        severity = "alert" if sev in ("alert", "critical") else "warn" if sev in ("warn", "warning") else "info"
        summary = result
    else:
        category, label = ACTIVITY_ACTIONS.get(action, ("other", action or "Event"))
        severity = "info"
        summary = result
        if action == "Nmap Scan" and result == "Completed":
            summary = nmap_result_summary(details)
        if action == "Bettercap Active":
            severity = "warn"
    if row.get("target") == "error" or result.lower().startswith(ERROR_PREFIXES):
        severity = "error"
    return {"category": category, "label": label, "severity": severity, "summary": summary}


def _activity_feed(limit):
    db = get_db()
    rows = [dict(r) for r in db.execute("SELECT * FROM activity_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]
    lan_rows = db.execute(
        "SELECT id, timestamp, event, severity, ip, mac, detail FROM lan_events ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    db.close()
    for r in lan_rows:
        rows.append(
            {
                "id": f"lan-{r['id']}",
                "timestamp": r["timestamp"],
                "action": "LAN " + (r["event"] or ""),
                "target": r["ip"] or "",
                "result": r["detail"] or "",
                "details": r["mac"] or "",
                "source": "lan_event",
                "event": r["event"],
                "sev": r["severity"],
            }
        )
    # Older LAN rows in activity_log duplicate lan_events rows, so skip them.
    rows = [
        r
        for r in rows
        if r.get("source") == "lan_event"
        or not ((r.get("action") or "").startswith("LAN ") and r["action"][4:] in LAN_EVENT_LABELS)
    ]
    rows.sort(key=lambda r: r.get("timestamp") or "", reverse=True)
    return rows[:limit]
