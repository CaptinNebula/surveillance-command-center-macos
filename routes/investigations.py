import json
import sqlite3
from datetime import datetime
from ipaddress import ip_address

from flask import Blueprint, jsonify, request

from activity import log_activity
from auth import requires_auth
from config import INCIDENT_DESC_MAX, INCIDENT_SEVERITIES
from db import get_db
from reports import (
    DRAFT_BUILDERS,
    DraftError,
    _default_audit_id,
    _draft_lan_audit,
    _draft_toolkit,
    _incident_no,
    ip_osint_snapshot,
)

bp = Blueprint("investigations", __name__)


def create_case(title, summary=""):
    db = get_db()
    now = datetime.now().isoformat()
    cur = db.execute(
        "INSERT INTO cases (title, status, created, updated, summary) VALUES (?, 'open', ?, ?, ?)", (title, now, now, summary)
    )
    db.commit()
    case_id = cur.lastrowid
    db.close()
    log_activity("Case Created", str(case_id), title, summary)
    return case_id


def add_case_entry(case_id, entry_type, content):
    db = get_db()
    now = datetime.now().isoformat()
    db.execute(
        "INSERT INTO case_entries (case_id, timestamp, entry_type, content) VALUES (?, ?, ?, ?)",
        (case_id, now, entry_type, content),
    )
    db.execute("UPDATE cases SET updated = ? WHERE id = ?", (now, case_id))
    db.commit()
    db.close()
    log_activity("Case Entry", str(case_id), entry_type, content[:200])


@bp.route("/api/audits")
@requires_auth
def api_audits():
    db = get_db()
    rows = db.execute(
        "SELECT a.id, a.name, a.scope_ref, a.created, a.notes, "
        "(SELECT COUNT(*) FROM incidents i WHERE i.audit_id = a.id) AS incident_count "
        "FROM audits a ORDER BY a.created DESC"
    ).fetchall()
    db.close()
    return jsonify({"audits": [dict(r) for r in rows]})


@bp.route("/api/audits/create", methods=["POST"])
@requires_auth
def api_audits_create():
    data = request.json or {}
    name = (data.get("name") or "").strip()[:120]
    scope_ref = (data.get("scope_ref") or "").strip()[:200]
    notes = (data.get("notes") or "").strip()[:2000]
    if not name:
        return jsonify({"ok": False, "error": "Audit name required"}), 400
    db = get_db()
    try:
        cur = db.execute(
            "INSERT INTO audits (name, scope_ref, created, notes) VALUES (?, ?, ?, ?)",
            (name, scope_ref, datetime.now().isoformat(), notes),
        )
        db.commit()
        audit_id = cur.lastrowid
    except sqlite3.IntegrityError:
        db.close()
        return jsonify({"ok": False, "error": "An audit with that name already exists"}), 409
    db.close()
    log_activity("Audit Created", name, scope_ref or "no scope reference", "")
    return jsonify({"ok": True, "id": audit_id})


@bp.route("/api/incidents/create", methods=["POST"])
@requires_auth
def api_incidents_create():
    data = request.json or {}
    title = (data.get("title") or "").strip()[:200]
    if not title:
        return jsonify({"ok": False, "error": "Title required"}), 400
    severity = data.get("severity") if data.get("severity") in INCIDENT_SEVERITIES else "info"
    target_ip = (data.get("target_ip") or "").strip()
    if target_ip:
        try:
            ip_address(target_ip)
        except ValueError:
            return jsonify({"ok": False, "error": "Target is not a valid IP address"}), 400
    description = (data.get("description") or "").strip()[:INCIDENT_DESC_MAX]
    db = get_db()
    raw_audit = str(data.get("audit_id") or "").strip()
    if raw_audit:
        try:
            audit_id = int(raw_audit)
        except ValueError:
            db.close()
            return jsonify({"ok": False, "error": "Choose an audit"}), 400
        if not db.execute("SELECT 1 FROM audits WHERE id = ?", (audit_id,)).fetchone():
            db.close()
            return jsonify({"ok": False, "error": "Audit not found"}), 404
    else:
        audit_id = _default_audit_id(db)
    seq = db.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM incidents").fetchone()[0]
    number = _incident_no(seq)
    try:
        db.execute(
            "INSERT INTO incidents (seq, incident_no, audit_id, created, title, severity, status, target_ip, description) "
            "VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?)",
            (seq, number, audit_id, datetime.now().isoformat(), title, severity, target_ip, description),
        )
        db.commit()
    except sqlite3.IntegrityError:
        db.close()
        return jsonify({"ok": False, "error": "Numbering clash, try again"}), 409
    db.close()
    log_activity("Incident Created", number, title, f"severity {severity}")
    return jsonify({"ok": True, "incident_no": number})


@bp.route("/api/incidents")
@requires_auth
def api_incidents():
    q = (request.args.get("q") or "").strip().lower()
    audit_id = request.args.get("audit_id", type=int)
    sql = (
        "SELECT i.id, i.incident_no, i.audit_id, a.name AS audit_name, i.created, i.title, "
        "i.severity, i.status, i.target_ip, i.description, i.osint_taken, "
        "CASE WHEN i.osint_snapshot != '' THEN 1 ELSE 0 END AS has_osint "
        "FROM incidents i JOIN audits a ON a.id = i.audit_id WHERE 1=1"
    )
    params = []
    if audit_id:
        sql += " AND i.audit_id = ?"
        params.append(audit_id)
    if q:
        like = f"%{q}%"
        sql += (
            " AND (lower(i.incident_no) LIKE ? OR lower(i.title) LIKE ? OR lower(i.description) LIKE ?"
            " OR lower(i.target_ip) LIKE ? OR lower(a.name) LIKE ?)"
        )
        params += [like] * 5
    sql += " ORDER BY i.seq DESC LIMIT 500"
    db = get_db()
    rows = db.execute(sql, params).fetchall()
    db.close()
    return jsonify({"incidents": [dict(r) for r in rows], "count": len(rows)})


@bp.route("/api/incidents/<int:incident_id>")
@requires_auth
def api_incident_detail(incident_id):
    db = get_db()
    row = db.execute(
        "SELECT i.*, a.name AS audit_name, a.scope_ref AS scope_ref FROM incidents i "
        "JOIN audits a ON a.id = i.audit_id WHERE i.id = ?",
        (incident_id,),
    ).fetchone()
    db.close()
    if not row:
        return jsonify({"error": "Not found"}), 404
    return jsonify({"incident": dict(row)})


@bp.route("/api/incidents/<int:incident_id>/osint", methods=["POST"])
@requires_auth
def api_incident_osint(incident_id):
    db = get_db()
    row = db.execute("SELECT incident_no, target_ip FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    db.close()
    if not row:
        return jsonify({"ok": False, "error": "Not found"}), 404
    ip = row["target_ip"]
    if not ip:
        return jsonify({"ok": False, "error": "This report has no target IP"}), 400
    addr = ip_address(ip)
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
        return jsonify({"ok": False, "error": "Private or reserved address: public sources have no data for it"}), 400
    snapshot = ip_osint_snapshot(ip)
    taken = datetime.now().isoformat()
    db = get_db()
    db.execute(
        "UPDATE incidents SET osint_snapshot = ?, osint_taken = ? WHERE id = ?", (json.dumps(snapshot), taken, incident_id)
    )
    db.commit()
    db.close()
    summary = ", ".join(f"{k}:{v.get('status', '?')}" for k, v in snapshot.items())
    log_activity("Incident OSINT", row["incident_no"], ip, summary)
    return jsonify({"ok": True, "osint_taken": taken, "sources": snapshot})


@bp.route("/api/incidents/draft", methods=["POST"])
@requires_auth
def api_incidents_draft():
    data = request.json or {}
    source = str(data.get("source") or "").strip().lower()
    builder = DRAFT_BUILDERS.get(source)
    if not builder:
        return jsonify({"ok": False, "error": "Unknown report source"}), 400
    ref = str(data.get("ref") or "").strip()
    if not ref:
        return jsonify({"ok": False, "error": "Nothing selected to report on"}), 400
    try:
        draft = builder(ref)
    except DraftError as e:
        return jsonify({"ok": False, "error": str(e)}), e.status
    draft["source"] = source
    draft["title"] = draft["title"][:200]
    draft["description"] = draft["description"][:INCIDENT_DESC_MAX]
    return jsonify({"ok": True, "draft": draft})


@bp.route("/api/incidents/draft/toolkit", methods=["POST"])
@requires_auth
def api_incidents_draft_toolkit():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        payload = {}
    try:
        draft = _draft_toolkit(payload)
    except DraftError as e:
        return jsonify({"ok": False, "error": str(e)}), e.status
    draft["source"] = "toolkit"
    draft["description"] = draft["description"][:INCIDENT_DESC_MAX]
    return jsonify({"ok": True, "draft": draft})


@bp.route("/api/lan/audit", methods=["POST"])
@requires_auth
def api_lan_audit():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        payload = {}
    ips = payload.get("ips") if isinstance(payload.get("ips"), list) else []
    try:
        draft = _draft_lan_audit(ips)
    except DraftError as e:
        return jsonify({"ok": False, "error": str(e)}), e.status
    draft["source"] = "lan"
    draft["description"] = draft["description"][:INCIDENT_DESC_MAX]
    return jsonify({"ok": True, "draft": draft})


@bp.route("/api/cases")
@requires_auth
def api_cases():
    db = get_db()
    rows = db.execute("SELECT * FROM cases ORDER BY updated DESC").fetchall()
    db.close()
    return jsonify({"cases": [dict(r) for r in rows]})


@bp.route("/api/cases/create", methods=["POST"])
@requires_auth
def api_cases_create():
    data = request.json or {}
    title = data.get("title", "Untitled Case")
    summary = data.get("summary", "")
    case_id = create_case(title, summary)
    return jsonify({"ok": True, "case_id": case_id})


@bp.route("/api/cases/<int:case_id>/delete", methods=["POST"])
@requires_auth
def api_cases_delete(case_id):
    db = get_db()
    db.execute("DELETE FROM case_entries WHERE case_id = ?", (case_id,))
    db.execute("DELETE FROM cases WHERE id = ?", (case_id,))
    db.commit()
    db.close()
    log_activity("Case Deleted", str(case_id), "", "")
    return jsonify({"ok": True})


@bp.route("/api/cases/<int:case_id>/entries")
@requires_auth
def api_case_entries(case_id):
    db = get_db()
    rows = db.execute("SELECT * FROM case_entries WHERE case_id = ? ORDER BY timestamp ASC", (case_id,)).fetchall()
    db.close()
    return jsonify({"entries": [dict(r) for r in rows]})


@bp.route("/api/cases/<int:case_id>/entries/add", methods=["POST"])
@requires_auth
def api_case_entries_add(case_id):
    data = request.json or {}
    entry_type = data.get("type", "note")
    content = data.get("content", "")
    add_case_entry(case_id, entry_type, content)
    return jsonify({"ok": True})
