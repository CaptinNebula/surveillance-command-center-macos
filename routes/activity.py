from datetime import datetime, timedelta

from flask import Blueprint, jsonify, request

from activity import _activity_feed, classify_activity
from auth import requires_auth
from config import ACTIVITY_CATEGORIES
from db import get_db

bp = Blueprint("activity_routes", __name__)


@bp.route("/api/activity")
@requires_auth
def api_activity():
    limit = max(1, min(request.args.get("limit", 200, type=int), 2000))
    items = []
    for r in _activity_feed(limit):
        c = classify_activity(r)
        cat = ACTIVITY_CATEGORIES.get(c["category"], ACTIVITY_CATEGORIES["other"])
        items.append(
            {
                "id": str(r.get("id")),
                "timestamp": r.get("timestamp") or "",
                "action": r.get("action") or "",
                "target": r.get("target") or "",
                "result": r.get("result") or "",
                "details": (r.get("details") or "")[:4000],
                "category": c["category"],
                "category_label": cat["label"],
                "color": cat["color"],
                "label": c["label"],
                "severity": c["severity"],
                "summary": c["summary"],
            }
        )
    cutoff = (datetime.now() - timedelta(hours=24)).isoformat()
    recent = [i for i in items if i["timestamp"] >= cutoff]
    by_cat = {}
    for i in recent:
        by_cat[i["category"]] = by_cat.get(i["category"], 0) + 1
    last_scan = next((i for i in items if i["category"] == "scan" and i["severity"] != "error"), None)
    summary = {
        "by_category_24h": by_cat,
        "alerts_24h": sum(1 for i in recent if i["severity"] == "alert"),
        "errors_24h": sum(1 for i in recent if i["severity"] == "error"),
        "total_loaded": len(items),
        "last_scan": ({k: last_scan[k] for k in ("timestamp", "label", "target", "summary")} if last_scan else None),
    }
    return jsonify({"activity": items, "count": len(items), "summary": summary, "categories": ACTIVITY_CATEGORIES})


@bp.route("/api/activity/clear", methods=["POST"])
@requires_auth
def api_activity_clear():
    db = get_db()
    db.execute("DELETE FROM activity_log")
    db.commit()
    db.close()
    return jsonify({"ok": True})
