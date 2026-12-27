import hashlib
from ipaddress import ip_address

from flask import Blueprint, Response, jsonify, request

from activity import log_activity
from auth import requires_auth
from config import COMMON_PORTS, STREAM_TEMPLATES
from netutils import bettercap_result_summary, run_bettercap, run_nmap
from state import _active_feeds, _live_lan_state

bp = Blueprint("camera", __name__)


def try_open_stream(ip, port):
    try:
        import cv2
    except ImportError:
        return None, "opencv-python-headless not installed"

    for template in STREAM_TEMPLATES:
        url = template.format(ip=ip, port=port)
        cap = cv2.VideoCapture(url)
        if cap.isOpened():
            ok, _ = cap.read()
            if ok:
                cap.release()
                return cv2.VideoCapture(url), url
        cap.release()
    return None, None


def mjpeg_frames(capture, feed_id):
    try:
        import cv2

        while feed_id in _active_feeds and _active_feeds[feed_id]["running"]:
            ok, frame = capture.read()
            if not ok:
                break
            ok, jpeg = cv2.imencode(".jpg", frame, [cv2.IMWRITE_JPEG_QUALITY, 70])
            if not ok:
                break
            yield (b"--frame\r\nContent-Type: image/jpeg\r\n\r\n" + jpeg.tobytes() + b"\r\n")
    finally:
        capture.release()
        _active_feeds.pop(feed_id, None)


@bp.route("/api/diagnose/<ip>")
@requires_auth
def api_diagnose(ip):
    try:
        ip_address(ip)
    except ValueError:
        return jsonify({"error": "Invalid IP"}), 400

    mode = request.args.get("mode", "recon")
    confirm = request.args.get("confirm", "no")

    if mode == "active" and confirm != "yes":
        return jsonify(
            {
                "error": "Active MITM mode requires &confirm=yes parameter",
                "warning": "ARP spoofing intercepts traffic. Unauthorized use is illegal.",
            }
        )

    known_ports = None
    for d in _live_lan_state["devices"]:
        if d["ip"] == ip:
            known_ports = d["ports"]
            break
    scan_ports = known_ports if known_ports else COMMON_PORTS

    nmap_res = run_nmap(ip, ports=scan_ports)
    bc = run_bettercap(ip, mode=mode)
    result = {
        "ip": ip,
        "nmap": nmap_res,
        "bettercap": bc,
    }
    bc_output = bc.get("output") or ""
    if bc.get("ok"):
        bc_result = bettercap_result_summary(bc_output, ip)
    else:
        bc_result = "Error: " + (bc_output.splitlines() or ["failed"])[0][:160]
    log_activity("Bettercap Active" if mode == "active" else "Bettercap Recon", ip, bc_result, bc_output[:4000])
    return jsonify(result)


@bp.route("/api/stream/start/<ip>/<int:port>")
@requires_auth
def api_stream_start(ip, port):
    feed_id = hashlib.md5(f"{ip}:{port}".encode()).hexdigest()[:12]
    capture, stream_url = try_open_stream(ip, port)
    if capture is None:
        return jsonify({"error": f"Could not open stream for {ip}:{port}"}), 502
    _active_feeds[feed_id] = {"ip": ip, "port": port, "url": stream_url, "running": True, "capture": capture}
    log_activity("Camera Stream", f"{ip}:{port}", "Started", stream_url)
    return jsonify({"feed_id": feed_id, "url": stream_url})


@bp.route("/api/stream/stop/<feed_id>")
@requires_auth
def api_stream_stop(feed_id):
    if feed_id in _active_feeds:
        _active_feeds[feed_id]["running"] = False
        log_activity("Camera Stream", feed_id, "Stopped", "")
        return jsonify({"ok": True})
    return jsonify({"error": "Feed not found"}), 404


@bp.route("/stream/<feed_id>")
@requires_auth
def stream_feed(feed_id):
    if feed_id not in _active_feeds:
        return jsonify({"error": "Feed not found"}), 404
    capture = _active_feeds[feed_id]["capture"]
    return Response(mjpeg_frames(capture, feed_id), mimetype="multipart/x-mixed-replace; boundary=frame")


@bp.route("/api/feeds")
@requires_auth
def api_feeds():
    return jsonify(
        {
            "active_feeds": [
                {"feed_id": fid, "ip": f["ip"], "port": f["port"], "url": f["url"]} for fid, f in _active_feeds.items()
            ]
        }
    )
