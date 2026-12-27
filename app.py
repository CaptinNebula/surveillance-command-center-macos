#!/usr/bin/env python3
"""
Surveillance Command Center
Network intelligence + OSINT investigation platform.

Thin entrypoint: creates the Flask app, registers each tab's blueprint, and starts
the background threads only when run directly as a script -- never on import, so
importing this module (e.g. in tests) never starts scanning the network.
"""

import os
import shutil

from flask import (
    Flask,
    jsonify,
    request,
)
from werkzeug.middleware.proxy_fix import ProxyFix

import background
import config  # noqa: F401  (loads .env, validates credentials, sets up logging)
import db  # noqa: F401  (creates the schema if it doesn't exist yet)
from routes.activity import bp as activity_bp
from routes.camera import bp as camera_bp
from routes.core import bp as core_bp
from routes.intel import bp as intel_bp
from routes.investigations import bp as investigations_bp
from routes.lan import bp as lan_bp
from routes.traffic import bp as traffic_bp

app = Flask(__name__)
app.config["SECRET_KEY"] = config.SECRET_KEY


class LocalProxyFix:
    """Believe X-Forwarded-For only from a proxy on this machine (Tailscale Serve/Funnel, nginx).

    Anyone who connects directly can write that header themselves, which would let them
    dodge the per-IP login lockout by inventing a new address for every guess."""

    def __init__(self, wsgi_app):
        self.direct = wsgi_app
        self.proxied = ProxyFix(wsgi_app, x_for=1)

    def __call__(self, environ, start_response):
        local = environ.get("REMOTE_ADDR") in ("127.0.0.1", "::1")
        return (self.proxied if local else self.direct)(environ, start_response)


if os.getenv("TRUST_PROXY", "") == "1":
    app.wsgi_app = LocalProxyFix(app.wsgi_app)

for _bp in (core_bp, lan_bp, intel_bp, traffic_bp, camera_bp, activity_bp, investigations_bp):
    app.register_blueprint(_bp)


@app.before_request
def block_cross_site_requests():
    """Every API call must carry a header that only this dashboard's own page sends.

    Browsers attach the saved login to requests that other websites trigger, but a page on another
    site cannot add a custom header without permission this app never gives. The export is exempt
    because the page opens it as a download; it changes nothing and other sites cannot read it."""
    if request.path.startswith("/api/") and request.path != "/api/lan/export" and request.headers.get("X-Command-Center") != "1":
        return jsonify({"error": "Missing X-Command-Center header"}), 403


@app.after_request
def add_security_headers(resp):
    # 'unsafe-inline' is needed for the page's onclick handlers. The rest still stops injected
    # markup from loading outside code, sending data elsewhere, or framing the dashboard.
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"
    return resp


@app.errorhandler(Exception)
def handle_exception(e):
    from werkzeug.exceptions import HTTPException

    is_http_exc = isinstance(e, HTTPException)
    code = e.code if is_http_exc else 500
    if not is_http_exc:
        config.logger.exception("Unhandled exception on %s", request.path)
    if request.path.startswith("/api/"):
        message = e.description if is_http_exc else "Internal server error"
        return jsonify({"error": message}), code
    return e if is_http_exc else (jsonify({"error": "Internal server error"}), 500)


def print_banner():
    line = "=" * 60
    print(line)
    print("  SURVEILLANCE COMMAND CENTER")
    print(
        f"  Open:  http://{'localhost' if config.DASHBOARD_HOST == '127.0.0.1' else config.DASHBOARD_HOST}:{config.DASHBOARD_PORT}"
    )
    print(f"  User:  {config.DASHBOARD_USER}")
    if config.USING_STOCK_PASSWORD:
        print("  Password: the stock one from the README. Set your own in .env (DASHBOARD_PASS).")
    print(line)
    for tool in ("nmap",) if config.SYSTEM == "Windows" else ("nmap", "arp-scan", "bettercap"):
        print(f"  {tool}: {'found' if shutil.which(tool) else 'not installed (optional)'}")
    print("  Scan only networks you own or have permission to test.")
    print(line, flush=True)


if __name__ == "__main__":
    print_banner()
    background.start_background_threads()
    app.run(host=config.DASHBOARD_HOST, port=config.DASHBOARD_PORT, debug=False, threaded=True)
