import hmac
import json
import time
from functools import wraps

from flask import (
    Response,
    request,
)

from config import (
    _LOGIN_LOCKOUT_THRESHOLD,
    _LOGIN_LOCKOUT_WINDOW,
    DASHBOARD_PASS,
    DASHBOARD_USER,
)
from state import _failed_logins


def requires_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        ip = request.remote_addr
        now = time.time()
        attempts = [t for t in _failed_logins.get(ip, []) if now - t < _LOGIN_LOCKOUT_WINDOW]
        if len(attempts) >= _LOGIN_LOCKOUT_THRESHOLD:
            return Response(
                json.dumps({"error": "Too many failed login attempts. Try again later."}),
                429,
                {"Content-Type": "application/json"},
            )

        auth = request.authorization
        if not auth:
            return Response(
                json.dumps({"error": "Authentication required"}),
                401,
                {"WWW-Authenticate": "Basic realm='Command Center'", "Content-Type": "application/json"},
            )
        # Compared in constant time, so response times give no hints about the login.
        user_ok = hmac.compare_digest((auth.username or "").encode(), DASHBOARD_USER.encode())
        pass_ok = hmac.compare_digest((auth.password or "").encode(), DASHBOARD_PASS.encode())
        if not (user_ok and pass_ok):
            attempts.append(now)
            _failed_logins[ip] = attempts
            return Response(
                json.dumps({"error": "Authentication required"}),
                401,
                {"WWW-Authenticate": "Basic realm='Command Center'", "Content-Type": "application/json"},
            )
        _failed_logins.pop(ip, None)
        return f(*args, **kwargs)

    return decorated
