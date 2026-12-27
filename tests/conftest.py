"""Test setup. Runs on a throwaway database and never reads your login, webhook or network."""

import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

# Set before the app is imported. Values here win over anything in .env.
os.environ.update(
    DATABASE_PATH=os.path.join(tempfile.mkdtemp(), "test.db"),
    DASHBOARD_USER="admin",
    DASHBOARD_PASS="changeme",
    DASHBOARD_HOST="127.0.0.1",
    TRUST_PROXY="",
    DISCORD_WEBHOOK_URL="",
    LAN_SUBNET_OVERRIDE="",
)
