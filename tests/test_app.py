import os
import subprocess
import sys

import pytest
from conftest import ROOT

import app as application
import netutils
import notify
import state

LOGIN = ("admin", "changeme")
HEADER = {"X-Command-Center": "1"}


@pytest.fixture
def client():
    state._failed_logins.clear()
    return application.app.test_client()


def get(client, path):
    return client.get(path, auth=LOGIN, headers=HEADER)


def test_every_page_and_endpoint_needs_a_login(client):
    for rule in application.app.url_map.iter_rules():
        if rule.endpoint == "static":
            continue
        path = rule.rule
        for name in rule.arguments:
            path = path.replace(next(p for p in path.split("/") if p.endswith(f"{name}>")), "1")
        state._failed_logins.clear()
        method = "GET" if "GET" in rule.methods else sorted(rule.methods - {"HEAD", "OPTIONS"})[0]
        assert client.open(path, method=method, headers=HEADER).status_code == 401, path


def test_wrong_logins_are_locked_out(client):
    codes = [client.get("/", auth=("admin", "wrong")).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]


def test_other_websites_cannot_use_the_api(client):
    assert client.post("/api/lan/toggle", auth=LOGIN).status_code == 403


def test_dashboard_warns_about_the_stock_password(client):
    assert b"stockPasswordWarning" in client.get("/", auth=LOGIN).data


@pytest.mark.parametrize("extra", [{"DASHBOARD_HOST": "0.0.0.0"}, {"TRUST_PROXY": "1"}])
def test_stock_password_cannot_be_exposed(extra):
    run = subprocess.run(
        [sys.executable, "-c", "import config"], cwd=ROOT, env={**os.environ, **extra}, capture_output=True, text=True
    )
    assert run.returncode != 0
    assert "stock password" in run.stderr


def test_own_password_can_be_exposed():
    env = {**os.environ, "DASHBOARD_HOST": "0.0.0.0", "DASHBOARD_PASS": "a-password-of-my-own"}
    assert subprocess.run([sys.executable, "-c", "import config"], cwd=ROOT, env=env).returncode == 0


def test_status_and_metrics_work_on_this_system(client):
    status = get(client, "/api/status")
    assert status.status_code == 200
    metrics = get(client, "/api/system/metrics")
    assert metrics.status_code == 200
    assert metrics.json["cpu"]["cores"] >= 1
    assert 0 < metrics.json["ram"]["percent"] <= 100


def test_wifi_scan_starts_off(client):
    assert get(client, "/api/traffic/wifi").json["enabled"] is False


def test_webhook_settings_refuse_other_sites(client):
    answer = client.post("/api/settings/discord", auth=LOGIN, headers=HEADER, json={"url": "https://example.com/hook"})
    assert answer.status_code == 400


def test_webhook_is_saved_and_removed_without_touching_other_settings(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("DASHBOARD_USER=someone\n")
    monkeypatch.setattr(notify, "_ENV_PATH", str(env))
    monkeypatch.setenv("DISCORD_WEBHOOK_URL", "")
    url = "https://discord.com/api/webhooks/1/abc"
    notify.store_webhook(url)
    assert env.read_text() == f"DASHBOARD_USER=someone\nDISCORD_WEBHOOK_URL={url}\n"
    notify.store_webhook("")
    assert env.read_text() == "DASHBOARD_USER=someone\n"


def test_private_addresses_are_never_sent_to_lookup_services(monkeypatch):
    monkeypatch.setattr(netutils.requests, "get", lambda *a, **k: pytest.fail("sent a private address out"))
    assert "private" in netutils.ip_lookup("192.168.1.20")["error"]


def test_arp_scan_works_without_the_arp_scan_tool(monkeypatch):
    monkeypatch.setenv("LAN_SUBNET_OVERRIDE", "192.0.2.0/30")
    monkeypatch.setattr(netutils, "SYSTEM", "Windows")
    monkeypatch.setattr(netutils, "scan_port", lambda host, port, timeout: host == "192.0.2.1")
    monkeypatch.setattr(netutils, "read_arp_table", lambda subnet=None: {"192.0.2.2": "00:1A:2B:3C:4D:5E"})
    assert [(d["ip"], d["mac"]) for d in netutils.arp_scan()] == [("192.0.2.1", ""), ("192.0.2.2", "00:1A:2B:3C:4D:5E")]


@pytest.mark.parametrize("path, monitor", [("/api/lan/toggle", "_live_lan_state"), ("/api/traffic/toggle", "_traffic_state")])
def test_pressing_stop_twice_leaves_a_monitor_off(client, monkeypatch, path, monitor):
    monkeypatch.setitem(getattr(state, monitor), "enabled", True)
    for _ in range(2):
        assert client.post(path, auth=LOGIN, headers=HEADER, json={"enabled": False}).json["enabled"] is False
    assert client.post(path, auth=LOGIN, headers=HEADER, json={"enabled": "no"}).status_code == 400
    assert client.post(path, auth=LOGIN, headers=HEADER).json["enabled"] is True
