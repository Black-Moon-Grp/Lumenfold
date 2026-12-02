"""Regression tests for the second review (N-1 through N-11)."""

import json
import os
import socket
import sqlite3
import subprocess
import time
from datetime import datetime, timedelta, timezone

import pytest

from lumenfold.config import Settings, get_settings
from lumenfold.health import Prober, ProbeTarget
from lumenfold.leakguard import redact
from lumenfold.netguard import (
    assess_destination,
    normalize_literal,
    resolve_destination,
    rewrite_outbound_address,
)
from lumenfold.parsers import parse_vless
from lumenfold.security import assert_runtime_secrets


def test_n1_probe_dials_only_the_address_it_validated(monkeypatch):
    dialed = []

    def fake_getaddrinfo(host, port, *args, **kwargs):
        assert host == "rebind.example"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 0))]

    async def fake_open(host, port, **kwargs):
        dialed.append((host, port))
        raise ConnectionRefusedError

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr("asyncio.open_connection", fake_open)
    settings = Settings(
        probe_live=True,
        testing=True,
        host="127.0.0.1",
        jwt_secret="j" * 32,
        fernet_key="f" * 32,
        admin_password="Correct-Horse-Battery",
    )
    result = __import__("asyncio").run(Prober(settings).probe(ProbeTarget("rebind.example", 443, "none", "")))
    assert dialed == [("1.2.3.4", 443)]
    assert result.ok is False


def test_n1_reconcile_drops_an_exit_whose_dns_moves_to_loopback(client, admin, monkeypatch):
    answers = {"rebind.example": "1.2.3.4"}
    real = socket.getaddrinfo

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == "rebind.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (answers[host], 0))]
        return real(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    link = "vless://11111111-1111-4111-8111-111111111111@rebind.example:443?security=tls#edge"
    imported = client.post("/api/admin/exits/import", json={"text": link}, headers=admin)
    assert imported.json()["published"] == 1
    config_path = client.app.state.settings.data_path() / "xray.json"
    written = json.loads(config_path.read_text(encoding="utf-8"))
    exit_outbound = next(item for item in written["outbounds"] if str(item.get("tag", "")).startswith("exit-"))
    assert exit_outbound["settings"]["vnext"][0]["address"] == "1.2.3.4"
    answers["rebind.example"] = "127.0.0.1"
    created = client.post(
        "/api/admin/users",
        json={"username": "rebind_user", "quota_mb": 1, "max_concurrent_sessions": 1},
        headers=admin,
    )
    assert created.status_code == 200
    refreshed = client.patch(
        f"/api/admin/users/{created.json()['id']}",
        json={"enabled": True},
        headers=admin,
    )
    assert refreshed.status_code == 200
    listing = client.get("/api/admin/exits", headers=admin).json()["exits"]
    row = next(item for item in listing if item["alias"] == "edge")
    assert row["status"] == "quarantine"
    assert row["last_error"] == "blocked_address"
    rewritten = json.loads(config_path.read_text(encoding="utf-8"))
    assert all(not str(item.get("tag", "")).startswith("exit-") for item in rewritten["outbounds"])
    assert "rebind.example" not in json.dumps(rewritten)


def test_n2_non_global_literals_and_names_never_publish(client, admin, monkeypatch):
    forms = ["2130706433", "0177.0.0.1", "0x7f000001", "0x7f.0.0.1", "::ffff:127.0.0.1", "100.64.1.1"]
    for host in forms:
        assert assess_destination(host, "") == "blocked_address", host
        assert normalize_literal(host) is not None or ":" in host
    assert str(normalize_literal("2130706433")) == "127.0.0.1"
    assert str(normalize_literal("0177.0.0.1")) == "127.0.0.1"
    assert str(normalize_literal("0x7f000001")) == "127.0.0.1"
    assert resolve_destination("localtest.me", "").error == "blocked_address"

    def fake_getaddrinfo(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    link = "vless://11111111-1111-4111-8111-111111111111@loop.example:443?security=none#loopname"
    imported = client.post("/api/admin/exits/import", json={"text": link}, headers=admin)
    assert imported.json()["published"] == 0
    assert imported.json()["quarantined"] == 1
    decimal = "vless://11111111-1111-4111-8111-111111111111@2130706433:9?security=none#decimal"
    again = client.post("/api/admin/exits/import", json={"text": decimal}, headers=admin)
    assert again.json()["published"] == 0


def test_plaintext_public_vless_is_quarantined_so_xray_can_load(client, admin):
    link = "vless://11111111-1111-4111-8111-111111111111@1.2.3.4:443?encryption=none&security=none#plain"
    imported = client.post("/api/admin/exits/import", json={"text": link}, headers=admin)
    assert imported.json()["published"] == 0
    assert imported.json()["quarantined"] == 1
    listing = client.get("/api/admin/exits", headers=admin).json()["exits"]
    row = next(item for item in listing if item["alias"] == "plain")
    assert row["last_error"] == "vless_requires_tls"
    config = json.loads((client.app.state.settings.data_path() / "xray.json").read_text(encoding="utf-8"))
    assert all(not str(item.get("tag", "")).startswith("exit-") for item in config["outbounds"])


def test_n6_allow_insecure_is_stripped_before_it_can_reach_xray():
    link = "vless://11111111-1111-4111-8111-111111111111@1.2.3.4:443?security=tls&allowInsecure=1#bad"
    parsed = parse_vless(link)
    assert "allowInsecure" not in json.dumps(parsed.outbound)
    outbound = {
        "protocol": "trojan",
        "settings": {"servers": [{"address": "1.2.3.4", "port": 443, "password": "x"}]},
        "streamSettings": {"security": "tls", "tlsSettings": {"allowInsecure": True, "serverName": "example.com"}},
    }
    rewrite_outbound_address(outbound, "1.2.3.4", "1.2.3.4")
    assert "allowInsecure" not in json.dumps(outbound)


def test_n4_heartbeat_revokes_an_expired_lease_before_the_stats_tick(client, admin):
    created = client.post(
        "/api/admin/users",
        json={"username": "stale_user", "quota_mb": 5, "max_concurrent_sessions": 1},
        headers=admin,
    )
    token = created.json()["token"]
    user_id = created.json()["id"]
    opened = client.post(
        "/api/v1/client/session",
        json={"device_id": "stale-device"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert opened.status_code == 200, opened.text
    password = opened.json()["relay_password"]
    session_id = opened.json()["session_id"]
    config_path = client.app.state.settings.data_path() / "xray.json"
    assert password in config_path.read_text(encoding="utf-8")
    db_url = client.app.state.settings.resolved_database_url()
    db_path = db_url.removeprefix("sqlite+aiosqlite:///")
    yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(db_path) as conn:
        conn.execute("UPDATE users SET expires_at = ?, enabled = 1 WHERE id = ?", (yesterday, user_id))
        conn.commit()
    beat = client.post(
        "/api/v1/client/heartbeat",
        json={"session_id": session_id},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert beat.status_code == 403
    assert password not in config_path.read_text(encoding="utf-8")


def test_n4_heartbeat_drops_a_lease_past_its_ttl(client, admin):
    created = client.post(
        "/api/admin/users",
        json={"username": "ttl_user", "quota_mb": 5, "max_concurrent_sessions": 1},
        headers=admin,
    )
    token = created.json()["token"]
    opened = client.post(
        "/api/v1/client/session",
        json={"device_id": "ttl-device"},
        headers={"Authorization": f"Bearer {token}"},
    )
    password = opened.json()["relay_password"]
    session_id = opened.json()["session_id"]
    db_url = client.app.state.settings.resolved_database_url()
    db_path = db_url.removeprefix("sqlite+aiosqlite:///")
    stale = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(db_path) as conn:
        conn.execute("UPDATE session_leases SET last_seen = ?", (stale,))
        conn.commit()
    beat = client.post(
        "/api/v1/client/heartbeat",
        json={"session_id": session_id},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert beat.status_code == 404
    config_path = client.app.state.settings.data_path() / "xray.json"
    assert password not in config_path.read_text(encoding="utf-8")


def test_n5_forwarded_for_does_not_reset_the_login_limiter(client):
    client.app.state.limiter.configure("login", 2, 60)
    client.app.state.limiter.buckets.clear()
    statuses = []
    for index in range(3):
        response = client.post(
            "/api/admin/login",
            json={"username": "admin", "password": "not-the-password"},
            headers={"X-Forwarded-For": f"203.0.113.{index}"},
        )
        statuses.append(response.status_code)
    assert statuses == [401, 401, 429]
    client.app.state.settings.trusted_proxies = "testclient"
    client.app.state.limiter.buckets.clear()
    trusted = []
    for index in range(3):
        response = client.post(
            "/api/admin/login",
            json={"username": "admin", "password": "not-the-password"},
            headers={"X-Forwarded-For": f"198.51.100.{index}"},
        )
        trusted.append(response.status_code)
    assert trusted == [401, 401, 401]


def test_n8_placeholder_secrets_fail_off_loopback_even_in_tests(monkeypatch):
    monkeypatch.setenv("LUMENFOLD_TESTING", "1")
    monkeypatch.setenv("LUMENFOLD_HOST", "0.0.0.0")
    monkeypatch.setenv("LUMENFOLD_ADMIN_PASSWORD", "please-change-me-now")
    monkeypatch.setenv("LUMENFOLD_JWT_SECRET", "j" * 32)
    monkeypatch.setenv("LUMENFOLD_FERNET_KEY", "f" * 32)
    get_settings.cache_clear()
    with pytest.raises(SystemExit):
        assert_runtime_secrets(get_settings())
    get_settings.cache_clear()


def test_n9_redacts_ipv6():
    cleaned = redact("from 2001:db8::1 via ::ffff:127.0.0.1")
    assert "2001:db8::1" not in cleaned
    assert "127.0.0.1" not in cleaned
    assert ".0.0.1" not in cleaned
    assert cleaned.count("[redacted-ip]") >= 2


def test_n10_windows_installer_has_balanced_braces():
    text = open("deploy/install-windows-client.ps1", encoding="utf-8").read()
    assert text.count("{") == text.count("}")
    assert 'throw "Xray checksum mismatch" } }' not in text


def test_n10_powershell_parses_when_pwsh_exists():
    pwsh = os.environ.get("PWSH", "pwsh")
    if subprocess.call(["bash", "-lc", f"command -v {pwsh}"], stdout=subprocess.DEVNULL) != 0:
        pytest.skip("pwsh is not installed")
    script = (
        "$e=$null; $t=$null; "
        "[System.Management.Automation.Language.Parser]::ParseFile("
        "'deploy/install-windows-client.ps1', [ref]$t, [ref]$e) | Out-Null; "
        "if ($e) { $e | Out-String; exit 1 }"
    )
    completed = subprocess.run([pwsh, "-NoProfile", "-Command", script], capture_output=True, text=True)
    assert completed.returncode == 0, completed.stdout + completed.stderr


def test_n11_cgnat_is_not_global():
    assert assess_destination("100.64.0.1", "") == "blocked_address"
    assert assess_destination("100.127.255.254", "") == "blocked_address"
    assert assess_destination("1.2.3.4", "") is None


def test_n3_pin_is_a_hex_string_not_a_base64_array():
    from lumenfold.xraycfg import build_client_config

    pin = "ab" * 32
    config = build_client_config(
        relay_host="relay.example",
        relay_port=443,
        password="session-password",
        tls=True,
        pin_sha256=[pin],
    )
    value = config["outbounds"][0]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"]
    assert value == pin
    assert isinstance(value, str)


def test_n3_xray_run_test_accepts_generated_configs():
    binary = os.environ.get("XRAY_BIN", "")
    if not binary or not os.path.isfile(binary):
        pytest.skip("XRAY_BIN is not set")
    completed = subprocess.run([os.environ.get("PYTHON", "python3"), "scripts/xray_pin_check.py"], capture_output=True, text=True)
    assert completed.returncode == 0, completed.stdout + completed.stderr


def test_n7_cli_disconnect_kills_the_tun_helper(tmp_path, monkeypatch):
    import importlib

    stop_pid_file = importlib.import_module("cli.lumenfold_cli").stop_pid_file

    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr("pathlib.Path.home", lambda: home)
    proc = subprocess.Popen(["sleep", "30"])
    pid_path = home / ".config" / "lumenfold" / "tun.pid"
    pid_path.parent.mkdir(parents=True)
    pid_path.write_text(str(proc.pid), encoding="utf-8")
    stop_pid_file(pid_path)
    deadline = time.time() + 3
    while time.time() < deadline and proc.poll() is None:
        time.sleep(0.05)
    assert proc.poll() is not None
    proc.wait(timeout=2)
