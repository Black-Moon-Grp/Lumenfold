"""Regression tests for the security-audit remediations."""

import hmac
import json
import socket
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from lumenfold.accounts import parse_user_traffic
from lumenfold.config import get_settings
from lumenfold.netguard import assess_destination
from lumenfold.security import assert_runtime_secrets, relay_pin_list, token_entropy_bits
from lumenfold.xraycfg import build_client_config, build_singbox_config


def _settings():
    get_settings.cache_clear()
    return get_settings()


def test_refuses_weak_secrets_outside_tests(monkeypatch):
    monkeypatch.setenv("LUMENFOLD_TESTING", "0")
    monkeypatch.setenv("LUMENFOLD_ADMIN_PASSWORD", "change-me")
    monkeypatch.setenv("LUMENFOLD_JWT_SECRET", "j" * 32)
    monkeypatch.setenv("LUMENFOLD_FERNET_KEY", "f" * 32)
    with pytest.raises(SystemExit):
        assert_runtime_secrets(_settings())
    monkeypatch.setenv("LUMENFOLD_ADMIN_PASSWORD", "")
    monkeypatch.setenv("LUMENFOLD_JWT_SECRET", "")
    monkeypatch.setenv("LUMENFOLD_FERNET_KEY", "")
    with pytest.raises(SystemExit):
        assert_runtime_secrets(_settings())
    monkeypatch.setenv("LUMENFOLD_ADMIN_PASSWORD", "Correct-Horse-Battery")
    monkeypatch.setenv("LUMENFOLD_JWT_SECRET", "j" * 32)
    monkeypatch.setenv("LUMENFOLD_FERNET_KEY", "f" * 32)
    assert_runtime_secrets(_settings())


def test_probe_live_flag_is_independent_of_testing(monkeypatch):
    monkeypatch.setenv("LUMENFOLD_TESTING", "0")
    monkeypatch.setenv("LUMENFOLD_PROBE_LIVE", "0")
    monkeypatch.setenv("LUMENFOLD_ADMIN_PASSWORD", "Correct-Horse-Battery")
    monkeypatch.setenv("LUMENFOLD_JWT_SECRET", "j" * 32)
    monkeypatch.setenv("LUMENFOLD_FERNET_KEY", "f" * 32)
    assert _settings().offline_probes is True
    monkeypatch.setenv("LUMENFOLD_PROBE_LIVE", "1")
    assert _settings().offline_probes is False


def test_ssrf_ranges_and_allowlist():
    blocked = [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.100.100.200",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "ff02::1",
        "fd00:ec2::254",
        "localhost",
    ]
    for host in blocked:
        assert assess_destination(host, "", resolve=False) == "blocked_address", host
    assert assess_destination("1.2.3.4", "", resolve=False) is None
    assert assess_destination("198.51.100.23", "", resolve=False) == "blocked_address"
    assert assess_destination("127.0.0.1", "127.0.0.1/32", resolve=False) is None
    assert ip_address("1.2.3.4").is_global is True


def test_import_blocks_loopback_without_dialing(client, admin):
    hits = []
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(1)
    sock.settimeout(0.2)
    link = f"vless://11111111-1111-4111-8111-111111111111@127.0.0.1:{port}?security=none#loop"
    imported = client.post("/api/admin/exits/import", json={"text": link}, headers=admin)
    assert imported.status_code == 200, imported.text
    body = imported.json()
    assert body["published"] == 0
    assert body["quarantined"] == 1
    try:
        sock.accept()
        hits.append("connected")
    except TimeoutError:
        hits.append("idle")
    finally:
        sock.close()
    assert hits == ["idle"]
    listing = client.get("/api/admin/exits", headers=admin).json()["exits"]
    row = next(item for item in listing if item["port"] == port)
    assert row["status"] == "quarantine"
    assert row["last_error"] == "blocked_address"
    created = client.post(
        "/api/admin/users",
        json={"username": "ssrf_user", "quota_mb": 1, "max_concurrent_sessions": 1},
        headers=admin,
    )
    token = created.json()["token"]
    visible = client.get("/api/v1/client/exits", headers={"Authorization": f"Bearer {token}"})
    assert "127.0.0.1" not in visible.text
    assert all(item["id"] != row["id"] for item in visible.json()["exits"])


def test_allowlist_opts_in_to_a_private_target(client, admin):
    client.app.state.settings.probe_allowlist = "127.0.0.1/32"
    link = "vless://11111111-1111-4111-8111-111111111111@127.0.0.1:443?security=none#allowed"
    imported = client.post("/api/admin/exits/import", json={"text": link}, headers=admin)
    assert imported.json()["published"] == 1


def test_markup_alias_is_rejected(client, admin):
    imported = client.post(
        "/api/admin/exits/import",
        json={"text": "vless://11111111-1111-4111-8111-111111111111@198.51.100.23:443?security=tls#ok"},
        headers=admin,
    )
    assert imported.json()["imported"] == 1
    exit_id = client.get("/api/admin/exits", headers=admin).json()["exits"][0]["id"]
    rejected = client.patch(
        f"/api/admin/exits/{exit_id}",
        json={"alias": "<img src=x onerror=alert(1)>"},
        headers=admin,
    )
    assert rejected.status_code == 400


def test_quota_stats_disable_the_account_and_drop_leases(client, admin):
    created = client.post(
        "/api/admin/users",
        json={"username": "quota_user", "quota_mb": 1, "max_concurrent_sessions": 1},
        headers=admin,
    )
    user = created.json()
    token = user["token"]
    opened = client.post(
        "/api/v1/client/session",
        json={"device_id": "quota-device"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert opened.status_code == 200
    snapshot = {
        "stat": [
            {"name": f"user>>>u{user['id']}.s1@relay.local>>>traffic>>>uplink", "value": 800000},
            {"name": f"user>>>u{user['id']}.s1@relay.local>>>traffic>>>downlink", "value": 800000},
        ]
    }
    assert parse_user_traffic(snapshot)[user["id"]] == 1_600_000
    applied = client.post("/api/admin/relay/accounting", json=snapshot, headers=admin)
    assert applied.json()["revoked_users"] == 1
    listed = client.get("/api/admin/users", headers=admin).json()["users"]
    stored = next(item for item in listed if item["id"] == user["id"])
    assert stored["enabled"] is False
    assert stored["used_bytes"] == 1_600_000
    assert stored["active_sessions"] == 0
    again = client.post(
        "/api/v1/client/session",
        json={"device_id": "quota-device"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert again.status_code == 403


def test_expiry_enforcement_drops_leases(client, admin):
    created = client.post(
        "/api/admin/users",
        json={"username": "expiry_user", "quota_mb": 5, "max_concurrent_sessions": 1},
        headers=admin,
    )
    token = created.json()["token"]
    user_id = created.json()["id"]
    opened = client.post(
        "/api/v1/client/session",
        json={"device_id": "expiry-device"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert opened.status_code == 200
    yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    patched = client.patch(
        f"/api/admin/users/{user_id}",
        json={"expires_at": yesterday, "enabled": True},
        headers=admin,
    )
    assert patched.status_code == 200
    swept = client.post("/api/admin/maintenance/sweep", headers=admin)
    assert user_id in [] or swept.status_code == 200
    assert swept.json()["disabled"] >= 1
    listed = next(item for item in client.get("/api/admin/users", headers=admin).json()["users"] if item["id"] == user_id)
    assert listed["enabled"] is False
    assert listed["active_sessions"] == 0


def test_client_token_has_128_bits_and_compare_digest_runs(client, admin, monkeypatch):
    created = client.post(
        "/api/admin/users",
        json={"username": "entropy_user", "quota_mb": 1, "max_concurrent_sessions": 1},
        headers=admin,
    )
    token = created.json()["token"]
    assert token.startswith("lf_")
    assert token_entropy_bits(token) >= 128
    calls = []
    real = hmac.compare_digest

    def spy(left, right):
        calls.append(1)
        return real(left, right)

    monkeypatch.setattr("lumenfold.accounts.hmac.compare_digest", spy)
    missing = client.get("/api/v1/client/me", headers={"Authorization": "Bearer lf_" + "a" * 43})
    assert missing.status_code == 401
    assert calls, "a missing token must still be compared in constant time"
    known = client.get("/api/v1/client/me", headers={"Authorization": f"Bearer {token}"})
    assert known.status_code == 200
    assert len(calls) >= 2


def test_self_signed_relay_pin_is_delivered_and_used(client, admin, tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lumenfold-test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=2))
        .sign(key, hashes.SHA256())
    )
    path = tmp_path / "cert.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    pin = cert.fingerprint(hashes.SHA256()).hex()
    client.app.state.settings.relay_tls = True
    client.app.state.settings.relay_cert = str(path)
    assert relay_pin_list(client.app.state.settings) == [pin]
    created = client.post(
        "/api/admin/users",
        json={"username": "pin_user", "quota_mb": 1, "max_concurrent_sessions": 1},
        headers=admin,
    )
    opened = client.post(
        "/api/v1/client/session",
        json={"device_id": "pin-device"},
        headers={"Authorization": f"Bearer {created.json()['token']}"},
    )
    assert opened.status_code == 200, opened.text
    assert opened.json()["relay_pins"] == [pin]
    config = build_client_config(
        relay_host="relay.example",
        relay_port=4430,
        password=opened.json()["relay_password"],
        tls=True,
        pin_sha256=opened.json()["relay_pins"],
    )
    text = json.dumps(config)
    assert "allowInsecure" not in text
    assert pin in text
    assert config["outbounds"][0]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"] == pin


def test_tun_config_keeps_iran_and_private_direct():
    config = build_singbox_config(socks_port=10821)
    text = json.dumps(config)
    assert ".ir" in text
    assert config["route"]["final"] == "xray"
    assert config["inbounds"][0]["strict_route"] is True
    assert config["route"]["rules"][0] == {"port": 53, "action": "hijack-dns"}
    assert config["outbounds"][0]["server_port"] == 10821
    assert "198.51.100.23" not in text


