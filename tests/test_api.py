"""API behavior: auth, quarantine, sessions, quotas, and the zero-leak boundary."""

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from lumenfold.accounts import parse_user_traffic
from lumenfold.leakguard import CLIENT_KEYS, URI_RE, UUID_RE
from lumenfold.xraycfg import build_client_config

VLESS = (
    "vless://aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee@1.2.3.4:443"
    "?encryption=none&security=reality&sni=www.example.com&fp=chrome"
    "&pbk=PubkeyNeedleValue123456&sid=abcd1234&type=tcp#1.2.3.4"
)
TROJAN = "trojan://UpstreamSecretValue99@1.2.3.5:443?security=tls&type=tcp#Frankfurt"
DEAD = "vless://11111111-1111-4111-8111-111111111111@1.2.3.6:1?security=tls#dead-node"
NEEDLES = [
    "1.2.3.4",
    "1.2.3.5",
    "1.2.3.6",
    "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
    "11111111-1111-4111-8111-111111111111",
    "PubkeyNeedleValue123456",
    "UpstreamSecretValue99",
    "www.example.com",
    "vless://",
    "trojan://",
    "vmess://",
    "ss://",
]


def _walk_keys(node, found: set[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            found.add(str(key))
            _walk_keys(value, found)
    elif isinstance(node, list):
        for item in node:
            _walk_keys(item, found)


def assert_client_clean(response):
    text = response.text
    for needle in NEEDLES:
        assert needle not in text
    assert URI_RE.search(text) is None
    assert UUID_RE.search(text) is None
    if response.headers.get("content-type", "").startswith("application/json") and text:
        payload = response.json()
        keys: set[str] = set()
        _walk_keys(payload, keys)
        assert keys <= CLIENT_KEYS


def test_health_headers_and_migration(client):
    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"
    page = client.get("/admin")
    assert page.status_code == 200
    assert "Lumenfold" in page.text
    db_url = client.app.state.settings.resolved_database_url()
    path = db_url.split("///", 1)[1]
    rows = sqlite3.connect(path).execute("SELECT version_num FROM alembic_version").fetchall()
    assert rows[0][0] == "0001_initial"


def test_login_csrf_and_rate_limit(client):
    bad = client.post("/api/admin/login", json={"username": "admin", "password": "wrong-password"})
    assert bad.status_code == 401
    good = client.post("/api/admin/login", json={"username": "admin", "password": "Correct-Horse-Battery"})
    assert good.status_code == 200
    csrf = good.json()["csrf_token"]
    blocked = client.post("/api/admin/users", json={"username": "alice", "quota_mb": 10, "max_concurrent_sessions": 1})
    assert blocked.status_code == 403
    created = client.post(
        "/api/admin/users",
        json={"username": "alice", "quota_mb": 10, "max_concurrent_sessions": 1},
        headers={"X-CSRF-Token": csrf},
    )
    assert created.status_code == 200
    assert created.json()["token"].startswith("lf_")
    client.app.state.limiter.configure("login", 2, 60)
    client.app.state.limiter.buckets.clear()
    assert client.post("/api/admin/login", json={"username": "admin", "password": "nope"}).status_code == 401
    assert client.post("/api/admin/login", json={"username": "admin", "password": "nope"}).status_code == 401
    assert client.post("/api/admin/login", json={"username": "admin", "password": "nope"}).status_code == 429


def test_import_quarantine_and_zero_leak(client, admin):
    imported = client.post(
        "/api/admin/exits/import",
        json={"text": "\n".join(["", "  ", "# comment", VLESS, TROJAN, DEAD, "not-a-link", "trojan://UpstreamSecretValue99@bad host"])},
        headers=admin,
    )
    assert imported.status_code == 200, imported.text
    body = imported.json()
    assert body["imported"] == 3
    assert body["published"] == 2
    assert body["quarantined"] == 1
    assert body["rejected"]
    blob = json.dumps(body)
    for needle in NEEDLES:
        assert needle not in blob

    listing = client.get("/api/admin/exits", headers=admin)
    assert listing.status_code == 200
    exits = listing.json()["exits"]
    assert {item["status"] for item in exits} == {"active", "quarantine"}
    admin_blob = listing.text
    for needle in NEEDLES:
        assert needle not in admin_blob
    assert any(item["host_masked"].endswith(".*.*") for item in exits)

    created = client.post(
        "/api/admin/users",
        json={"username": "dana", "quota_mb": 500, "expires_in_days": 7, "max_concurrent_sessions": 2},
        headers=admin,
    )
    token = created.json()["token"]
    auth = {"Authorization": f"Bearer {token}"}

    denied = client.get("/api/v1/client/exits")
    assert denied.status_code == 401
    assert_client_clean(denied)

    session = client.post("/api/v1/client/session", json={"device_id": "device-alpha"}, headers=auth)
    assert session.status_code == 200, session.text
    assert_client_clean(session)
    payload = session.json()
    assert payload["relay_port"] == 4430
    assert payload["relay_password"]
    assert len(payload["exits"]) == 2
    assert all(item["status"] == "active" for item in payload["exits"])
    aliases = {item["alias"] for item in payload["exits"]}
    assert "Frankfurt" in aliases
    assert "1.2.3.4" not in aliases
    assert "dead-node" not in aliases

    me = client.get("/api/v1/client/me", headers=auth)
    assert me.status_code == 200
    assert_client_clean(me)
    exits = client.get("/api/v1/client/exits", headers=auth)
    assert_client_clean(exits)
    chosen = payload["exits"][0]
    selected = client.post(
        "/api/v1/client/select",
        json={"session_id": payload["session_id"], "exit_id": chosen["id"]},
        headers=auth,
    )
    assert selected.status_code == 200
    assert_client_clean(selected)
    beat = client.post("/api/v1/client/heartbeat", json={"session_id": payload["session_id"]}, headers=auth)
    assert beat.status_code == 200
    assert_client_clean(beat)

    config_path = Path(client.app.state.settings.data_dir) / "xray.json"
    config_text = config_path.read_text(encoding="utf-8")
    assert "1.2.3.4" in config_text or "1.2.3.5" in config_text
    assert oct(config_path.stat().st_mode & 0o777) == oct(0o600)
    assert client.get("/xray.json").status_code == 404
    local = build_client_config(
        relay_host="relay.example",
        relay_port=payload["relay_port"],
        password=payload["relay_password"],
        tls=payload["tls"],
    )
    local_text = json.dumps(local)
    for needle in NEEDLES:
        assert needle not in local_text
    assert "geoip:ir" in local_text
    assert "geosite:category-ir" in local_text
    assert "domain:.ir" in local_text
    assert local["outbounds"][0]["settings"]["servers"][0]["address"] == "relay.example"

    db_path = client.app.state.settings.resolved_database_url().split("///", 1)[1]
    raw_db = Path(db_path).read_bytes()
    for needle in ("vless://", "trojan://", "UpstreamSecretValue99", "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "PubkeyNeedleValue123456"):
        assert needle.encode() not in raw_db


def test_upload_session_limits_quota_and_expiry(client, admin):
    upload = client.post(
        "/api/admin/exits/import",
        files={"file": ("nodes.txt", (TROJAN + "\n" + DEAD + "\n\n").encode(), "text/plain")},
        headers=admin,
    )
    assert upload.status_code == 200, upload.text
    assert upload.json()["imported"] == 2

    created = client.post(
        "/api/admin/users",
        json={"username": "sam", "quota_mb": 1, "max_concurrent_sessions": 2},
        headers=admin,
    )
    token = created.json()["token"]
    user_id = created.json()["id"]
    auth = {"Authorization": f"Bearer {token}"}
    first = client.post("/api/v1/client/session", json={"device_id": "phone-1"}, headers=auth)
    second = client.post("/api/v1/client/session", json={"device_id": "phone-2"}, headers=auth)
    third = client.post("/api/v1/client/session", json={"device_id": "phone-3"}, headers=auth)
    assert first.status_code == 200
    assert second.status_code == 200
    assert third.status_code == 409
    assert_client_clean(third)
    logout = client.post("/api/v1/client/logout", json={"session_id": first.json()["session_id"]}, headers=auth)
    assert logout.status_code == 200
    retry = client.post("/api/v1/client/session", json={"device_id": "phone-3"}, headers=auth)
    assert retry.status_code == 200

    client.app.state.settings.session_ttl_sec = -1
    swept = client.post("/api/admin/maintenance/sweep", headers=admin)
    assert swept.json()["removed"] >= 1
    client.app.state.settings.session_ttl_sec = 90
    again = client.post("/api/v1/client/session", json={"device_id": "phone-1"}, headers=auth)
    assert again.status_code == 200

    patched = client.patch(
        f"/api/admin/users/{user_id}",
        json={"used_mb": 2},
        headers=admin,
    )
    assert patched.status_code == 200
    blocked = client.post("/api/v1/client/session", json={"device_id": "phone-9"}, headers=auth)
    assert blocked.status_code == 403
    assert blocked.json()["detail"] == "Quota exceeded"
    assert_client_clean(blocked)

    client.patch(f"/api/admin/users/{user_id}", json={"reset_traffic": True}, headers=admin)
    yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    client.patch(f"/api/admin/users/{user_id}", json={"expires_at": yesterday}, headers=admin)
    expired = client.post("/api/v1/client/session", json={"device_id": "phone-8"}, headers=auth)
    assert expired.status_code == 403
    assert expired.json()["detail"] == "Account expired"

    client.patch(f"/api/admin/users/{user_id}", json={"clear_expiration": True, "enabled": True}, headers=admin)
    revoked = client.post(f"/api/admin/users/{user_id}/revoke", headers=admin)
    new_token = revoked.json()["token"]
    assert client.post("/api/v1/client/session", json={"device_id": "phone-1"}, headers=auth).status_code == 401
    assert client.post(
        "/api/v1/client/session",
        json={"device_id": "phone-1"},
        headers={"Authorization": f"Bearer {new_token}"},
    ).status_code == 200


def test_recheck_restore_delete_and_accounting(client, admin):
    client.post("/api/admin/exits/import", json={"text": DEAD + "\n" + TROJAN}, headers=admin)
    listing = client.get("/api/admin/exits", headers=admin).json()["exits"]
    dead = next(item for item in listing if item["status"] == "quarantine")
    live = next(item for item in listing if item["status"] == "active")
    client.app.state.prober.force = {("*", 1): True, ("*", 443): True}
    rechecked = client.post("/api/admin/exits/recheck", headers=admin)
    assert rechecked.status_code == 200
    listing = client.get("/api/admin/exits", headers=admin).json()["exits"]
    assert all(item["status"] == "active" for item in listing)

    tested = client.post(f"/api/admin/exits/{live['id']}/test", headers=admin)
    assert tested.status_code == 200
    assert tested.json()["http_code"] == "xray_unavailable"
    speed = client.post(f"/api/admin/exits/{live['id']}/speed", headers=admin)
    assert speed.status_code == 200
    assert speed.json()["error_code"] == "xray_unavailable"
    for needle in NEEDLES:
        assert needle not in tested.text
        assert needle not in speed.text

    rejected = client.patch(
        f"/api/admin/exits/{dead['id']}",
        json={"alias": "198.51.100.23", "location": "Berlin"},
        headers=admin,
    )
    assert rejected.status_code == 400
    renamed = client.patch(
        f"/api/admin/exits/{dead['id']}",
        json={"alias": "Desk", "location": "Berlin"},
        headers=admin,
    )
    assert renamed.status_code == 200
    assert renamed.json()["alias"] == "Desk"

    removed = client.post("/api/admin/exits/bulk-delete", json={"ids": [dead["id"], live["id"]]}, headers=admin)
    assert removed.json()["deleted"] == 2

    user = client.post(
        "/api/admin/users",
        json={"username": "quinn", "quota_mb": 1, "max_concurrent_sessions": 1},
        headers=admin,
    ).json()
    stats = {
        "stat": [
            {"name": f"user>>>u{user['id']}.s1@relay.local>>>traffic>>>uplink", "value": 700000},
            {"name": f"user>>>u{user['id']}.s1@relay.local>>>traffic>>>downlink", "value": 700000},
        ]
    }
    assert parse_user_traffic(stats)[user["id"]] == 1_400_000
    applied = client.post("/api/admin/relay/accounting", json=stats, headers=admin)
    assert applied.status_code == 200
    assert applied.json()["revoked_users"] == 1
    listed = client.get("/api/admin/users", headers=admin).json()["users"]
    stored = next(item for item in listed if item["id"] == user["id"])
    assert stored["used_bytes"] == 1_400_000
    assert "token_hash" not in json.dumps(listed)


def test_unauthenticated_admin_and_duplicate_import(client):
    assert client.get("/api/admin/exits").status_code == 401
    login = client.post("/api/admin/login", json={"username": "admin", "password": "Correct-Horse-Battery"})
    admin = {"X-CSRF-Token": login.json()["csrf_token"]}
    first = client.post("/api/admin/exits/import", json={"text": TROJAN}, headers=admin)
    second = client.post("/api/admin/exits/import", json={"text": TROJAN}, headers=admin)
    assert first.json()["imported"] == 1
    assert second.json()["skipped_duplicates"] == 1
    relay = client.get("/api/admin/relay", headers=admin)
    assert relay.status_code == 200
    assert relay.json()["running"] is False
    restart = client.post("/api/admin/relay/restart", headers=admin)
    assert restart.status_code == 200
