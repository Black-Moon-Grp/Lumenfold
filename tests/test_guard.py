import logging

from lumenfold.db import to_sync_url
from lumenfold.leakguard import LeakRegistry, RedactionFilter, redact
from lumenfold.security import hash_password, hash_token, verify_password


def test_password_and_token_hashes():
    stored = hash_password("Correct-Horse-Battery", 1000)
    assert verify_password("Correct-Horse-Battery", stored)
    assert not verify_password("nope", stored)
    assert hash_token("lf_example") != "lf_example"


def test_sync_urls():
    assert to_sync_url("sqlite+aiosqlite:///tmp/app.db") == "sqlite:///tmp/app.db"
    assert to_sync_url("postgresql+asyncpg://user:pass@db/app") == "postgresql+psycopg://user:pass@db/app"


def test_redaction_filter_strips_uri_uuid_and_needles():
    registry = LeakRegistry()
    registry.observe(["198.51.100.23", "UpstreamSecretValue99"])
    from lumenfold.leakguard import set_active_registry

    set_active_registry(registry)
    record = logging.LogRecord(
        "lumenfold",
        logging.INFO,
        "",
        0,
        "saw %s",
        ("vless://aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee@198.51.100.23:443 UpstreamSecretValue99 bearer abc.def",),
        None,
    )
    assert RedactionFilter().filter(record) is True
    message = record.getMessage()
    assert "vless://" not in message
    assert "198.51.100.23" not in message
    assert "UpstreamSecretValue99" not in message
    assert "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee" not in message
    assert "lf_[redacted]" in redact("token lf_abcdefghijklmnopqrstuvwxyz")


def test_scanner_allow_list_and_needles():
    registry = LeakRegistry()
    registry.observe(["198.51.100.23", "PubkeyNeedleValue123456"])
    assert registry.inspect_json(
        {"id": 1, "alias": "Frankfurt", "location": "Unlisted", "status": "active", "latency_ms": 12.5}
    ) == []
    assert registry.inspect_json({"raw_link": "hidden"})
    assert registry.inspect_json({"alias": "198.51.100.23"})
    assert registry.inspect_text("trojan://secret@198.51.100.23:443")
