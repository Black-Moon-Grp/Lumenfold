"""Regression tests for the third review."""

import io
import json
import logging
import socket
from pathlib import Path

from lumenfold.leakguard import install_log_filter, redact


def test_r3_child_logger_redacts_ipv4_ipv6_and_mapped():
    install_log_filter()
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    root = logging.getLogger()
    root.addHandler(handler)
    logger = logging.getLogger("lumenfold")
    previous = logger.level
    logger.setLevel(logging.INFO)
    try:
        logger.info("8.8.8.8")
        logger.info("2001:db8::1")
        logger.info("::ffff:127.0.0.1")
    finally:
        logger.setLevel(previous)
        root.removeHandler(handler)
    text = stream.getvalue()
    assert "8.8.8.8" not in text
    assert "2001:db8::1" not in text
    assert "127.0.0.1" not in text
    assert ".0.0.1" not in text
    assert text.count("[redacted-ip]") == 3


def test_r4_uvicorn_access_formatter_keeps_its_arguments():
    from uvicorn.logging import AccessFormatter

    install_log_filter()
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(
        AccessFormatter(
            '%(levelprefix)s %(client_addr)s - "%(request_line)s" %(status_code)s',
            use_colors=False,
        )
    )
    logger = logging.getLogger("uvicorn.access")
    previous_level = logger.level
    previous_propagate = logger.propagate
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.addHandler(handler)
    try:
        for client in ("8.8.8.8:41234", "2001:db8::1:41234", "::ffff:127.0.0.1:41234"):
            logger.info('%s - "%s %s HTTP/%s" %d', client, "GET", "/healthz", "1.1", 200)
    finally:
        logger.removeHandler(handler)
        logger.setLevel(previous_level)
        logger.propagate = previous_propagate
    text = stream.getvalue()
    assert "Traceback" not in text
    assert "ValueError" not in text
    assert "not enough values to unpack" not in text
    assert text.count("[redacted-ip]") == 3
    assert 'GET /healthz HTTP/1.1' in text
    assert "200" in text
    assert "8.8.8.8" not in text
    assert "2001:db8::1" not in text
    assert "127.0.0.1" not in text
    assert ".0.0.1" not in text


def test_r3_mapped_ipv4_is_redacted_completely():
    assert redact("::ffff:127.0.0.1") == "[redacted-ip]"
    assert redact("[::ffff:10.1.2.3]") == "[redacted-ip]"
    assert ".0.0.1" not in redact("peer ::ffff:127.0.0.1 done")


def test_r3_test_and_speed_dial_the_validated_ip(client, admin, tmp_path, monkeypatch):
    answers = {"probe.example": "1.2.3.4"}
    real = socket.getaddrinfo

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == "probe.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (answers[host], 0))]
        return real(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    link = "trojan://secretvalue123@probe.example:443?security=tls#probe"
    imported = client.post("/api/admin/exits/import", json={"text": link}, headers=admin)
    assert imported.json()["published"] == 1, imported.text
    exit_id = next(
        item["id"] for item in client.get("/api/admin/exits", headers=admin).json()["exits"] if item["alias"] == "probe"
    )
    binary = tmp_path / "xray"
    binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    binary.chmod(0o755)
    client.app.state.settings.xray_bin = str(binary)
    seen: list[str] = []

    async def fake_exec(*args, **kwargs):
        seen.append(Path(args[3]).read_text(encoding="utf-8"))
        raise OSError("stopped before dial")

    monkeypatch.setattr("lumenfold.health.asyncio.create_subprocess_exec", fake_exec)

    speed = client.post(f"/api/admin/exits/{exit_id}/speed", headers=admin)
    assert speed.status_code == 200, speed.text
    assert seen
    address = json.loads(seen[-1])["outbounds"][0]["settings"]["servers"][0]["address"]
    assert address == "1.2.3.4"

    seen.clear()
    tested = client.post(f"/api/admin/exits/{exit_id}/test", headers=admin)
    assert tested.status_code == 200, tested.text
    assert seen
    address = json.loads(seen[-1])["outbounds"][0]["settings"]["servers"][0]["address"]
    assert address == "1.2.3.4"
    assert "probe.example" not in address

    answers["probe.example"] = "127.0.0.1"
    seen.clear()
    blocked_speed = client.post(f"/api/admin/exits/{exit_id}/speed", headers=admin)
    assert blocked_speed.json()["error_code"] == "blocked_address"
    blocked_test = client.post(f"/api/admin/exits/{exit_id}/test", headers=admin)
    assert blocked_test.json()["error_code"] == "blocked_address"
    assert seen == []
