"""Shared fixtures. Each test gets a private database and an offline prober."""

import os

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("LUMENFOLD_TESTING", "1")


@pytest.fixture
def app(tmp_path, monkeypatch):
    db_path = tmp_path / "lumenfold.db"
    monkeypatch.setenv("LUMENFOLD_TESTING", "1")
    monkeypatch.setenv("LUMENFOLD_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("LUMENFOLD_DATABASE_URL", f"sqlite+aiosqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("LUMENFOLD_JWT_SECRET", "j" * 32)
    monkeypatch.setenv("LUMENFOLD_FERNET_KEY", "f" * 32)
    monkeypatch.setenv("LUMENFOLD_ADMIN_USER", "admin")
    monkeypatch.setenv("LUMENFOLD_ADMIN_PASSWORD", "Correct-Horse-Battery")
    monkeypatch.setenv("LUMENFOLD_PBKDF2_ITERATIONS", "1000")
    monkeypatch.setenv("LUMENFOLD_PROBE_LIVE", "0")
    monkeypatch.setenv("LUMENFOLD_XRAY_BIN", str(tmp_path / "missing-xray"))
    monkeypatch.setenv("LUMENFOLD_RELAY_PORT", "4430")
    from lumenfold.config import get_settings

    get_settings.cache_clear()
    from lumenfold.main import create_app

    return create_app()


@pytest.fixture
def client(app):
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def admin(client):
    response = client.post(
        "/api/admin/login",
        json={"username": "admin", "password": "Correct-Horse-Battery"},
    )
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": response.json()["csrf_token"]}
