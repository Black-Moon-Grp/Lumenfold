"""Local CLI state. Only the person's relay token and sanitized exit metadata."""

from __future__ import annotations

import json
import os
from pathlib import Path

ALLOWED_EXIT = ("id", "alias", "location", "status", "latency_ms")
ALLOWED_STATE = (
    "server_url",
    "token",
    "session_id",
    "relay_port",
    "relay_password",
    "tls",
    "relay_pins",
    "device_id",
    "selected_exit_id",
    "exits",
)


def sanitize_exit(raw: dict) -> dict:
    return {key: raw.get(key) for key in ALLOWED_EXIT}


def sanitize_state(raw: dict) -> dict:
    state = {key: raw.get(key) for key in ALLOWED_STATE if key in raw}
    if "exits" in state and isinstance(state["exits"], list):
        state["exits"] = [sanitize_exit(item) for item in state["exits"] if isinstance(item, dict)]
    return state


def state_path(home: Path | None = None) -> Path:
    root = home or Path.home()
    return root / ".config" / "lumenfold" / "cli-state.json"


def load_state(home: Path | None = None) -> dict:
    path = state_path(home)
    if not path.is_file():
        return {}
    try:
        return sanitize_state(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError):
        return {}


def save_state(state: dict, home: Path | None = None) -> Path:
    path = state_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(sanitize_state(state), indent=2), encoding="utf-8")
    if os.name != "nt":
        path.chmod(0o600)
    return path
