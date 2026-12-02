import json

from cli.shell_env import disable, enable
from cli.state import sanitize_state


def test_shell_toggle_writes_and_removes_proxy_env(tmp_path):
    script = enable(tmp_path, 10822, 10821)
    text = script.read_text(encoding="utf-8")
    assert "http_proxy=http://127.0.0.1:10822" in text
    assert "all_proxy=socks5://127.0.0.1:10821" in text
    assert "no_proxy=localhost,127.0.0.1,.ir" in text
    bashrc = (tmp_path / ".bashrc").read_text(encoding="utf-8")
    assert "proxy-env.sh" in bashrc
    disable(tmp_path)
    assert not script.exists()
    assert "proxy-env.sh" not in (tmp_path / ".bashrc").read_text(encoding="utf-8")


def test_cli_state_drops_upstream_fields(tmp_path):
    saved = sanitize_state(
        {
            "server_url": "http://relay.example:8741",
            "token": "lf_example",
            "exits": [{"id": 1, "alias": "Frankfurt", "address": "198.51.100.23", "password": "secret"}],
            "raw_link": "vless://secret",
        }
    )
    assert "raw_link" not in saved
    assert "address" not in saved["exits"][0]
    blob = json.dumps(saved)
    assert "198.51.100.23" not in blob
    assert "vless://" not in blob
