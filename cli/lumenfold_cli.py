#!/usr/bin/env python3
"""Headless Lumenfold client for Linux, macOS, and Windows.

The local Xray config is built from the relay address you typed and a
relay-issued session password. Upstream share links are not accepted here.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server"))

from cli.shell_env import disable as disable_shell  # noqa: E402
from cli.shell_env import enable as enable_shell  # noqa: E402
from cli.state import load_state, sanitize_exit, save_state  # noqa: E402
from lumenfold.xraycfg import build_client_config, build_singbox_config  # noqa: E402

SOCKS_PORT = int(os.environ.get("LUMENFOLD_SOCKS_PORT", "10821"))
HTTP_PORT = int(os.environ.get("LUMENFOLD_HTTP_PORT", "10822"))


def _request(method: str, url: str, token: str, payload: dict | None = None) -> tuple[int, dict]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            body = response.read().decode("utf-8")
            return response.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {"detail": "Request failed"}
        if not isinstance(parsed, dict):
            parsed = {"detail": "Request failed"}
        return exc.code, parsed


def _api(state: dict, method: str, path: str, payload: dict | None = None) -> dict:
    base = str(state.get("server_url", "")).rstrip("/")
    status, body = _request(method, base + path, str(state.get("token", "")), payload)
    if status >= 400:
        detail = body.get("detail") if isinstance(body.get("detail"), str) else "Request failed"
        raise SystemExit(f"{detail}")
    return body


def _require(state: dict) -> None:
    if not state.get("server_url") or not state.get("token"):
        raise SystemExit("Run `lumenfold login` first.")


def _device(state: dict) -> str:
    if not state.get("device_id"):
        state["device_id"] = f"cli-{uuid.uuid4().hex[:12]}"
    return str(state["device_id"])


def _open_session(state: dict) -> dict:
    _require(state)
    body = _api(state, "POST", "/api/v1/client/session", {"device_id": _device(state)})
    state["session_id"] = body.get("session_id")
    state["relay_port"] = body.get("relay_port")
    state["relay_password"] = body.get("relay_password")
    state["tls"] = bool(body.get("tls"))
    state["relay_pins"] = [str(item) for item in body.get("relay_pins") or [] if isinstance(item, str)]
    state["exits"] = [sanitize_exit(item) for item in body.get("exits") or [] if isinstance(item, dict)]
    save_state(state)
    return body


def _config_file() -> Path:
    path = Path.home() / ".config" / "lumenfold" / "client-xray.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _pid_file() -> Path:
    return Path.home() / ".config" / "lumenfold" / "xray.pid"


def _tun_pid_file() -> Path:
    return Path.home() / ".config" / "lumenfold" / "tun.pid"


def stop_pid_file(pid_path: Path) -> None:
    if not pid_path.is_file():
        return
    try:
        pid = int(pid_path.read_text(encoding="utf-8").strip())
        os.kill(pid, 15)
    except (OSError, ValueError):
        pass
    pid_path.unlink(missing_ok=True)


def _check_server(url: str) -> str:
    parsed = urllib.request.urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise SystemExit("Server URL must be http or https.")
    return url.rstrip("/")


def cmd_login(args: argparse.Namespace) -> None:
    state = load_state()
    state["server_url"] = _check_server(args.server)
    state["token"] = args.token.strip()
    _open_session(state)
    print(f"Signed in. {len(state.get('exits') or [])} exit(s) published.")


def cmd_exits(_: argparse.Namespace) -> None:
    state = load_state()
    _require(state)
    body = _api(state, "GET", "/api/v1/client/exits")
    exits = [sanitize_exit(item) for item in body.get("exits") or [] if isinstance(item, dict)]
    state["exits"] = exits
    save_state(state)
    if not exits:
        print("No exits are published yet.")
        return
    for item in exits:
        latency = item.get("latency_ms")
        shown = "—" if latency is None else f"{round(float(latency))} ms"
        print(f"{item.get('id')}\t{item.get('alias')}\t{item.get('location')}\t{item.get('status')}\trelay {shown}")


def _spawn(state: dict, exit_id: int) -> None:
    host = urllib.request.urlparse(str(state["server_url"])).hostname or ""
    if not host:
        raise SystemExit("The relay address has no host.")
    _api(state, "POST", "/api/v1/client/select", {"session_id": state["session_id"], "exit_id": exit_id})
    config = build_client_config(
        relay_host=host,
        relay_port=int(state["relay_port"]),
        password=str(state["relay_password"]),
        socks_port=SOCKS_PORT,
        http_port=HTTP_PORT,
        tls=bool(state.get("tls")),
        pin_sha256=list(state.get("relay_pins") or []),
    )
    path = _config_file()
    path.write_text(json.dumps(config), encoding="utf-8")
    if os.name != "nt":
        path.chmod(0o600)
    binary = os.environ.get("XRAY_BIN", "xray.exe" if os.name == "nt" else "xray")
    env = os.environ.copy()
    proc = subprocess.Popen(  # noqa: S603
        [binary, "run", "-c", str(path)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    _pid_file().write_text(str(proc.pid), encoding="utf-8")
    state["selected_exit_id"] = exit_id
    save_state(state)


def _start_tun() -> str:
    home = Path.home() / ".config" / "lumenfold"
    home.mkdir(parents=True, exist_ok=True)
    sing = home / "tun-singbox.json"
    sing.write_text(json.dumps(build_singbox_config(socks_port=SOCKS_PORT)), encoding="utf-8")
    if os.name != "nt":
        sing.chmod(0o600)
    for binary, args in (
        ("sing-box", ["run", "-c", str(sing)]),
        ("tun2socks", ["-device", "tun://lumenfold", "-proxy", f"socks5://127.0.0.1:{SOCKS_PORT}"]),
    ):
        try:
            proc = subprocess.Popen([binary, *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # noqa: S603
        except OSError:
            continue
        _tun_pid_file().write_text(str(proc.pid), encoding="utf-8")
        return binary
    return ""


def _stop_process() -> None:
    stop_pid_file(_pid_file())
    stop_pid_file(_tun_pid_file())
    config = _config_file()
    if config.is_file():
        config.unlink()


def cmd_connect(args: argparse.Namespace) -> None:
    state = load_state()
    if not state.get("session_id"):
        _open_session(state)
    _stop_process()
    _spawn(state, args.exit)
    print(f"Exit {args.exit} is selected. SOCKS 127.0.0.1:{SOCKS_PORT}  HTTP 127.0.0.1:{HTTP_PORT}")
    if args.mode == "system":
        print("System proxy changes are applied by the graphical client. This CLI leaves ports open for split routing.")
    if args.mode == "tun":
        started = _start_tun()
        if not started:
            raise SystemExit(
                "TUN mode needs sing-box or tun2socks on PATH, and permission to create a tun device. "
                "Split mode is still running on the local ports. See docs/PLATFORMS.md."
            )
        print(f"TUN helper: {started}. Private addresses and .ir names stay direct; other traffic uses the local Xray.")


def cmd_disconnect(_: argparse.Namespace) -> None:
    state = load_state()
    if state.get("session_id") and state.get("token"):
        try:
            _api(state, "POST", "/api/v1/client/logout", {"session_id": state["session_id"]})
        except SystemExit:
            pass
    state.pop("session_id", None)
    state.pop("relay_password", None)
    state.pop("selected_exit_id", None)
    save_state(state)
    _stop_process()
    print("Disconnected.")


def cmd_shell(args: argparse.Namespace) -> None:
    if args.value == "on":
        enable_shell(Path.home(), HTTP_PORT, SOCKS_PORT)
        print("Shell traffic will use the local proxy in new terminals. .ir stays direct.")
    else:
        disable_shell(Path.home())
        print("Shell proxy snippet removed.")


def _timed_get(url: str) -> tuple[bool, int, int]:
    proxy = urllib.request.ProxyHandler(
        {"http": f"http://127.0.0.1:{HTTP_PORT}", "https": f"http://127.0.0.1:{HTTP_PORT}"}
    )
    opener = urllib.request.build_opener(proxy)
    started = time.perf_counter()
    try:
        with opener.open(url, timeout=25) as response:
            total = 0
            while True:
                chunk = response.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
            elapsed = max(time.perf_counter() - started, 0.001)
            return True, int(elapsed * 1000), total
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError):
        return False, 0, 0


def cmd_ping(args: argparse.Namespace) -> None:
    state = load_state()
    exits = state.get("exits") or []
    targets = exits if args.all else [item for item in exits if int(item.get("id", -1)) == args.exit]
    if not targets:
        raise SystemExit("No matching exit. Run `lumenfold exits` first.")
    if not _pid_file().is_file() and not args.all:
        for item in targets:
            latency = item.get("latency_ms")
            shown = "—" if latency is None else f"{round(float(latency))} ms"
            print(f"{item.get('id')}\t{item.get('alias')}\trelay {shown}\tlocal proxy is not running")
        return
    for item in targets:
        _spawn(state, int(item["id"]))
        time.sleep(0.4)
        ok, latency, _total = _timed_get("https://www.gstatic.com/generate_204")
        print(f"{item.get('id')}\t{item.get('alias')}\t{'ok' if ok else 'failed'}\t{latency} ms")


def cmd_speed(args: argparse.Namespace) -> None:
    state = load_state()
    if not state.get("session_id"):
        _open_session(state)
    _spawn(state, args.exit)
    time.sleep(0.4)
    ok, elapsed_ms, total = _timed_get("https://speed.cloudflare.com/__down?bytes=1000000")
    if not ok or elapsed_ms <= 0:
        raise SystemExit("Speed test did not complete.")
    mbps = (total * 8) / (elapsed_ms / 1000) / 1_000_000
    print(f"Exit {args.exit}: {mbps:.2f} Mb/s over {total} bytes")


def cmd_status(_: argparse.Namespace) -> None:
    state = load_state()
    running = _pid_file().is_file()
    print(f"server: {state.get('server_url') or '—'}")
    print(f"selected exit: {state.get('selected_exit_id') or '—'}")
    print(f"local proxy: {'running' if running else 'stopped'}")
    print(f"ports: socks {SOCKS_PORT}, http {HTTP_PORT}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="lumenfold", description="Lumenfold headless client")
    sub = parser.add_subparsers(dest="command", required=True)
    login = sub.add_parser("login")
    login.add_argument("--server", required=True)
    login.add_argument("--token", required=True)
    login.set_defaults(func=cmd_login)
    exits = sub.add_parser("exits")
    exits.set_defaults(func=cmd_exits)
    connect = sub.add_parser("connect")
    connect.add_argument("--exit", type=int, required=True)
    connect.add_argument("--mode", choices=("split", "system", "tun"), default="split")
    connect.set_defaults(func=cmd_connect)
    disconnect = sub.add_parser("disconnect")
    disconnect.set_defaults(func=cmd_disconnect)
    shell = sub.add_parser("shell")
    shell.add_argument("value", choices=("on", "off"))
    shell.set_defaults(func=cmd_shell)
    ping = sub.add_parser("ping")
    group = ping.add_mutually_exclusive_group(required=True)
    group.add_argument("--exit", type=int)
    group.add_argument("--all", action="store_true")
    ping.set_defaults(func=cmd_ping)
    speed = sub.add_parser("speed")
    speed.add_argument("--exit", type=int, required=True)
    speed.set_defaults(func=cmd_speed)
    status = sub.add_parser("status")
    status.set_defaults(func=cmd_status)
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
