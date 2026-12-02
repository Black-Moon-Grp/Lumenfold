#!/usr/bin/env python3
"""Run the pinned Xray binary against generated Lumenfold configs.

`xray run -test` must accept the server config and a client config whose
pinnedPeerCertSha256 is a hex string. A Base64 array and allowInsecure must
be rejected. A live handshake with the wrong pin must not tunnel.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server"))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from lumenfold.xraycfg import BuiltExit, BuiltUser, build_client_config, build_server_config  # noqa: E402

PIN = "ab" * 32
PASSWORD = "relay-session-password"
EMAIL = "u1.s1@relay.local"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _run_test(binary: str, config: dict, directory: Path, name: str) -> subprocess.CompletedProcess[str]:
    path = directory / name
    path.write_text(json.dumps(config), encoding="utf-8")
    env = os.environ.copy()
    assets = os.environ.get("XRAY_LOCATION_ASSET", "")
    if assets:
        env["XRAY_LOCATION_ASSET"] = assets
    return subprocess.run(
        [binary, "run", "-test", "-c", str(path)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def _generated() -> tuple[dict, dict]:
    outbound = {
        "protocol": "trojan",
        "settings": {"servers": [{"address": "1.2.3.4", "port": 443, "password": "upstream-secret"}]},
        "streamSettings": {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {"serverName": "example.com"},
        },
    }
    server = build_server_config(
        listen="127.0.0.1",
        relay_port=4430,
        api_port=10085,
        tls=False,
        cert_file="",
        key_file="",
        conn_limit=32,
        exits=[BuiltExit(1, outbound)],
        users=[BuiltUser(EMAIL, PASSWORD, "exit-1")],
    )
    client = build_client_config(
        relay_host="relay.example",
        relay_port=443,
        password=PASSWORD,
        socks_port=10821,
        http_port=10822,
        tls=True,
        geo_assets=True,
        pin_sha256=[PIN],
    )
    pin_value = client["outbounds"][0]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"]
    if pin_value != PIN or not isinstance(pin_value, str):
        raise SystemExit(f"generated pin is not a hex string: {pin_value!r}")
    return server, client


def _certificate(directory: Path) -> tuple[Path, Path, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "relay.example")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=2))
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "cert.pem"
    key_path = directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path, cert.fingerprint(hashes.SHA256()).hex()


def _socks_attempt(port: int) -> None:
    try:
        with socket.create_connection(("127.0.0.1", port), 2) as sock:
            sock.sendall(b"\x05\x01\x00")
            sock.settimeout(2)
            sock.recv(2)
            sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("1.1.1.1") + (443).to_bytes(2, "big"))
            try:
                sock.recv(16)
            except TimeoutError:
                pass
    except OSError:
        pass


def _start(binary: str, config: dict, directory: Path, name: str) -> tuple[subprocess.Popen[str], Path]:
    path = directory / name
    log_path = directory / f"{name}.log"
    config = json.loads(json.dumps(config))
    config["log"] = {"loglevel": "info", "access": "none", "error": str(log_path)}
    path.write_text(json.dumps(config), encoding="utf-8")
    env = os.environ.copy()
    assets = os.environ.get("XRAY_LOCATION_ASSET", "")
    if assets:
        env["XRAY_LOCATION_ASSET"] = assets
    proc = subprocess.Popen(  # noqa: S603
        [binary, "run", "-c", str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    return proc, log_path


def _stop(proc: subprocess.Popen[str] | None) -> str:
    if proc is None or proc.poll() is not None:
        if proc is None:
            return ""
        out, err = proc.communicate(timeout=2)
        return (out or "") + (err or "")
    proc.terminate()
    try:
        out, err = proc.communicate(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate(timeout=3)
    return (out or "") + (err or "")


def _wait_port(port: int, proc: subprocess.Popen[str]) -> None:
    deadline = time.time() + 4
    while time.time() < deadline:
        if proc.poll() is not None:
            raise SystemExit(f"xray exited {proc.returncode} before port {port} opened")
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise SystemExit(f"port {port} did not open")


def _log_text(path: Path) -> str:
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def _live(binary: str, directory: Path, cert: Path, key: Path, pin: str) -> None:
    relay_port = _free_port()
    api_port = _free_port()
    socks_port = _free_port()
    server = build_server_config(
        listen="127.0.0.1",
        relay_port=relay_port,
        api_port=api_port,
        tls=True,
        cert_file=str(cert),
        key_file=str(key),
        conn_limit=8,
        exits=[],
        users=[BuiltUser(EMAIL, PASSWORD, None)],
    )
    server_proc, _server_log = _start(binary, server, directory, "live-server.json")
    try:
        _wait_port(relay_port, server_proc)
        wrong = build_client_config(
            relay_host="relay.example",
            relay_port=relay_port,
            password=PASSWORD,
            socks_port=socks_port,
            http_port=_free_port(),
            tls=True,
            geo_assets=False,
            pin_sha256=["00" * 32],
        )
        wrong["outbounds"][0]["settings"]["servers"][0]["address"] = "127.0.0.1"
        wrong_proc, wrong_log = _start(binary, wrong, directory, "live-wrong.json")
        try:
            _wait_port(socks_port, wrong_proc)
            _socks_attempt(socks_port)
            time.sleep(1.0)
            wrong_text = _log_text(wrong_log)
            if "tunneling request" in wrong_text:
                raise SystemExit("wrong pin was accepted; the client tunneled the request")
        finally:
            _stop(wrong_proc)
        right = build_client_config(
            relay_host="relay.example",
            relay_port=relay_port,
            password=PASSWORD,
            socks_port=socks_port,
            http_port=_free_port(),
            tls=True,
            geo_assets=False,
            pin_sha256=[pin],
        )
        right["outbounds"][0]["settings"]["servers"][0]["address"] = "127.0.0.1"
        right_proc, right_log = _start(binary, right, directory, "live-right.json")
        try:
            _wait_port(socks_port, right_proc)
            deadline = time.time() + 4
            while time.time() < deadline:
                _socks_attempt(socks_port)
                if "tunneling request" in _log_text(right_log):
                    return
                time.sleep(0.2)
            raise SystemExit("correct pin did not tunnel; log was:\n" + _log_text(right_log))
        finally:
            _stop(right_proc)
    finally:
        _stop(server_proc)


def main() -> None:
    binary = os.environ.get("XRAY_BIN", "")
    if not binary or not Path(binary).is_file():
        raise SystemExit("XRAY_BIN must point at the pinned xray binary")
    with tempfile.TemporaryDirectory(prefix="lumenfold-xray-") as raw:
        directory = Path(raw)
        server, client = _generated()
        server_check = _run_test(binary, server, directory, "server.json")
        if server_check.returncode != 0:
            raise SystemExit(f"server config failed xray run -test\n{server_check.stderr}\n{server_check.stdout}")
        client_check = _run_test(binary, client, directory, "client.json")
        if client_check.returncode != 0:
            raise SystemExit(f"client config failed xray run -test\n{client_check.stderr}\n{client_check.stdout}")
        broken = json.loads(json.dumps(client))
        broken["outbounds"][0]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"] = [PIN]
        array_check = _run_test(binary, broken, directory, "array.json")
        if array_check.returncode == 0:
            raise SystemExit("a Base64-style pin array was accepted")
        insecure = json.loads(json.dumps(client))
        insecure["outbounds"][0]["streamSettings"]["tlsSettings"]["allowInsecure"] = True
        insecure_check = _run_test(binary, insecure, directory, "insecure.json")
        if insecure_check.returncode == 0:
            raise SystemExit("allowInsecure was accepted")
        cert, key, pin = _certificate(directory)
        _live(binary, directory, cert, key, pin)
    print("xray run -test accepted the generated server and client configs")
    print("a pin array and allowInsecure were rejected")
    print("a wrong pin failed closed and the matching pin tunneled")


if __name__ == "__main__":
    main()
