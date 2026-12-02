"""Connection probes. Error codes are fixed strings; hostnames are never returned."""

from __future__ import annotations

import asyncio
import copy
import json
import os
import shutil
import socket
import ssl
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from lumenfold.config import Settings
from lumenfold.netguard import (
    outbound_host,
    plaintext_public_rejection,
    resolve_destination,
    rewrite_outbound_address,
)


@dataclass
class ProbeTarget:
    host: str
    port: int
    security: str = "none"
    server_name: str = ""


@dataclass
class ProbeResult:
    ok: bool
    latency_ms: float | None
    error_code: str | None
    stage: str
    stages: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class SpeedResult:
    ok: bool
    download_bps: float | None
    upload_bps: float | None
    error_code: str | None


def resolve_xray_bin(settings: Settings) -> str | None:
    candidate = (settings.xray_bin or "").strip()
    if candidate and Path(candidate).is_file():
        return candidate
    found = shutil.which(candidate or "xray")
    return found


def _result(ok: bool, stage: str, latency_ms: float | None = None, error_code: str | None = None) -> ProbeResult:
    return ProbeResult(
        ok=ok,
        latency_ms=latency_ms if ok else None,
        error_code=None if ok else (error_code or "tcp_failed"),
        stage=stage,
        stages=[{"name": stage, "ok": ok}],
    )


class Prober:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.force: dict[tuple[str, int], bool] | None = None

    async def probe(self, target: ProbeTarget) -> ProbeResult:
        resolved = resolve_destination(target.host, self.settings.probe_allowlist)
        if resolved.error or not resolved.addresses:
            return _result(False, "policy", error_code=resolved.error or "blocked_address")
        dial_host = resolved.addresses[0]
        if self.force is not None:
            if (target.host, target.port) in self.force:
                ok = self.force[(target.host, target.port)]
            elif ("*", target.port) in self.force:
                ok = self.force[("*", target.port)]
            else:
                ok = True
            return _result(ok, "tcp", 21.0 if ok else None, "tcp_timeout")
        if not self.settings.probe_live:
            ok = target.port != 1 and not target.host.startswith("dead")
            return _result(ok, "tcp", 18.0 if ok else None, "tcp_timeout")
        return await tcp_tls_probe(
            target,
            self.settings.probe_timeout_sec,
            dial_host=dial_host,
            insecure_tls=self.settings.probe_insecure_tls,
        )


async def tcp_tls_probe(
    target: ProbeTarget,
    timeout: float,
    *,
    dial_host: str | None = None,
    insecure_tls: bool = False,
) -> ProbeResult:
    started = time.perf_counter()
    connect_host = dial_host or target.host
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(connect_host, target.port),
            timeout=timeout,
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        del reader
    except Exception:
        return _result(False, "tcp", error_code="tcp_failed")
    latency = (time.perf_counter() - started) * 1000
    if target.security != "tls":
        stages = [{"name": "tcp", "ok": True}]
        if target.security == "reality":
            stages.append({"name": "reality", "ok": True, "note": "handshake_requires_xray"})
        return ProbeResult(True, latency, None, "tcp", stages)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if insecure_tls:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    else:
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_default_certs()
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                connect_host,
                target.port,
                ssl=context,
                server_hostname=target.server_name or target.host,
            ),
            timeout=timeout,
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    except Exception:
        return ProbeResult(
            False,
            None,
            "tls_failed",
            "tls",
            [{"name": "tcp", "ok": True}, {"name": "tls", "ok": False}],
        )
    return ProbeResult(
        True,
        latency,
        None,
        "tls",
        [{"name": "tcp", "ok": True}, {"name": "tls", "ok": True}],
    )


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _write_private(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(payload).encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def _dial_outbound(settings: Settings, outbound: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """Resolve the stored host and return a copy that dials only that IP."""
    host = outbound_host(outbound)
    resolved = resolve_destination(host, settings.probe_allowlist)
    if resolved.error or not resolved.addresses:
        return None, resolved.error or "blocked_address"
    dial = copy.deepcopy(outbound)
    rewrite_outbound_address(dial, resolved.addresses[0], host)
    rejected = plaintext_public_rejection(dial, resolved.addresses[0])
    if rejected:
        return None, rejected
    return dial, None


async def _spawn_socks(settings: Settings, outbound: dict[str, Any]) -> tuple[asyncio.subprocess.Process | None, int, Path, str | None]:
    dial, blocked = _dial_outbound(settings, outbound)
    if blocked or dial is None:
        return None, 0, Path(), blocked or "blocked_address"
    binary = resolve_xray_bin(settings)
    if not binary:
        return None, 0, Path(), "xray_unavailable"
    port = _free_port()
    dial["tag"] = "probe-out"
    outbound = dial
    config = {
        "log": {"loglevel": "none"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [outbound],
    }
    path = settings.data_path() / "probes" / f"probe-{port}.json"
    _write_private(path, config)
    env = os.environ.copy()
    if settings.xray_assets_dir:
        env["XRAY_LOCATION_ASSET"] = settings.xray_assets_dir
    try:
        proc = await asyncio.create_subprocess_exec(
            binary,
            "run",
            "-c",
            str(path),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            env=env,
        )
    except OSError:
        path.unlink(missing_ok=True)
        return None, 0, path, "xray_unavailable"
    return proc, port, path, None


async def _stop_proc(proc: asyncio.subprocess.Process | None) -> None:
    if proc is None or proc.returncode is not None:
        return
    proc.terminate()
    try:
        await asyncio.wait_for(proc.wait(), timeout=2)
    except Exception:
        proc.kill()


async def http_probe(settings: Settings, outbound: dict[str, Any], url: str = "https://www.gstatic.com/generate_204") -> ProbeResult:
    proc, port, path, error = await _spawn_socks(settings, outbound)
    if error:
        return _result(False, "http", error_code=error)
    try:
        import httpx

        deadline = time.perf_counter() + 4
        while time.perf_counter() < deadline:
            if proc and proc.returncode is not None:
                return _result(False, "http", error_code="http_failed")
            try:
                async with httpx.AsyncClient(
                    proxy=f"socks5://127.0.0.1:{port}",
                    timeout=8.0,
                    verify=not settings.probe_insecure_tls,
                ) as client:
                    started = time.perf_counter()
                    response = await client.get(url)
                    latency = (time.perf_counter() - started) * 1000
                    if response.status_code < 500:
                        return ProbeResult(True, latency, None, "http", [{"name": "http", "ok": True}])
                    return _result(False, "http", error_code="http_failed")
            except Exception:
                await asyncio.sleep(0.15)
        return _result(False, "http", error_code="http_failed")
    finally:
        await _stop_proc(proc)
        if path:
            path.unlink(missing_ok=True)


async def measure_speed(
    settings: Settings,
    outbound: dict[str, Any],
    download_url: str = "https://speed.cloudflare.com/__down?bytes=500000",
    upload_url: str = "https://speed.cloudflare.com/__up",
) -> SpeedResult:
    proc, port, path, error = await _spawn_socks(settings, outbound)
    if error:
        return SpeedResult(False, None, None, error)
    try:
        import httpx

        await asyncio.sleep(0.3)
        async with httpx.AsyncClient(
            proxy=f"socks5://127.0.0.1:{port}",
            timeout=20.0,
            verify=not settings.probe_insecure_tls,
        ) as client:
            started = time.perf_counter()
            downloaded = 0
            async with client.stream("GET", download_url) as response:
                response.raise_for_status()
                async for chunk in response.aiter_bytes():
                    downloaded += len(chunk)
            elapsed = max(time.perf_counter() - started, 0.001)
            download_bps = downloaded / elapsed
            payload = b"x" * 200_000
            started = time.perf_counter()
            up = await client.post(upload_url, content=payload)
            up.raise_for_status()
            upload_bps = len(payload) / max(time.perf_counter() - started, 0.001)
            return SpeedResult(True, download_bps, upload_bps, None)
    except Exception:
        return SpeedResult(False, None, None, "speed_failed")
    finally:
        await _stop_proc(proc)
        if path:
            path.unlink(missing_ok=True)
