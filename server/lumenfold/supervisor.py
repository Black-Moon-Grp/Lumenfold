"""Supervise the local Xray process. Config files are mode 0600 and never served."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path
from typing import Any

from lumenfold.config import Settings
from lumenfold.health import resolve_xray_bin

logger = logging.getLogger("lumenfold.supervisor")


class XraySupervisor:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.proc: asyncio.subprocess.Process | None = None
        self.state = "idle"
        self.restarts = 0
        self.last_error_code: str | None = None
        self._backoff = 1.0
        self._stop = False
        self._config: dict[str, Any] | None = None

    @property
    def config_path(self) -> Path:
        return self.settings.data_path() / "xray.json"

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.returncode is None

    def status(self) -> dict[str, Any]:
        return {
            "running": self.running,
            "state": "running" if self.running else self.state,
            "restarts": self.restarts,
            "relay_port": self.settings.relay_port,
            "tls": bool(self.settings.relay_tls),
            "last_error_code": self.last_error_code,
        }

    def write_config(self, config: dict[str, Any]) -> None:
        path = self.config_path
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(config).encode("utf-8")
        temporary = path.with_suffix(".json.tmp")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
        os.replace(temporary, path)
        os.chmod(path, 0o600)
        self._config = config

    async def apply(self) -> None:
        if self.settings.testing:
            self.state = "idle"
            return
        await self.restart()

    async def restart(self) -> None:
        if self.settings.testing:
            self.state = "idle"
            return
        await self.stop()
        await self.start()

    async def start(self) -> None:
        if self.settings.testing:
            self.state = "idle"
            return
        binary = resolve_xray_bin(self.settings)
        if not binary:
            self.state = "missing"
            self.last_error_code = "xray_missing"
            logger.warning("Xray binary is not available; relay data plane is idle")
            return
        if not self.config_path.is_file():
            self.state = "idle"
            self.last_error_code = "config_missing"
            return
        env = os.environ.copy()
        if self.settings.xray_assets_dir:
            env["XRAY_LOCATION_ASSET"] = self.settings.xray_assets_dir
        kwargs: dict[str, Any] = {}
        if os.name != "nt":
            kwargs["start_new_session"] = True
        test = await asyncio.create_subprocess_exec(
            binary,
            "run",
            "-test",
            "-c",
            str(self.config_path),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        _, err = await test.communicate()
        if test.returncode != 0:
            self.state = "failed"
            self.last_error_code = "config_test_failed"
            logger.error("Xray config test failed: %s", (err or b"")[:400].decode("utf-8", errors="replace"))
            return
        self.proc = await asyncio.create_subprocess_exec(
            binary,
            "run",
            "-c",
            str(self.config_path),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            **kwargs,
        )
        await asyncio.sleep(0.4)
        if self.proc.returncode is not None:
            self.state = "failed"
            self.last_error_code = "start_failed"
            if self.proc.stderr:
                message = (await self.proc.stderr.read())[:400].decode("utf-8", errors="replace")
                logger.error("Xray exited during start: %s", message)
            return
        self.state = "running"
        self.last_error_code = None
        logger.info("Xray relay is listening on port %s", self.settings.relay_port)

    async def stop(self) -> None:
        proc = self.proc
        self.proc = None
        if proc is None or proc.returncode is not None:
            if self.state == "running":
                self.state = "stopped"
            return
        proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(), timeout=3)
        except Exception:
            proc.kill()
        self.state = "stopped"

    async def watchdog(self) -> None:
        stable = 0.0
        while not self._stop:
            await asyncio.sleep(1.0)
            if self.settings.testing:
                continue
            if self.proc is None:
                continue
            if self.proc.returncode is None:
                stable += 1.0
                if stable >= 60:
                    self._backoff = 1.0
                continue
            stable = 0.0
            self.restarts += 1
            self.state = "failed"
            self.last_error_code = "crashed"
            logger.warning("Xray exited; restarting in %.0fs", self._backoff)
            await asyncio.sleep(self._backoff)
            self._backoff = min(self._backoff * 2, 30.0)
            await self.start()

    def request_stop(self) -> None:
        self._stop = True
