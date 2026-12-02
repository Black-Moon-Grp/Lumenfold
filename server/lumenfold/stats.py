"""Pull per-user counters from the Xray StatsService and enforce quota and expiry."""

from __future__ import annotations

import asyncio
import json
import logging

from lumenfold.accounts import apply_traffic, enforce_clock_limits
from lumenfold.config import Settings
from lumenfold.health import resolve_xray_bin
from lumenfold.relay import reconcile

logger = logging.getLogger("lumenfold.stats")


async def query_xray_stats(settings: Settings) -> dict | None:
    binary = resolve_xray_bin(settings)
    if not binary:
        return None
    try:
        proc = await asyncio.create_subprocess_exec(
            binary,
            "api",
            "statsquery",
            f"--server=127.0.0.1:{settings.xray_api_port}",
            "-pattern",
            "user>>>",
            "-reset",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=8)
    except (OSError, asyncio.TimeoutError):
        return None
    if proc.returncode != 0:
        return None
    try:
        payload = json.loads(stdout.decode("utf-8") or "{}")
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


async def run_stats_once(app, payload: dict | None | object = ...) -> list[int]:
    """Apply a stats snapshot, then drop expired or over-quota leases.

    Pass payload=None to skip the Xray query and only enforce the clock and the counters already stored.
    Omit payload to query the local Xray API.
    """
    settings = app.state.settings
    if payload is ...:
        payload = await query_xray_stats(settings)
    revoked: list[int] = []
    async with app.state.sessionmaker() as session:
        if isinstance(payload, dict):
            revoked.extend(await apply_traffic(session, _safe_totals(payload)))
        clock = await enforce_clock_limits(session)
        for uid in clock:
            if uid not in revoked:
                revoked.append(uid)
        if revoked:
            await reconcile(session, app)
    if revoked:
        logger.info("Dropped %s account(s) after quota or expiry", len(revoked))
    return revoked


def _safe_totals(payload: dict) -> dict[int, int]:
    from lumenfold.accounts import parse_user_traffic

    return parse_user_traffic(payload)
