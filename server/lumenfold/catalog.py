"""Exit catalog: import, quarantine, delete, and operator edits."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from lumenfold.config import Settings
from lumenfold.health import Prober, ProbeTarget, SpeedResult, http_probe, measure_speed
from lumenfold.leakguard import LeakRegistry, mask_host, safe_label
from lumenfold.models import ExitNode, SessionLease
from lumenfold.netguard import plaintext_public_rejection, resolve_destination
from lumenfold.parsers import REASON_TEXT, parse_bulk
from lumenfold.security import decrypt_text, encrypt_text, fingerprint


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _target_for(host: str, port: int, security: str, outbound: dict[str, Any]) -> ProbeTarget:
    stream = outbound.get("streamSettings") or {}
    tls = stream.get("tlsSettings") or {}
    reality = stream.get("realitySettings") or {}
    sni = tls.get("serverName") or reality.get("serverName") or host
    return ProbeTarget(host, port, security, sni)


def attach_fingerprints(text: str, parsed: list[tuple[int, Any]]) -> None:
    lines = text.splitlines()
    for line_no, item in parsed:
        raw = lines[line_no - 1].replace("\ufeff", "").replace("\u200b", "").strip()
        item.fingerprint = fingerprint(raw)


async def import_configs(
    session: AsyncSession,
    settings: Settings,
    prober: Prober,
    registry: LeakRegistry,
    text: str,
) -> dict[str, Any]:
    parsed, rejected = parse_bulk(text)
    attach_fingerprints(text, parsed)
    known = set((await session.scalars(select(ExitNode.fingerprint))).all())
    semaphore = asyncio.Semaphore(max(1, settings.probe_concurrency))
    report = {"imported": 0, "skipped_duplicates": 0, "published": 0, "quarantined": 0}

    async def _one(item_pair: tuple[int, Any]) -> ExitNode | None:
        _line, item = item_pair
        registry.observe(item.secrets)
        if item.fingerprint in known:
            report["skipped_duplicates"] += 1
            return None
        known.add(item.fingerprint)
        async with semaphore:
            result = await prober.probe(_target_for(item.host, item.port, item.security, item.outbound))
        status = "active" if result.ok else "quarantine"
        error = None if result.ok else result.error_code
        if result.ok:
            resolved = resolve_destination(item.host, settings.probe_allowlist)
            dial = resolved.addresses[0] if resolved.addresses else ""
            rejected = plaintext_public_rejection(item.outbound, dial) if dial else resolved.error
            if rejected:
                status = "quarantine"
                error = rejected
        node = ExitNode(
            alias=safe_label(item.name, "Unnamed exit", registry.needles),
            location="Unlisted",
            protocol=item.protocol,
            transport=item.transport,
            security=item.security,
            port=item.port,
            host_masked=mask_host(item.host),
            outbound_enc=encrypt_text(settings.fernet_key, json.dumps(item.outbound)),
            fingerprint=item.fingerprint,
            status=status,
            latency_ms=result.latency_ms,
            last_error=error,
            last_check_at=utcnow(),
            created_at=utcnow(),
        )
        report["imported"] += 1
        report["published" if status == "active" else "quarantined"] += 1
        return node

    nodes = await asyncio.gather(*[_one(pair) for pair in parsed])
    for node in nodes:
        if node is not None:
            session.add(node)
    await session.commit()
    report["rejected"] = [
        {"line": line, "reason": REASON_TEXT.get(code, "Malformed config")} for line, code in rejected
    ]
    return report


def _load_outbound(settings: Settings, node: ExitNode) -> dict[str, Any]:
    return json.loads(decrypt_text(settings.fernet_key, node.outbound_enc))


async def recheck(
    session: AsyncSession,
    settings: Settings,
    prober: Prober,
    *,
    only_id: int | None = None,
    restore_disabled: bool = False,
) -> dict[str, Any]:
    query = select(ExitNode)
    if only_id is not None:
        query = query.where(ExitNode.id == only_id)
    nodes = list((await session.scalars(query)).all())
    changed = 0
    for node in nodes:
        if node.status == "disabled" and not restore_disabled:
            continue
        try:
            outbound = _load_outbound(settings, node)
            target = _target_for(_host_from_outbound(outbound) or "invalid.invalid", node.port, node.security, outbound)
        except ValueError:
            node.status = "quarantine"
            node.last_error = "decrypt_failed"
            node.last_check_at = utcnow()
            changed += 1
            continue
        result = await prober.probe(target)
        new_status = "active" if result.ok else "quarantine"
        if node.status != new_status:
            changed += 1
        node.status = new_status
        node.latency_ms = result.latency_ms
        node.last_error = None if result.ok else result.error_code
        node.last_check_at = utcnow()
    await session.commit()
    return {"checked": len(nodes), "changed": changed}


def _host_from_outbound(outbound: dict[str, Any]) -> str:
    settings = outbound.get("settings") or {}
    vnext = (settings.get("vnext") or [{}])[0]
    servers = (settings.get("servers") or [{}])[0]
    return str(vnext.get("address") or servers.get("address") or "")


async def delete_exits(session: AsyncSession, ids: list[int]) -> int:
    if not ids:
        return 0
    await session.execute(update(SessionLease).where(SessionLease.exit_id.in_(ids)).values(exit_id=None))
    result = await session.execute(delete(ExitNode).where(ExitNode.id.in_(ids)))
    await session.commit()
    return int(result.rowcount or 0)


async def delete_by_status(session: AsyncSession, status: str) -> int:
    ids = list((await session.scalars(select(ExitNode.id).where(ExitNode.status == status))).all())
    return await delete_exits(session, ids)


async def update_labels(
    session: AsyncSession,
    registry: LeakRegistry,
    node: ExitNode,
    alias: str | None,
    location: str | None,
) -> None:
    if alias is not None:
        cleaned = safe_label(alias, "", registry.needles)
        if not cleaned:
            raise ValueError("label_rejected")
        node.alias = cleaned
    if location is not None:
        cleaned = safe_label(location, "", registry.needles)
        if not cleaned:
            raise ValueError("label_rejected")
        node.location = cleaned
    await session.commit()


async def full_test(session: AsyncSession, settings: Settings, prober: Prober, node: ExitNode) -> dict[str, Any]:
    try:
        outbound = _load_outbound(settings, node)
    except ValueError:
        node.status = "quarantine"
        node.last_error = "decrypt_failed"
        await session.commit()
        return {"ok": False, "error_code": "decrypt_failed", "stage": "decrypt", "http_code": "skipped", "status": node.status}
    target = _target_for(_host_from_outbound(outbound) or "invalid.invalid", node.port, node.security, outbound)
    result = await prober.probe(target)
    http_code = "skipped"
    if result.ok:
        http = await http_probe(settings, outbound)
        if http.error_code in {"blocked_address", "dns_failed", "vless_requires_tls", "trojan_requires_tls"}:
            http_code = http.error_code or "blocked_address"
            result = http
        elif http.error_code == "xray_unavailable":
            http_code = "xray_unavailable"
        elif http.ok:
            http_code = "ok"
            result = http
        else:
            http_code = http.error_code or "http_failed"
            if not settings.testing:
                result = http
    if node.status != "disabled":
        node.status = "active" if result.ok else "quarantine"
    node.latency_ms = result.latency_ms
    node.last_error = None if result.ok else result.error_code
    node.last_check_at = utcnow()
    await session.commit()
    return {
        "ok": result.ok,
        "latency_ms": result.latency_ms,
        "error_code": result.error_code,
        "stage": result.stage,
        "http_code": http_code,
        "status": node.status,
    }


async def run_speed(session: AsyncSession, settings: Settings, node: ExitNode) -> SpeedResult:
    try:
        outbound = _load_outbound(settings, node)
    except ValueError:
        return SpeedResult(False, None, None, "decrypt_failed")
    result = await measure_speed(settings, outbound)
    if result.ok:
        node.download_bps = result.download_bps
        node.upload_bps = result.upload_bps
        await session.commit()
    return result


async def reload_registry(session: AsyncSession, settings: Settings, registry: LeakRegistry) -> None:
    registry.needles.clear()
    nodes = (await session.scalars(select(ExitNode))).all()
    for node in nodes:
        try:
            outbound = _load_outbound(settings, node)
        except ValueError:
            continue
        from lumenfold.leakguard import collect_secrets

        registry.observe(collect_secrets(outbound))
