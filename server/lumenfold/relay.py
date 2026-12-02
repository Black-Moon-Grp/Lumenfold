"""Build the supervised Xray config from the database."""

from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.requests import Request

from lumenfold.accounts import revoke_stale, session_password
from lumenfold.catalog import _load_outbound
from lumenfold.models import ExitNode, SessionLease
from lumenfold.netguard import (
    outbound_host,
    plaintext_public_rejection,
    resolve_destination,
    rewrite_outbound_address,
)
from lumenfold.xraycfg import BuiltExit, BuiltUser, build_server_config, lease_email

logger = logging.getLogger("lumenfold.relay")


async def reconcile(session: AsyncSession, request_app: Request | object) -> None:
    app = request_app if hasattr(request_app, "state") else request_app
    settings = app.state.settings  # type: ignore[attr-defined]
    await revoke_stale(session, settings)
    nodes = list((await session.scalars(select(ExitNode).where(ExitNode.status == "active"))).all())
    leases = list((await session.scalars(select(SessionLease))).all())
    exits: list[BuiltExit] = []
    for node in nodes:
        try:
            outbound = _load_outbound(settings, node)
        except ValueError:
            node.status = "quarantine"
            node.last_error = "decrypt_failed"
            continue
        host = outbound_host(outbound)
        resolved = resolve_destination(host, settings.probe_allowlist)
        if resolved.error or not resolved.addresses:
            node.status = "quarantine"
            node.last_error = resolved.error or "blocked_address"
            continue
        dial_ip = resolved.addresses[0]
        rewrite_outbound_address(outbound, dial_ip, host)
        rejected = plaintext_public_rejection(outbound, dial_ip)
        if rejected:
            node.status = "quarantine"
            node.last_error = rejected
            continue
        exits.append(BuiltExit(node.id, outbound))
    active_ids = {item.id for item in exits}
    users: list[BuiltUser] = []
    for lease in leases:
        try:
            password = session_password(settings, lease)
        except ValueError:
            continue
        exit_tag = f"exit-{lease.exit_id}" if lease.exit_id in active_ids else None
        users.append(BuiltUser(lease_email(lease.user_id, lease.id), password, exit_tag))
    config = build_server_config(
        listen=settings.relay_listen,
        relay_port=settings.relay_port,
        api_port=settings.xray_api_port,
        tls=bool(settings.relay_tls and settings.relay_cert and settings.relay_key),
        cert_file=settings.relay_cert,
        key_file=settings.relay_key,
        conn_limit=settings.conn_per_session,
        exits=exits,
        users=users,
    )
    app.state.supervisor.write_config(config)  # type: ignore[attr-defined]
    await app.state.supervisor.apply()  # type: ignore[attr-defined]
    await session.commit()
    logger.info("Reconciled relay exits=%s sessions=%s", len(exits), len(users))
