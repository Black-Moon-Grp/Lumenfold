"""Client API. Responses are allow-listed and scanned before they leave the process."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lumenfold.accounts import (
    AccountBlocked,
    active_count,
    authenticate,
    close_session,
    open_session,
    public_account,
    revoke_stale,
    select_exit,
    touch,
)
from lumenfold.db import get_db
from lumenfold.models import ExitNode, UserAccount
from lumenfold.relay import reconcile
from lumenfold.security import peer_address, relay_pin_list

router = APIRouter(prefix="/api/v1/client")

_ERRORS = {
    "invalid": (401, "Invalid token"),
    "disabled": (403, "Account disabled"),
    "expired": (403, "Account expired"),
    "quota_exceeded": (403, "Quota exceeded"),
    "session_limit": (409, "Session limit reached"),
    "unknown_session": (404, "Unknown session"),
    "exit_unavailable": (404, "Exit unavailable"),
}


class DeviceBody(BaseModel):
    device_id: str = Field(min_length=4, max_length=128)


class SessionBody(BaseModel):
    session_id: str = Field(min_length=8, max_length=128)


class SelectBody(BaseModel):
    session_id: str = Field(min_length=8, max_length=128)
    exit_id: int = Field(ge=1)


def _fail(code: str) -> None:
    status, detail = _ERRORS.get(code, (403, "Account disabled"))
    raise HTTPException(status_code=status, detail=detail)


def _bearer(request: Request) -> str:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        _fail("invalid")
    token = header.split(" ", 1)[1].strip()
    if not (16 <= len(token) <= 256):
        _fail("invalid")
    return token


def _ip(request: Request) -> str:
    return peer_address(request, request.app.state.settings.trusted_proxies)


async def _user(request: Request, session: AsyncSession) -> UserAccount:
    request.app.state.limiter.check("client", _ip(request))
    user, reason = await authenticate(session, request.app.state.settings, _bearer(request))
    if reason:
        if user is not None and reason in {"expired", "quota_exceeded", "disabled"}:
            if await revoke_stale(session, request.app.state.settings):
                await reconcile(session, request.app)
        _fail(reason)
    assert user is not None
    return user


def _public_exit(node: ExitNode) -> dict:
    return {
        "id": node.id,
        "alias": node.alias,
        "location": node.location,
        "status": "active",
        "latency_ms": node.latency_ms,
    }


async def _active_exits(session: AsyncSession) -> list[ExitNode]:
    return list(
        (await session.scalars(select(ExitNode).where(ExitNode.status == "active").order_by(ExitNode.id.asc()))).all()
    )


def _tls(request: Request) -> bool:
    settings = request.app.state.settings
    return bool(settings.relay_tls)


def _now() -> datetime:
    return datetime.now(timezone.utc)


@router.post("/session")
async def start_session(body: DeviceBody, request: Request, session: AsyncSession = Depends(get_db)):
    user = await _user(request, session)
    try:
        lease, password = await open_session(session, request.app.state.settings, user, body.device_id.strip())
    except AccountBlocked as exc:
        await reconcile(session, request.app)
        _fail(exc.code)
        raise AssertionError from exc
    request.app.state.registry.observe_log([password])
    await reconcile(session, request.app)
    exits = await _active_exits(session)
    payload = public_account(user, await active_count(session, user.id))
    payload.update(
        {
            "ok": True,
            "session_id": lease.session_id,
            "relay_port": request.app.state.settings.relay_port,
            "relay_password": password,
            "relay_pins": relay_pin_list(request.app.state.settings),
            "tls": _tls(request),
            "selected_exit_id": lease.exit_id,
            "server_time": _now(),
            "exits": [_public_exit(node) for node in exits],
        }
    )
    return payload


@router.post("/heartbeat")
async def heartbeat(body: SessionBody, request: Request, session: AsyncSession = Depends(get_db)):
    user = await _user(request, session)
    try:
        lease, changed = await touch(session, request.app.state.settings, user, body.session_id)
    except AccountBlocked as exc:
        await reconcile(session, request.app)
        _fail(exc.code)
        raise AssertionError from exc
    if changed:
        await reconcile(session, request.app)
    payload = public_account(user, await active_count(session, user.id))
    payload.update({"ok": True, "server_time": _now(), "selected_exit_id": lease.exit_id})
    return payload


@router.post("/select")
async def choose_exit(body: SelectBody, request: Request, session: AsyncSession = Depends(get_db)):
    user = await _user(request, session)
    try:
        lease = await select_exit(session, user, body.session_id, body.exit_id)
    except AccountBlocked as exc:
        _fail(exc.code)
        raise AssertionError from exc
    await reconcile(session, request.app)
    node = await session.get(ExitNode, lease.exit_id)
    exits = [_public_exit(node)] if node is not None else []
    return {"ok": True, "selected_exit_id": lease.exit_id, "exits": exits}


@router.post("/logout")
async def logout(body: SessionBody, request: Request, session: AsyncSession = Depends(get_db)):
    user = await _user(request, session)
    await close_session(session, user, body.session_id)
    await reconcile(session, request.app)
    return {"ok": True}


@router.get("/exits")
async def list_exits(request: Request, session: AsyncSession = Depends(get_db)):
    await _user(request, session)
    exits = await _active_exits(session)
    return {"exits": [_public_exit(node) for node in exits], "server_time": _now()}


@router.get("/me")
async def me(request: Request, session: AsyncSession = Depends(get_db)):
    user = await _user(request, session)
    exits = await _active_exits(session)
    payload = public_account(user, await active_count(session, user.id))
    payload.update({"ok": True, "server_time": _now(), "exits": [_public_exit(node) for node in exits]})
    return payload
