"""Operator API. Upstream material is masked; raw links are never returned."""

from __future__ import annotations

import hmac
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from lumenfold.accounts import (
    active_count,
    apply_traffic,
    create_user,
    enforce_clock_limits,
    hash_admin_password,
    mb_to_bytes,
    parse_user_traffic,
    revoke_token,
    sweep,
    utcnow,
)
from lumenfold.catalog import (
    delete_by_status,
    delete_exits,
    full_test,
    import_configs,
    recheck,
    run_speed,
    update_labels,
)
from lumenfold.config import Settings
from lumenfold.db import get_db
from lumenfold.models import AdminUser, ExitNode, SessionLease, UserAccount
from lumenfold.relay import reconcile
from lumenfold.security import create_admin_token, decode_admin_token, peer_address, verify_password

router = APIRouter(prefix="/api/admin")


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class PasswordBody(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class UserCreate(BaseModel):
    username: str = Field(min_length=2, max_length=48, pattern=r"^[A-Za-z0-9_.-]+$")
    quota_mb: float = Field(default=0, ge=0)
    quota_gb: float | None = Field(default=None, ge=0)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)
    max_concurrent_sessions: int = Field(default=1, ge=1, le=100)


class UserPatch(BaseModel):
    quota_mb: float | None = Field(default=None, ge=0)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)
    expires_at: datetime | None = None
    clear_expiration: bool = False
    max_concurrent_sessions: int | None = Field(default=None, ge=1, le=100)
    enabled: bool | None = None
    reset_traffic: bool = False
    used_mb: float | None = Field(default=None, ge=0)


class ExitPatch(BaseModel):
    alias: str | None = Field(default=None, max_length=64)
    location: str | None = Field(default=None, max_length=64)
    disabled: bool | None = None


class BulkDelete(BaseModel):
    ids: list[int] = Field(default_factory=list)
    status: str | None = None


def _settings(request: Request) -> Settings:
    return request.app.state.settings


def _set_cookies(response: Response, settings: Settings, access: str, csrf: str) -> None:
    max_age = settings.jwt_expire_hours * 3600
    response.set_cookie(
        "lf_access",
        access,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=max_age,
        path="/",
    )
    response.set_cookie(
        "lf_csrf",
        csrf,
        httponly=False,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=max_age,
        path="/",
    )


def _client_ip(request: Request) -> str:
    return peer_address(request, _settings(request).trusted_proxies)


async def require_admin(request: Request, session: AsyncSession = Depends(get_db)) -> AdminUser:
    settings = _settings(request)
    token = ""
    cookie_auth = False
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        token = header.split(" ", 1)[1].strip()
    elif request.cookies.get("lf_access"):
        token = request.cookies.get("lf_access") or ""
        cookie_auth = True
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    payload = decode_admin_token(settings, token)
    if not payload:
        raise HTTPException(status_code=401, detail="Not authenticated")
    if cookie_auth and request.method not in {"GET", "HEAD", "OPTIONS"}:
        cookie = request.cookies.get("lf_csrf", "")
        sent = request.headers.get("x-csrf-token", "")
        if not cookie or not sent or not hmac.compare_digest(cookie, sent):
            raise HTTPException(status_code=403, detail="CSRF check failed")
    admin = await session.scalar(select(AdminUser).where(AdminUser.username == str(payload["sub"])))
    if admin is None or int(payload.get("tv", -1)) != int(admin.token_version):
        raise HTTPException(status_code=401, detail="Not authenticated")
    return admin


def _exit_dict(node: ExitNode) -> dict:
    return {
        "id": node.id,
        "alias": node.alias,
        "location": node.location,
        "protocol": node.protocol,
        "transport": node.transport,
        "security": node.security,
        "port": node.port,
        "host_masked": node.host_masked,
        "status": node.status,
        "latency_ms": node.latency_ms,
        "last_error": node.last_error,
        "last_check_at": node.last_check_at,
        "download_bps": node.download_bps,
        "upload_bps": node.upload_bps,
        "created_at": node.created_at,
    }


async def _user_dict(session: AsyncSession, user: UserAccount, token: str | None = None) -> dict:
    payload = {
        "id": user.id,
        "username": user.username,
        "enabled": user.enabled,
        "quota_bytes": int(user.quota_bytes or 0),
        "used_bytes": int(user.used_bytes or 0),
        "expires_at": user.expires_at,
        "max_concurrent_sessions": user.max_concurrent_sessions,
        "created_at": user.created_at,
        "active_sessions": await active_count(session, user.id),
        "token": token,
    }
    return payload


@router.post("/login")
async def login(body: LoginBody, request: Request, response: Response, session: AsyncSession = Depends(get_db)):
    request.app.state.limiter.check("login", f"{_client_ip(request)}|{body.username.lower()}")
    settings = _settings(request)
    admin = await session.scalar(select(AdminUser).where(AdminUser.username == body.username))
    if admin is None or not verify_password(body.password, admin.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    csrf = secrets.token_urlsafe(24)
    access = create_admin_token(settings, admin.username, admin.token_version)
    _set_cookies(response, settings, access, csrf)
    return {"username": admin.username, "csrf_token": csrf}


@router.post("/logout")
async def logout(response: Response, _: AdminUser = Depends(require_admin)):
    response.delete_cookie("lf_access", path="/")
    response.delete_cookie("lf_csrf", path="/")
    return {"ok": True}


@router.get("/session")
async def current_session(admin: AdminUser = Depends(require_admin)):
    return {"username": admin.username}


@router.post("/password")
async def change_password(
    body: PasswordBody,
    request: Request,
    response: Response,
    admin: AdminUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db),
):
    settings = _settings(request)
    if not verify_password(body.current_password, admin.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    admin.password_hash = hash_admin_password(body.new_password, settings.pbkdf2_iterations)
    admin.token_version += 1
    await session.commit()
    csrf = secrets.token_urlsafe(24)
    access = create_admin_token(settings, admin.username, admin.token_version)
    _set_cookies(response, settings, access, csrf)
    return {"ok": True, "csrf_token": csrf}


@router.get("/overview")
async def overview(_: AdminUser = Depends(require_admin), session: AsyncSession = Depends(get_db), request: Request = None):  # type: ignore[assignment]
    exits = list((await session.scalars(select(ExitNode))).all())
    users = list((await session.scalars(select(UserAccount))).all())
    leases = await session.scalar(select(func.count()).select_from(SessionLease))
    supervisor = request.app.state.supervisor.status()
    return {
        "exits_total": len(exits),
        "exits_active": sum(1 for item in exits if item.status == "active"),
        "exits_quarantine": sum(1 for item in exits if item.status == "quarantine"),
        "users_total": len(users),
        "users_enabled": sum(1 for item in users if item.enabled),
        "active_sessions": int(leases or 0),
        "relay": supervisor,
        "used_bytes": sum(int(item.used_bytes or 0) for item in users),
    }


@router.get("/exits")
async def list_exits(_: AdminUser = Depends(require_admin), session: AsyncSession = Depends(get_db)):
    nodes = (await session.scalars(select(ExitNode).order_by(ExitNode.id.asc()))).all()
    return {"exits": [_exit_dict(node) for node in nodes]}


@router.post("/exits/import")
async def import_exits(request: Request, _: AdminUser = Depends(require_admin), session: AsyncSession = Depends(get_db)):
    content_type = request.headers.get("content-type", "")
    if "multipart/form-data" in content_type:
        form = await request.form()
        chunks: list[str] = []
        upload = form.get("file")
        if upload is not None and hasattr(upload, "read"):
            data = await upload.read()
            if len(data) > 2_000_000:
                raise HTTPException(status_code=413, detail="Upload is too large")
            chunks.append(data.decode("utf-8", errors="replace"))
        text_field = form.get("text")
        if isinstance(text_field, str) and text_field.strip():
            chunks.append(text_field)
        text = "\n".join(chunks)
    else:
        try:
            payload = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid request") from exc
        text = str((payload or {}).get("text") or "")
    if not text.strip():
        raise HTTPException(status_code=400, detail="No configs provided")
    if len(text) > 2_000_000:
        raise HTTPException(status_code=413, detail="Upload is too large")
    report = await import_configs(
        session,
        _settings(request),
        request.app.state.prober,
        request.app.state.registry,
        text,
    )
    await reconcile(session, request.app)
    return report


@router.patch("/exits/{exit_id}")
async def patch_exit(
    exit_id: int,
    body: ExitPatch,
    request: Request,
    _: AdminUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db),
):
    node = await session.get(ExitNode, exit_id)
    if node is None:
        raise HTTPException(status_code=404, detail="Exit not found")
    try:
        await update_labels(session, request.app.state.registry, node, body.alias, body.location)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="That label is not allowed") from exc
    if body.disabled is True:
        node.status = "disabled"
        await session.commit()
    elif body.disabled is False:
        await recheck(session, _settings(request), request.app.state.prober, only_id=node.id, restore_disabled=True)
    await reconcile(session, request.app)
    await session.refresh(node)
    return _exit_dict(node)


@router.delete("/exits/{exit_id}")
async def remove_exit(
    exit_id: int,
    request: Request,
    _: AdminUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db),
):
    deleted = await delete_exits(session, [exit_id])
    await reconcile(session, request.app)
    return {"deleted": deleted}


@router.post("/exits/bulk-delete")
async def bulk_delete(
    body: BulkDelete,
    request: Request,
    _: AdminUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db),
):
    if body.status and body.status not in {"active", "quarantine", "disabled"}:
        raise HTTPException(status_code=400, detail="Invalid request")
    if body.ids and body.status:
        rows = list(
            (
                await session.scalars(
                    select(ExitNode.id).where(ExitNode.id.in_(body.ids), ExitNode.status == body.status)
                )
            ).all()
        )
        deleted = await delete_exits(session, list(rows))
    elif body.ids:
        deleted = await delete_exits(session, body.ids)
    elif body.status:
        deleted = await delete_by_status(session, body.status)
    else:
        raise HTTPException(status_code=400, detail="Nothing selected")
    await reconcile(session, request.app)
    return {"deleted": deleted}


@router.post("/exits/{exit_id}/test")
async def test_exit(
    exit_id: int,
    request: Request,
    _: AdminUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db),
):
    node = await session.get(ExitNode, exit_id)
    if node is None:
        raise HTTPException(status_code=404, detail="Exit not found")
    result = await full_test(session, _settings(request), request.app.state.prober, node)
    await reconcile(session, request.app)
    return result


@router.post("/exits/{exit_id}/speed")
async def speed_exit(
    exit_id: int,
    request: Request,
    _: AdminUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db),
):
    node = await session.get(ExitNode, exit_id)
    if node is None:
        raise HTTPException(status_code=404, detail="Exit not found")
    result = await run_speed(session, _settings(request), node)
    return {
        "ok": result.ok,
        "download_bps": result.download_bps,
        "upload_bps": result.upload_bps,
        "error_code": result.error_code,
    }


@router.post("/exits/recheck")
async def recheck_exits(request: Request, _: AdminUser = Depends(require_admin), session: AsyncSession = Depends(get_db)):
    result = await recheck(session, _settings(request), request.app.state.prober)
    await reconcile(session, request.app)
    return result


@router.get("/users")
async def list_users(_: AdminUser = Depends(require_admin), session: AsyncSession = Depends(get_db)):
    users = (await session.scalars(select(UserAccount).order_by(UserAccount.id.asc()))).all()
    return {"users": [await _user_dict(session, user) for user in users]}


@router.post("/users")
async def add_user(body: UserCreate, _: AdminUser = Depends(require_admin), session: AsyncSession = Depends(get_db)):
    existing = await session.scalar(select(UserAccount).where(UserAccount.username == body.username))
    if existing is not None:
        raise HTTPException(status_code=400, detail="Username already exists")
    quota_mb = body.quota_mb
    if body.quota_gb:
        quota_mb = body.quota_gb * 1024
    user, token = await create_user(
        session,
        username=body.username,
        quota_mb=quota_mb,
        expires_in_days=body.expires_in_days,
        max_concurrent_sessions=body.max_concurrent_sessions,
    )
    return await _user_dict(session, user, token)


@router.patch("/users/{user_id}")
async def patch_user(
    user_id: int,
    body: UserPatch,
    request: Request,
    _: AdminUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db),
):
    user = await session.get(UserAccount, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    if body.quota_mb is not None:
        user.quota_bytes = mb_to_bytes(body.quota_mb)
    if body.clear_expiration:
        user.expires_at = None
    elif body.expires_at is not None:
        user.expires_at = body.expires_at if body.expires_at.tzinfo else body.expires_at.replace(tzinfo=timezone.utc)
    elif body.expires_in_days is not None:
        user.expires_at = utcnow() + timedelta(days=body.expires_in_days)
    if body.max_concurrent_sessions is not None:
        user.max_concurrent_sessions = body.max_concurrent_sessions
    if body.enabled is not None:
        user.enabled = body.enabled
        if not body.enabled:
            from sqlalchemy import delete as sql_delete

            await session.execute(sql_delete(SessionLease).where(SessionLease.user_id == user.id))
    if body.reset_traffic:
        user.used_bytes = 0
        user.enabled = True
    if body.used_mb is not None:
        user.used_bytes = mb_to_bytes(body.used_mb)
    await session.commit()
    await reconcile(session, request.app)
    return await _user_dict(session, user)


@router.post("/users/{user_id}/revoke")
async def revoke_user(
    user_id: int,
    request: Request,
    _: AdminUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db),
):
    user = await session.get(UserAccount, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    token = await revoke_token(session, user)
    await reconcile(session, request.app)
    return await _user_dict(session, user, token)


@router.delete("/users/{user_id}")
async def remove_user(
    user_id: int,
    request: Request,
    _: AdminUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db),
):
    user = await session.get(UserAccount, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    from sqlalchemy import delete as sql_delete

    await session.execute(sql_delete(SessionLease).where(SessionLease.user_id == user.id))
    await session.delete(user)
    await session.commit()
    await reconcile(session, request.app)
    return {"ok": True}


@router.get("/relay")
async def relay_status(request: Request, _: AdminUser = Depends(require_admin), session: AsyncSession = Depends(get_db)):
    status = request.app.state.supervisor.status()
    status["active_exits"] = int(
        await session.scalar(select(func.count()).select_from(ExitNode).where(ExitNode.status == "active")) or 0
    )
    status["active_sessions"] = int(await session.scalar(select(func.count()).select_from(SessionLease)) or 0)
    return status


@router.post("/relay/restart")
async def relay_restart(request: Request, _: AdminUser = Depends(require_admin), session: AsyncSession = Depends(get_db)):
    await reconcile(session, request.app)
    await request.app.state.supervisor.restart()
    return request.app.state.supervisor.status()


@router.post("/relay/accounting")
async def accounting(
    request: Request,
    _: AdminUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db),
):
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid request") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid request")
    totals = parse_user_traffic(payload)
    revoked = await apply_traffic(session, totals)
    if revoked:
        await reconcile(session, request.app)
    return {"applied_users": len(totals), "revoked_users": len(revoked)}


@router.post("/maintenance/sweep")
async def maintenance_sweep(request: Request, _: AdminUser = Depends(require_admin), session: AsyncSession = Depends(get_db)):
    removed = await sweep(session, _settings(request))
    expired = await enforce_clock_limits(session)
    if removed or expired:
        await reconcile(session, request.app)
    return {"removed": removed, "disabled": len(expired)}
