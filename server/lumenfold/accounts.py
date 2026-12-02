"""User accounts, session leases, quotas, and traffic accounting."""

from __future__ import annotations

import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from lumenfold.config import Settings
from lumenfold.models import SessionLease, UserAccount
from lumenfold.security import decrypt_text, dummy_token_hash, encrypt_text, hash_password, hash_token


class AccountBlocked(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def block_reason(user: UserAccount, now: datetime | None = None) -> str | None:
    now = now or utcnow()
    if user.expires_at is not None and aware(user.expires_at) <= now:
        return "expired"
    if user.quota_bytes and user.quota_bytes > 0 and (user.used_bytes or 0) >= user.quota_bytes:
        return "quota_exceeded"
    if not user.enabled:
        return "disabled"
    return None


def mb_to_bytes(value: float) -> int:
    if value <= 0:
        return 0
    return int(value * 1024 * 1024)


async def authenticate(session: AsyncSession, settings: Settings, token: str) -> tuple[UserAccount | None, str | None]:
    digest = hash_token(token.strip())
    user = await session.scalar(select(UserAccount).where(UserAccount.token_hash == digest))
    expected = user.token_hash if user is not None else dummy_token_hash(settings.jwt_secret)
    if not hmac.compare_digest(digest, expected) or user is None:
        return None, "invalid"
    reason = block_reason(user)
    if reason:
        return user, reason
    return user, None


async def sweep(session: AsyncSession, settings: Settings, now: datetime | None = None) -> int:
    now = now or utcnow()
    leases = list((await session.scalars(select(SessionLease))).all())
    removed = 0
    for lease in leases:
        if (now - aware(lease.last_seen)).total_seconds() > settings.session_ttl_sec:
            await session.delete(lease)
            removed += 1
    if removed:
        await session.commit()
    return removed


async def create_user(
    session: AsyncSession,
    *,
    username: str,
    quota_mb: float,
    expires_in_days: int | None,
    max_concurrent_sessions: int,
) -> tuple[UserAccount, str]:
    token = "lf_" + secrets.token_urlsafe(32)
    expires = utcnow() + timedelta(days=expires_in_days) if expires_in_days else None
    user = UserAccount(
        username=username,
        token_hash=hash_token(token),
        enabled=True,
        quota_bytes=mb_to_bytes(quota_mb),
        used_bytes=0,
        expires_at=expires,
        max_concurrent_sessions=max_concurrent_sessions,
        created_at=utcnow(),
    )
    session.add(user)
    await session.commit()
    await session.refresh(user)
    return user, token


async def revoke_token(session: AsyncSession, user: UserAccount) -> str:
    token = "lf_" + secrets.token_urlsafe(32)
    user.token_hash = hash_token(token)
    await session.execute(delete(SessionLease).where(SessionLease.user_id == user.id))
    await session.commit()
    return token


async def revoke_stale(session: AsyncSession, settings: Settings) -> bool:
    """Drop TTL-expired leases and disable accounts that are expired or over quota."""
    removed = await sweep(session, settings)
    disabled = await enforce_clock_limits(session)
    return removed > 0 or bool(disabled)


async def open_session(
    session: AsyncSession,
    settings: Settings,
    user: UserAccount,
    device_id: str,
) -> tuple[SessionLease, str]:
    await revoke_stale(session, settings)
    await session.refresh(user)
    reason = block_reason(user)
    if reason:
        raise AccountBlocked(reason)
    leases = list(
        (await session.scalars(select(SessionLease).where(SessionLease.user_id == user.id))).all()
    )
    password = secrets.token_hex(24)
    now = utcnow()
    same = next((item for item in leases if item.device_id == device_id), None)
    if same is None and len(leases) >= user.max_concurrent_sessions:
        raise AccountBlocked("session_limit")
    if same is not None:
        same.password_enc = encrypt_text(settings.fernet_key, password)
        same.session_id = secrets.token_hex(16)
        same.last_seen = now
        await session.commit()
        await session.refresh(same)
        return same, password
    lease = SessionLease(
        user_id=user.id,
        session_id=secrets.token_hex(16),
        device_id=device_id[:128],
        password_enc=encrypt_text(settings.fernet_key, password),
        exit_id=None,
        created_at=now,
        last_seen=now,
    )
    session.add(lease)
    await session.commit()
    await session.refresh(lease)
    return lease, password


async def require_lease(session: AsyncSession, user: UserAccount, session_id: str) -> SessionLease:
    lease = await session.scalar(
        select(SessionLease).where(SessionLease.session_id == session_id, SessionLease.user_id == user.id)
    )
    if lease is None:
        raise AccountBlocked("unknown_session")
    return lease


async def touch(
    session: AsyncSession,
    settings: Settings,
    user: UserAccount,
    session_id: str,
) -> tuple[SessionLease, bool]:
    changed = await revoke_stale(session, settings)
    await session.refresh(user)
    reason = block_reason(user)
    lease = await session.scalar(
        select(SessionLease).where(SessionLease.session_id == session_id, SessionLease.user_id == user.id)
    )
    if reason:
        if lease is not None:
            await session.delete(lease)
            await session.commit()
        raise AccountBlocked(reason)
    if lease is None:
        raise AccountBlocked("unknown_session")
    lease.last_seen = utcnow()
    await session.commit()
    return lease, changed


async def select_exit(session: AsyncSession, user: UserAccount, session_id: str, exit_id: int) -> SessionLease:
    from lumenfold.models import ExitNode

    lease = await require_lease(session, user, session_id)
    node = await session.get(ExitNode, exit_id)
    if node is None or node.status != "active":
        raise AccountBlocked("exit_unavailable")
    lease.exit_id = node.id
    lease.last_seen = utcnow()
    await session.commit()
    return lease


async def close_session(session: AsyncSession, user: UserAccount, session_id: str) -> None:
    lease = await session.scalar(
        select(SessionLease).where(SessionLease.session_id == session_id, SessionLease.user_id == user.id)
    )
    if lease is not None:
        await session.delete(lease)
        await session.commit()


async def active_count(session: AsyncSession, user_id: int) -> int:
    value = await session.scalar(
        select(func.count()).select_from(SessionLease).where(SessionLease.user_id == user_id)
    )
    return int(value or 0)


def public_account(user: UserAccount, active_sessions: int) -> dict[str, Any]:
    remaining = None
    if user.quota_bytes and user.quota_bytes > 0:
        remaining = max(0, int(user.quota_bytes) - int(user.used_bytes or 0))
    return {
        "username": user.username,
        "quota_bytes": int(user.quota_bytes or 0),
        "used_bytes": int(user.used_bytes or 0),
        "remaining_bytes": remaining,
        "expires_at": user.expires_at,
        "max_concurrent_sessions": user.max_concurrent_sessions,
        "active_sessions": active_sessions,
    }


def parse_user_traffic(payload: dict[str, Any]) -> dict[int, int]:
    totals: dict[int, int] = {}
    pattern = re.compile(r"^u(\d+)\.s\d+@relay\.local$")
    for stat in payload.get("stat") or []:
        name = str(stat.get("name") or "")
        try:
            value = int(stat.get("value") or 0)
        except (TypeError, ValueError):
            continue
        parts = name.split(">>>")
        if len(parts) < 4 or parts[0] != "user" or parts[-1] not in {"uplink", "downlink"}:
            continue
        match = pattern.match(parts[1])
        if not match:
            continue
        uid = int(match.group(1))
        totals[uid] = totals.get(uid, 0) + max(0, value)
    return totals


async def apply_traffic(session: AsyncSession, totals: dict[int, int]) -> list[int]:
    revoked: list[int] = []
    now = utcnow()
    for uid, nbytes in totals.items():
        user = await session.get(UserAccount, uid)
        if user is None:
            continue
        user.used_bytes = int(user.used_bytes or 0) + int(nbytes)
        if block_reason(user, now):
            user.enabled = False
            await session.execute(delete(SessionLease).where(SessionLease.user_id == uid))
            revoked.append(uid)
    await session.commit()
    return revoked


async def enforce_clock_limits(session: AsyncSession) -> list[int]:
    """Disable accounts that are expired or over quota and delete their leases."""
    now = utcnow()
    revoked: list[int] = []
    users = list((await session.scalars(select(UserAccount))).all())
    changed = False
    for user in users:
        reason = block_reason(user, now)
        if reason not in {"expired", "quota_exceeded"}:
            continue
        user.enabled = False
        await session.execute(delete(SessionLease).where(SessionLease.user_id == user.id))
        revoked.append(user.id)
        changed = True
    if changed:
        await session.commit()
    return revoked


def hash_admin_password(password: str, iterations: int) -> str:
    return hash_password(password, iterations)


def session_password(settings: Settings, lease: SessionLease) -> str:
    return decrypt_text(settings.fernet_key, lease.password_enc)
