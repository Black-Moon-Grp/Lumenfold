"""Lumenfold application factory."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from lumenfold import __version__
from lumenfold.accounts import revoke_stale
from lumenfold.admin_api import router as admin_router
from lumenfold.catalog import recheck, reload_registry
from lumenfold.client_api import router as client_router
from lumenfold.config import get_settings
from lumenfold.db import make_engine, run_migrations
from lumenfold.health import Prober
from lumenfold.leakguard import LeakRegistry, install_log_filter, scan_response_bytes, set_active_registry
from lumenfold.models import AdminUser
from lumenfold.rate_limit import RateLimiter
from lumenfold.relay import reconcile
from lumenfold.security import assert_runtime_secrets, hash_password
from lumenfold.stats import run_stats_once
from lumenfold.supervisor import XraySupervisor

logger = logging.getLogger("lumenfold")
PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parents[1]


async def _response_bytes(response) -> bytes:
    body = getattr(response, "body", None)
    if isinstance(body, (bytes, bytearray)) and body:
        return bytes(body)
    chunks: list[bytes] = []
    iterator = getattr(response, "body_iterator", None)
    if iterator is None:
        return b""
    async for chunk in iterator:
        chunks.append(chunk if isinstance(chunk, (bytes, bytearray)) else str(chunk).encode("utf-8"))
    return b"".join(chunks)


async def _stats_loop(app: FastAPI) -> None:
    interval = max(5, int(app.state.settings.stats_interval_sec))
    while True:
        await asyncio.sleep(interval)
        try:
            await run_stats_once(app)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("Stats poll failed")


async def _bootstrap_admin(session: AsyncSession, settings) -> None:
    existing = await session.scalar(select(AdminUser).limit(1))
    if existing is not None:
        return
    session.add(
        AdminUser(
            username=settings.admin_user,
            password_hash=hash_password(settings.admin_password, settings.pbkdf2_iterations),
            token_version=1,
        )
    )
    await session.commit()


async def _health_loop(app: FastAPI) -> None:
    interval = max(30, int(app.state.settings.health_interval_sec))
    while True:
        await asyncio.sleep(interval)
        try:
            async with app.state.sessionmaker() as session:
                await recheck(session, app.state.settings, app.state.prober)
                await reconcile(session, app)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("Scheduled health pass failed")


async def _session_loop(app: FastAPI) -> None:
    while True:
        await asyncio.sleep(15)
        try:
            async with app.state.sessionmaker() as session:
                changed = await revoke_stale(session, app.state.settings)
                if changed:
                    await reconcile(session, app)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("Session sweep failed")


@asynccontextmanager
async def _lifespan(app: FastAPI):
    settings = app.state.settings
    settings.data_path().mkdir(parents=True, exist_ok=True)
    run_migrations(settings)
    engine = make_engine(settings.resolved_database_url())
    maker = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    app.state.engine = engine
    app.state.sessionmaker = maker
    registry = LeakRegistry()
    app.state.registry = registry
    set_active_registry(registry)
    app.state.supervisor = XraySupervisor(settings)
    app.state.prober = Prober(settings)
    async with maker() as session:
        await _bootstrap_admin(session, settings)
        await reload_registry(session, settings, registry)
        await reconcile(session, app)
    tasks: list[asyncio.Task] = []
    if not settings.testing:
        tasks = [
            asyncio.create_task(_health_loop(app)),
            asyncio.create_task(_session_loop(app)),
            asyncio.create_task(_stats_loop(app)),
            asyncio.create_task(app.state.supervisor.watchdog()),
        ]
    app.state.tasks = tasks
    try:
        yield
    finally:
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        app.state.supervisor.request_stop()
        await app.state.supervisor.stop()
        await engine.dispose()


def create_app() -> FastAPI:
    settings = get_settings()
    assert_runtime_secrets(settings)
    install_log_filter()
    app = FastAPI(
        title="Lumenfold",
        version=__version__,
        lifespan=_lifespan,
        docs_url="/docs" if settings.debug else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.debug else None,
    )
    app.state.settings = settings
    limiter = RateLimiter()
    limiter.configure("login", settings.login_rate_limit, settings.login_rate_window_sec)
    limiter.configure("client", settings.client_rate_limit, settings.client_rate_window_sec)
    app.state.limiter = limiter

    @app.middleware("http")
    async def security_and_leak_guard(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        if not request.url.path.startswith("/api/v1/client"):
            return response
        raw = await _response_bytes(response)
        registry = getattr(request.app.state, "registry", None)
        if registry is not None and raw and scan_response_bytes(registry, raw):
            logger.warning("Blocked a client response")
            blocked = JSONResponse({"detail": "Response blocked"}, status_code=500)
            blocked.headers["Cache-Control"] = "no-store"
            blocked.headers["X-Content-Type-Options"] = "nosniff"
            return blocked
        headers = {key: value for key, value in response.headers.items() if key.lower() != "content-length"}
        return Response(content=raw, status_code=response.status_code, headers=headers, media_type=response.media_type)

    @app.exception_handler(RequestValidationError)
    async def validation_handler(request: Request, exc: RequestValidationError):
        if request.url.path.startswith("/api/v1/client"):
            return JSONResponse({"detail": "Invalid request"}, status_code=422)
        fields = []
        for item in exc.errors():
            fields.append({"loc": [str(part) for part in item.get("loc", ())], "msg": "Invalid value"})
        return JSONResponse({"detail": "Invalid request", "fields": fields}, status_code=422)

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        if isinstance(exc, HTTPException):
            return JSONResponse({"detail": exc.detail if isinstance(exc.detail, str) else "Request failed"}, status_code=exc.status_code)
        logger.warning("Unhandled error on %s", request.url.path)
        return JSONResponse({"detail": "Internal error"}, status_code=500)

    app.include_router(admin_router)
    app.include_router(client_router)

    static_dir = PACKAGE_DIR / "static"
    if static_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")
    assets = REPO_ROOT / "assets"
    if assets.is_dir():
        app.mount("/brand", StaticFiles(directory=str(assets)), name="brand")

    @app.get("/healthz")
    async def healthz():
        supervisor = getattr(app.state, "supervisor", None)
        relay = "down"
        if supervisor is not None and supervisor.running:
            relay = "up"
        return {"status": "ok", "relay": relay}

    @app.get("/")
    async def root():
        return JSONResponse({"service": "lumenfold", "admin": "/admin"})

    @app.get("/admin")
    async def admin_page():
        page = static_dir / "admin.html"
        if not page.is_file():
            return JSONResponse({"detail": "Admin UI is not installed"}, status_code=500)
        return FileResponse(page)

    return app
