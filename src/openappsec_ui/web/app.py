"""FastAPI application factory."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles

from ..access import AccessMiddleware
from ..auth import Authenticator
from ..config import Settings
from ..crowdsec import CrowdSecClient
from ..db import Store
from ..ingest import LogFollower
from ..tuning import TuningClient
from . import routes_agent, routes_auth, routes_events, routes_exceptions, routes_hosts, routes_settings, routes_tuning
from .common import STATIC_DIR, make_templates

log = logging.getLogger(__name__)

PURGE_INTERVAL_SECONDS = 24 * 3600


async def _purge_loop(store: Store, settings: Settings) -> None:
    while True:
        try:
            removed = await asyncio.to_thread(store.purge_older_than, settings.retention_days)
            if removed:
                log.info("purged %d old events", removed)
            removed = await asyncio.to_thread(store.purge_agent_log_older_than, settings.agent_log_retention_days)
            if removed:
                log.info("purged %d old agent log lines", removed)
        except Exception:  # noqa: BLE001 - keep the loop alive
            log.exception("purge failed")
        await asyncio.sleep(PURGE_INTERVAL_SECONDS)


def create_app(settings: Settings | None = None, *, start_background: bool = True) -> FastAPI:
    settings = settings or Settings.from_env(os.environ)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        os.makedirs(settings.data_dir, exist_ok=True)
        store = Store(os.path.join(settings.data_dir, "openappsec-ui.db"))
        app.state.store = store
        tasks: list[asyncio.Task] = []
        if start_background:
            tasks.append(asyncio.create_task(LogFollower(settings, store).run()))
            tasks.append(asyncio.create_task(_purge_loop(store, settings)))
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            for task in tasks:
                with contextlib.suppress(asyncio.CancelledError):
                    await task
            store.close()

    app = FastAPI(title="openappsec-ui", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.settings = settings
    os.makedirs(settings.data_dir, exist_ok=True)
    app.state.auth = (Authenticator(settings.auth_file, os.path.join(settings.data_dir, "session.key"))
                      if settings.auth_file else None)
    app.state.templates = make_templates(settings.tz)
    app.add_middleware(AccessMiddleware)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    app.state.tuning = TuningClient(settings)
    app.state.crowdsec = CrowdSecClient(settings)
    app.include_router(routes_auth.router)
    app.include_router(routes_hosts.router)
    app.include_router(routes_events.router)
    app.include_router(routes_exceptions.router)
    app.include_router(routes_settings.router)
    app.include_router(routes_tuning.router)
    app.include_router(routes_agent.router)

    @app.get("/healthz", response_class=PlainTextResponse)
    def healthz() -> str:
        return "ok"

    return app
