"""FastAPI application factory."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import sys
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
from ..nginx_version import UpdateCheck
from ..proxy_hosts import ProxyHostFiles, Reloader, settle
from ..traffic import AccessLogFollower
from ..tuning import TuningClient
from ..users import UserFile, ensure_user_file
from . import (
    routes_access,
    routes_account,
    routes_agent,
    routes_auth,
    routes_dashboard,
    routes_events,
    routes_exceptions,
    routes_hosts,
    routes_proxy,
    routes_settings,
    routes_sites,
    routes_tuning,
)
from .common import STATIC_DIR, make_templates
from .errors import install_error_pages
from .security import SecurityHeadersMiddleware

log = logging.getLogger(__name__)

PURGE_INTERVAL_SECONDS = 24 * 3600
SETTLE_INTERVAL_SECONDS = 60
UPDATE_INTERVAL_SECONDS = 60


def users_path(settings: Settings) -> str:
    """The built-in user file, used when AUTH_FILE is not set."""
    return os.path.join(settings.data_dir, "htpasswd")


def _announce(user: str, password: str) -> None:
    """Show the first credentials once, in the container log only."""
    rule = "=" * 62
    print(f"{rule}\nopenappsec-ui: first start, a user for the login was created.\n"
          f"  User name: {user}\n  Password:  {password}\n"
          f"Change it under Account after signing in. This is shown once.\n{rule}",
          file=sys.stderr, flush=True)


async def _purge_loop(store: Store, settings: Settings) -> None:
    # each purge on its own, so one that fails does not keep the others' data past its retention
    purges = (("events", store.purge_older_than, settings.retention_days),
              ("traffic counts", store.purge_traffic_older_than, settings.retention_days),
              ("agent log lines", store.purge_agent_log_older_than, settings.agent_log_retention_days))
    while True:
        for what, purge, days in purges:
            try:
                removed = await asyncio.to_thread(purge, days)
                if removed:
                    log.info("purged %d old %s", removed, what)
            except Exception:  # noqa: BLE001 - keep the loop alive
                log.exception("purging old %s failed", what)
        await asyncio.sleep(PURGE_INTERVAL_SECONDS)


async def _settle_loop(app: FastAPI) -> None:
    """Undo a change the last run did not finish, or one nginx has not confirmed undoing yet, and
    keep asking until nginx runs what the files say. Then bring the access lists that follow the
    admin list up to date, if that failed when the admin list was changed."""
    files, reloader = app.state.proxy_files, app.state.reloader
    while True:
        try:
            if await asyncio.to_thread(files.unsettled) is not None:
                async with files.lock:
                    host = await asyncio.to_thread(files.unsettled)  # it may have been settled meanwhile
                    ok, output = await settle(files, reloader)
                if host is not None:
                    log.warning("undoing an unfinished change of %s: %s", host,
                                "done" if ok else output)
        except Exception:  # noqa: BLE001 - keep the loop alive
            log.exception("undoing an unfinished nginx change failed")
        else:
            await routes_access.sync_followers(app)
        await asyncio.sleep(SETTLE_INTERVAL_SECONDS)


async def _update_loop(check: UpdateCheck, store: Store) -> None:
    """Ask nginx.org for new releases when it is time, see UpdateCheck.due."""
    while True:
        try:
            if await asyncio.to_thread(check.due, store):
                await check.fetch(store)
        except Exception:  # noqa: BLE001 - keep the loop alive
            log.exception("checking for a newer nginx failed")
        await asyncio.sleep(UPDATE_INTERVAL_SECONDS)


def create_app(settings: Settings | None = None, *, start_background: bool = True) -> FastAPI:
    settings = settings or Settings.from_env(os.environ)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        os.makedirs(settings.data_dir, exist_ok=True)
        store = Store(os.path.join(settings.data_dir, "openappsec-ui.db"))
        app.state.store = store
        app.state.auth.sessions.attach(store)  # sign-outs are kept there
        tasks: list[asyncio.Task] = []
        if start_background:
            tasks.append(asyncio.create_task(LogFollower(settings, store).run()))
            tasks.append(asyncio.create_task(_purge_loop(store, settings)))
            if settings.nginx_log_dir:
                app.state.access_log_follower = AccessLogFollower(settings, store)
                tasks.append(asyncio.create_task(app.state.access_log_follower.run()))
            if app.state.proxy_files is not None:
                tasks.append(asyncio.create_task(_settle_loop(app)))
            if app.state.nginx_updates.enabled:
                tasks.append(asyncio.create_task(_update_loop(app.state.nginx_updates, store)))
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
    path = settings.auth_file or users_path(settings)
    if not settings.auth_file:
        ensure_user_file(path, _announce)
    app.state.auth = Authenticator(path, os.path.join(settings.data_dir, "session.key"))
    app.state.users = None if settings.auth_file else UserFile(path)
    app.state.templates = make_templates(settings.tz)
    app.add_middleware(AccessMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)  # added last: wraps every answer, also the 403 page
    install_error_pages(app)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    app.state.tuning = TuningClient(settings)
    app.state.crowdsec = CrowdSecClient(settings)
    app.state.proxy_files = ProxyHostFiles(settings) if settings.proxy_conf_dir else None
    app.state.reloader = Reloader(settings.proxy_conf_dir) if settings.proxy_conf_dir else None
    app.state.nginx_updates = UpdateCheck(settings)
    app.state.follow_lock = asyncio.Lock()
    app.state.open_lock = asyncio.Lock()
    app.state.open_cache = {}  # see open_events.py
    app.state.follow_failed = {}  # access lists that could not follow the admin list, and why
    app.include_router(routes_auth.router)
    app.include_router(routes_account.router)
    app.include_router(routes_dashboard.router)
    app.include_router(routes_hosts.router)
    app.include_router(routes_sites.router)
    app.include_router(routes_access.router)
    app.include_router(routes_proxy.router)
    app.include_router(routes_events.router)
    app.include_router(routes_exceptions.router)
    app.include_router(routes_settings.router)
    app.include_router(routes_tuning.router)
    app.include_router(routes_agent.router)

    @app.get("/healthz", response_class=PlainTextResponse)
    def healthz() -> str:
        return "ok"

    return app
