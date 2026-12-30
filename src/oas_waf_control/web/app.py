"""FastAPI application factory."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import sys
from contextlib import asynccontextmanager
from functools import partial

from fastapi import Depends, FastAPI, Request
from fastapi.responses import PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.types import Scope

from .. import backup, features, learned
from ..access import AccessMiddleware
from ..admin_followers import sync_followers
from ..agent_status import AgentMonitor
from ..agents import keep_one_agent
from ..app_containers import ContainerWatch
from ..app_state import app_state, state
from ..audit import keep_form
from ..auth import Authenticator
from ..closed_messages import forget_gone
from ..config import Settings
from ..crowdsec import CrowdSecClient
from ..db import Store
from ..geoip import GeoIP
from ..ingest import LogFollower
from ..learning_orders import KEPT_DAYS
from ..nginx_version import UpdateCheck
from ..oidc import OidcClient, fingerprint
from ..proxy_hosts import ProxyHostFiles, Reloader, settle
from ..releases import ReleaseCheck
from ..site_asker import SiteAsker
from ..threads import in_thread
from ..traffic import AccessLogFollower
from ..tuning import TuningClient
from ..ui_version import UiUpdateCheck
from ..users import UserFile, ensure_user_file
from . import (
    routes_access,
    routes_account,
    routes_agent,
    routes_auth,
    routes_dashboard,
    routes_events,
    routes_exceptions,
    routes_hides,
    routes_learning,
    routes_messages,
    routes_notify,
    routes_numbers,
    routes_plain_exception,
    routes_programs,
    routes_protection,
    routes_proxy,
    routes_remove,
    routes_service_fields,
    routes_services,
    routes_settings,
    routes_sites,
    routes_status,
    routes_switch,
    routes_tuning,
)
from .begin_again import tidy
from .common import STATIC_DIR, asset, make_templates, standing_marks
from .countries import place_of
from .ended_exceptions import keep_none_ended
from .errors import install_error_pages
from .notifications import make_notifier
from .open_events import default_since, open_summary
from .own_rule import keep_own_site
from .security import SecurityHeadersMiddleware
from .site_states import askable, behind_sites

log = logging.getLogger(__name__)

PURGE_INTERVAL_SECONDS = 24 * 3600
LEARNED_DAYS = 90  # so long a word stays that is no longer ordinary
BACKUP_CHECK_SECONDS = 3600
SETTLE_INTERVAL_SECONDS = 60
UPDATE_INTERVAL_SECONDS = 60
POLICY_SECONDS = 60
MESSAGES_SECONDS = 60
OPEN_SECONDS = 60


def configure_logging() -> None:
    """One line per message with time, level and logger, from INFO on, unless something set up
    logging already. uvicorn's own loggers keep their handlers; httpx would log every request."""
    root = logging.getLogger()
    if root.handlers:
        return
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)


class VersionedFiles(StaticFiles):
    """Static files that the browser keeps without asking again, if it asks for this very content:
    the address asset() gives a file changes with it."""

    async def get_response(self, path: str, scope: Scope) -> Response:
        response = await super().get_response(path, scope)
        version = scope["query_string"].decode("latin-1")
        if version and response.status_code in (200, 304) and asset(path).endswith(f"?{version}"):
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return response


def users_path(settings: Settings) -> str:
    """The built-in user file, used when OAS_CONTROL_AUTH_FILE is not set."""
    return os.path.join(settings.data_dir, "htpasswd")


def _announce(user: str, password: str) -> None:
    """Show the first credentials once, in the container log only."""
    rule = "=" * 62
    print(
        f"{rule}\nOAS WAF Control: first start, a user for the login was created.\n"
        f"  User name: {user}\n  Password:  {password}\n"
        f"Change it under Account after signing in. This is shown once.\n{rule}",
        file=sys.stderr,
        flush=True,
    )


async def _purge_loop(store: Store, settings: Settings) -> None:
    # each purge on its own, so one that fails does not keep the others' data past its retention
    purges = (
        ("events", store.purge_older_than, settings.retention_days),
        ("ended exceptions", store.purge_ended_exceptions_older_than, settings.retention_days),  # events name them
        ("traffic counts", store.purge_traffic_older_than, settings.retention_days),
        ("service reports", store.purge_service_reports_older_than, settings.retention_days),
        ("agent log lines", store.purge_agent_log_older_than, settings.agent_log_retention_days),
        ("orders to forget", partial(tidy, store, settings), KEPT_DAYS),  # before what was done goes
        ("learned words", partial(learned.purge, store), LEARNED_DAYS),
        ("audit log lines", store.purge_audit_older_than, settings.audit_retention_days),
    )
    while True:
        for what, purge, days in purges:
            try:
                removed = await in_thread(purge, days)
                if removed:
                    log.info("purged %d old %s", removed, what)
            except Exception:  # keep the loop alive
                log.exception("purging old %s failed", what)
        await asyncio.sleep(PURGE_INTERVAL_SECONDS)


async def run_backup(app: FastAPI) -> None:
    """A copy of the database and the built-in users if it is time, see backup.py."""
    settings = app_state(app).settings
    directory = os.path.join(settings.data_dir, backup.DIRECTORY)
    users = None if settings.auth_file else users_path(settings)
    try:
        if await in_thread(backup.due, directory):
            path = await in_thread(
                backup.make_backup, app_state(app).store, users, directory, settings.backup_keep_days
            )
            log.info("backed up the database to %s", path)
        app_state(app).backup_error = ""
    except Exception as exc:
        log.exception("backing up the database failed")
        app_state(app).backup_error = str(exc)  # for the settings page


async def _backup_loop(app: FastAPI) -> None:
    while True:
        await run_backup(app)
        await asyncio.sleep(BACKUP_CHECK_SECONDS)


async def _settle_loop(app: FastAPI) -> None:
    """Undo a change the last run did not finish, or one nginx has not confirmed undoing yet, and
    keep asking until nginx runs what the files say. Then bring the access lists that follow the
    admin list up to date, if that failed when the admin list was changed."""
    files, reloader = app_state(app).proxy_files, app_state(app).reloader
    if files is None or reloader is None:  # started only with OAS_CONTROL_PROXY_CONF_DIR, which sets both
        return
    while True:
        try:
            if await in_thread(files.unsettled) is not None:
                async with files.lock:
                    host = await in_thread(files.unsettled)  # it may have been settled meanwhile
                    ok, output = await settle(files, reloader)
                if host is not None:
                    log.warning("undoing an unfinished change of %s: %s", host, "done" if ok else output)
        except Exception:  # keep the loop alive
            log.exception("undoing an unfinished nginx change failed")
        else:
            await sync_followers(app)
        await asyncio.sleep(SETTLE_INTERVAL_SECONDS)


async def _policy_loop(app: FastAPI) -> None:
    """What this program changes in the policy by itself, one after the other: at the same time, one would only find
    that the other has just written the file."""
    while True:
        await keep_own_site(app)
        await keep_none_ended(app)
        await asyncio.sleep(POLICY_SECONDS)


async def _messages_loop(app: FastAPI) -> None:
    """A message that somebody closed comes back once its reason was gone, also if nobody looked."""
    while True:
        try:
            await in_thread(lambda: forget_gone(app_state(app).store, standing_marks(app_state(app))))
        except Exception:  # keep the loop alive
            log.exception("looking after the closed messages failed")
        await asyncio.sleep(MESSAGES_SECONDS)


async def _open_loop(app: FastAPI) -> None:
    """With many events the first look at what is open takes seconds, and later ones only read what is new. So no page
    has to be the first one after a start, a change of the policy or midnight."""
    request = Request({"type": "http", "app": app})
    while True:
        try:
            await open_summary(request, default_since(request))
        except Exception:  # keep the loop alive
            log.exception("looking for open events failed")
        await asyncio.sleep(OPEN_SECONDS)


async def _update_loop(check: ReleaseCheck, store: Store) -> None:
    """Ask for new releases when it is time, see ReleaseCheck.due."""
    while True:
        try:
            if await in_thread(check.due, store):
                await check.fetch(store)
        except Exception:  # keep the loop alive
            log.exception("checking %s for new releases failed", check.site)
        await asyncio.sleep(UPDATE_INTERVAL_SECONDS)


def create_app(settings: Settings | None = None, *, start_background: bool = True) -> FastAPI:
    configure_logging()
    if settings is None:
        try:
            settings = Settings.from_env(os.environ)
        except ValueError as exc:
            sys.exit(f"OAS WAF Control: the settings cannot be used: {exc}")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        os.makedirs(settings.data_dir, exist_ok=True)
        backup.take_over_database(settings.data_dir)
        store = Store(os.path.join(settings.data_dir, backup.DATABASE))
        app.state.store = store
        keep_one_agent(store, settings.agent_container)
        app_state(app).auth.sessions.attach(store)  # sign-outs are kept there
        app.state.site_asker = SiteAsker(settings, store, lambda: askable(app_state(app)))
        app.state.container_watch = ContainerWatch(settings, store, lambda: behind_sites(app_state(app)))
        app.state.notifier = make_notifier(app, store)
        tasks: list[asyncio.Task] = []
        if start_background:
            tasks.append(asyncio.create_task(LogFollower(settings, store).run()))
            tasks.append(asyncio.create_task(app_state(app).notifier.run()))
            tasks.append(asyncio.create_task(_policy_loop(app)))
            tasks.append(asyncio.create_task(_messages_loop(app)))
            tasks.append(asyncio.create_task(_open_loop(app)))
            tasks.append(asyncio.create_task(_purge_loop(store, settings)))
            if settings.backup_keep_days:
                tasks.append(asyncio.create_task(_backup_loop(app)))
            if settings.nginx_log_dir:
                app.state.access_log_follower = AccessLogFollower(settings, store)
                tasks.append(asyncio.create_task(app.state.access_log_follower.run()))
            if app_state(app).proxy_files is not None:
                tasks.append(asyncio.create_task(app.state.site_asker.run()))
                tasks.append(asyncio.create_task(app.state.container_watch.run()))
                tasks.append(asyncio.create_task(_settle_loop(app)))
            for check in (app_state(app).nginx_updates, app_state(app).ui_updates):
                if check.enabled:
                    tasks.append(asyncio.create_task(_update_loop(check, store)))
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            for task in tasks:
                with contextlib.suppress(asyncio.CancelledError):
                    await task
            await app_state(app).tuning.aclose()
            await app_state(app).crowdsec.aclose()
            oidc = app_state(app).oidc
            if oidc is not None:
                await oidc.aclose()
            await app_state(app).agent_monitor.aclose()
            store.close()

    app = FastAPI(
        title="OAS WAF Control",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
        dependencies=[Depends(keep_form)],
    )
    app.state.settings = settings
    os.makedirs(settings.data_dir, exist_ok=True)
    path = settings.auth_file or users_path(settings)
    if not settings.auth_file:
        ensure_user_file(path, _announce)
    app.state.auth = Authenticator(
        path,
        os.path.join(settings.data_dir, "session.key"),
        sso=fingerprint(settings) if settings.oidc_issuer else "",
        passwords=settings.password_login,
    )
    app.state.oidc = OidcClient(settings) if settings.oidc_issuer else None
    app.state.users = None if settings.auth_file else UserFile(path)
    app.state.templates = make_templates(settings.tz)
    app.add_middleware(AccessMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)  # added last: wraps every answer, also the 403 page
    install_error_pages(app)
    app.mount("/static", VersionedFiles(directory=str(STATIC_DIR)), name="static")
    app.state.tuning = TuningClient(settings)
    app.state.crowdsec = CrowdSecClient(settings)
    app.state.agent_monitor = AgentMonitor(settings)
    app.state.geoip = GeoIP(settings.geoip_db)
    # read from app.state on every call, so that a test can put another lookup in its place
    app.state.templates.env.globals["country"] = lambda ip: place_of(ip, app_state(app).geoip)
    app.state.proxy_files = ProxyHostFiles(settings) if settings.proxy_conf_dir else None
    app.state.reloader = Reloader(settings.proxy_conf_dir) if settings.proxy_conf_dir else None
    app.state.nginx_updates = UpdateCheck(settings)
    app.state.ui_updates = UiUpdateCheck(settings)
    app.state.follow_lock = asyncio.Lock()
    app.state.open_lock = asyncio.Lock()
    app.state.open_cache = {}  # see open_groups.py
    app.state.follow_failed = {}  # access lists that could not follow the admin list, and why
    app.state.backup_error = ""
    app.state.own_site_error = ""
    app.state.ended_error = ""
    app.include_router(routes_auth.router)
    app.include_router(routes_account.router)
    app.include_router(routes_notify.router)
    app.include_router(routes_dashboard.router)
    app.include_router(routes_status.router)
    app.include_router(routes_messages.router)
    app.include_router(routes_switch.router)
    app.include_router(routes_remove.router)
    app.include_router(routes_sites.router)
    app.include_router(routes_protection.router)
    app.include_router(routes_access.router)
    if features.SERVICES:
        app.include_router(routes_services.router)
        app.include_router(routes_service_fields.router)
    app.include_router(routes_proxy.router)
    app.include_router(routes_numbers.router)
    app.include_router(routes_events.router)
    app.include_router(routes_hides.router)
    app.include_router(routes_exceptions.router)
    app.include_router(routes_plain_exception.router)
    app.include_router(routes_settings.router)
    app.include_router(routes_learning.router)
    app.include_router(routes_programs.router)
    app.include_router(routes_tuning.router)
    app.include_router(routes_agent.router)

    @app.get("/healthz", response_class=PlainTextResponse)
    async def healthz(request: Request) -> PlainTextResponse:
        """Healthy when the database can be read and written."""
        try:
            await in_thread(state(request).store.check_health)
        except Exception as exc:  # noqa: BLE001 - any failure means not healthy
            log.warning("health check: the database cannot be used: %s", exc)
            return PlainTextResponse("database unavailable", status_code=503)
        return PlainTextResponse("ok")

    return app
