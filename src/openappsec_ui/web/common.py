"""Shared helpers for pages: templates and rendering with the common header."""

from __future__ import annotations

import functools
import hashlib
import os
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from fastapi.templating import Jinja2Templates
from starlette.requests import Request
from starlette.responses import Response

from ..app_state import state
from ..auth import SESSION_COOKIE, SESSION_SECONDS
from ..csrf import csrf_token, set_csrf_cookie
from ..db import Store
from ..policy import DEFAULT_HOST, PolicyFile
from ..service_profile import ProfileError, read_site
from ..threads import in_thread
from ..timefmt import fmt_agent_time, parse_agent_time
from ..traffic import site_of
from .display import attack_types, short_path

HERE = Path(__file__).resolve().parent
TEMPLATE_DIR = HERE / "templates"
STATIC_DIR = HERE / "static"


@dataclass(frozen=True)
class NavItem:
    href: str
    label: str
    icon: str
    paths: tuple[str, ...]  # the item is marked as current on these pages and those below them

    def covers(self, path: str) -> bool:
        return any(path == p or path.startswith(p + "/") for p in self.paths)


NAV = (
    NavItem("/dashboard", "Overview", "home", ("/dashboard",)),
    NavItem("/events?open=1", "Events", "events", ("/events",)),
    NavItem("/sites", "Sites", "sites", ("/sites", "/nginx", "/tuning", "/hosts", "/rules", "/services")),
    NavItem("/exceptions", "Exceptions", "exceptions", ("/exceptions",)),
    NavItem("/agent", "Agent", "agent", ("/agent",)),
    NavItem("/settings", "Settings", "settings", ("/settings",)),
)
BAR_ITEMS = 4  # so many items are in the bar at the bottom of a phone, the rest is under More


@functools.lru_cache
def asset(name: str) -> str:
    """The URL of a static file. It changes with the content, so that a browser does not use the
    style sheet of the previous version after an update."""
    digest = hashlib.sha256((STATIC_DIR / name).read_bytes()).hexdigest()
    return f"/static/{name}?v={digest[:10]}"


CONFIRM_TIMEOUT_SECONDS = 90  # the agent checks the file every 30 s; loads took up to 42 s
# what the pages promise about a policy change, from the same numbers
LOAD_HINT = (
    f"The agent usually loads it within 30 to {CONFIRM_TIMEOUT_SECONDS} seconds; "
    "the policy status in the menu says when it has."
)


def policy_status(store: Store, now: datetime | None = None) -> dict[str, str]:
    """State of the last policy write: loaded, waiting, unconfirmed or unknown."""
    loaded = store.get_state("policy_loaded_at") or ""
    written = store.get_state("policy_written_at") or ""
    if written and (not loaded or loaded < written):
        written_dt = parse_agent_time(written)
        age = ((now or datetime.now(UTC)) - written_dt).total_seconds() if written_dt else 0
        phase = "waiting" if age <= CONFIRM_TIMEOUT_SECONDS else "unconfirmed"
    else:
        phase = "loaded" if loaded else "unknown"
    return {"state": phase, "loaded_at": loaded, "written_at": written}


def make_templates(tz: str) -> Jinja2Templates:
    templates = Jinja2Templates(directory=str(TEMPLATE_DIR))
    templates.env.filters["agenttime"] = lambda value: fmt_agent_time(value, tz)
    templates.env.filters["epochtime"] = lambda value: datetime.fromtimestamp(value, ZoneInfo(tz)).strftime(
        "%d.%m.%Y %H:%M"
    )
    templates.env.filters["localtime"] = lambda value: value.astimezone(ZoneInfo(tz)).strftime("%d.%m.%Y %H:%M:%S")
    templates.env.filters["short_path"] = short_path
    templates.env.filters["attack_types"] = attack_types
    templates.env.globals["asset"] = asset
    templates.env.globals["load_hint"] = LOAD_HINT
    templates.env.globals["country"] = lambda ip: None  # create_app puts the GEOIP_DB lookup here
    return templates


def header_context(request: Request) -> dict[str, Any]:
    store = state(request).store
    status = store.get_state("ingest_status") or "not started"
    path = "/dashboard" if request.url.path == "/" else request.url.path
    current = next((item for item in NAV if item.covers(path)), None)
    return {
        "nav": NAV,
        "bar": NAV[:BAR_ITEMS],
        "current": current,
        "policy": policy_status(store),
        "ingest_ok": status == "connected",
        "ingest_status": status,
        "client_ip": str(getattr(request.state, "client_ip", "")),
        "user": getattr(request.state, "user", ""),
        "agent_container": state(request).settings.agent_container,
        "ui": state(request).ui_updates.status(store),
    }


def render(request: Request, name: str, context: dict[str, Any] | None = None, status_code: int = 200) -> Response:
    ctx = header_context(request)
    if not name.startswith("_") and name != "login.html":  # the parts of a page have no menu
        ctx["nginx_release"] = state(request).nginx_updates.status(state(request).store)
    ctx["csrf"] = csrf_token(request)
    ctx.update(context or {})
    response = state(request).templates.TemplateResponse(request, name, ctx, status_code=status_code)
    set_csrf_cookie(request, response)
    return response


async def render_async(
    request: Request, name: str, context: dict[str, Any] | None = None, status_code: int = 200
) -> Response:
    """render() for async routes: the header reads the database."""
    return await in_thread(render, request, name, context, status_code)


def policy_file(request: Request) -> PolicyFile:
    settings = state(request).settings
    return PolicyFile(settings.policy_path, str(Path(settings.data_dir) / "policy-backups"))


def policy_hosts(request: Request) -> tuple[list[str], str]:
    """Hosts from the policy (default rule "Any" included) and an error text, if any."""
    try:
        hosts = [rule.host for rule in policy_file(request).read().rules]
    except Exception as exc:  # noqa: BLE001 - show the reason, keep the page usable
        return [DEFAULT_HOST], f"Policy file could not be read: {exc}"
    return hosts or [DEFAULT_HOST], ""


def known_sites(request: Request) -> list[str]:
    """Names to choose from: sites with an access log, and the rules of the policy."""
    names = set(policy_hosts(request)[0])
    try:
        names |= {site for name in os.listdir(state(request).settings.nginx_log_dir or "") if (site := site_of(name))}
    except OSError:  # no log directory; a report says so
        pass
    found = set()
    for name in names:
        try:
            found.add(read_site(name))
        except ProfileError:  # a wildcard or the like
            continue
    return sorted(found - {"any"})


def set_session_cookie(response: Response, token: str) -> None:
    """The session cookie, with the same attributes wherever it is set."""
    response.set_cookie(
        SESSION_COOKIE, token, max_age=SESSION_SECONDS, httponly=True, secure=True, samesite="strict", path="/"
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict")


def serialized(lock: Callable[[], AbstractContextManager[Any]]) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Run a (sync) route under the lock that `lock()` returns: read, check and write form one step
    although the routes run in a thread pool. The lock is looked up on each call."""

    def decorate[T](route: Callable[..., T]) -> Callable[..., T]:
        @functools.wraps(route)
        def wrapper(*args: Any, **kwargs: Any) -> T:
            with lock():
                return route(*args, **kwargs)

        return wrapper

    return decorate


def ui_host(request: Request) -> str:
    """The host name of this UI, from BASE_URL."""
    return (urlsplit(state(request).settings.base_url).hostname or "").lower()


LOCKED = "Too many failed sign-ins. Try again in a few minutes."
