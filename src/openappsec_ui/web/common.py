"""Shared helpers for pages: templates and rendering with the common header."""

from __future__ import annotations

import asyncio
import functools
import hashlib
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from fastapi.templating import Jinja2Templates
from starlette.requests import Request
from starlette.responses import Response

from ..auth import SESSION_COOKIE, SESSION_SECONDS
from ..csrf import csrf_token, set_csrf_cookie
from ..policy import DEFAULT_HOST, PolicyException, PolicyFile
from ..timefmt import fmt_agent_time, parse_agent_time
from .display import attack_types, short_path

T = TypeVar("T")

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
    NavItem("/sites", "Sites", "sites", ("/sites", "/nginx", "/tuning", "/hosts")),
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
LOAD_HINT = (f"The agent usually loads it within 30 to {CONFIRM_TIMEOUT_SECONDS} seconds; "
             "the policy status in the menu says when it has.")


def policy_status(store, now: datetime | None = None) -> dict[str, str]:
    """State of the last policy write: loaded, waiting, unconfirmed or unknown."""
    loaded = store.get_state("policy_loaded_at") or ""
    written = store.get_state("policy_written_at") or ""
    if written and (not loaded or loaded < written):
        written_dt = parse_agent_time(written)
        age = ((now or datetime.now(UTC)) - written_dt).total_seconds() if written_dt else 0
        state = "waiting" if age <= CONFIRM_TIMEOUT_SECONDS else "unconfirmed"
    else:
        state = "loaded" if loaded else "unknown"
    return {"state": state, "loaded_at": loaded, "written_at": written}


def make_templates(tz: str) -> Jinja2Templates:
    templates = Jinja2Templates(directory=str(TEMPLATE_DIR))
    templates.env.filters["agenttime"] = lambda value: fmt_agent_time(value, tz)
    templates.env.filters["epochtime"] = lambda value: datetime.fromtimestamp(value, ZoneInfo(tz)).strftime(
        "%d.%m.%Y %H:%M")
    templates.env.filters["localtime"] = lambda value: value.astimezone(ZoneInfo(tz)).strftime("%d.%m.%Y %H:%M:%S")
    templates.env.filters["short_path"] = short_path
    templates.env.filters["attack_types"] = attack_types
    templates.env.globals["asset"] = asset
    templates.env.globals["load_hint"] = LOAD_HINT
    return templates


def header_context(request: Request) -> dict[str, Any]:
    store = request.app.state.store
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
        "agent_container": request.app.state.settings.agent_container,
    }


def render(request: Request, name: str, context: dict[str, Any] | None = None,
           status_code: int = 200) -> Response:
    ctx = header_context(request)
    ctx["csrf"] = csrf_token(request)
    ctx.update(context or {})
    response = request.app.state.templates.TemplateResponse(request, name, ctx, status_code=status_code)
    set_csrf_cookie(request, response)
    return response


async def in_thread(func: Callable[..., T], /, *args: Any) -> T:
    """Run blocking file or database work in a worker thread (for async routes)."""
    return await asyncio.to_thread(func, *args)


async def render_async(request: Request, name: str, context: dict[str, Any] | None = None,
                       status_code: int = 200) -> Response:
    """render() for async routes: the header reads the database."""
    return await asyncio.to_thread(render, request, name, context, status_code)


def policy_file(request: Request) -> PolicyFile:
    settings = request.app.state.settings
    return PolicyFile(settings.policy_path, str(Path(settings.data_dir) / "policy-backups"))


def policy_hosts(request: Request) -> tuple[list[str], str]:
    """Hosts from the policy (default rule "Any" included) and an error text, if any."""
    try:
        hosts = [rule.host for rule in policy_file(request).read().rules]
    except Exception as exc:  # noqa: BLE001 - show the reason, keep the page usable
        return [DEFAULT_HOST], f"Policy file could not be read: {exc}"
    return hosts or [DEFAULT_HOST], ""


def policy_exceptions(request: Request) -> tuple[list[PolicyException] | None, str]:
    """The policy's exceptions, or None and the reason if the file cannot be read."""
    try:
        return policy_file(request).read().exceptions, ""
    except Exception as exc:  # noqa: BLE001 - show the reason, keep the page usable
        return None, str(exc)


def set_session_cookie(response: Response, token: str) -> None:
    """The session cookie, with the same attributes wherever it is set."""
    response.set_cookie(SESSION_COOKIE, token, max_age=SESSION_SECONDS, httponly=True, secure=True,
                        samesite="strict", path="/")


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict")


def serialized(lock: Callable[[], AbstractContextManager[Any]]) -> Callable[[Callable[..., T]], Callable[..., T]]:
    """Run a (sync) route under the lock that `lock()` returns: read, check and write form one step
    although the routes run in a thread pool. The lock is looked up on each call."""
    def decorate(route: Callable[..., T]) -> Callable[..., T]:
        @functools.wraps(route)
        def wrapper(*args: Any, **kwargs: Any) -> T:
            with lock():
                return route(*args, **kwargs)
        return wrapper
    return decorate


def ui_host(request: Request) -> str:
    """The host name of this UI, from BASE_URL."""
    return (urlsplit(request.app.state.settings.base_url).hostname or "").lower()
