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

from ..agents import MISSING, STOPPED, AgentState, agent_states
from ..app_state import state
from ..auth import SESSION_COOKIE, SESSION_SECONDS
from ..config import Settings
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
NOT_RUNNING = {STOPPED: "is not running", MISSING: "does not exist"}
# what the pages promise about a policy change, from the same numbers
LOAD_HINT = (
    f"The agent usually loads it within 30 to {CONFIRM_TIMEOUT_SECONDS} seconds; "
    "the policy status in the menu says when it has."
)


def _refusal(agent: AgentState) -> dict[str, Any]:
    """What the status says about an agent that refused the policy: the first error."""
    problems, left_out = agent.report("refused")
    first = next((p for p in problems if p.weight == "error"), problems[0] if problems else None)
    return {
        "name": agent.name,
        "at": first.at if first else "",
        "text": first.text if first else "",
        "more": max(0, len(problems) - 1) + left_out,
        "time": agent.get("policy_refused_at") or "",
    }


def policy_status(store: Store, settings: Settings, now: datetime | None = None) -> dict[str, Any]:
    """State of the last policy write: loaded, refused, waiting, unconfirmed or unknown. A write counts as
    loaded once every running agent has loaded it, and as refused as soon as one refuses it."""
    agents = agent_states(store, settings)
    several = len(agents) > 1
    written = store.get_state("policy_written_at") or ""
    # an agent that is known not to run cannot confirm anything, unless none runs
    counted = [agent for agent in agents if agent.counts()] if several else []
    loaded, refused, missing = "", [], []
    for agent in counted or agents:
        loaded_at, refused_at = agent.get("policy_loaded_at") or "", agent.get("policy_refused_at") or ""
        loaded = max(loaded, loaded_at)
        if refused_at and refused_at >= max(written, loaded_at):
            refused.append(_refusal(agent))
        elif not loaded_at or loaded_at < written:
            missing.append(agent.name)
    if refused:
        phase = "refused"
    elif missing and written:
        written_dt = parse_agent_time(written)
        age = ((now or datetime.now(UTC)) - written_dt).total_seconds() if written_dt else 0
        phase = "waiting" if age <= CONFIRM_TIMEOUT_SECONDS else "unconfirmed"
    else:
        phase = "unknown" if missing else "loaded"
    return {
        "state": phase,
        "loaded_at": loaded,
        "written_at": written,
        "several": several,
        "refused": refused,
        "missing": missing,
        "not_running": [
            (a.name, NOT_RUNNING[a.get("agent_running") or ""]) for a in agents if several and not a.counts()
        ],
    }


def _ingest_context(agents: list[AgentState]) -> dict[str, Any]:
    """What the header says about reading the logs."""
    status = {agent.name: agent.get("ingest_status") or "not started" for agent in agents}
    broken = [name for name, value in status.items() if value != "connected"]
    if len(agents) == 1:
        label = "Event collection disconnected" if broken else "Agent connected"
        return {"ingest_ok": not broken, "ingest_status": next(iter(status.values())), "ingest_label": label}
    return {
        "ingest_ok": not broken,
        "ingest_status": "; ".join(f"{name}: {value}" for name, value in status.items()),
        "ingest_label": f"Event collection disconnected: {', '.join(broken)}" if broken else "Agents connected",
    }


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
    store, settings = state(request).store, state(request).settings
    path = "/dashboard" if request.url.path == "/" else request.url.path
    current = next((item for item in NAV if item.covers(path)), None)
    return {
        "nav": NAV,
        "bar": NAV[:BAR_ITEMS],
        "current": current,
        "policy": policy_status(store, settings),
        **_ingest_context(agent_states(store, settings)),
        "client_ip": str(getattr(request.state, "client_ip", "")),
        "user": getattr(request.state, "user", ""),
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
