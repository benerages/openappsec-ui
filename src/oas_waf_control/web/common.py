"""Shared helpers for pages: templates and rendering with the common header."""

from __future__ import annotations

import functools
import hashlib
import logging
import os
from collections.abc import Callable, Iterable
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

from .. import features
from ..access import admits_everybody, effective_allow
from ..agents import AgentState
from ..app_state import AppState, state
from ..attack_names import attack_names, attack_types
from ..auth import SESSION_COOKIE, SESSION_SECONDS
from ..closed_messages import ALARM, MESSAGES, OPEN, Closed, mark
from ..config import Settings
from ..csrf import csrf_token, set_csrf_cookie
from ..db import Store
from ..exception_limits import shown_time
from ..field_names import visible
from ..policy import DEFAULT_HOST, HostRule, PolicyFile
from ..protection import Effective, ProtectionFile, effective
from ..protection_state import NOT_EXAMINED, Alarm, Inspection, answered_with_503, inspection
from ..service_profile import ProfileError, read_site
from ..textfiles import read_regular
from ..threads import in_thread
from ..timefmt import fmt_agent_time, parse_agent_time
from ..traffic import site_of
from . import learning_texts
from .countries import place
from .display import short_path
from .site_form import field_of, site_form

HERE = Path(__file__).resolve().parent
TEMPLATE_DIR = HERE / "templates"
log = logging.getLogger(__name__)

STATIC_DIR = HERE / "static"


MENU_COOKIE = "oas_menu"  # "open": the pages below an entry of the menu show everywhere; app.js writes it


@dataclass(frozen=True)
class NavItem:
    href: str
    label: str
    icon: str
    paths: tuple[str, ...]  # the item is marked as current on these pages and those below them
    below: tuple[NavItem, ...] = ()  # pages of its own in the menu; the last one that covers a page is the current one

    def covers(self, path: str) -> bool:
        return any(path == p or path.startswith(p + "/") for p in self.paths)


NAV = (
    NavItem("/dashboard", "Overview", "home", ("/dashboard",)),
    NavItem("/events?open=1", "Events", "events", ("/events",)),
    NavItem("/sites", "Sites", "sites", ("/sites", "/nginx", "/hosts", "/rules", "/services")),
    NavItem("/exceptions", "Exceptions", "exceptions", ("/exceptions",)),
    NavItem(
        "/learning",
        learning_texts.TITLE,
        "learning",
        ("/learning", "/tuning"),
        (
            NavItem("/learning", learning_texts.BY_SITE, "", ("/learning",)),
            NavItem("/learning/words", learning_texts.WORDS_PAGE, "", ("/learning/words",)),
            NavItem("/learning/model", learning_texts.MODEL_PAGE, "", ("/learning/model",)),
        ),
    ),
    NavItem("/agent", "Status", "agent", ("/agent",)),
    NavItem("/settings", "Settings", "settings", ("/settings", "/account")),
)
BAR_ITEMS = 4  # so many items are in the bar at the bottom of a phone, the rest is under More


@functools.lru_cache(maxsize=1000)  # more than there are static files
def asset(name: str) -> str:
    """The URL of a static file. It changes with the content, so that a browser does not use the
    style sheet of the previous version after an update."""
    digest = hashlib.sha256((STATIC_DIR / name).read_bytes()).hexdigest()
    return f"/static/{name}?v={digest[:10]}"


CONFIRM_TIMEOUT_SECONDS = 30  # the agent looks at the file every 5 s; API documents and rules take longer to load
# what the pages promise about a policy change
LOAD_HINT = "OAS WAF usually loads it within 10 seconds; the menu says when it has."


def _refusal(agent: AgentState, refused_at: str) -> dict[str, Any]:
    """What the status says about a policy that the agent refused: the first error."""
    problems, left_out = agent.report("refused")
    first = next((p for p in problems if p.weight == "error"), problems[0] if problems else None)
    return {
        "at": first.at if first else "",
        "text": first.text if first else "",
        "more": max(0, len(problems) - 1) + left_out,
        "time": refused_at,
    }


def policy_status(store: Store, now: datetime | None = None) -> dict[str, Any]:
    """State of the last policy write: loaded, refused, waiting, unconfirmed or unknown."""
    agent = AgentState(store)
    written = store.get_state("policy_written_at") or ""
    loaded_at, refused_at = agent.get("policy_loaded_at") or "", agent.refused_at
    refused = None
    if refused_at:
        phase, refused = "refused", _refusal(agent, refused_at)
    elif loaded_at and loaded_at >= written:
        phase = "loaded"
    elif written:
        written_dt = parse_agent_time(written)
        age = ((now or datetime.now(UTC)) - written_dt).total_seconds() if written_dt else 0
        phase = "waiting" if age <= CONFIRM_TIMEOUT_SECONDS else "unconfirmed"
    else:
        phase = "unknown"
    return {"state": phase, "loaded_at": loaded_at, "written_at": written, "refused": refused}


def nginx_texts(app: AppState) -> list[str]:
    """The files of nginx that this interface can read."""
    files = app.proxy_files
    texts = []
    for directory in (files.dir, files.extra_dir) if files is not None else ():
        try:
            names = sorted(os.listdir(directory)) if directory else []
        except OSError:
            continue
        texts += [read_regular(os.path.join(directory, name)) or "" for name in names if name.endswith(".conf")]
    return texts


def _causes(found: Inspection, closed: list[str]) -> dict[str, tuple[Alarm, Any]]:
    """The alarms by their keys, each with what makes it another one if it changes."""
    return {a.key: (a, (a.title, a.text, a.at, a.since, closed if i == 0 else [])) for i, a in enumerate(found.alarms)}


def _inspected(app: AppState) -> tuple[Inspection, list[str]]:
    found = inspection(app.store)
    return found, answered_with_503(nginx_texts(app)) if found.state == NOT_EXAMINED else []


def open_to_everybody(app: AppState) -> bool:
    return admits_everybody(effective_allow(app.settings, app.store)[0])


def standing_marks(app: AppState) -> dict[str, str]:
    """The messages on every page that have a reason now, for forget_gone()."""
    causes = {key: cause for key, (_alarm, cause) in _causes(*_inspected(app)).items()}
    return {key: mark(cause) for key, cause in causes.items()} | ({OPEN: mark(True)} if open_to_everybody(app) else {})


def _inspection_context(app: AppState, messages: Closed) -> dict[str, Any]:
    """What every page says about whether requests are examined, see protection_state.py. `alarms`: each with what the
    user did with it."""
    found, closed = _inspected(app)
    causes = _causes(found, closed)
    alarms = [(alarm, messages.standing(key, cause)) for key, (alarm, cause) in causes.items()]
    for key in MESSAGES:
        if key.startswith(ALARM) and key not in causes:
            messages.standing(key, None)
    key = hashlib.sha256(repr((found.state, alarms, closed)).encode()).hexdigest()[:16]
    return {"inspection": found, "alarms": alarms, "answered_with_503": closed, "inspection_key": key}


def _way_back(request: Request) -> str:
    """The path of this page, to come back to it after a message was closed."""
    path = request.url.path
    return path if request.method == "GET" and not path.startswith("/_") else "/dashboard"


def make_templates(tz: str) -> Jinja2Templates:
    templates = Jinja2Templates(directory=str(TEMPLATE_DIR))
    templates.env.filters["agenttime"] = lambda value: fmt_agent_time(value, tz)
    templates.env.filters["endtime"] = lambda value: shown_time(value, tz)
    templates.env.filters["epochtime"] = lambda value: datetime.fromtimestamp(value, ZoneInfo(tz)).strftime(
        "%d.%m.%Y %H:%M"
    )
    templates.env.filters["localtime"] = lambda value: value.astimezone(ZoneInfo(tz)).strftime("%d.%m.%Y %H:%M:%S")
    templates.env.filters["short_path"] = short_path
    templates.env.filters["visible"] = visible
    templates.env.filters["attack_types"] = attack_types
    templates.env.filters["attack_names"] = attack_names
    templates.env.globals["asset"] = asset
    templates.env.globals["load_hint"] = LOAD_HINT
    templates.env.globals["place"] = place
    templates.env.globals["site_form"] = site_form
    templates.env.globals["field_of"] = field_of
    templates.env.globals["country"] = lambda ip: None  # create_app puts the OAS_CONTROL_GEOIP_DB lookup here
    return templates


def site_tabs(app: AppState) -> list[tuple[str, str, str]]:
    """The pages beside the list of sites that are set up: key, label and address. One alone needs no tabs."""
    files = app.proxy_files
    tabs = [
        ("sites", "Sites", "/sites"),
        *([("access", "Access lists", "/nginx/access")] if files is not None and files.access_dir else []),
        *([("services", "Apps", "/services")] if features.SERVICES else []),
    ]
    return tabs if len(tabs) > 1 else []


def header_context(request: Request) -> dict[str, Any]:
    store = state(request).store
    path = "/dashboard" if request.url.path == "/" else request.url.path
    current = next((item for item in NAV if item.covers(path)), None)
    current_below = next((item for item in reversed(current.below) if item.covers(path)), None) if current else None
    user = getattr(request.state, "user", "")
    messages = Closed(store, user, csrf=csrf_token(request), back=_way_back(request))
    return {
        "nav": NAV,
        "bar": NAV[:BAR_ITEMS],
        "current": current,
        "current_below": current_below,
        "menu_open": request.cookies.get(MENU_COOKIE) == "open",
        "learning_on": learning_texts.ON,
        "site_tabs": site_tabs(state(request)),
        "policy": policy_status(store),
        "messages": messages,
        **_inspection_context(state(request), messages),
        "open_to_everybody": open_to_everybody(state(request)),
        "client_ip": str(getattr(request.state, "client_ip", "")),
        "user": user,
        "ui": state(request).ui_updates.status(store),
    }


def render(request: Request, name: str, context: dict[str, Any] | None = None, status_code: int = 200) -> Response:
    ctx = header_context(request)
    if not name.startswith("_") and name != "login.html":  # the parts of a page have no menu
        ctx["nginx_release"] = state(request).nginx_updates.status(state(request).store)
    ctx["csrf"] = csrf_token(request)
    ctx.update(context or {})
    response = state(request).templates.TemplateResponse(request, name, ctx, status_code=status_code)
    ctx["messages"].settle()  # after the template has asked for each message
    set_csrf_cookie(request, response)
    return response


async def render_async(
    request: Request, name: str, context: dict[str, Any] | None = None, status_code: int = 200
) -> Response:
    """render() for async routes: the header reads the database."""
    return await in_thread(render, request, name, context, status_code)


DEFAULT_LABEL = "Default for new sites"  # the default rule, as a name in a list


def site_label(host: str) -> str:
    """The same within a sentence, or the site itself."""
    return "the default for new sites" if host == DEFAULT_HOST else host


def policy_file(request: Request) -> PolicyFile:
    return policy_of(state(request).settings)


def effects(request: Request, rules: Iterable[HostRule]) -> dict[str, Effective]:
    """Rule -> what happens at its sites in the end."""
    try:
        found = ProtectionFile(policy_file(request)).read()
    except Exception:  # the pages are of use without it
        log.exception("could not read what the rules of the policy say besides their mode")
        return {}
    return {r.host: effective(r.mode, found[r.host]) for r in rules if r.host in found}


def policy_of(settings: Settings) -> PolicyFile:
    return PolicyFile(settings.policy_path, str(Path(settings.data_dir) / "policy-backups"))


def policy_hosts(request: Request) -> tuple[list[str], str]:
    """Hosts from the policy (default rule "Any" included) and an error text, if any."""
    try:
        hosts = [rule.host for rule in policy_file(request).read().rules if not rule.own]
    except Exception as exc:  # noqa: BLE001 - show the reason, keep the page usable
        return [DEFAULT_HOST], f"The protection settings could not be read: {exc}"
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
    """The host name of this UI, from OAS_CONTROL_BASE_URL."""
    return (urlsplit(state(request).settings.base_url).hostname or "").lower()


LOCKED = "Too many failed sign-ins. Try again in a few minutes."
