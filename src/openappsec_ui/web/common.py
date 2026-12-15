"""Shared helpers for pages: templates and rendering with the common header."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from fastapi.templating import Jinja2Templates
from starlette.requests import Request

from .display import attack_types, short_path
from starlette.responses import Response

from ..csrf import csrf_token, set_csrf_cookie
from ..policy import DEFAULT_HOST, PolicyException, PolicyFile
from ..timefmt import fmt_agent_time, parse_agent_time

T = TypeVar("T")

HERE = Path(__file__).resolve().parent
TEMPLATE_DIR = HERE / "templates"
STATIC_DIR = HERE / "static"

NAV = [
    ("/dashboard", "Dashboard"),
    ("/hosts", "Hosts"),
    ("/nginx", "nginx"),
    ("/events", "Events"),
    ("/exceptions", "Exceptions"),
    ("/tuning", "Tuning"),
    ("/agent", "Agent"),
    ("/settings", "Settings"),
]


CONFIRM_TIMEOUT_SECONDS = 90  # the agent checks the file every 30 s; loads took up to 42 s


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
    templates.env.filters["short_path"] = short_path
    templates.env.filters["attack_types"] = attack_types
    return templates


def header_context(request: Request) -> dict[str, Any]:
    store = request.app.state.store
    status = store.get_state("ingest_status") or "not started"
    return {
        "nav": NAV,
        "active": "/dashboard" if request.url.path == "/" else request.url.path,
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


def ui_host(request: Request) -> str:
    """The host name of this UI, from BASE_URL."""
    return (urlsplit(request.app.state.settings.base_url).hostname or "").lower()
