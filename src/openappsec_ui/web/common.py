"""Shared helpers for pages: templates and rendering with the common header."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi.templating import Jinja2Templates
from starlette.requests import Request
from starlette.responses import Response

from ..csrf import csrf_token, set_csrf_cookie
from ..policy import DEFAULT_HOST, PolicyFile
from ..timefmt import fmt_agent_time

HERE = Path(__file__).resolve().parent
TEMPLATE_DIR = HERE / "templates"
STATIC_DIR = HERE / "static"

NAV = [
    ("/hosts", "Hosts"),
    ("/events", "Events"),
    ("/exceptions", "Exceptions"),
    ("/tuning", "Tuning"),
    ("/settings", "Settings"),
]


def make_templates(tz: str) -> Jinja2Templates:
    templates = Jinja2Templates(directory=str(TEMPLATE_DIR))
    templates.env.filters["agenttime"] = lambda value: fmt_agent_time(value, tz)
    return templates


def header_context(request: Request) -> dict[str, Any]:
    store = request.app.state.store
    status = store.get_state("ingest_status") or "not started"
    return {
        "nav": NAV,
        "active": request.url.path,
        "ingest_ok": status == "connected",
        "ingest_status": status,
        "policy_loaded_at": store.get_state("policy_loaded_at") or "",
        "client_ip": str(getattr(request.state, "client_ip", "")),
    }


def render(request: Request, name: str, context: dict[str, Any] | None = None,
           status_code: int = 200) -> Response:
    ctx = header_context(request)
    ctx["csrf"] = csrf_token(request)
    ctx.update(context or {})
    response = request.app.state.templates.TemplateResponse(request, name, ctx, status_code=status_code)
    set_csrf_cookie(request, response)
    return response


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
