"""An exception without an event: what should pass, or never, is entered in plain words."""

from __future__ import annotations

from datetime import datetime
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response

from ..app_state import state
from ..csrf import verify_csrf
from ..plain_exception import build_plain
from ..policy import PolicyConflict, PolicyInvalid, PolicyWriteError
from .common import policy_file, render
from .exception_views import ACTION_CHOICES, check_ui_reachable, site_choices
from .policy_writes import CONFLICT, mark_written, write_error

router = APIRouter()

PAGE = "/exceptions/plain"
EMPTY = {"action": "skip", "site": "", "path": "", "parameter": "", "rule": "", "address": "", "comment": ""}


def _page(request: Request, form: dict[str, str], message: str = "", status_code: int = 200) -> Response:
    sites: list[str] = []
    sha256 = ""
    try:
        snapshot = policy_file(request).read()
        sha256, sites = snapshot.sha256, site_choices(request, [r.host for r in snapshot.rules if not r.own])
    except Exception as exc:  # noqa: BLE001 - whatever is wrong with the file, the page says so
        message = message or f"The policy could not be read: {exc}"
    context = {"form": form, "sites": sites, "choices": ACTION_CHOICES, "sha256": sha256, "message": message}
    return render(request, "exception_plain.html", context, status_code=status_code)


@router.get(PAGE)
def plain_form(request: Request) -> Response:
    return _page(request, dict(EMPTY))


@router.post(PAGE)
def save_plain(
    request: Request,
    action: str = Form(""),
    site: str = Form(""),
    path: str = Form(""),
    parameter: str = Form(""),
    rule: str = Form(""),
    address: str = Form(""),
    comment: str = Form(""),
    sha256: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    form = {"action": action, "site": site, "path": path, "parameter": parameter}
    form |= {"rule": rule, "address": address, "comment": comment}
    file = policy_file(request)
    try:
        snapshot = file.read()
        if snapshot.sha256 != sha256:
            raise PolicyConflict("the policy changed since the form was loaded")
        rules = [rule.host for rule in snapshot.rules]
        now = datetime.now(ZoneInfo(state(request).settings.tz))
        exc = build_plain(**form, rules=rules, now=now, taken={e.name for e in snapshot.exceptions})
        check_ui_reachable(request, exc, rules)
        file.add_exception(exc.hosts[0], exc, sha256)
    except PolicyConflict:
        return _page(request, form, f"{CONFLICT} What you entered is still here.", 409)
    except (ValueError, PolicyInvalid) as err:
        return _page(request, form, f"Not saved: {err}", 400)
    except PolicyWriteError as err:
        return _page(request, form, write_error(err), 500)
    mark_written(request)
    return RedirectResponse(f"/exceptions?{urlencode({'updated': exc.name})}", status_code=303)
