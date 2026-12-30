"""An exception without an event: what should pass, or never, is entered in plain words."""

from __future__ import annotations

from collections.abc import Collection
from datetime import datetime
from typing import Any
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse, Response

from ..app_state import state
from ..csrf import verify_csrf
from ..exception_width import Width, open_doubts, width
from ..plain_exception import build_plain
from ..policy import PolicyConflict, PolicyException, PolicyInvalid, PolicySnapshot, PolicyWriteError
from .common import policy_file, render
from .exception_views import ACTION_CHOICES, NOT_CONFIRMED, check_ui_reachable, site_choices
from .policy_writes import CONFLICT, mark_written, write_error

router = APIRouter()

PAGE = "/exceptions/plain"
EMPTY = {"action": "skip", "site": "", "path": "", "parameter": "", "rule": "", "address": "", "comment": ""}


def _page(
    request: Request,
    form: dict[str, str],
    message: str = "",
    status_code: int = 200,
    meaning: Width | None = None,
    sure: Collection[str] = (),
) -> Response:
    sites: list[str] = []
    sha256 = ""
    try:
        snapshot = policy_file(request).read()
        sha256, sites = snapshot.sha256, site_choices(request, [r.host for r in snapshot.rules if not r.own])
    except Exception as exc:  # noqa: BLE001 - whatever is wrong with the file, the page says so
        message = message or f"The protection settings could not be read: {exc}"
    context = {"form": form, "sites": sites, "choices": ACTION_CHOICES, "sha256": sha256, "message": message}
    parts: dict[str, Any] = {**context, "meaning": meaning, "sure": sure}
    return render(request, "exception_plain.html", parts, status_code=status_code)


@router.get(PAGE)
def plain_form(request: Request) -> Response:
    return _page(request, dict(EMPTY))


def _entered(
    action: str = Form(""),
    site: str = Form(""),
    path: str = Form(""),
    parameter: str = Form(""),
    rule: str = Form(""),
    address: str = Form(""),
    comment: str = Form(""),
) -> dict[str, str]:
    form = {"action": action, "site": site, "path": path, "parameter": parameter}
    return form | {"rule": rule, "address": address, "comment": comment}


def _build(request: Request, form: dict[str, str], snapshot: PolicySnapshot) -> PolicyException:
    rules = [rule.host for rule in snapshot.rules]
    now = datetime.now(ZoneInfo(state(request).settings.tz))
    exc = build_plain(**form, rules=rules, now=now, taken={e.name for e in snapshot.exceptions})
    check_ui_reachable(request, exc, rules)
    return exc


@router.post(PAGE + "/meaning")
def plain_meaning(
    request: Request,
    form: dict[str, str] = Depends(_entered),
    sure: list[str] = Form(default=[]),
    csrf: str | None = Form(None),
) -> Response:
    """What the exception in the form lets through; it follows what is entered."""
    verify_csrf(request, csrf)
    context: dict[str, Any] = {"meaning": None, "sure": sure, "error": ""}
    try:
        context["meaning"] = width(_build(request, form, policy_file(request).read()))
    except Exception as err:  # noqa: BLE001 - what is entered so far, or the file
        context["error"] = str(err)
    return render(request, "_exception_meaning.html", context)


@router.post(PAGE)
def save_plain(
    request: Request,
    form: dict[str, str] = Depends(_entered),
    sha256: str = Form(""),
    sure: list[str] = Form(default=[]),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    file = policy_file(request)
    try:
        snapshot = file.read()
        if snapshot.sha256 != sha256:
            raise PolicyConflict("the protection settings changed since the form was loaded")
        exc = _build(request, form, snapshot)
        meaning = width(exc)
        if open_doubts(meaning.doubts, sure):
            return _page(request, form, NOT_CONFIRMED, 400, meaning, sure)
        file.add_exception(exc.hosts[0], exc, sha256)
    except PolicyConflict:
        return _page(request, form, f"{CONFLICT} What you entered is still here.", 409)
    except (ValueError, PolicyInvalid) as err:
        return _page(request, form, f"Not saved: {err}", 400)
    except PolicyWriteError as err:
        return _page(request, form, write_error(err), 500)
    mark_written(request)
    return RedirectResponse(f"/exceptions?{urlencode({'updated': exc.name})}", status_code=303)
