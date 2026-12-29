"""The workshop: suggestions for exceptions, and whether a site can block. It changes nothing by itself."""

from __future__ import annotations

from datetime import UTC, datetime
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response

from ..app_state import state
from ..csrf import verify_csrf
from ..exception_builder import exception_name, validate_conditions
from ..policy import PolicyConflict, PolicyException, PolicyInvalid, PolicyWriteError
from ..threads import in_thread
from ..workshop import Suggestion, decide, take_back
from .common import policy_file
from .policy_writes import CONFLICT, mark_written, write_error
from .workshop_view import fingerprint, look_now, workshop_page

router = APIRouter()

CHANGED = "This suggestion is not the same any more. Nothing was changed. Look at it again."
NOT_SURE = "There are critical findings among these requests. Say that you have looked at them, or do not create it."


@router.get("/workshop")
async def workshop(request: Request, saved: str = "") -> Response:
    return await workshop_page(request, saved=saved)


async def _suggestion(request: Request, key: str) -> tuple[Suggestion | None, str]:
    """The one with this key as it is now, and the version of the policy it is for."""
    found = await look_now(request)
    if found is None:  # without a limit of time there is a result
        raise PolicyInvalid("the events could not be read")
    return next((s for s in found.findings.suggestions if s.key == key), None), found.policy.sha256


@router.post("/workshop/exception")
async def create(
    request: Request,
    key: str = Form(""),
    seen: str = Form(""),
    sha256: str = Form(""),
    sure: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    try:
        about, current = await _suggestion(request, key)
    except Exception as exc:  # noqa: BLE001 - the page says why
        return await workshop_page(request, 500, message=f"Not saved: {exc}")
    if current != sha256:
        return await workshop_page(request, 409, message=CONFLICT)
    if about is None or fingerprint(about) != seen:
        return await workshop_page(request, 409, message=CHANGED)
    if about.critical and sure != "1":
        return await workshop_page(request, 400, message=NOT_SURE)
    try:
        name = await in_thread(_write, request, about, sha256)
    except PolicyConflict:
        return await workshop_page(request, 409, message=CONFLICT)
    except (ValueError, PolicyInvalid) as exc:
        return await workshop_page(request, 400, message=f"Not saved: {exc}")
    except PolicyWriteError as exc:
        return await workshop_page(request, 500, message=write_error(exc))
    await in_thread(mark_written, request)
    return RedirectResponse(f"/workshop?{urlencode({'saved': name})}", status_code=303)


def _write(request: Request, about: Suggestion, sha256: str) -> str:
    file = policy_file(request)
    now = datetime.now(ZoneInfo(state(request).settings.tz))
    name = exception_name(about.field, now, {e.name for e in file.read().exceptions})
    days = f"{about.days} day{'' if about.days == 1 else 's'}"
    senders = f"{about.senders} sender{'' if about.senders == 1 else 's'}"
    exc = PolicyException(
        name=name,
        action="skip",  # only what is found in this field
        comment=f"From the workshop: reported on {days} by {senders}",
        conditions=validate_conditions(about.conditions),
        hosts=[about.host],
    )
    file.add_exception(about.host, exc, sha256)
    return name


@router.post("/workshop/decide")
async def decision(
    request: Request, key: str = Form(""), what: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    verify_csrf(request, csrf)
    try:
        about, _sha256 = await _suggestion(request, key)
        if about is None:
            return await workshop_page(request, 409, message=CHANGED)
        user = str(getattr(request.state, "user", ""))
        await in_thread(decide, state(request).store, about, what, user, datetime.now(UTC))
    except ValueError as exc:
        return await workshop_page(request, 400, message=f"Not saved: {exc}")
    state(request).workshop.forget()
    return RedirectResponse("/workshop", status_code=303)


@router.post("/workshop/back")
async def back(request: Request, key: str = Form(""), csrf: str | None = Form(None)) -> Response:
    """Take a decision back."""
    verify_csrf(request, csrf)
    await in_thread(take_back, state(request).store, key)
    state(request).workshop.forget()
    return RedirectResponse("/workshop", status_code=303)
