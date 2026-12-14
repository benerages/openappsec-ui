"""Exceptions: create one from an event, list all, delete."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from urllib.parse import parse_qsl, quote, urlencode, urlsplit
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from ..csrf import verify_csrf
from ..events import Event
from ..exception_builder import FIELDS, build_exception
from ..policy import DEFAULT_HOST, PolicyConflict, PolicyException, PolicyInvalid, PolicyWriteError
from .common import policy_file, render
from .routes_hosts import CONFLICT, mark_written, write_error

router = APIRouter()

PRESELECTED = ("hostName", "url", "paramName")
ACTION_LABELS = {
    "accept": "Allow",
    "suppressLog": "Stop logging only",
    "skip": "Skip all checks",
    "drop": "Drop",
}
NEED_FIELD = "Select at least one field."
EVENTS = "/events"


def safe_back(value: str) -> str:
    """The event list URL to return to, without a previous 'saved' notice; '/events' for
    anything that is not the local event list."""
    parts = urlsplit(value)
    if parts.scheme or parts.netloc or parts.path != EVENTS:
        return EVENTS
    params = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != "saved"]
    return f"{EVENTS}?{urlencode(params)}" if params else EVENTS


def back_param(back: str) -> str:
    """`back` encoded for use as a query parameter value."""
    return quote(back, safe="")


def _event(request: Request, event_id: int) -> Event:
    event = request.app.state.store.get_event(event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Event not found")
    return event


def _build(request: Request, event: Event, fields: list[str], action: str, comment: str) -> PolicyException:
    """The exception for the form input; raises ValueError for invalid input."""
    comment = comment.strip() or f"From event {event.event_time} ({event.incident_type or 'unknown type'})"
    snapshot = policy_file(request).read()
    exc = build_exception(event, set(fields), action, comment,
                          datetime.now(ZoneInfo(request.app.state.settings.tz)),
                          taken={e.name for e in snapshot.exceptions})
    if not exc.conditions:
        raise ValueError(NEED_FIELD)
    hosts = [rule.host for rule in snapshot.rules]
    if exc.hosts[0] not in hosts:
        exc = replace(exc, hosts=[DEFAULT_HOST])
    return exc


def _form(request: Request, event: Event, *, fields: list[str] | None = None, action: str = "accept",
          comment: str = "", back: str = "", message: str = "", status_code: int = 200) -> Response:
    selected = set(PRESELECTED if fields is None else fields)
    rows = [{"key": key, "label": label, "value": getter(event), "checked": key in selected and bool(getter(event))}
            for key, label, getter in FIELDS]
    try:
        snapshot = policy_file(request).read()
        sha256, hosts = snapshot.sha256, [r.host for r in snapshot.rules]
    except Exception as exc:  # noqa: BLE001 - show the reason instead of a 500
        sha256, hosts = "", []
        message = message or f"Policy file could not be read: {exc}"
    target = event.host if event.host in hosts else DEFAULT_HOST
    return render(request, "exception_new.html", {
        "event": event, "rows": rows, "action": action, "comment": comment, "sha256": sha256,
        "target": target, "message": message, "back": safe_back(back), "back_q": back_param(safe_back(back)),
    }, status_code=status_code)


@router.get("/exceptions/new")
def new_exception(request: Request, event: int, back: str = "") -> Response:
    return _form(request, _event(request, event), back=back)


@router.post("/exceptions/preview")
def preview(request: Request, event: int = Form(...), fields: list[str] = Form(default=[]),
            action: str = Form("accept"), comment: str = Form(""), csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    ev = _event(request, event)
    try:
        exc = _build(request, ev, fields, action, comment)
        diff = policy_file(request).preview_exception(exc.hosts[0], exc)
    except (ValueError, PolicyInvalid) as err:
        return render(request, "_exception_preview.html", {"error": str(err) or NEED_FIELD}, status_code=200)
    return render(request, "_exception_preview.html", {"diff": diff, "error": ""})


@router.post("/exceptions")
def create(request: Request, event: int = Form(...), fields: list[str] = Form(default=[]),
           action: str = Form("accept"), comment: str = Form(""), sha256: str = Form(""),
           back: str = Form(""), csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    ev = _event(request, event)
    kept = {"fields": fields, "action": action, "comment": comment, "back": back}
    if not fields:
        return _form(request, ev, **kept, message=NEED_FIELD, status_code=400)
    try:
        exc = _build(request, ev, fields, action, comment)
        policy_file(request).add_exception(exc.hosts[0], exc, sha256)
    except PolicyConflict:
        return _form(request, ev, **kept, message=CONFLICT, status_code=409)
    except (ValueError, PolicyInvalid) as err:
        return _form(request, ev, **kept, message=f"Not saved: {err}", status_code=400)
    except PolicyWriteError as err:
        return _form(request, ev, **kept, message=write_error(err), status_code=500)
    mark_written(request)
    target = safe_back(back)
    separator = "&" if "?" in target else "?"
    return RedirectResponse(f"{target}{separator}{urlencode({'saved': exc.name})}", status_code=303)


def _list(request: Request, host: str = "", message: str = "", status_code: int = 200) -> Response:
    try:
        snapshot = policy_file(request).read()
    except Exception as exc:  # noqa: BLE001
        return render(request, "exceptions.html", {"exceptions": [], "sha256": "", "host": host, "hosts": [],
                                                   "labels": ACTION_LABELS,
                                                   "message": message or f"Policy file could not be read: {exc}"},
                      status_code=status_code)
    hosts = [r.host for r in snapshot.rules]
    items = [e for e in snapshot.exceptions if not host or host in e.hosts]
    return render(request, "exceptions.html", {
        "exceptions": items, "sha256": snapshot.sha256, "host": host if host in hosts else "", "hosts": hosts,
        "labels": ACTION_LABELS, "message": message,
    }, status_code=status_code)


@router.get("/exceptions")
def list_exceptions(request: Request, host: str = "") -> Response:
    return _list(request, host)


@router.post("/exceptions/delete")
def delete(request: Request, name: str = Form(""), sha256: str = Form(""), csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    try:
        policy_file(request).remove_exception(name, sha256)
    except PolicyConflict:
        return _list(request, message=CONFLICT, status_code=409)
    except PolicyInvalid as err:
        return _list(request, message=f"Not deleted: {err}", status_code=400)
    except PolicyWriteError as err:
        return _list(request, message=write_error(err), status_code=500)
    mark_written(request)
    return RedirectResponse("/exceptions", status_code=303)

