"""Hides: event groups and source addresses taken out of "Open" without an exception.

Nothing here touches the policy: a hide only changes which list a group is shown in.
"""

from __future__ import annotations

import ipaddress
import json

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from ..app_state import state
from ..csrf import verify_csrf
from ..db import REASONS, Hide
from ..open_groups import Key
from .exception_views import EVENTS, safe_back

router = APIRouter()

MAX_KEYS = 500  # groups in one request; a page lists far fewer
OPEN_EVENTS = f"{EVENTS}?open=1"


def _back(back: str) -> str:
    """The event list to return to; the Open list for anything else."""
    target = safe_back(back)
    return target if target != EVENTS or back == EVENTS else OPEN_EVENTS


def _reason(reason: str) -> str:
    if reason not in REASONS:
        raise HTTPException(status_code=400, detail="Unknown reason")
    return reason


def _key(text: str) -> Key:
    """A group's key as the page sends it: a JSON list of host, path, attack type and parameter."""
    try:
        value = json.loads(text)
    except ValueError:
        value = None
    if not (isinstance(value, list) and len(value) == 4 and all(isinstance(v, str) for v in value)):
        raise HTTPException(status_code=400, detail="Not a group")
    host, path, incident_type, param = value
    return host, path, incident_type, param


def _stored(request: Request, hide_id: int) -> Hide:
    hide = state(request).store.get_hide(hide_id)
    if hide is None:
        raise HTTPException(status_code=404, detail="Hide not found")
    return hide


@router.post("/events/hides")
def hide_groups(
    request: Request,
    keys: list[str] = Form(default=[]),
    only: str = Form(""),
    reason: str = Form("bad_actor"),
    back: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    """Hide the checked groups, or with `only` (a row's own button) just that one."""
    verify_csrf(request, csrf)
    chosen = [only] if only else keys
    if len(chosen) > MAX_KEYS:
        raise HTTPException(status_code=400, detail="Too many groups")
    reason = _reason(reason)
    parsed = [_key(k) for k in chosen]  # all of them first: a broken request stores nothing
    store = state(request).store
    for key in parsed:
        store.add_hide("group", key, "", reason, request.state.user)
    return RedirectResponse(_back(back), status_code=303)


@router.post("/events/hides/source")
def hide_source(
    request: Request,
    source_ip: str = Form(""),
    reason: str = Form("bad_actor"),
    back: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    """Hide a source address: its groups leave "Open" when all their open events come from hidden addresses."""
    verify_csrf(request, csrf)
    reason = _reason(reason)
    # stored as the events have it: they are compared by text, so "2001:DB8::0001" must stay so
    address = source_ip.strip()
    try:
        ipaddress.ip_address(address)
    except ValueError:
        raise HTTPException(status_code=400, detail="Not an IP address") from None
    if "%" in address:  # a zone ("fe80::1%eth0") names an interface of this host, not a client
        raise HTTPException(status_code=400, detail="Not an IP address")
    hide_id = state(request).store.add_hide("source", None, address, reason, request.state.user)
    target = _back(back)
    return RedirectResponse(f"{target}{'&' if '?' in target else '?'}hidden={hide_id}", status_code=303)


@router.post("/events/hides/remove")
def remove_hide(
    request: Request, hide_id: int = Form(...), back: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    """Show again: the group or address is open as before, unless an exception covers it."""
    verify_csrf(request, csrf)
    state(request).store.remove_hide(_stored(request, hide_id).id)
    return RedirectResponse(_back(back), status_code=303)


@router.post("/events/hides/again")
def hide_again(
    request: Request, hide_id: int = Form(...), back: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    """Renew a hide that came back: only events from now on can end it."""
    verify_csrf(request, csrf)
    hide = _stored(request, hide_id)
    key = hide.key if hide.kind == "group" else None
    state(request).store.add_hide(hide.kind, key, hide.source_ip, hide.reason, request.state.user)
    return RedirectResponse(_back(back), status_code=303)
