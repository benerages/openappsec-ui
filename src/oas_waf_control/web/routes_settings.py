"""The settings: the tiles, and the pages of all topics but the notifications and the users."""

from __future__ import annotations

import threading
from collections.abc import Sequence
from datetime import datetime
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response
from starlette.background import BackgroundTask

from ..access import effective_allow, is_allowed
from ..access_lists import read_lists
from ..admin_devices import Changed, Device, Items, changed, devices, entered, key_of, own_device, without
from ..admin_followers import sync_followers
from ..app_state import state
from ..csrf import verify_csrf
from ..db import AuditLine
from ..exception_limits import LIMIT_KEYS, LIMIT_WORDS, and_so_on, unknown_keys
from ..policy import KEEP_BACKUPS, PolicyConflict, PolicyFile, PolicyInvalid, PolicyWriteError
from ..policy_changes import what_changed
from ..site_asker import asked_from, door, is_on, set_on
from . import settings_texts as t
from .common import open_to_everybody, policy_file, serialized
from .limit_form import known
from .listing import Column, Facet, Listing, remember
from .own_rule import write_own_site
from .policy_writes import CONFLICT, mark_written, write_error
from .settings_view import day, lists_behind, saved, settings_page

router = APIRouter()

# Read, check and save of the admin list form one step; the routes run in a thread pool.
_ADMIN_LOCK = threading.Lock()

DEVICES, OUTAGES, BACKUPS = "/settings/devices", "/settings/outages", "/settings/backups"
NEW = "new"  # the row for a new device


@router.get("/settings")
def tiles_page(request: Request) -> Response:
    """`standing`: the notices of the topics, so that one whose reason is gone is not listed as hidden any more."""
    app = state(request)
    standing = {
        "lists-behind": lists_behind(request),
        "geoip-failed": app.geoip.status().get("error"),
        "backup-failed": app.backup_error,
        "open-to-everybody": open_to_everybody(app),
    }
    return settings_page(request, "settings.html", context={"standing": standing})


# --- admin devices
def _devices_page(
    request: Request, message: str = "", status_code: int = 200, refused: str = "", form: dict[str, Any] | None = None
) -> Response:
    """`refused` and `form`: the row of a change that was not saved, and what was entered there: four, six, label."""
    store = state(request).store
    allowed, override = effective_allow(state(request).settings, store)
    found = devices(store.admin_list())
    return settings_page(
        request,
        "settings_devices.html",
        "devices",
        {
            "named": [d for d in found if d.name],
            "unnamed": [d for d in found if not d.name],
            "own": own_device(found, request.state.client_ip),
            "override": override,
            "override_list": allowed if override else [],
            "kept": form or {},
            "followers": [a.name for a, _t in read_lists(state(request).settings.proxy_access_dir) if a.follows_admins],
            "behind": lists_behind(request),
        },
        status_code,
        refused=refused,
        message=message,
    )


def _stored(request: Request, csrf: str | None) -> tuple[Items, Response | None]:
    verify_csrf(request, csrf)
    if effective_allow(state(request).settings, state(request).store)[1]:
        return [], _devices_page(request, t.READ_ONLY, 409)
    return state(request).store.admin_list(), None


def _save(request: Request, items: Items, to: str, row: str = "", form: dict[str, Any] | None = None) -> Response:
    """Store `items` unless the current client would lose access. `to`: the row that says that it was saved, `row`: the
    one that says that it was not."""
    ip = request.state.client_ip
    if not is_allowed(ip, [network for network, _label in items]):
        return _devices_page(request, t.LOCKOUT.format(ip=ip), 400, row, form)
    state(request).store.replace_admin_list(items)
    response = saved(DEVICES, to, to if to != "removed" else "")
    # after the answer: nginx access lists that follow this list (see admin_followers.py)
    response.background = BackgroundTask(sync_followers, request.app)
    return response


def _read(fields: Sequence[str], label: str, items: Items, was: Sequence[str]) -> tuple[list[str], str]:
    """The addresses of a device as they were entered, and what is wrong with them."""
    try:
        networks = entered(fields)
    except ValueError as exc:
        return [], t.INVALID.format(network=exc)
    if not networks:
        return [], t.NO_ADDRESS
    if len(networks) > 1 and not label:
        return [], t.NEEDS_NAME
    others = {network for network, _label in items if network not in was}
    twice = next((network for network in networks if network in others), "")
    return networks, t.TWICE.format(network=twice) if twice else ""


def _entered(fields: Sequence[str], label: str) -> dict[str, Any]:
    four, six = [*fields, "", ""][:2]
    return {"four": four, "six": six, "label": label}


@router.get(DEVICES)
def devices_page(request: Request) -> Response:
    return _devices_page(request)


@router.post("/settings/admin")
@serialized(lambda: _ADMIN_LOCK)
def add_device(
    request: Request, network: list[str] = Form([]), label: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    items, refused = _stored(request, csrf)
    if refused:
        return refused
    name, form = label.strip(), _entered(network, label)
    networks, wrong = _read(network, name, items, ())
    if wrong:
        return _devices_page(request, wrong, 400, NEW, form)
    after = [*items, *((n, name) for n in networks)]
    return _save(request, after, _row(after, networks[0], name), NEW, form)


def _row(items: Items, network: str, name: str) -> str:
    """The row where an address is after the change: with the others of the same name."""
    return next((d.key for d in devices(items) if name and d.name == name), key_of(network))


@router.post("/settings/admin/update")
@serialized(lambda: _ADMIN_LOCK)
def update_device(
    request: Request,
    was: list[str] = Form([]),
    network: list[str] = Form([]),
    label: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    """`was`: the addresses that the device had when the page was opened."""
    items, refused = _stored(request, csrf)
    if refused:
        return refused
    name, form = label.strip(), _entered(network, label)
    try:
        without(items, was)
    except Changed:
        return _devices_page(request, t.CHANGED, 409)
    networks, wrong = _read(network, name, items, was)
    row = next(d.key for d in devices(items) if was[0] in d.networks)
    if wrong:
        return _devices_page(request, wrong, 400, row, form)
    after = changed(items, was, networks, name)
    return _save(request, after, _row(after, networks[0], name), row, form)


@router.post("/settings/admin/delete")
@serialized(lambda: _ADMIN_LOCK)
def delete_device(request: Request, network: list[str] = Form([]), csrf: str | None = Form(None)) -> Response:
    items, refused = _stored(request, csrf)
    if refused:
        return refused
    try:
        left = without(items, network)
    except Changed:
        return _devices_page(request, t.CHANGED, 409)
    own: Device | None = own_device(devices(items), request.state.client_ip)
    if own and set(own.networks) & set(network):
        return _devices_page(request, t.OWN_DEVICE, 400)
    return _save(request, left, "removed")


# --- find outages, countries, version
@router.get(OUTAGES)
def outages_page(request: Request) -> Response:
    app = state(request)
    return settings_page(
        request,
        "settings_outages.html",
        "outages",
        {
            "on": is_on(app.store),
            "door": door(app.settings, app.store),
            "own": sorted(asked_from(app.store)),
            "trouble": app.site_asker.trouble,
        },
    )


@router.post("/settings/asking")
def switch_asking(request: Request, on: str = Form(""), csrf: str | None = Form(None)) -> Response:
    """Whether Control asks the sites that nobody visits, see site_asker.py."""
    verify_csrf(request, csrf)
    set_on(state(request).store, bool(on))
    return saved(OUTAGES, "asking")


@router.get("/settings/countries")
def countries_page(request: Request) -> Response:
    geoip = state(request).geoip.status()
    return settings_page(
        request, "settings_countries.html", "countries", {"geoip": geoip, "built": day(geoip.get("built") or "")}
    )


@router.get("/settings/version")
def version_page(request: Request) -> Response:
    return settings_page(request, "settings_version.html", "version")


# --- audit log
AUDIT_SEARCHED = 2000  # the newest lines: the search and the filters look at these
AUDIT_SHOWN = 200  # of what was found
AUDIT_COLUMNS = [
    Column[AuditLine]("time", t.CHANGED_AT, lambda line: line.id, falling=True),
    Column[AuditLine]("user", t.WHO, lambda line: line.user.lower()),
    Column[AuditLine]("what", t.WHAT, lambda line: line.action),
]


@router.get("/settings/audit")
def audit_page(request: Request) -> Response:
    lines = state(request).store.audit(AUDIT_SEARCHED + 1)
    cut, lines = len(lines) > AUDIT_SEARCHED, lines[:AUDIT_SEARCHED]
    facets = [
        Facet[AuditLine]("user", t.WHO, {u: u for u in sorted({x.user for x in lines})}, lambda line: [line.user]),
        Facet[AuditLine]("action", t.WHAT, {a: a for a in sorted({x.action for x in lines})}, lambda x: [x.action]),
        Facet[AuditLine]("result", t.RESULT, t.RESULTS, lambda line: [line.result]),
    ]
    listed = Listing(
        "/settings/audit",
        lines,
        AUDIT_COLUMNS,
        facets,
        remember(request, "/settings/audit", AUDIT_COLUMNS, facets, changed=False),
        tie=lambda line: -line.id,
        text=lambda line: f"{line.user} {line.ip} {line.action} {line.details}",
    )
    return settings_page(
        request,
        "audit.html",
        "audit",
        {
            "listed": listed,
            "cut": cut and AUDIT_SEARCHED,
            "most": AUDIT_SHOWN,
            "days": state(request).settings.audit_retention_days,
        },
    )


# --- backups
def _what_came_after(pf: PolicyFile, names: list[str], tz: str) -> list[list[str]]:
    """For each copy, newest first, the changes that it was made for: from it to the next newer version."""
    try:
        with open(pf.path, encoding="utf-8", newline="") as fh:
            newer = fh.read()
    except (OSError, UnicodeDecodeError):
        newer = ""
    said = []
    for name in names:
        text = pf.backup_text(name)
        said.append(what_changed(text, newer, tz))
        newer = text
    return said


def _not_read(request: Request, pf: PolicyFile, names: list[str]) -> dict[str, str]:
    """The copies that the running OAS WAF would refuse because of an exception, and why."""
    reads = known(request)
    if reads is None or reads >= set(LIMIT_KEYS):
        return {}
    found = {}
    for name in names:
        try:
            exceptions = pf.read_text(pf.backup_text(name)).exceptions
        except Exception:  # noqa: BLE001 - whatever is wrong with a copy, this is not about it
            continue
        if keys := {key for some in unknown_keys(exceptions, reads).values() for key in some}:
            found[name] = t.cannot_read(and_so_on([LIMIT_WORDS[key] for key in LIMIT_KEYS if key in keys]))
    return found


Copy = tuple[str, datetime | None, list[str]]  # file, when, and what was changed then
COPIES = [
    Column[Copy]("time", t.CHANGED_AT, lambda c: c[0], falling=True),
    Column[Copy]("change", t.WHAT_CHANGED, lambda c: ", ".join(c[2]).lower()),
]


def _backups_page(
    request: Request, message: str = "", status_code: int = 200, *, restored: str = "", same: bool = False
) -> Response:
    """`restored`: the copy that has just been restored. `same`: it was no other than the present settings."""
    pf = policy_file(request)
    try:
        sha256 = pf.sha256()
    except OSError as exc:  # also a file that is gone: a copy can still be restored
        sha256, message = "", message or t.policy_unread(exc)
    names = pf.backups()
    backups = [
        (name, pf.backup_time(name), change)
        for name, change in zip(names, _what_came_after(pf, names, state(request).settings.tz), strict=True)
    ]
    listed = Listing(
        BACKUPS,
        backups,
        COPIES,
        [],
        remember(request, BACKUPS, COPIES, [], changed=request.method != "GET"),
        tie=lambda copy: 0,  # the newest first
        text=lambda copy: ", ".join(copy[2]),
    )
    return settings_page(
        request,
        "backups.html",
        "backups",
        {
            "backups": listed.rows,
            "listed": listed,
            "not_read": _not_read(request, pf, names),
            "keep": KEEP_BACKUPS,
            "sha256": sha256,
            "backup_error": state(request).backup_error,
            "restored": pf.backup_time(restored) if restored in names else None,
            "same": same,
        },
        status_code,
        message=message,
    )


@router.get(BACKUPS)
def backups_page(request: Request, restored: str = "", same: str = "") -> Response:
    return _backups_page(request, restored=restored, same=bool(same))


@router.post(f"{BACKUPS}/restore")
def restore_backup(
    request: Request, name: str = Form(""), sha256: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    verify_csrf(request, csrf)
    pf = policy_file(request)
    try:
        if why := _not_read(request, pf, [name] if name in pf.backups() else []).get(name):
            raise PolicyInvalid(why)
        new_sha256 = pf.restore(name, sha256)
    except PolicyConflict:
        return _backups_page(request, CONFLICT, 409)
    except PolicyInvalid as exc:
        return _backups_page(request, f"Not restored: {exc}", 400)
    except PolicyWriteError as exc:
        return _backups_page(request, write_error(exc), 500)
    if new_sha256 == sha256:  # nothing was written, and the agent will not reload: keep the status
        return RedirectResponse(f"{BACKUPS}?same=1", status_code=303)
    mark_written(request)
    write_own_site(state(request))  # an older copy may not have it
    return RedirectResponse(f"{BACKUPS}?{urlencode({'restored': name})}", status_code=303)
