"""Settings page: the admin allow list."""

from __future__ import annotations

import difflib
import threading
from datetime import datetime
from urllib.parse import urlencode

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response
from starlette.background import BackgroundTask

from ..access import effective_allow, is_allowed, normalize_network
from ..access_changes import behind
from ..access_lists import read_lists
from ..admin_followers import admin_entries, sync_followers
from ..app_state import state
from ..csrf import verify_csrf
from ..policy import KEEP_BACKUPS, PolicyConflict, PolicyFile, PolicyInvalid, PolicyWriteError
from ..policy_changes import what_changed
from ..site_asker import asked_from, door, is_on, set_on
from .common import policy_file, render, serialized
from .listing import Column, Listing, remember
from .own_rule import write_own_site
from .policy_writes import CONFLICT, mark_written, write_error

router = APIRouter()

# Read, check and save of the admin list form one step; the routes run in a thread pool.
_ADMIN_LOCK = threading.Lock()

LOCKOUT = "This would lock you out: your address {ip} would no longer be allowed."
OVERRIDE = "OAS_CONTROL_ADMIN_ALLOW_OVERRIDE is active; the stored list cannot be changed here."


def _page(request: Request, message: str = "", status_code: int = 200, **form: str) -> Response:
    """The page; `form` gives back what a refused change entered: network and add_label for a new
    entry, edit (the entry being edited), new_network and label for a change."""
    store = state(request).store
    allowed, override = effective_allow(state(request).settings, store)
    return render(
        request,
        "settings.html",
        {
            "stored": store.admin_list(),
            "override": override,
            "override_list": allowed if override else [],
            "message": message,
            "learning_on": state(request).tuning.configured,
            "geoip": state(request).geoip.status(),
            "backup_error": state(request).backup_error,
            "asking": {
                "on": is_on(store),
                "door": door(state(request).settings, store),
                "own": sorted(asked_from(store)),
                "trouble": state(request).site_asker.trouble,
            },
            "form": {"network": "", "add_label": "", "edit": "", "new_network": "", "label": "", **form},
            "followers": [a.name for a, _t in read_lists(state(request).settings.proxy_access_dir) if a.follows_admins],
            "behind": [
                a.name for a, _t in behind(state(request).settings.proxy_access_dir, admin_entries(request.app))
            ],
        },
        status_code=status_code,
    )


def _save(request: Request, items: list[tuple[str, str]], **form: str) -> Response:
    """Store `items` unless the current client would lose access."""
    if effective_allow(state(request).settings, state(request).store)[1]:
        return _page(request, OVERRIDE, 409)
    ip = request.state.client_ip
    if not is_allowed(ip, [network for network, _label in items]):
        return _page(request, LOCKOUT.format(ip=ip), 400, **form)
    state(request).store.replace_admin_list(items)
    # after the answer: nginx access lists that follow this list (see admin_followers.py)
    return RedirectResponse("/settings", status_code=303, background=BackgroundTask(sync_followers, request.app))


def _checked(request: Request, csrf: str | None) -> tuple[list[tuple[str, str]], Response | None]:
    verify_csrf(request, csrf)
    if effective_allow(state(request).settings, state(request).store)[1]:
        return [], _page(request, OVERRIDE, 409)
    return state(request).store.admin_list(), None


@router.get("/settings")
def settings_page(request: Request) -> Response:
    return _page(request)


@router.post("/settings/asking")
def switch_asking(request: Request, on: str = Form(""), csrf: str | None = Form(None)) -> Response:
    """Whether Control asks the sites that nobody visits, see site_asker.py."""
    verify_csrf(request, csrf)
    set_on(state(request).store, bool(on))
    return RedirectResponse("/settings#asking", status_code=303)


@router.post("/settings/admin")
@serialized(lambda: _ADMIN_LOCK)
def add_entry(
    request: Request, network: str = Form(""), label: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    items, refused = _checked(request, csrf)
    if refused:
        return refused
    entered = {"network": network, "add_label": label}
    try:
        network = normalize_network(network)
    except ValueError:
        return _page(request, f"Invalid address or network: {network}", 400, **entered)
    if any(n == network for n, _l in items):
        return _page(request, f"{network} is already in the list.", 400, **entered)
    return _save(request, [*items, (network, label.strip())], **entered)


@router.post("/settings/admin/update")
@serialized(lambda: _ADMIN_LOCK)
def update_entry(
    request: Request,
    network: str = Form(""),
    new_network: str = Form(""),
    label: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    items, refused = _checked(request, csrf)
    if refused:
        return refused
    if not any(n == network for n, _l in items):
        return _page(request, f"{network} is not in the list.", 404)
    entered = {"edit": network, "new_network": new_network, "label": label}
    try:
        new = normalize_network(new_network)
    except ValueError:
        return _page(request, f"Invalid address or network: {new_network}", 400, **entered)
    if new != network and any(n == new for n, _l in items):
        return _page(request, f"{new} is already in the list.", 400, **entered)
    updated = [(new, label.strip()) if n == network else (n, lab) for n, lab in items]
    return _save(request, updated, **entered)


@router.post("/settings/admin/delete")
@serialized(lambda: _ADMIN_LOCK)
def delete_entry(request: Request, network: str = Form(""), csrf: str | None = Form(None)) -> Response:
    items, refused = _checked(request, csrf)
    if refused:
        return refused
    if not any(n == network for n, _l in items):
        return _page(request, f"{network} is not in the list.", 404)
    return _save(request, [(n, lab) for n, lab in items if n != network])


def _what_came_after(pf: PolicyFile, names: list[str]) -> list[str]:
    """For each copy, newest first, the change that it was made for: from it to the next newer version."""
    try:
        with open(pf.path, encoding="utf-8", newline="") as fh:
            newer = fh.read()
    except (OSError, UnicodeDecodeError):
        newer = ""
    said = []
    for name in names:
        text = pf.backup_text(name)
        said.append(", ".join(what_changed(text, newer)))
        newer = text
    return said


Copy = tuple[str, datetime | None, str]  # file, when, and what the change after it did
COPIES = [
    Column[Copy]("time", "Before", lambda c: c[0], falling=True),
    Column[Copy]("change", "This change", lambda c: c[2].lower()),
]


def _backups_page(
    request: Request, message: str = "", status_code: int = 200, *, show: str = "", restored: str = ""
) -> Response:
    """`show`: a copy to compare with the file; `restored`: the one that has just been restored."""
    pf = policy_file(request)
    try:
        sha256 = pf.sha256()
    except OSError as exc:  # also a file that is gone: a copy can still be restored
        sha256, message = "", message or f"Policy file could not be read: {exc}"
    names = pf.backups()
    backups = [
        (name, pf.backup_time(name), change) for name, change in zip(names, _what_came_after(pf, names), strict=True)
    ]
    listed = Listing(
        "/settings/backups",
        backups,
        COPIES,
        [],
        remember(request, "/settings/backups", COPIES, [], changed=request.method != "GET"),
        tie=lambda copy: 0,  # the newest first
        text=lambda copy: copy[2],
    )
    diff = None
    if show in names and sha256:
        now, then = (text.splitlines() for text in (pf.text(), pf.backup_text(show)))
        diff = "\n".join(difflib.unified_diff(now, then, "now", "after restoring", n=2, lineterm=""))
    return render(
        request,
        "backups.html",
        {
            "backups": listed.rows,
            "listed": listed,
            "keep": KEEP_BACKUPS,
            "sha256": sha256,
            "message": message,
            "shown": show if diff is not None else "",
            "diff": diff,
            "restored": pf.backup_time(restored) if restored in names else None,
        },
        status_code=status_code,
    )


@router.get("/settings/backups")
def backups_page(request: Request, show: str = "", restored: str = "") -> Response:
    return _backups_page(request, show=show, restored=restored)


@router.post("/settings/backups/restore")
def restore_backup(
    request: Request, name: str = Form(""), sha256: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    verify_csrf(request, csrf)
    try:
        new_sha256 = policy_file(request).restore(name, sha256)
    except PolicyConflict:
        return _backups_page(request, CONFLICT, 409)
    except PolicyInvalid as exc:
        return _backups_page(request, f"Not restored: {exc}", 400)
    except PolicyWriteError as exc:
        return _backups_page(request, write_error(exc), 500)
    if new_sha256 != sha256:  # identical content: the agent will not reload, keep the status
        mark_written(request)
        write_own_site(state(request))  # an older copy may not have it
    return RedirectResponse(f"/settings/backups?{urlencode({'restored': name})}", status_code=303)
