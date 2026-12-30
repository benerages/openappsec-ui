"""nginx page, tab Access lists: files with allow and deny rules that the hosts include."""

from __future__ import annotations

import logging
from dataclasses import replace
from urllib.parse import urlencode

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from .. import access_lists
from ..access_changes import ListItem, apply_access_change, behind, list_item, list_items
from ..access_lists import AccessList, Entry
from ..admin_followers import admin_entries, override_active
from ..app_state import state
from ..audit import did
from ..csrf import verify_csrf
from ..proxy_hosts import ProxyHostChanged
from ..threads import in_thread
from .common import render_async, ui_host
from .listing import Column, Facet, Listing, before, remember
from .nginx_changes import TESTED, attempt, proxy_files, required_files, required_reloader

log = logging.getLogger(__name__)
router = APIRouter()

DONE = {
    "added": "Added; nginx tested the configuration with it. Pick it under Access in a host to use it.",
    "saved": "Saved; nginx tested and loaded the configuration.",
    "removed": "Removed.",
}
NO_LIST = "No access list of that name was found."
EMPTY_ROWS = 2


def _ready(request: Request) -> bool:
    files = proxy_files(request)
    return files is not None and bool(files.access_dir)


async def _item(request: Request, name: str) -> ListItem:
    item = await in_thread(list_item, required_files(request), name, ui_host(request)) if _ready(request) else None
    if item is None:
        raise HTTPException(404, NO_LIST)
    return item


COLUMNS = [
    Column[ListItem]("name", "List", lambda i: i.access.name.lower()),
    Column[ListItem]("addresses", "Addresses", lambda i: len(i.access.entries), falling=True),
    Column[ListItem]("everyone", "Everyone else", lambda i: i.access.everyone_else != "deny"),
    Column[ListItem]("used", "Used by", lambda i: len(i.usage.files), falling=True),
]
FACETS = [
    Facet[ListItem](
        "everyone",
        "Everyone else",
        {"deny": "Denied", "allow": "Allowed"},
        lambda i: ["deny" if i.access.everyone_else == "deny" else "allow"],
    ),
    Facet[ListItem]("used", "Used", {"yes": "Used", "no": "Not used"}, lambda i: ["yes" if i.usage.files else "no"]),
]


def _text(item: ListItem) -> str:
    a = item.access
    return " ".join([a.name, a.description, *(f"{e.address} {e.note}" for e in a.entries), *item.usage.files])


async def _list(request: Request, status_code: int = 200, **extra) -> Response:
    items = await in_thread(list_items, required_files(request), ui_host(request))
    changed = request.method != "GET" or "done" in request.query_params
    query = await in_thread(lambda: remember(request, "/nginx/access", COLUMNS, FACETS, changed=changed))
    listed = Listing("/nginx/access", items, COLUMNS, FACETS, query, tie=lambda i: i.access.name.lower(), text=_text)
    return await render_async(
        request,
        "access_lists.html",
        {
            "enabled": True,
            "items": listed.rows,
            "listed": listed,
            "failed": state(request).follow_failed,
            "override": override_active(request.app),
            "behind": {
                a.name
                for a, _t in await in_thread(
                    lambda: behind(state(request).settings.proxy_access_dir, admin_entries(request.app))
                )
            },
            "directory": state(request).settings.proxy_access_path,
            **extra,
        },
        status_code=status_code,
    )


async def _form(
    request: Request,
    access: AccessList,
    *,
    item: ListItem | None = None,
    version: str = "",
    errors: list[str] | None = None,
    nginx_output: str = "",
    status_code: int = 200,
    risk: str = "",
    tested: str = "",
) -> Response:
    blank = [Entry("allow", "")] * EMPTY_ROWS
    return await render_async(
        request,
        "access_list_form.html",
        {
            "access": access,
            "entries": [*access.entries, *blank],
            "item": item,
            "version": version or (item.version if item else ""),
            "admins": await in_thread(admin_entries, request.app),
            "errors": errors or [],
            "nginx_output": nginx_output,
            "risk": risk,
            "tested": tested,
        },
        status_code=status_code,
    )


@router.get("/nginx/access")
async def lists_page(request: Request) -> Response:
    if not _ready(request):
        return await render_async(request, "access_lists.html", {"enabled": False})
    done = request.query_params.get("done", "")
    if done and (again := await in_thread(before, request, "/nginx/access")):
        return RedirectResponse(again, status_code=303)  # with the filters from before the change
    return await _list(request, done=DONE.get(done, ""), done_name=request.query_params.get("name", ""))


@router.get("/nginx/access/new")
async def new_form(request: Request) -> Response:
    if not _ready(request):
        return RedirectResponse("/nginx/access", status_code=303)
    return await _form(request, AccessList("", [Entry("allow", str(request.state.client_ip), "your address now")]))


@router.get("/nginx/access/edit")
async def edit_form(request: Request, name: str = "") -> Response:
    item = await _item(request, name)
    return await _form(request, item.access, item=item)


@router.post("/nginx/access")
async def create(
    request: Request,
    name: str = Form(""),
    action: list[str] = Form([]),
    address: list[str] = Form([]),
    note: list[str] = Form([]),
    default: str = Form(""),
    description: str = Form(""),
    follow: str = Form(""),
    test: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    if not _ready(request):
        raise HTTPException(404, "Access lists are not set up.")
    return await _save(
        request,
        name.strip().lower(),
        _rows(action, address, note),
        default,
        description,
        follow == "1",
        None,
        test=test == "1",
    )


@router.post("/nginx/access/edit")
async def edit(
    request: Request,
    name: str = Form(""),
    action: list[str] = Form([]),
    address: list[str] = Form([]),
    note: list[str] = Form([]),
    default: str = Form(""),
    description: str = Form(""),
    follow: str = Form(""),
    version: str = Form(""),
    confirmed: str = Form(""),
    test: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    return await _save(
        request,
        name,
        _rows(action, address, note),
        default,
        description,
        follow == "1",
        await _item(request, name),
        version=version,
        confirmed=confirmed == "1",
        test=test == "1",
    )


def _rows(action: list[str], address: list[str], note: list[str]) -> list[tuple[str, str, str]]:
    if not len(action) == len(address) == len(note):
        raise HTTPException(400, "The rows of the list are incomplete.")
    return list(zip(action, address, note, strict=True))


async def _save(
    request: Request,
    name: str,
    rows: list[tuple[str, str, str]],
    default: str,
    description: str,
    follow: bool,
    item: ListItem | None,
    *,
    version: str = "",
    confirmed: bool = False,
    test: bool = False,
) -> Response:
    files = required_files(request)
    admins: list[tuple[str, str]] = []
    access, errors = access_lists.from_rows(name, [] if follow else rows, "deny" if follow else default, description)
    if follow:
        admins = await in_thread(admin_entries, request.app)
        if not admins:
            errors.append("The admin list is empty, so a list that follows it would deny everyone.")
        access = access_lists.with_admins(access, admins)
    shown = access if follow or not errors else replace(access, entries=[Entry(*row) for row in rows if any(row[1:])])
    if item is None and not access_lists.NAME_RE.fullmatch(name):
        errors.insert(0, "Name: small letters, digits, dots, dashes and underscores, for example lan-only.")
    if errors:
        return await _form(request, shown, item=item, version=version, errors=errors, status_code=400)

    def same_admins() -> None:  # an address removed during the test must not be let in
        if follow and admin_entries(request.app) != admins:
            raise ProxyHostChanged("The admin list was changed meanwhile")

    result = await attempt(
        files,
        apply_access_change(
            files,
            required_reloader(request),
            name,
            access,
            new=item is None,
            expected=version if item else None,
            ui_host=ui_host(request),
            client=request.state.client_ip,
            confirmed=confirmed,
            test_only=test,
            guard=same_admins,
        ),
        test=test,
    )
    if not result.ok or test:
        return await _form(
            request,
            shown,
            item=item,
            version=version,
            errors=result.errors,
            risk=result.risk,
            tested=TESTED if result.ok else "",
            status_code=result.status,
            nginx_output=result.warnings if result.ok else result.output,
        )
    done = "saved" if item else "added"
    did(request)
    if result.warnings:
        return await _list(request, done=DONE[done], done_name=name, nginx_output=result.warnings)
    return RedirectResponse("/nginx/access?" + urlencode({"done": done, "name": name}), status_code=303)


@router.post("/nginx/access/delete")
async def delete(
    request: Request, name: str = Form(""), version: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    verify_csrf(request, csrf)
    await _item(request, name)
    files = required_files(request)
    result = await attempt(
        files,
        apply_access_change(files, required_reloader(request), name, None, expected=version, ui_host=ui_host(request)),
        refused="Not removed",
    )
    if not result.ok:
        return await _list(request, result.status, error=result.errors[0], nginx_output=result.output)
    return RedirectResponse("/nginx/access?" + urlencode({"done": "removed", "name": name}), status_code=303)
