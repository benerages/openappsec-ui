"""Sites in nginx: server blocks written by the UI and existing files (see the proxy_hosts package)."""

from __future__ import annotations

import os
import secrets
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from .. import access_lists
from ..access_changes import IPAddress, LockoutRisk
from ..access_lists import AccessList
from ..adopt import adopt, apply_adoption, load_order_matters
from ..app_state import state
from ..config import Settings
from ..csrf import verify_csrf
from ..errors import ChangeRefused
from ..proxy_hosts import (
    ManualConfig,
    ProxyHost,
    access_choices,
    apply_change,
    apply_manual_change,
    certificates,
    client_cas,
    covers,
    covers_host_config,
    lifted,
    normalize_manual_config,
    reload_nginx,
    render,
    sign_ins,
    template_custom_support,
    validate,
    validate_manual_config,
    written,
)
from ..textfiles import read_file
from ..threads import in_thread
from .common import render_async, ui_host
from .nginx_changes import TESTED, attempt, proxy_files, required_files
from .sites_view import DONE, manual_covers_ui, sites_page

router = APIRouter()

NO_HOST = "No host of that name was written by this UI."
NO_FILE = "No nginx configuration file of that name was found."


def host_form(
    host: str = Form(""),
    upstream: str = Form(""),
    cert: str = Form(""),
    access: str = Form(""),
    redirect_http: str = Form(""),
    websockets: str = Form(""),
    max_body: str = Form(""),
    custom_location: str = Form(""),
    custom_server: str = Form(""),
    hsts: str = Form(""),
    frame: str = Form(""),
    noindex: str = Form(""),
    upstream_host: str = Form(""),
    no_request_buffering: str = Form(""),
    no_response_buffering: str = Form(""),
    sign_in: str = Form(""),
    client_ca: str = Form(""),
    client_cert_optional: str = Form(""),
    http3: str = Form(""),
) -> ProxyHost:
    return ProxyHost.from_form(
        host,
        upstream,
        cert,
        access,
        redirect_http == "1",
        websockets == "1",
        max_body,
        custom_location,
        custom_server,
        hsts=hsts,
        frame=frame,
        noindex=noindex == "1",
        upstream_host=upstream_host == "1",
        request_buffering=no_request_buffering != "1",
        response_buffering=no_response_buffering != "1",
        sign_in=sign_in,
        client_ca=client_ca,
        client_cert_optional=client_cert_optional == "1",
        http3=http3,
    )


def _access_of(key: str, settings: Settings) -> AccessList | None:
    """The rules behind an access choice, None if the UI cannot read them."""
    lines = next((a.lines for a in access_choices(settings) if a.key == key), None)
    if lines is None:
        return None
    if not lines:
        return AccessList(key, [], "allow")
    if not lines.startswith("include "):
        return access_lists.parse(key, lines)
    directory, name = os.path.split(lines[len("include ") : -1])
    if not settings.proxy_access_dir or directory != settings.proxy_access_path:
        return None
    text = read_file(os.path.join(settings.proxy_access_dir, name))
    return access_lists.parse(key, text) if text is not None else None


def _keeps_client(h: ProxyHost, settings: Settings, client: IPAddress, confirmed: bool):
    """For the host that serves the UI: refuses a save after which `client` could not open it. Runs
    while no list can change."""

    def guard(current: ProxyHost | None) -> None:
        rules = _access_of(h.access, settings)
        if rules is not None:
            if not access_lists.allows(rules, client):
                raise ChangeRefused(
                    f"this would lock you out: {h.host} serves this UI, and your address {client} is "
                    "not allowed by the chosen access"
                )
        elif not confirmed and (current is None or current.access != h.access):
            raise LockoutRisk(
                f"{h.host} serves this UI, and the UI cannot read the rules of the chosen access. If "
                f"they do not allow your address {client}, this would lock you out."
            )
        # only for what is new with this save
        sign_in = h.sign_in and (current is None or current.sign_in != h.sign_in)
        certificate = (
            h.client_ca
            and not h.client_cert_optional
            and (current is None or current.client_ca != h.client_ca or current.client_cert_optional)
        )
        if not confirmed and (sign_in or certificate):
            raise LockoutRisk(
                f"{h.host} serves this UI. If the sign-in does not work, or your browser does not have "
                "the client certificate, this would lock you out."
            )

    return guard


def _context(request: Request) -> dict:
    settings = state(request).settings
    supports_loc, supports_srv = template_custom_support(settings)
    return {
        "certs": certificates(settings),
        "accesses": access_choices(settings),
        "sign_ins": sign_ins(settings),
        "client_cas": client_cas(settings),
        "http3_ready": settings.proxy_http3,
        "supports_custom_location": supports_loc,
        "supports_custom_server": supports_srv,
    }


def _said(directive: list[str]) -> str:
    """What a directive of the file says about its option."""
    if directive[0] == "listen":
        return "On"
    return directive[2 if directive[0] in ("add_header", "proxy_set_header") else 1]


async def _form(
    request: Request,
    h: ProxyHost,
    editing: bool,
    errors: list[str] | None = None,
    nginx_output: str = "",
    status_code: int = 200,
    version: str = "",
    picked: bool = False,
    tested: str = "",
    risk: str = "",
) -> Response:
    """version: the file the edit is based on. picked: the user chose the certificate, do not suggest one."""
    ctx = await in_thread(_context, request)
    if h.adopted:
        ctx.update(
            supports_custom_location=True,
            supports_custom_server=True,
            written={
                key: _said(found.values) + (f" (in {found.file})" if found.file else "")
                for key, found in (await in_thread(written, h, state(request).settings)).items()
            },
        )
    if not h.cert and h.host:
        h.cert = suggested_cert(ctx["certs"], h.host)
    return await render_async(
        request,
        "proxy_host_form.html",
        {
            **ctx,
            "h": h,
            "editing": editing,
            "errors": errors or [],
            "nginx_output": nginx_output,
            "version": version,
            "picked": picked,
            "tested": tested,
            "risk": risk,
            "is_ui_host": editing and h.host == ui_host(request),
        },
        status_code=status_code,
    )


async def _finished(request: Request, done: str, name: str, warnings: str) -> Response:
    if warnings:  # loaded, but nginx has something to say: show it instead of redirecting
        return await sites_page(request, done=DONE[done], done_host=name, nginx_output=warnings)
    return RedirectResponse("/sites?" + urlencode({"done": done, "host": name}), status_code=303)


@router.get("/proxy-hosts")
@router.get("/proxy-hosts/{rest:path}")
def old_links(request: Request, rest: str = "") -> Response:
    """The page was called Proxy hosts before 0.11."""
    path = {"": "/sites", "new": "/nginx/new", "edit": "/nginx/edit", "manual/edit": "/nginx/files/edit"}.get(rest)
    if path is None:
        raise HTTPException(404)
    return RedirectResponse(path + (f"?{request.url.query}" if request.url.query else ""), status_code=308)


@router.get("/nginx/new")
async def new_form(request: Request) -> Response:
    if proxy_files(request) is None:
        return RedirectResponse("/sites", status_code=303)
    ctx = await in_thread(_context, request)
    # HSTS is on unless turned off: every site the form writes answers on HTTPS
    return await _form(
        request, ProxyHost(host="", upstream="", cert="", access=ctx["accesses"][0].key, hsts="on"), editing=False
    )


@router.get("/nginx/edit")
async def edit_form(request: Request, host: str = "") -> Response:
    files = proxy_files(request)
    entry = await in_thread(files.entry, host) if files is not None else None
    if entry is None:
        raise HTTPException(404, NO_HOST)
    h = await in_thread(lifted, entry[0], state(request).settings)
    return await _form(request, h, editing=True, version=entry[1])


async def _save(
    request: Request, h: ProxyHost, editing: bool, picked: bool, test: bool, version: str = "", confirmed: bool = False
) -> Response:
    files, settings = required_files(request), state(request).settings
    again = {"version": version, "picked": picked}  # what an error page hands back to the form
    existing = await in_thread(files.get, h.host)
    if editing:
        if existing is None:
            raise HTTPException(404, NO_HOST)
        await in_thread(h.adopt_from, existing, settings)
    errors = await in_thread(validate, h, settings)
    if not errors and not editing:
        if existing is not None:
            errors.append(f"{h.host} already exists; edit it instead.")
        else:
            try:
                await in_thread(files.check_free, h.host)
            except ValueError as exc:
                errors.append(f"{exc}.")
    text = ""
    if not errors:
        h.rev = secrets.token_hex(8)
        try:
            text = await in_thread(render, h, settings)
        except ValueError as exc:
            errors.append(f"Not saved: {exc}.")
    if errors:
        return await _form(request, h, editing, errors, status_code=400, **again)
    guard = _keeps_client(h, settings, request.state.client_ip, confirmed) if h.host == ui_host(request) else None
    result = await attempt(
        files,
        apply_change(
            files,
            state(request).reloader,
            h.host,
            text,
            new=not editing,
            expected=version if editing else None,
            test_only=test,
            guard=guard,
        ),
        test=test,
    )
    if not result.ok:
        return await _form(
            request,
            h,
            editing,
            result.errors,
            nginx_output=result.output,
            risk=result.risk,
            status_code=result.status,
            **again,
        )
    if test:
        return await _form(request, h, editing, tested=TESTED, nginx_output=result.warnings, **again)
    return await _finished(request, "saved" if editing else "added", h.host, result.warnings)


@router.post("/nginx")
async def create(
    request: Request,
    h: ProxyHost = Depends(host_form),
    cert_picked: str = Form(""),
    test: str = Form(""),
    confirmed: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    return await _save(
        request, h, editing=False, picked=cert_picked == "1", test=test == "1", confirmed=confirmed == "1"
    )


@router.post("/nginx/edit")
async def edit(
    request: Request,
    h: ProxyHost = Depends(host_form),
    cert_picked: str = Form(""),
    version: str = Form(""),
    test: str = Form(""),
    confirmed: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    return await _save(
        request,
        h,
        editing=True,
        picked=cert_picked == "1",
        test=test == "1",
        version=version,
        confirmed=confirmed == "1",
    )


@router.post("/nginx/delete")
async def delete(
    request: Request, host: str = Form(""), version: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    verify_csrf(request, csrf)
    files = required_files(request)
    if await in_thread(files.get, host) is None:
        raise HTTPException(404, NO_HOST)
    if host == ui_host(request):
        return await sites_page(request, 400, error=f"{host} serves this UI and cannot be removed from here.")
    return await _removed(request, host, apply_change(files, state(request).reloader, host, None, expected=version))


async def _removed(request: Request, name: str, change) -> Response:
    result = await attempt(required_files(request), change, refused="Not removed")
    if result.ok:
        return RedirectResponse("/sites?" + urlencode({"done": "removed", "host": name}), status_code=303)
    prefix = f"{name} was not removed. " if result.status >= 500 else ""
    return await sites_page(request, result.status, error=prefix + result.errors[0], nginx_output=result.output)


@router.post("/nginx/preview")
async def preview(request: Request, h: ProxyHost = Depends(host_form), csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    settings, files = state(request).settings, proxy_files(request)
    existing = await in_thread(files.get, h.host) if files is not None else None
    if existing is not None:
        await in_thread(h.adopt_from, existing, settings)
    errors = await in_thread(validate, h, settings)
    text = ""
    if not errors:
        try:
            text = await in_thread(render, h, settings)
        except ValueError as exc:
            errors = [str(exc)]
    return await render_async(request, "_proxy_preview.html", {"errors": errors, "text": text})


async def _file(request: Request, name: str) -> tuple[ManualConfig, str]:
    files = proxy_files(request)
    entry = await in_thread(files.manual_entry, name) if files is not None else None
    if entry is None:
        raise HTTPException(404, NO_FILE)
    return entry


async def _manual_form(
    request: Request,
    item: ManualConfig,
    content: str,
    *,
    version: str = "",
    errors: list[str] | None = None,
    nginx_output: str = "",
    status_code: int = 200,
    tested: str = "",
) -> Response:
    host = ui_host(request)
    safe_content = (
        content if item.editable_encoding else content.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    )
    return await render_async(
        request,
        "proxy_manual_form.html",
        {
            "item": item,
            "content": safe_content,
            "version": version or item.version,
            "source_dir": state(request).settings.proxy_extra_conf_dir,
            "is_ui_host": manual_covers_ui(item, host),
            "ui_host": host,
            "errors": errors or [],
            "nginx_output": nginx_output,
            "tested": tested,
        },
        status_code=status_code,
    )


@router.get("/nginx/files/edit")
async def manual_edit_form(request: Request, name: str = "") -> Response:
    item, text = await _file(request, name)
    return await _manual_form(request, item, text)


@router.post("/nginx/files/edit")
async def manual_edit(
    request: Request,
    name: str = Form(""),
    content: str = Form(""),
    version: str = Form(""),
    test: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    item, current_text = await _file(request, name)

    async def again(status_code: int, errors: list[str], output: str = "") -> Response:
        return await _manual_form(
            request, item, content, version=version, errors=errors, nginx_output=output, status_code=status_code
        )

    if not item.writable:
        return await again(403, ["This configuration file is read-only."])
    if not item.editable_encoding:
        return await again(400, ["This file is not valid UTF-8 and cannot be edited in the UI."])
    normalized = normalize_manual_config(content)
    errors = validate_manual_config(normalized)
    host = ui_host(request)
    if not errors and host and covers_host_config(current_text, host) and not covers_host_config(normalized, host):
        errors.append(f"This file serves this UI ({host}), and the edited configuration no longer matches {host}.")
    if errors:
        return await again(400, errors)
    files = required_files(request)
    result = await attempt(
        files,
        apply_manual_change(
            files,
            state(request).reloader,
            name,
            normalized,
            expected=version,
            ui_host=host,
            check_writable=True,
            test_only=test == "1",
        ),
        test=test == "1",
    )
    if not result.ok:
        return await again(result.status, result.errors, result.output)
    if test == "1":
        return await _manual_form(request, item, content, version=version, tested=TESTED, nginx_output=result.warnings)
    return await _finished(request, "saved", name, result.warnings)


@router.post("/nginx/files/delete")
async def manual_delete(
    request: Request, name: str = Form(""), version: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    verify_csrf(request, csrf)
    item, current_text = await _file(request, name)
    if not item.writable:
        return await sites_page(request, 403, error=f"{name} is read-only and cannot be removed from here.")
    host = ui_host(request)
    if host and covers_host_config(current_text, host):
        return await sites_page(request, 400, error=f"{name} serves this UI ({host}) and cannot be removed from here.")
    if item.is_default_server:
        return await sites_page(
            request, 400, error=f"{name} defines a default_server block and cannot be removed from here."
        )
    return await _removed(
        request,
        name,
        apply_manual_change(
            required_files(request),
            state(request).reloader,
            name,
            None,
            expected=version,
            ui_host=host,
            check_writable=True,
        ),
    )


async def _move_page(
    request: Request,
    item: ManualConfig,
    text: str,
    *,
    errors: list[str] | None = None,
    nginx_output: str = "",
    status_code: int = 200,
    tested: str = "",
) -> Response:
    settings = state(request).settings
    h, new, reason = None, "", ""
    try:
        h = await in_thread(adopt, text, settings)
        new = await in_thread(render, h, settings)
    except ValueError as exc:  # NotAdoptable, or the host file could not be rendered
        reason = str(exc)
    shown = text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    labels = {a.key: a.label for a in await in_thread(access_choices, settings)}
    return await render_async(
        request,
        "proxy_move.html",
        {
            "order_matters": await in_thread(load_order_matters, required_files(request), text),
            "item": item,
            "h": h,
            "old": shown,
            "new": _body(new),
            "reason": reason,
            "access_label": labels.get(h.access, "") if h else "",
            "errors": errors or [],
            "nginx_output": nginx_output,
            "tested": tested,
        },
        status_code=status_code,
    )


def _body(text: str) -> str:
    """A host file without the lines that hold the form's settings."""
    return "\n".join(line for line in text.split("\n") if not line.startswith("# openappsec-ui proxy host"))


@router.get("/nginx/files/move")
async def move_page(request: Request, name: str = "") -> Response:
    return await _move_page(request, *await _file(request, name))


@router.post("/nginx/files/move")
async def move(
    request: Request, name: str = Form(""), version: str = Form(""), test: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    verify_csrf(request, csrf)
    item, text = await _file(request, name)
    files = required_files(request)
    result = await attempt(
        files,
        apply_adoption(files, state(request).reloader, name, version, test_only=test == "1"),
        test=test == "1",
        refused="Not moved",
    )
    if not result.ok:
        return await _move_page(
            request, item, text, errors=result.errors, nginx_output=result.output, status_code=result.status
        )
    if test == "1":
        return await _move_page(request, item, text, tested=TESTED, nginx_output=result.warnings)
    return await _finished(request, "moved", name, result.warnings)


@router.post("/nginx/reload")
async def manual_reload(request: Request, csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    files = required_files(request)
    result = await attempt(
        files,
        reload_nginx(files, state(request).reloader),
        refused="Reload refused",
        failed="nginx did not reload the configuration.",
    )
    if not result.ok:
        return await sites_page(request, result.status, error=result.errors[0], nginx_output=result.output)
    if result.warnings:
        return await sites_page(request, done=DONE["reloaded"], done_host="", nginx_output=result.warnings)
    return RedirectResponse("/sites?" + urlencode({"done": "reloaded"}), status_code=303)


def suggested_cert(certs, host: str) -> str:
    return next((c.name for c in certs if covers(c.names, host)), "")
