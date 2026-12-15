"""Proxy hosts page: nginx server blocks written by the UI (see proxy_hosts.py)."""

from __future__ import annotations

import secrets
from urllib.parse import urlencode

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from ..csrf import verify_csrf
from ..proxy_hosts import (
    ProxyHost,
    ProxyHostChanged,
    access_choices,
    apply_change,
    certificates,
    covers,
    render,
    validate,
)
from .common import in_thread, render_async

router = APIRouter()

DONE = {"added": "Added; nginx tested and loaded the configuration.",
        "saved": "Saved; nginx tested and loaded the configuration.",
        "removed": "Removed; nginx loaded the configuration without it."}
CHANGED = "{}. Nothing was changed: open the host again from the list to work on its current version."


def _files(request: Request):
    return getattr(request.app.state, "proxy_files", None)


def _context(request: Request) -> dict:
    settings = request.app.state.settings
    return {"certs": certificates(settings), "accesses": access_choices(settings)}


async def _form(request: Request, h: ProxyHost, editing: bool, errors: list[str] | None = None,
                nginx_output: str = "", status_code: int = 200, version: str = "", picked: bool = False) -> Response:
    """version: the file the edit is based on. picked: the user chose the certificate, do not suggest one."""
    ctx = await in_thread(_context, request)
    if not h.cert and h.host:
        h.cert = suggested_cert(ctx["certs"], h.host)
    return await render_async(request, "proxy_host_form.html", {
        **ctx, "h": h, "editing": editing, "errors": errors or [], "nginx_output": nginx_output,
        "version": version, "picked": picked,
    }, status_code=status_code)


def _host_from(host: str, upstream: str, cert: str, access: str, redirect_http: str, websockets: str,
               max_body: str) -> ProxyHost:
    return ProxyHost.from_form(host, upstream, cert, access, redirect_http == "1", websockets == "1", max_body)


async def _list(request: Request, status_code: int = 200, **extra) -> Response:
    files = _files(request)
    entries = await in_thread(files.entries)
    # a change that waits for its first answer is recorded too, but there is nothing to report yet
    unsettled = await in_thread(files.unsettled) if not files.applying else None
    ctx = await in_thread(_context, request)
    return await render_async(request, "proxy_hosts.html", {
        "enabled": True, "hosts": [h for h, _v in entries], "versions": {h.host: v for h, v in entries},
        "unsettled": unsettled,
        "labels": {a.key: a.label for a in ctx["accesses"]}, **extra,
    }, status_code=status_code)


@router.get("/proxy-hosts")
async def proxy_hosts_page(request: Request) -> Response:
    if _files(request) is None:
        return await render_async(request, "proxy_hosts.html", {"enabled": False})
    done = request.query_params.get("done", "")
    return await _list(request, done=DONE.get(done, ""), done_host=request.query_params.get("host", ""))


@router.get("/proxy-hosts/new")
async def new_form(request: Request) -> Response:
    if _files(request) is None:
        return RedirectResponse("/proxy-hosts", status_code=303)
    ctx = await in_thread(_context, request)
    h = ProxyHost(host="", upstream="", cert="", access=ctx["accesses"][0].key)
    return await _form(request, h, editing=False)


@router.get("/proxy-hosts/edit")
async def edit_form(request: Request, host: str = "") -> Response:
    files = _files(request)
    entry = await in_thread(files.entry, host) if files is not None else None
    if entry is None:
        raise HTTPException(404, "No proxy host of that name was written by this UI.")
    return await _form(request, entry[0], editing=True, version=entry[1])


async def _not_applied(files: ProxyHostFiles) -> str:
    """What to say about a change that failed: whether nginx is known to run the previous files."""
    if await in_thread(files.unsettled) is None:
        return "The change was not applied; nginx runs the previous configuration."
    return ("The change was not applied, but nginx has not confirmed yet that it loaded the previous configuration, "
            "so it may still run the changed one. The UI keeps trying; the Proxy hosts page shows when it is done.")


async def _save(request: Request, h: ProxyHost, editing: bool, picked: bool, version: str = "") -> Response:
    again = {"version": version, "picked": picked}  # what an error page hands back to the form
    files = _files(request)
    if files is None:
        raise HTTPException(404, "Proxy hosts are not set up.")
    settings = request.app.state.settings
    errors = await in_thread(validate, h, settings)
    if not errors:
        existing = await in_thread(files.get, h.host)
        if editing and existing is None:
            raise HTTPException(404, "No proxy host of that name was written by this UI.")
        if not editing:
            if existing is not None:
                errors.append(f"{h.host} already exists; edit it instead.")
            else:
                try:
                    await in_thread(files.check_free, h.host)
                except ValueError as exc:
                    errors.append(f"{exc}.")
    if errors:
        return await _form(request, h, editing, errors, status_code=400, **again)
    h.rev = secrets.token_hex(8)
    try:
        text = await in_thread(render, h, settings)
        ok, output = await apply_change(files, request.app.state.reloader, h.host, text, new=not editing,
                                        expected=version if editing else None)
    except ProxyHostChanged as exc:
        return await _form(request, h, editing, [CHANGED.format(exc)], status_code=409, **again)
    except ValueError as exc:
        return await _form(request, h, editing, [f"Not saved: {exc}."], status_code=400, **again)
    except OSError as exc:
        return await _form(request, h, editing, [f"{exc}. {await _not_applied(files)}"], status_code=500, **again)
    if not ok:
        return await _form(request, h, editing, [await _not_applied(files)], nginx_output=output, status_code=502,
                           **again)
    done = "saved" if editing else "added"
    if "[warn]" in output:  # loaded, but nginx has something to say: show it instead of redirecting
        return await _list(request, done=DONE[done], done_host=h.host,
                           nginx_output="\n".join(line for line in output.splitlines() if "[warn]" in line))
    return RedirectResponse("/proxy-hosts?" + urlencode({"done": done, "host": h.host}), status_code=303)


@router.post("/proxy-hosts")
async def create(request: Request, host: str = Form(""), upstream: str = Form(""), cert: str = Form(""),
                 access: str = Form(""), redirect_http: str = Form(""), websockets: str = Form(""),
                 max_body: str = Form(""), cert_picked: str = Form(""), csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    return await _save(request, _host_from(host, upstream, cert, access, redirect_http, websockets, max_body),
                       editing=False, picked=cert_picked == "1")


@router.post("/proxy-hosts/edit")
async def edit(request: Request, host: str = Form(""), upstream: str = Form(""), cert: str = Form(""),
               access: str = Form(""), redirect_http: str = Form(""), websockets: str = Form(""),
               max_body: str = Form(""), cert_picked: str = Form(""), version: str = Form(""),
               csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    return await _save(request, _host_from(host, upstream, cert, access, redirect_http, websockets, max_body),
                       editing=True, picked=cert_picked == "1", version=version)


@router.post("/proxy-hosts/delete")
async def delete(request: Request, host: str = Form(""), version: str = Form(""), csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    files = _files(request)
    if files is None or await in_thread(files.get, host) is None:
        raise HTTPException(404, "No proxy host of that name was written by this UI.")
    try:
        ok, output = await apply_change(files, request.app.state.reloader, host, None, expected=version)
    except ProxyHostChanged as exc:
        return await _list(request, 409, error=CHANGED.format(exc))
    except OSError as exc:
        ok, output = False, str(exc)
    if not ok:
        return await _list(request, 502, error=f"{host} was not removed. {await _not_applied(files)}",
                           nginx_output=output)
    return RedirectResponse("/proxy-hosts?" + urlencode({"done": "removed", "host": host}), status_code=303)


@router.post("/proxy-hosts/preview")
async def preview(request: Request, host: str = Form(""), upstream: str = Form(""), cert: str = Form(""),
                  access: str = Form(""), redirect_http: str = Form(""), websockets: str = Form(""),
                  max_body: str = Form(""), csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    settings = request.app.state.settings
    h = _host_from(host, upstream, cert, access, redirect_http, websockets, max_body)
    errors = await in_thread(validate, h, settings)
    text = ""
    if not errors:
        try:
            text = await in_thread(render, h, settings)
        except ValueError as exc:
            errors = [str(exc)]
    return await render_async(request, "_proxy_preview.html", {"errors": errors, "text": text})


def suggested_cert(certs, host: str) -> str:
    return next((c.name for c in certs if covers(c.names, host)), "")
