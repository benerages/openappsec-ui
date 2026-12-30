"""Sites, tab Services: the source of the service behind a site, the prompt for an AI, the check of
its answer and what the traffic says about it. Nothing here writes to nginx or to the policy, see
routes_service_fields for that."""

from __future__ import annotations

import json
import threading
import time
import zlib
from urllib.parse import quote

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse, Response

from ..app_state import state
from ..audit import did
from ..csrf import verify_csrf
from ..db import ServiceProfile
from ..policy import UNREADABLE
from ..service_exception import CHECK_SECONDS, active, conditions, deciding_rule, from_profile, is_gone, shown_param
from ..service_profile import (
    MAX_BYTES,
    Profile,
    ProfileError,
    build_prompt,
    differs,
    free_text,
    is_free_text,
    parse_profile,
    read_site,
    read_source,
)
from ..service_report import MIN_COVERAGE, TooSlow, log_files, make_report, read_requests
from ..service_verdict import verdict
from .common import known_sites, policy_file, render
from .services_view import PAGE, event_sources, service_source, site_events, stored_service

router = APIRouter()

_reporting = threading.Lock()  # one report at a time: each holds its log lines in memory


def _list(request: Request, status_code: int = 200, **extra) -> Response:
    rows = []
    for stored in state(request).store.service_profiles():
        report = json.loads(stored.report) if stored.report else None
        rows.append(
            {"stored": stored, "verdict": verdict(report, service_source(stored)) if stored.answered_at else None}
        )
    context = {"rows": rows, "sites": known_sites(request), "error": "", "form": {}, **extra}
    return render(request, "services.html", context, status_code)


def _facts(profile: Profile) -> dict[str, int]:
    return {
        "routes": len(profile.routes),
        "incomplete": sum(not r.methods_complete for r in profile.routes),
        "admin": sum(r.admin for r in profile.routes),
        "fields": len(free_text(profile)),
        "set_aside": sum(not is_free_text(f) for f in profile.fields),
        "uploads": len(profile.uploads),
    }


def _exceptions(request: Request, stored: ServiceProfile, report: dict | None, profile: Profile | None) -> dict:
    """What the policy says now about the fields of the report, and the exceptions made for this site."""
    rows = (report or {}).get("fields", [])
    found: dict = {"active": {}, "made": [], "policy_error": "", "old_fields": any("urls" not in f for f in rows)}
    try:
        snapshot = policy_file(request).read()
    except Exception as exc:  # noqa: BLE001 - the rest of the page does not need the policy
        return {**found, "policy_error": f"{UNREADABLE}: {exc}"}
    rules = [rule.host for rule in snapshot.rules]
    for number, f in enumerate(rows):
        rule = deciding_rule(rules, stored.site, f.get("hosts", []))
        if f.get("urls") and rule is not None:
            allowed = active(conditions(stored.site, f["param"], f["urls"]), rule, snapshot.exceptions)
            if allowed:
                found["active"][number] = allowed.name
    deadline = time.monotonic() + CHECK_SECONDS
    found["made"] = [
        {
            "name": exc.name,
            "param": shown_param(exc),
            "comment": exc.comment,
            "gone": profile is not None and is_gone(exc, profile, stored.prefix, deadline),
        }
        for exc in from_profile(stored.site, snapshot.exceptions)
    ]
    return found


def _page(request: Request, stored: ServiceProfile, status_code: int = 200, **extra) -> Response:
    profile, broken = None, ""
    if stored.answer:
        try:
            profile = parse_profile(stored.answer)
        except ProfileError as exc:  # stored by an earlier version with other rules
            broken = str(exc)
    source = service_source(stored)
    report = json.loads(stored.report) if stored.report else None
    context = {
        "stored": stored,
        "prompt": build_prompt(source),
        "profile": profile,
        "facts": _facts(profile) if profile else None,
        "broken": broken,
        "mismatch": differs(profile.sources, source) if profile else "",
        "report": report,
        "verdict": verdict(report, source) if profile else None,
        "min_coverage": MIN_COVERAGE,
        "max_mb": MAX_BYTES // 1024 // 1024,
        **_exceptions(request, stored, report, profile),
        "error": "",
        "source_error": "",
        "form": {"repos": stored.repos, "ref": stored.ref, "prefix": stored.prefix},
        **extra,
    }
    return render(request, "service.html", context, status_code)


def _back(site: str) -> Response:
    return RedirectResponse(f"{PAGE}?site={quote(site, safe='')}", status_code=303)


def _evaluate(request: Request, stored: ServiceProfile, profile: Profile) -> str:
    """Make and store the report; why there is none, or ""."""
    settings, store = state(request).settings, state(request).store
    if not settings.nginx_log_dir:
        return "Without OAS_CONTROL_NGINX_LOG_DIR the UI cannot read access logs, so there is nothing to compare with."
    with _reporting:
        try:
            files = log_files(settings.nginx_log_dir, stored.site)
            requests, unread, cut = read_requests(files)
        except (OSError, EOFError, zlib.error) as exc:
            return f"The access logs could not be read: {exc}"
        if not files:
            return f"There is no {stored.site}.access.log in the log directory."
        if not requests:
            return "The access log has no request in the combined format."
        events = site_events(request, stored.site)
        try:
            report = make_report(
                profile,
                stored.prefix,
                requests,
                events,
                site=stored.site,
                sources=lambda groups: event_sources(request, stored.site, groups),
                unread=unread,
                cut=cut,
            )
        except TooSlow:
            return "Stopped, because it took too long: the profile or the paths in the log are unusually complex."
    if not store.set_service_report(stored.site, json.dumps(report), stored):
        return "The profile was changed meanwhile. Compare again."
    return ""


@router.get("/services")
def services(request: Request) -> Response:
    return _list(request)


@router.get(PAGE)
def service(request: Request, site: str = "", allowed: str = "") -> Response:
    return _page(request, stored_service(request, site), allowed=allowed)


@router.post("/services")
def save_source(
    request: Request,
    site: str = Form(""),
    repos: str = Form(""),
    ref: str = Form(""),
    prefix: str = Form(""),
    change: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    """Add a service, or with `change` replace the source of one."""
    verify_csrf(request, csrf)
    store = state(request).store
    form = {"site": site, "repos": repos, "ref": ref, "prefix": prefix}
    stored = stored_service(request, site) if change else None
    try:
        name = read_site(site)
        source = read_source(repos, ref, prefix)
        entry = (name, "\n".join(source.repos), source.ref, source.prefix)
        if stored is None and not store.add_service(*entry):
            raise ProfileError(f"{name} is in the list already.")
    except ProfileError as exc:
        if stored is not None:
            return _page(request, stored, 400, source_error=str(exc), form=form)
        return _list(request, 400, error=str(exc), form=form)
    if stored is not None and not store.set_service_source(*entry):
        raise HTTPException(status_code=404, detail="No app is entered for this site")
    return _back(name)


@router.post("/services/answer")
def save_answer(
    request: Request,
    site: str = Form(""),
    file: UploadFile | None = File(None),
    text: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    """Check the answer of the AI and store it if all of it is valid, then compare it with the traffic."""
    verify_csrf(request, csrf)
    stored = stored_service(request, site)
    data = file.file.read(MAX_BYTES + 1) if file is not None and file.filename else text.encode("utf-8", "replace")
    try:
        profile = parse_profile(data)
    except ProfileError as exc:
        kept = " The profile stored before stays." if stored.answer else ""
        return _page(request, stored, 400, error=f"Not accepted. {exc}{kept}")
    store = state(request).store
    store.set_service_answer(site, data, request.state.user)
    did(request)
    stored = stored_service(request, site)
    problem = _evaluate(request, stored, profile)
    if problem:
        return _page(request, stored, report_error=problem)
    return _back(site)


@router.post("/services/report")
def report(request: Request, site: str = Form(""), csrf: str | None = Form(None)) -> Response:
    """Compare the stored profile with the logs and events there are now."""
    verify_csrf(request, csrf)
    stored = stored_service(request, site)
    try:
        profile = parse_profile(stored.answer)
    except ProfileError as exc:
        return _page(request, stored, 400, report_error=str(exc))
    problem = _evaluate(request, stored, profile)
    return _page(request, stored_service(request, site), report_error=problem) if problem else _back(site)


@router.post("/services/remove")
def remove(request: Request, site: str = Form(""), csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    state(request).store.remove_service_profile(stored_service(request, site).site)
    return RedirectResponse("/services", status_code=303)
