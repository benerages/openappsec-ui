"""Sites, tab Services: the source of the service behind a site, the prompt for an AI, the check of
its answer and what the traffic says about it. Nothing here writes to nginx or to the policy."""

from __future__ import annotations

import json
import os
import threading
import zlib
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse, Response

from ..app_state import state
from ..csrf import verify_csrf
from ..db import EventFilter, ServiceProfile
from ..service_profile import (
    MAX_BYTES,
    Profile,
    ProfileError,
    Source,
    build_prompt,
    differs,
    free_text,
    is_free_text,
    parse_profile,
    read_site,
    read_source,
)
from ..service_report import MIN_COVERAGE, TooSlow, log_files, make_report, read_requests
from ..traffic import site_of
from .common import policy_hosts, render

router = APIRouter()

PAGE = "/services/site"
MAX_EVENT_GROUPS = 5000
_reporting = threading.Lock()  # one report at a time: each holds its log lines in memory


def _known_sites(request: Request) -> list[str]:
    """Names to choose from: sites with an access log, and the rules of the policy."""
    names = set(policy_hosts(request)[0])
    try:
        names |= {site for name in os.listdir(state(request).settings.nginx_log_dir or "") if (site := site_of(name))}
    except OSError:  # no log directory; a report says so
        pass
    found = set()
    for name in names:
        try:
            found.add(read_site(name))
        except ProfileError:  # a wildcard or the like
            continue
    return sorted(found - {"any"})


def _list(request: Request, status_code: int = 200, **extra) -> Response:
    rows = []
    for stored in state(request).store.service_profiles():
        rows.append({"stored": stored, "report": json.loads(stored.report) if stored.report else None})
    context = {"rows": rows, "sites": _known_sites(request), "error": "", "form": {}, **extra}
    return render(request, "services.html", context, status_code)


def _stored(request: Request, site: str) -> ServiceProfile:
    stored = state(request).store.service_profile(site)
    if stored is None:
        raise HTTPException(status_code=404, detail="No service is entered for this site")
    return stored


def _source(stored: ServiceProfile) -> Source:
    return Source(tuple(stored.repos.split()), stored.ref, stored.prefix)


def _facts(profile: Profile) -> dict[str, int]:
    return {
        "routes": len(profile.routes),
        "incomplete": sum(not r.methods_complete for r in profile.routes),
        "admin": sum(r.admin for r in profile.routes),
        "fields": len(free_text(profile)),
        "set_aside": sum(not is_free_text(f) for f in profile.fields),
        "uploads": len(profile.uploads),
    }


def _page(request: Request, stored: ServiceProfile, status_code: int = 200, **extra) -> Response:
    profile, broken = None, ""
    if stored.answer:
        try:
            profile = parse_profile(stored.answer)
        except ProfileError as exc:  # stored by an earlier version with other rules
            broken = str(exc)
    source = _source(stored)
    context = {
        "stored": stored,
        "prompt": build_prompt(source),
        "profile": profile,
        "facts": _facts(profile) if profile else None,
        "broken": broken,
        "mismatch": differs(profile, source) if profile else "",
        "report": json.loads(stored.report) if stored.report else None,
        "min_coverage": MIN_COVERAGE,
        "max_mb": MAX_BYTES // 1024 // 1024,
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
        return "Without NGINX_LOG_DIR the UI cannot read access logs, so there is nothing to compare with."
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
        since = datetime.now(UTC) - timedelta(days=settings.retention_days)
        found = EventFilter(since=since, until=None, sites=(stored.site,), flagged_only=True)
        events, _total = store.query_groups(found, per_page=MAX_EVENT_GROUPS, order="recent")
        try:
            report = make_report(profile, stored.prefix, requests, events, unread=unread, cut=cut)
        except TooSlow:
            return "Stopped, because it took too long: the profile or the paths in the log are unusually complex."
    if not store.set_service_report(stored.site, json.dumps(report), stored):
        return "The profile was changed meanwhile. Compare again."
    return ""


@router.get("/services")
def services(request: Request) -> Response:
    return _list(request)


@router.get(PAGE)
def service(request: Request, site: str = "") -> Response:
    return _page(request, _stored(request, site))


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
    stored = _stored(request, site) if change else None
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
        raise HTTPException(status_code=404, detail="No service is entered for this site")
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
    stored = _stored(request, site)
    data = file.file.read(MAX_BYTES + 1) if file is not None and file.filename else text.encode("utf-8", "replace")
    try:
        profile = parse_profile(data)
    except ProfileError as exc:
        kept = " The profile stored before stays." if stored.answer else ""
        return _page(request, stored, 400, error=f"Not accepted. {exc}{kept}")
    store = state(request).store
    store.set_service_answer(site, data, request.state.user)
    stored = _stored(request, site)
    problem = _evaluate(request, stored, profile)
    if problem:
        return _page(request, stored, report_error=problem)
    return _back(site)


@router.post("/services/report")
def report(request: Request, site: str = Form(""), csrf: str | None = Form(None)) -> Response:
    """Compare the stored profile with the logs and events there are now."""
    verify_csrf(request, csrf)
    stored = _stored(request, site)
    try:
        profile = parse_profile(stored.answer)
    except ProfileError as exc:
        return _page(request, stored, 400, report_error=str(exc))
    problem = _evaluate(request, stored, profile)
    return _page(request, _stored(request, site), report_error=problem) if problem else _back(site)


@router.post("/services/remove")
def remove(request: Request, site: str = Form(""), csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    state(request).store.remove_service_profile(_stored(request, site).site)
    return RedirectResponse("/services", status_code=303)
