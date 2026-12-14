"""Tuning page: suggestions from the local tuning service and decisions on them."""

from __future__ import annotations

import asyncio
from urllib.parse import quote

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response

from ..csrf import verify_csrf
from ..tuning import DECISIONS, TuningUnavailable
from .common import in_thread, policy_hosts, render_async

router = APIRouter()

DECISION_LABELS = {"benign": "Benign", "malicious": "Malicious", "dismiss": "Dismiss", "undecided": "Undecided"}


async def _pick_host(request: Request, host: str) -> tuple[str, list[str], str]:
    hosts, policy_error = await in_thread(policy_hosts, request)
    if host not in hosts:
        host = next((h for h in hosts if h != "Any"), hosts[0])
    return host, hosts, policy_error


async def _open_by_host(tuning, hosts: list[str]) -> tuple[dict[str, list[dict]], str]:
    """Open suggestions of every host, asked for all at once; hosts the service cannot
    answer for are left out, with the first error."""
    results = await asyncio.gather(*(tuning.suggestions(h) for h in hosts), return_exceptions=True)
    by_host, error = {}, ""
    for host, result in zip(hosts, results, strict=True):
        if isinstance(result, TuningUnavailable):
            error = error or f"Tuning service unreachable: {result}"
        elif isinstance(result, BaseException):
            raise result
        else:
            by_host[host] = result
    return by_host, error


async def _page(request: Request, host: str, message: str = "", status_code: int = 200) -> Response:
    hosts, policy_error = await in_thread(policy_hosts, request)
    tuning = request.app.state.tuning
    by_host, overview_error = await _open_by_host(tuning, hosts)
    counts = {h: len(items) for h, items in by_host.items()}
    if host not in hosts:
        # no host chosen: start with the first one that has open suggestions
        host = next((h for h in hosts if counts.get(h)), None) or next((h for h in hosts if h != "Any"), hosts[0])
    stats, open_items, reviewed, error = None, [], [], ""
    partial = bool(overview_error)  # some host could not be checked
    if host not in by_host:
        error, overview_error = overview_error, ""
    else:
        try:
            open_items = by_host[host]
            stats, reviewed = await asyncio.gather(tuning.stats(host), tuning.reviewed(host))
        except TuningUnavailable as exc:
            error = f"Tuning service unreachable: {exc}"
    return await render_async(request, "tuning.html", {
        "host": host,
        "hosts": hosts,
        "counts": counts,
        "pending": [h for h in hosts if counts.get(h)],
        "checked": bool(by_host),
        "partial": partial,  # the overview stands on its own, also when the chosen host fails
        "policy_error": policy_error,
        "message": message,
        "error": error,
        "overview_error": overview_error,
        "stats": stats,
        "suggestions": open_items,
        "reviewed": reviewed,
        "labels": DECISION_LABELS,
        "decisions": DECISIONS,
    }, status_code=status_code)


@router.get("/tuning")
async def tuning_page(request: Request, host: str = "") -> Response:
    return await _page(request, host)


@router.get("/tuning/logs")
async def tuning_logs(request: Request, host: str = "", id: str = "") -> Response:
    host, _hosts, _err = await _pick_host(request, host)
    rows, error = [], ""
    try:
        rows = await request.app.state.tuning.logs(host, id)
    except TuningUnavailable as exc:
        error = f"Tuning service unreachable: {exc}"
    columns = list(rows[0].keys()) if rows else []
    return await render_async(request, "tuning_logs.html", {
        "host": host, "id": id, "rows": rows, "columns": columns, "error": error,
    })


@router.post("/tuning/decide")
async def decide(request: Request, host: str = Form(""), id: str = Form(""),
                 decision: str = Form(""), csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    host, _hosts, _err = await _pick_host(request, host)
    tuning = request.app.state.tuning

    if decision not in DECISIONS:
        return await _page(request, host, f"Unknown decision: {decision}", 400)
    try:
        items = await tuning.suggestions(host)
        item = next((s for s in items if str(s.get("id")) == id), None)
        if item is None:
            return await _page(request, host, "This suggestion is no longer open.", 404)
        await tuning.decide(host, item, decision)
    except TuningUnavailable as exc:
        return await _page(request, host, f"Tuning service unreachable: {exc}", 502)
    return RedirectResponse(f"/tuning?host={quote(host, safe='')}", status_code=303)
