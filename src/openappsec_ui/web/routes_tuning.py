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

OVERVIEW_SECONDS = 5.0  # the overview waits this long for all hosts together

DECISION_LABELS = {"benign": "Benign", "malicious": "Malicious", "dismiss": "Dismiss", "undecided": "Undecided"}


async def _pick_host(request: Request, host: str) -> tuple[str, list[str], str]:
    hosts, policy_error = await in_thread(policy_hosts, request)
    if host not in hosts:
        host = next((h for h in hosts if h != "Any"), hosts[0])
    return host, hosts, policy_error


async def _open_by_host(tuning, hosts: list[str]) -> tuple[dict[str, list[dict]], str]:
    """Open suggestions of every host, asked for all at once and waited for at most
    OVERVIEW_SECONDS; hosts without a usable answer are left out, with the first error."""
    tasks = [asyncio.ensure_future(tuning.suggestions(h)) for h in hosts]
    if not tasks:
        return {}, ""
    _done, pending = await asyncio.wait(tasks, timeout=OVERVIEW_SECONDS)
    for task in pending:
        task.cancel()
    await asyncio.gather(*pending, return_exceptions=True)
    by_host, error = {}, ""
    for host, task in zip(hosts, tasks, strict=True):
        if task in pending:
            error = error or f"No answer within {OVERVIEW_SECONDS:g} s."
            continue
        exc = task.exception()
        if isinstance(exc, TuningUnavailable):
            error = error or f"Tuning service unreachable: {exc}"
        elif exc is not None:
            raise exc
        else:
            by_host[host] = task.result()
    return by_host, error


async def _details(tuning, host: str) -> tuple[list[dict] | None, dict | None, list[dict], str]:
    """Open suggestions (None if unavailable), statistics, reviewed suggestions and an error."""
    results = await asyncio.gather(tuning.suggestions(host), tuning.stats(host), tuning.reviewed(host),
                                   return_exceptions=True)
    for result in results:
        if isinstance(result, TuningUnavailable):
            return None, None, [], f"Tuning service unreachable: {result}"
        if isinstance(result, BaseException):
            raise result
    open_items, stats, reviewed = results
    return open_items, stats, reviewed, ""


async def _page(request: Request, host: str, message: str = "", status_code: int = 200) -> Response:
    hosts, policy_error = await in_thread(policy_hosts, request)
    tuning = request.app.state.tuning
    stats, open_items, reviewed, error = None, None, [], ""
    if host in hosts:
        # the chosen host is asked on its own, so a slow other host does not hold it up
        (by_host, overview_error), (open_items, stats, reviewed, error) = await asyncio.gather(
            _open_by_host(tuning, [h for h in hosts if h != host]), _details(tuning, host))
        if open_items is not None:
            by_host[host] = open_items
        partial = bool(overview_error) or open_items is None
    else:
        by_host, overview_error = await _open_by_host(tuning, hosts)
        partial = bool(overview_error)  # some host could not be checked
        # no host chosen: start with the first one that has open suggestions
        host = (next((h for h in hosts if by_host.get(h)), None)
                or next((h for h in hosts if h != "Any"), hosts[0]))
        if host not in by_host:
            error, overview_error = overview_error, ""
        else:
            open_items, stats, reviewed, error = await _details(tuning, host)
    counts = {h: len(items) for h, items in by_host.items()}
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
        "suggestions": open_items or [],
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
