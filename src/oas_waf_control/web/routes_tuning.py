"""Sites, tab Learning: suggestions from the learning service, decisions on them and changes
to decisions made."""

from __future__ import annotations

import asyncio
from urllib.parse import quote

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response

from ..app_state import state
from ..csrf import verify_csrf
from ..threads import in_thread
from ..tuning import DECISIONS, REOPEN, TuningUnavailable
from .common import policy_hosts, render_async
from .display import learning

router = APIRouter()

OVERVIEW_SECONDS = 5.0  # the overview waits this long for all hosts together
OVERVIEW_PARALLEL = 4  # suggestion requests at a time, so a long host list does not flood the service

DECISION_LABELS = {"benign": "Harmless", "malicious": "Attack", "dismiss": "Hidden", "undecided": "Undecided"}


async def _rule_problem(request: Request, host: str) -> str:
    """Why `host` cannot be used for a suggestion: no other rule stands in for one that is not
    in the policy, or for a policy that cannot be read."""
    hosts, policy_error = await in_thread(policy_hosts, request)
    if policy_error:
        return policy_error
    if host not in hosts:
        return f"The rule {host or '(none)'} has no protection settings."
    return ""


async def _open_by_host(tuning, hosts: list[str]) -> tuple[dict[str, list[dict]], str]:
    """Open suggestions of every host, at most OVERVIEW_PARALLEL requests at a time and
    waited for at most OVERVIEW_SECONDS; hosts without a usable answer are left out, with
    the first error. Requests still running are cancelled however the page ends."""
    if not hosts:
        return {}, ""
    limit = asyncio.Semaphore(OVERVIEW_PARALLEL)

    async def ask(host: str) -> list[dict]:
        async with limit:
            return await tuning.suggestions(host)

    tasks = [asyncio.ensure_future(ask(h)) for h in hosts]
    try:
        _done, pending = await asyncio.wait(tasks, timeout=OVERVIEW_SECONDS)
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    by_host, error = {}, ""
    for host, task in zip(hosts, tasks, strict=True):
        if task in pending:
            error = error or f"No answer within {OVERVIEW_SECONDS:g} s."
            continue
        exc = task.exception()
        if isinstance(exc, TuningUnavailable):
            error = error or f"Learning service unreachable: {exc}"
        elif exc is not None:
            raise exc
        else:
            by_host[host] = task.result()
    return by_host, error


async def _details(
    tuning,
    host: str,
    open_items: list[dict] | None = None,
) -> tuple[list[dict] | None, dict | None, list[dict], str]:
    """Open suggestions (fetched unless given; None if unavailable), statistics, reviewed
    suggestions and the first error. What did arrive is kept when another part fails."""
    asks = [tuning.stats(host), tuning.reviewed(host)]
    if open_items is None:
        asks.append(tuning.suggestions(host))
    results = await asyncio.gather(*asks, return_exceptions=True)
    error = ""
    for result in results:
        if isinstance(result, TuningUnavailable):
            error = error or f"Learning service unreachable: {result}"
        elif isinstance(result, BaseException):
            raise result
    stats, reviewed = (r if not isinstance(r, BaseException) else None for r in results[:2])
    if len(results) == 3:
        open_items = None if isinstance(results[2], BaseException) else results[2]
    return open_items, stats, reviewed or [], error


async def _page(request: Request, host: str, message: str = "", status_code: int = 200) -> Response:
    tuning = state(request).tuning
    if not tuning.configured:
        return await render_async(request, "tuning.html", {"configured": False}, status_code=status_code)
    hosts, policy_error = await in_thread(policy_hosts, request)
    stats, open_items, reviewed, error = None, None, [], ""
    if host in hosts:
        # the chosen host is asked on its own, so a slow other host does not hold it up
        (by_host, overview_error), (open_items, stats, reviewed, error) = await asyncio.gather(
            _open_by_host(tuning, [h for h in hosts if h != host]), _details(tuning, host)
        )
        if open_items is not None:
            by_host[host] = open_items
        partial = bool(overview_error) or open_items is None
    else:
        by_host, overview_error = await _open_by_host(tuning, hosts)
        partial = bool(overview_error)  # some host could not be checked
        # no host chosen: start with the first one that has open suggestions
        host = next((h for h in hosts if by_host.get(h)), None) or next((h for h in hosts if h != "Any"), hosts[0])
        if host not in by_host:
            error, overview_error = overview_error, ""
        else:
            open_items, stats, reviewed, error = await _details(tuning, host, by_host[host])
    counts = {h: len(items) for h, items in by_host.items()}
    return await render_async(
        request,
        "tuning.html",
        {
            "configured": True,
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
            "suggestions_known": open_items is not None,
            "reviewed": reviewed,
            "labels": DECISION_LABELS,
            "level": learning(stats),
            "decisions": DECISIONS,
            "reopen": REOPEN,
        },
        status_code=status_code,
    )


@router.get("/tuning")
async def tuning_page(request: Request, host: str = "") -> Response:
    return await _page(request, host)


@router.get("/tuning/logs")
async def tuning_logs(request: Request, host: str = "", id: str = "") -> Response:
    rows, cut, status = [], False, 200
    error = await _rule_problem(request, host)
    if error:
        status = 404
    else:
        try:
            logs = await state(request).tuning.logs(host, id)
            rows, cut = logs.rows, logs.cut
        except TuningUnavailable as exc:
            error, status = f"Learning service unreachable: {exc}", 502
    columns = list(rows[0].keys()) if rows else []
    return await render_async(
        request,
        "tuning_logs.html",
        {
            "host": host,
            "id": id,
            "rows": rows,
            "columns": columns,
            "error": error,
            "cut": cut,
        },
        status_code=status,
    )


def _same_id(item: dict, id: str) -> bool:
    """Only a non-empty text id identifies an item: the service also matches an empty id to the
    first stored item without one, whatever its title."""
    item_id = item.get("id")
    return isinstance(item_id, str) and item_id != "" and item_id == id


async def _refusal(
    request: Request, host: str, decision: str, csrf: str | None, allowed: tuple[str, ...], prefix: str
) -> Response | None:
    """The page that says why `decision` is not sent for `host`, or None if it may be."""
    verify_csrf(request, csrf)
    problem = await _rule_problem(request, host)
    if problem:
        return await _page(request, host, f"{prefix}: {problem}", 404)
    if decision not in allowed:
        return await _page(request, host, f"Unknown decision: {decision}", 400)
    return None


def _back(host: str) -> Response:
    return RedirectResponse(f"/tuning?host={quote(host, safe='')}", status_code=303)


@router.post("/tuning/decide")
async def decide(
    request: Request, host: str = Form(""), id: str = Form(""), decision: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    """Decide on an open suggestion. Only open ones: a second click after the decision must not
    replace a decision made meanwhile."""
    refusal = await _refusal(request, host, decision, csrf, DECISIONS, "Not decided")
    if refusal:
        return refusal
    tuning = state(request).tuning
    try:
        item = next((s for s in await tuning.suggestions(host) if _same_id(s, id)), None)
        if item is None:
            return await _page(request, host, "This suggestion is no longer open.", 404)
        await tuning.decide(host, item, decision)
    except TuningUnavailable as exc:
        return await _page(request, host, f"Learning service unreachable: {exc}", 502)
    return _back(host)


@router.post("/tuning/change")
async def change(
    request: Request, host: str = Form(""), id: str = Form(""), decision: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    """Replace a decision made, or undo it with REOPEN so that the suggestion is open again."""
    refusal = await _refusal(request, host, decision, csrf, (*DECISIONS, REOPEN), "Not changed")
    if refusal:
        return refusal
    tuning = state(request).tuning
    try:
        item = next((s for s in await tuning.reviewed(host) if _same_id(s, id)), None)
        if item is None:
            return await _page(request, host, "This decision is no longer listed.", 404)
        if decision == REOPEN or item.get("decision") != decision:
            # only the id: the service takes the rest from the stored decision, while type and title
            # would also match an open suggestion with the same ones and decide it a second time
            await tuning.decide(host, {"id": item["id"]}, decision)
    except TuningUnavailable as exc:
        return await _page(request, host, f"Learning service unreachable: {exc}", 502)
    return _back(host)
