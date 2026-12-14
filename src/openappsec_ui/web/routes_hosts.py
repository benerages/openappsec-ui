"""Hosts page (start page): mode per rule, learning status, event counts."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response

from ..csrf import verify_csrf
from ..policy import DEFAULT_HOST, MODES, PolicyConflict, PolicyInvalid, PolicyWriteError
from ..timefmt import to_agent_ts
from .common import in_thread, policy_file, render, render_async

router = APIRouter()

CONFLICT = "The policy was changed in the meantime. Reload the page."


def write_error(exc: PolicyWriteError) -> str:
    return (f"Could not write the policy: {exc}. Check that UID 10001 can create files in the "
            "policy directory.")


def mark_written(request: Request) -> None:
    request.app.state.store.set_state("policy_written_at", to_agent_ts(datetime.now(UTC)))


async def _stats(request: Request, hosts: list[str]) -> dict[str, dict | None | Exception]:
    tuning = request.app.state.tuning
    results = await asyncio.gather(*(tuning.stats(h) for h in hosts), return_exceptions=True)
    return dict(zip(hosts, results, strict=True))


async def _page(request: Request, message: str = "", status_code: int = 200) -> Response:
    try:
        snapshot = await in_thread(policy_file(request).read)
    except Exception as exc:  # noqa: BLE001 - show the reason instead of a 500
        return await render_async(request, "hosts.html", {"rows": [], "sha256": "", "modes": MODES,
                                              "message": message,
                                              "policy_error": f"Policy file could not be read: {exc}"},
                      status_code=status_code)
    rules = [r for r in snapshot.rules if r.host != DEFAULT_HOST]
    rules += [r for r in snapshot.rules if r.host == DEFAULT_HOST]
    counts = await in_thread(request.app.state.store.counts_by_host, datetime.now(UTC) - timedelta(hours=24))
    stats = await _stats(request, [r.host for r in rules])
    rows = []
    for rule in rules:
        st = stats[rule.host]
        total, blocked = counts.get(rule.host, (0, 0))
        rows.append({
            "host": rule.host,
            "mode": rule.mode,
            "exceptions": len(rule.exceptions),
            "events": total,
            "blocked": blocked,
            "stats_error": isinstance(st, BaseException),
            "stats": st if isinstance(st, dict) else None,
        })
    return await render_async(request, "hosts.html", {"rows": rows, "sha256": snapshot.sha256, "modes": MODES,
                                          "message": message, "policy_error": ""},
                  status_code=status_code)


@router.get("/")
@router.get("/hosts")
async def hosts_page(request: Request) -> Response:
    return await _page(request)


@router.post("/hosts/mode")
async def set_mode(request: Request, host: str = Form(""), mode: str = Form(""), sha256: str = Form(""),
                   csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    try:
        new_sha256 = await in_thread(policy_file(request).set_mode, host, mode, sha256)
    except PolicyConflict:
        return await _page(request, CONFLICT, 409)
    except PolicyInvalid as exc:
        return await _page(request, f"Not saved: {exc}", 400)
    except PolicyWriteError as exc:
        return await _page(request, write_error(exc), 500)
    if new_sha256 != sha256:
        await in_thread(mark_written, request)
    return RedirectResponse("/", status_code=303)


@router.get("/_status")
def status_fragment(request: Request) -> Response:
    return render(request, "_policy_status.html")


@router.get("/_status/open-note")
def open_note_fragment(request: Request) -> Response:
    """The events page's note while the agent has not loaded the policy; polled like the header."""
    return render(request, "_open_policy_note.html")
