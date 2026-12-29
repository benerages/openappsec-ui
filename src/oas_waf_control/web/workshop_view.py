"""The page of the workshop: the result kept for a while, and what Control does not know about it."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable, Hashable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from time import monotonic
from typing import Any
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import Request
from fastapi.responses import Response

from ..app_state import AppState, state
from ..db import EventFilter, StoredEvent
from ..policy import UNREADABLE, rule_for_host
from ..protection import ProtectionFile
from ..protection_state import EXAMINED, UNKNOWN, Inspection, inspection, site_state
from ..threads import in_thread
from ..workshop import PERIODS, PRIVATE, Findings, Repeated, look
from .common import known_sites, policy_file, render_async, ui_host
from .routes_events import SITES_MAX
from .sites_view import effects

log = logging.getLogger(__name__)

FRESH_SECONDS = 60.0  # so long a result is shown without a new look
KEPT_SECONDS = 900.0  # and so long while there is none
PATIENCE = 0.25  # after which the page comes without a new one
SHOWN = 20  # findings on the page
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")


@dataclass(eq=False)
class _Look:
    key: Hashable
    task: asyncio.Task[Any]
    begun: float
    is_told: bool = False  # somebody has seen that it failed


class Workshop:
    """The last look. All who ask at the same time share one."""

    def __init__(self) -> None:
        self._now: _Look | None = None
        self._last: _Look | None = None  # that has a result

    async def result(self, key: Hashable, work: Callable[[], Any], patience: float) -> Any:
        """None if there is nothing for this key yet. The look goes on then, and a later call has it."""
        now = self._now
        is_over = now is None or (now.task.done() and (now.is_told or monotonic() - now.begun > FRESH_SECONDS))
        if now is None or now.key != key or is_over:
            now = self._now = _Look(key, asyncio.create_task(in_thread(work)), monotonic())
        done, _pending = await asyncio.wait([now.task], timeout=patience)
        if done:
            if now.task.exception() is not None:
                now.is_told = True
            elif self._last is None or self._last.begun <= now.begun:  # another one can have been faster
                self._last = now
            return now.task.result()
        last = self._last
        if last is not None and last.key == key and monotonic() - last.begun < KEPT_SECONDS:
            return last.task.result()
        return None


@dataclass
class _Result:
    findings: Findings
    events: dict[int, StoredEvent]
    silent: set[str]  # rules without events for what is only reported
    since: str  # the oldest event
    gaps: list[tuple[str, str]]


def _server_blocks(app: AppState) -> dict[str, set[str]]:
    """Name of a site -> what its server blocks say about the agent, see ManualConfig.waf. There can be several, such
    as one for http and one for https."""
    files, found = app.proxy_files, dict[str, set[str]]()
    if files is not None:
        blocks = [([host.host], host.waf) for host, _version in files.entries()]
        blocks += [(item.server_names, item.waf) for item in files.manual_entries()]
        for names, waf in blocks:
            for name in names:
                if name != "_" and not set(name) & set("*~") and not name.startswith("."):
                    found.setdefault(name.lower(), set()).add(waf)
    return found


def _examples(one: Repeated, events: dict[int, StoredEvent]) -> list[StoredEvent]:
    """Three of them: the most severe ones, each with another text if there are any."""
    there = [events[number] for number in one.examples if number in events]
    there.sort(key=lambda e: (SEVERITIES.index(e.severity) if e.severity in SEVERITIES else 9, -e.id))
    texts: dict[str, StoredEvent] = {}
    for event in there:
        texts.setdefault(event.matched_sample, event)
    first = list(texts.values())
    return (first + [event for event in there if event not in first])[:3]


def _names_another_sender(event: StoredEvent) -> bool:
    """The agent writes `proxyIP` if X-Forwarded-For begins with another address than the one that nginx sees."""
    try:
        return bool(json.loads(event.raw)["eventData"].get("proxyIP"))
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return False


def _events_link(one: Repeated, day: str) -> str:
    """All events of a finding, or as near to it as the filter of the events can be."""
    asked = [("view", "list"), ("from", day), *(("site", name) for name in sorted(one.names)[:SITES_MAX])]
    if len(one.fields) == 1:
        asked.append(("param", next(iter(one.fields))))
    if len(one.paths) == 1:
        asked.append(("path", next(iter(one.paths))))
    return "/events?" + urlencode(asked)


def _site_notes(names: list[str], blocks: dict[str, set[str]], rules: dict, whole: Inspection, silent: set[str]):
    """Site -> why something can be missing in its numbers."""
    found: dict[str, list[str]] = {}
    for name in names:
        rule, notes = rule_for_host(rules, name), []
        states = [
            site_state(whole, waf, rules.get(rule), in_nginx=name in blocks) for waf in sorted(blocks.get(name, {""}))
        ]
        for one in dict.fromkeys(states):
            part = "One of its server blocks in nginx: " if len(states) > 1 else ""
            if one.state == UNKNOWN:
                notes.append(f"{part}It is not known whether requests are examined, because {one.why}.")
            elif one.state != EXAMINED:
                notes.append(f"{part}Requests are not examined: {one.why}.")
            elif one.why:
                notes.append(f"{part}Requests are examined, {one.why}.")
        if rule in silent:
            notes.append("The policy writes no event for what is only reported, so that is missing here.")
        found[name] = notes
    return found


async def workshop_page(request: Request) -> Response:
    app = state(request)
    file = policy_file(request)
    context: dict[str, Any] = {"error": "", "found": None}
    try:
        policy = await in_thread(file.read)
        blocks = await in_thread(_server_blocks, app)
        own = ui_host(request)
        sites = sorted({*(await in_thread(known_sites, request)), *blocks} - {own})

        def work() -> _Result:
            now = datetime.now(UTC)
            found = look(app.store, set(sites), policy.exceptions, now)
            ids = [number for one in found.repeated[:SHOWN] for number in one.examples]
            start = now - timedelta(days=PERIODS[-1])
            oldest = app.store.oldest_event(EventFilter(since=None, until=None), now) or ""
            return _Result(
                found, app.store.get_events(ids), ProtectionFile(file).silent(), oldest, app.store.gaps(start)
            )

        result = await app.workshop.result((policy.sha256, tuple(sites)), work, PATIENCE)
        if result is not None:
            does = await in_thread(effects, request, policy.rules)
            whole = await in_thread(inspection, app.store)
            context |= _shown(result, sites, _site_notes(sites, blocks, does, whole, result.silent), whole)
            day = (result.findings.at - timedelta(days=PERIODS[-1])).astimezone(ZoneInfo(app.settings.tz)).date()
            context["link"] = lambda one: _events_link(one, day.isoformat())
    except Exception as exc:
        log.exception("could not look at the events")
        context["error"] = str(exc) if str(exc).startswith(UNREADABLE) else f"{UNREADABLE}, or its events: {exc}"
    return await render_async(request, "workshop.html", context)


def _shown(result: _Result, sites: list[str], notes: dict[str, list[str]], whole: Inspection) -> dict[str, Any]:
    found = result.findings
    repeated = found.repeated[:SHOWN]
    examples = {one: _examples(one, result.events) for one in repeated}
    names = [*(name for name in sites if name in found.sites or notes[name]), *(set(found.sites) - set(sites))]
    start = (found.at - timedelta(days=PERIODS[-1] - 1)).strftime("%Y-%m-%d")
    return {
        "found": found,
        "repeated": repeated,
        "more": len(found.repeated) - SHOWN,
        "examples": examples,
        "behind": {
            one: "private" if one.networks == {PRIVATE} else "header"
            for one in repeated
            if one.networks == {PRIVATE} or any(map(_names_another_sender, examples[one]))
        },
        "sites": sorted(names, key=lambda name: (name == "", name)),
        "quiet": [name for name in sites if name not in names],
        "notes": notes,
        "since": result.since if result.since > start else "",
        "gaps": result.gaps,
        "not_judged": whole.numbers.not_judged if whole.numbers else 0,
        "events_lost": whole.numbers.events_lost if whole.numbers else 0,
        "severities": SEVERITIES,
    }
