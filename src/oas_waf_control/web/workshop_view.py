"""The page of the workshop, see routes_workshop.py: which sites there are, and the result kept for a while."""

from __future__ import annotations

import asyncio
import hashlib
import logging
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from time import monotonic
from typing import Any

from fastapi import Request
from fastapi.responses import Response

from ..app_state import AppState, state
from ..db import StoredEvent
from ..policy import UNREADABLE, PolicySnapshot
from ..protection import Protection, ProtectionFile
from ..protection_state import inspection, site_state
from ..threads import in_thread
from ..workshop import ATTACK, DAYS, LATER, Advice, Findings, Site, Suggestion, advice, look
from .common import known_sites, policy_file, render_async, ui_host

log = logging.getLogger(__name__)

FRESH_SECONDS = 60.0  # so long a result is shown as it is
PATIENCE = 0.25  # after which the page comes without it, and asks again
KEPT_SECONDS = 900.0  # and so long while a new one is made
SHOWN = 20  # suggestions on the page


@dataclass
class _Result:
    key: tuple
    at: float
    findings: Findings


class Workshop:
    """The last result. It is worked out once for all who ask at the same time."""

    def __init__(self) -> None:
        self._last: _Result | None = None
        self._task: asyncio.Task[Findings] | None = None
        self._task_key: tuple = ()

    def forget(self) -> None:
        """After a decision: what is under way does not know of it."""
        self._last, self._task_key = None, ()

    async def findings(
        self,
        app: AppState,
        policy: PolicySnapshot,
        protection: Mapping[str, Protection],
        sites: Mapping[str, str],
        patience: float | None = None,
    ) -> Findings | None:
        """None if it takes longer than `patience`. It goes on then, and a later call has it."""
        key = (policy.sha256, tuple(sorted(sites.items())))
        last = self._last if self._last is not None and self._last.key == key else None
        age = monotonic() - last.at if last else 0.0
        if last and age < FRESH_SECONDS:
            return last.findings
        if self._task is None or self._task.done() or self._task_key != key:
            self._task_key = key
            self._task = asyncio.create_task(self._look(app, policy, protection, sites, key))
        if last and age < KEPT_SECONDS:
            return last.findings
        done, _pending = await asyncio.wait([self._task], timeout=patience)
        return self._task.result() if done else None

    async def _look(self, app: AppState, policy: PolicySnapshot, protection: Any, sites: Any, key: tuple) -> Findings:
        try:
            found = await in_thread(look, app.store, policy, protection, sites, datetime.now(UTC))
        except Exception:  # the page may show the older one meanwhile
            log.exception("could not look at the events")
            raise
        if self._task_key == key:
            self._last = _Result(key, monotonic(), found)
        return found


def _nginx(app: AppState) -> dict[str, tuple[list[str], str]]:
    """Name of a site -> all names of its server block, and whether nginx asks the agent there."""
    files = app.proxy_files
    if files is None:
        return {}
    blocks = [([host.host], host.waf) for host, _version in files.entries()]
    blocks += [(item.server_names, item.waf) for item in files.manual_entries()]
    found: dict[str, tuple[list[str], str]] = {}
    for names, waf in blocks:
        plain = [name.lower() for name in names if name != "_" and not set(name) & set("*~") and name[0] != "."]
        for name in plain:
            found.setdefault(name, (plain, waf))
    return found


def _logs(app: AppState, known: list[str], nginx: Mapping[str, tuple[list[str], str]], own: str) -> dict[str, str]:
    """Each site with its name in the access logs. A server block with several names writes one log."""
    logged = set(app.store.traffic_sites(datetime.now(UTC) - timedelta(days=DAYS)))
    found = {}
    for name in {*known, *nginx} - {own}:
        names, _waf = nginx.get(name, ([name], ""))
        found[name] = next((n for n in [name, *names] if n in logged), name)
    return found


def fingerprint(s: Suggestion) -> str:
    """What somebody agrees to with the button. If it is something else by then, it has to be read again."""
    said = (s.key, sorted(s.conditions.items()), s.critical > 0, s.others > 0, s.probable)
    return hashlib.sha256(repr(said).encode()).hexdigest()[:32]


@dataclass
class Look:
    """All that the page shows."""

    policy: PolicySnapshot
    findings: Findings
    advice: dict[str, Advice]
    examples: dict[int, StoredEvent]


async def look_now(request: Request, patience: float | None = None) -> Look | None:
    """None if it takes longer than `patience`. Raises what reading the policy raises."""
    app = state(request)
    file = policy_file(request)
    policy = await in_thread(file.read)
    protection = await in_thread(ProtectionFile(file).read)
    nginx = await in_thread(_nginx, app)
    known = await in_thread(known_sites, request)
    sites = await in_thread(_logs, app, known, nginx, ui_host(request))
    findings = await app.workshop.findings(app, policy, protection, sites, patience)
    if findings is None:
        return None
    whole = await in_thread(inspection, app.store)
    said = {}
    for name, site in findings.sites.items():
        waf = nginx[name][1] if name in nginx else ""
        said[name] = advice(site, site_state(whole, waf, site.does, in_nginx=name in nginx))
    ids = [number for s in findings.suggestions[:SHOWN] for number in s.examples]
    return Look(policy, findings, said, await in_thread(app.store.get_events, ids))


def _order(site: Site) -> tuple:
    return (site.does is not None and site.does.attacks == "prevent", site.name)


async def workshop_page(request: Request, status_code: int = 200, *, message: str = "", saved: str = "") -> Response:
    found, error = None, ""
    try:
        found = await look_now(request, PATIENCE)
    except Exception as exc:  # noqa: BLE001 - show the reason instead of a 500
        error = str(exc) if str(exc).startswith(UNREADABLE) else f"{UNREADABLE}, or its events: {exc}"
    context: dict[str, Any] = {"message": message, "saved": saved, "error": error, "found": found}
    if found is not None:
        suggestions = found.findings.suggestions
        context |= {
            "suggestions": suggestions[:SHOWN],
            "more": len(suggestions) - SHOWN,
            "decided": found.findings.decided,
            "sites": sorted(found.findings.sites.values(), key=_order),
            "advice": found.advice,
            "examples": found.examples,
            "fingerprint": fingerprint,
            "sha256": found.policy.sha256,
            "attack": ATTACK,
            "later": LATER,
        }
    return await render_async(request, "workshop.html", context, status_code)
