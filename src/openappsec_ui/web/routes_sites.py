"""Sites page: what protects each site (policy), what it has learned (tuning service) and where
nginx sends it (server blocks, if the UI manages them), in one list."""

from __future__ import annotations

import asyncio
import logging
import os
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response

from ..adopt import adopt
from ..app_state import state
from ..config import Settings
from ..csrf import verify_csrf
from ..policy import DEFAULT_HOST, MODES, PolicyConflict, PolicyInvalid, PolicyWriteError, rule_for_host
from ..proxy_hosts import (
    ManualConfig,
    ProxyHost,
    access_choices,
    certificates,
    covers_host_config,
    nginx_name_matches,
    sign_ins,
)
from ..threads import in_thread
from .common import policy_file, render, render_async, ui_host
from .display import learning
from .nginx_changes import proxy_files, required_files
from .open_events import default_since, open_summary
from .routes_events import SITES_MAX
from .routes_hosts import CONFLICT, mark_written, write_error

log = logging.getLogger(__name__)

router = APIRouter()

STATS_SECONDS = 5.0  # the page waits this long for the tuning service, all rules together
URL_MAX = 2000  # characters of a link that names the sites it lists


DONE = {
    "added": "Added; nginx tested and loaded the configuration.",
    "saved": "Saved; nginx tested and loaded the configuration.",
    "moved": "Moved to the form; nginx tested and loaded the configuration.",
    "removed": "Removed; nginx loaded the configuration without it.",
    "reloaded": "nginx tested and reloaded the configuration.",
}


@dataclass
class Site:
    """One row: a server block of nginx (or its names with the same rule), a rule of the policy, or both."""

    name: str
    names: list[str]
    kind: str = ""  # "form": written by the UI, "file": an existing file, "": only a rule
    entry: ProxyHost | ManualConfig | None = None
    version: str = ""
    rule: str = ""  # the policy rule that decides, "" if the policy has none
    own_rule: bool = False  # not the default rule
    mode: str = ""
    exceptions: int = 0
    open: dict[str, int] = field(default_factory=dict)  # request host name -> open groups
    seen: set[str] = field(default_factory=set)  # request host names of the events in the last 24 hours
    events: int = 0  # how many those are
    blocked: int = 0
    learning: dict | None = None
    learning_error: bool = False

    def links(self, **params: str) -> list[str]:
        """The event list for this row: the host names counted in it, and the rule for a row without
        a server block. Several lists if one address cannot hold all names; the rule alone if there are none."""
        sites = sorted(self.open if params.get("open") else self.seen)
        rule = {"host": self.rule} if self.rule else {}
        if not self.kind and sites == [self.rule]:
            sites = []  # the rule says it already
        if not sites:
            return ["/events?" + urlencode({**params, **rule})]
        base = "/events?" + urlencode({**params, **({} if self.kind else rule)})
        found, names = [], 0
        for site in sites:
            part = ("" if base.endswith("?") else "&") + urlencode({"site": site})
            if not found or names == SITES_MAX or len(found[-1]) + len(part) > URL_MAX:
                found.append(base)
                names = 0
            found[-1] += part
            names += 1
        return found


STATS_PARALLEL = 4  # statistics requests at a time, so a long rule list does not flood the tuning service


async def stats_by_rule(request: Request, rules: list[str], seconds: float) -> dict[str, dict | None | Exception]:
    """Learning statistics per rule; an exception for a rule without an answer in time."""
    tuning = state(request).tuning
    limit = asyncio.Semaphore(STATS_PARALLEL)

    async def limited(rule: str):
        async with limit:
            return await tuning.stats(rule)

    async def ask(rule: str):
        return await asyncio.wait_for(limited(rule), seconds)  # the wait for a turn counts too

    results = await asyncio.gather(*(ask(r) for r in rules), return_exceptions=True)
    return dict(zip(rules, results, strict=True))


def _rows(nginx: list[Site], rules) -> list[Site]:
    """The server blocks with the rule that decides for each, then the rules nginx has no block for.
    A block whose names have different rules is a row per rule, so that a mode is never shown, or
    changed, for a name it does not apply to.
    Sorted by name; the block for any other name and the default rule come last."""
    by_host = {r.host.lower(): r for r in rules}
    default = by_host.get(DEFAULT_HOST.lower())
    used, blocks = set(), []
    for site in nginx:
        split: dict[str, list[str]] = {}  # rule -> the names it decides for
        for n in site.names:
            rule = by_host.get(rule_for_host([r.host for r in rules], n).lower(), default)
            split.setdefault(rule.host if rule else "", []).append(n)
        for host, names in split.items():
            row = replace(site, name=names[0], names=names, open={}, seen=set())
            rule = by_host.get(host.lower())
            if rule is not None:
                used.add(rule.host)
                row.own_rule = rule is not default
                row.rule, row.mode, row.exceptions = rule.host, rule.mode, len(rule.exceptions)
            blocks.append(row)
    others = [
        Site(r.host, [r.host], rule=r.host, own_rule=r is not default, mode=r.mode, exceptions=len(r.exceptions))
        for r in rules
        if r is default or r.host not in used
    ]
    return sorted([*blocks, *others], key=lambda s: (s.name == DEFAULT_HOST, s.name == "_", s.name.lower()))


def _row_for(rows: list[Site], name: str, rule: str) -> Site | None:
    """The row an event belongs to: its site name in nginx, else the rule it matched."""
    for row in rows:
        if row.kind and name.lower() in (n.lower() for n in row.names):
            return row
    for row in rows:
        if row.kind and any(n != "_" and nginx_name_matches(n, name) for n in row.names):
            return row
    return (
        next((r for r in rows if not r.kind and r.rule == rule), None)
        or next((r for r in rows if r.kind and r.own_rule and r.rule == rule), None)
        or next((r for r in rows if r.rule == DEFAULT_HOST and not r.kind), None)
    )


def manual_covers_ui(item: ManualConfig, host: str) -> bool:
    if not host or item.is_symlink:
        return False
    if any(nginx_name_matches(name, host) for name in item.server_names):
        return True
    if not item.regex_names:
        return False
    return covers_host_config("server_name " + " ".join(item.regex_names) + ";\n", host)


def _adoptable(files, settings: Settings, manual: list[ManualConfig]) -> set[str]:
    """The files the form can hold."""
    certs, accesses, found = certificates(settings), access_choices(settings), set()
    for item in manual:
        if not item.writable or not item.editable_encoding or item.is_default_server:
            continue
        text = files.read_regular(os.path.join(files.extra_dir, item.filename))
        try:
            if text is not None:
                adopt(text, settings, certs, accesses)
                found.add(item.filename)
        except ValueError:
            continue
    return found


async def nginx_context(request: Request) -> tuple[list[Site], dict]:
    """nginx's part of the sites page: the server blocks and what the page says about nginx."""
    files, settings = required_files(request), state(request).settings
    entries = await in_thread(files.entries)
    manual = await in_thread(files.manual_entries)
    # a change that waits for its first answer is recorded too, but there is nothing to report yet
    unsettled = await in_thread(files.unsettled) if not files.applying else None
    host = ui_host(request)
    sites = [Site(h.host, [h.host], "form", h, version) for h, version in entries]
    sites += [Site((m.server_names or ["_"])[0], m.server_names or ["_"], "file", m, m.version) for m in manual]
    return sites, {
        "enabled": True,
        "ui_host": host,
        "ui_files": {m.filename for m in manual if manual_covers_ui(m, host)},
        "adoptable": await in_thread(_adoptable, files, settings, manual),
        "extra_dir": settings.proxy_extra_conf_dir,
        "unsettled": unsettled,
        "invalid_pending": await in_thread(files.has_invalid_pending),
        "labels": {a.key: a.label for a in await in_thread(access_choices, settings)},
        "sign_in_labels": {s.key: s.label for s in sign_ins(settings)},
        "nginx": await in_thread(state(request).nginx_updates.status, state(request).store),
    }


async def sites_page(request: Request, status_code: int = 200, *, message: str = "", **extra) -> Response:
    """The list, also as the answer to a change that was refused: message, or what `extra` says."""
    nginx: list[Site] = []
    context: dict = {"enabled": False}
    if proxy_files(request) is not None:
        nginx, context = await nginx_context(request)
    rules, sha256, policy_error = [], "", ""
    try:
        snapshot = await in_thread(policy_file(request).read)
        rules, sha256 = snapshot.rules, snapshot.sha256
    except Exception as exc:  # noqa: BLE001 - show the reason instead of a 500
        policy_error = f"Policy file could not be read: {exc}"
    rows = _rows(nginx, rules)

    store = state(request).store
    asked = list(dict.fromkeys(row.rule for row in rows if row.rule))
    day, summary, stats = await asyncio.gather(
        in_thread(store.dashboard_events, datetime.now(UTC) - timedelta(hours=24)),
        open_summary(request, default_since(request)),
        stats_by_rule(request, asked, STATS_SECONDS),
        return_exceptions=True,
    )
    events_error = next((str(r) or type(r).__name__ for r in (day, summary) if isinstance(r, BaseException)), "")
    if events_error:  # nginx and the modes can be managed without them, also after a change just made
        log.warning("cannot count the events of the sites: %s", events_error)
    for name, counts in ({} if events_error else day.sites).items():
        row = _row_for(rows, name, day.rules.get(name, ""))
        if row is not None:
            row.seen.add(name)
            row.events += counts["events"]
            row.blocked += counts["blocked"]
    for (name, rule), groups in ({} if events_error else summary.sites).items():
        row = _row_for(rows, name, rule)
        if row is not None:
            row.open[name] = row.open.get(name, 0) + groups
    for row in rows:
        answer = stats.get(row.rule)
        row.learning_error = isinstance(answer, BaseException)
        row.learning = None if row.learning_error else learning(answer)
    return await render_async(
        request,
        "sites.html",
        {
            "rows": rows,
            "sha256": sha256,
            "modes": MODES,
            "default": DEFAULT_HOST,
            "message": message,
            "events_error": events_error,
            "open_unknown": bool(events_error) or summary.partial,
            "policy_error": policy_error,
            **context,
            **extra,
        },
        status_code=status_code,
    )


@router.get("/sites")
async def sites(request: Request) -> Response:
    q = request.query_params
    return await sites_page(request, done=DONE.get(q.get("done", ""), ""), done_host=q.get("host", ""))


@router.post("/hosts/mode")
async def set_mode(
    request: Request, host: str = Form(""), mode: str = Form(""), sha256: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    verify_csrf(request, csrf)
    try:
        new_sha256 = await in_thread(policy_file(request).set_mode, host, mode, sha256)
    except PolicyConflict:
        return await sites_page(request, 409, message=CONFLICT)
    except PolicyInvalid as exc:
        return await sites_page(request, 400, message=f"Not saved: {exc}")
    except PolicyWriteError as exc:
        return await sites_page(request, 500, message=write_error(exc))
    if new_sha256 != sha256:
        await in_thread(mark_written, request)
    return RedirectResponse("/sites", status_code=303)


@router.get("/hosts")
@router.get("/nginx")
def old_pages(request: Request) -> Response:
    """Until 0.12 the rules and the nginx hosts had a page each."""
    return RedirectResponse("/sites" + (f"?{request.url.query}" if request.url.query else ""), status_code=308)


@router.get("/_status/open-count")
async def open_count(request: Request) -> Response:
    """The number in the menu. Loaded after the page, so that no page waits for it."""
    summary = await open_summary(request, default_since(request))
    return await in_thread(render, request, "_open_count.html", {"count": summary.total, "error": summary.error})
