"""The sites page: its rows and how they are put together. The page is also the answer of the
nginx changes on the proxy pages."""

from __future__ import annotations

import asyncio
import logging
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import Request
from fastapi.responses import Response

from ..adopt import adopt
from ..app_state import state
from ..config import Settings
from ..nginx_update import OLD, SILENT, plan
from ..own_site import Place, may_block
from ..policy import DEFAULT_HOST, MODES, HostRule, mode_choices, rule_for_host
from ..protection import Effective, ProtectionFile, effective
from ..protection_state import SiteState, inspection, site_state
from ..proxy_hosts import (
    ManualConfig,
    ProxyHost,
    access_choices,
    certificates,
    covers_host_config,
    nginx_name_matches,
    sign_ins,
)
from ..textfiles import read_regular
from ..threads import in_thread
from ..tuning import stats_by_rule
from .common import LOAD_HINT, policy_file, render_async, ui_host
from .display import learning
from .nginx_changes import proxy_files, required_files
from .open_events import default_since, open_summary
from .own_rule import own_hosts
from .routes_events import SITES_MAX

log = logging.getLogger(__name__)


STATS_SECONDS = 5.0  # the page waits this long for the learning service, all rules together
URL_MAX = 2000  # characters of a link that names the sites it lists


DONE = {
    "added": "Added; nginx tested and loaded the configuration.",
    "saved": "Saved; nginx tested and loaded the configuration.",
    "moved": "Moved to the form; nginx tested and loaded the configuration.",
    "removed": "Removed; nginx loaded the configuration without it.",
    "reloaded": "nginx tested and reloaded the configuration.",
    "updated": "The files were brought up to date; nginx tested and loaded the configuration.",
}


def now_so(mode: str, hosts: str) -> str:
    """What to say after a switch. `hosts`: with commas between them; none for all sites."""
    if not re.fullmatch(r"[A-Za-z0-9.*_:/,-]*", hosts):
        return ""
    many = not hosts or "," in hosts
    what = (
        "All other sites"
        if hosts == DEFAULT_HOST
        else hosts.replace(",", ", ").replace(DEFAULT_HOST, "all other sites")
    )
    many = many or hosts == DEFAULT_HOST
    said = {
        "Prevent": f"block{'' if many else 's'} attacks",
        "Detect": f"only report{'' if many else 's'} attacks",
        "Inactive": f"{'are' if many else 'is'} not examined",
        "default": "has the settings of all other sites",
    }.get(MODES.get(mode, mode))
    return f"{what or 'All sites'} {said}. {LOAD_HINT}" if said else ""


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
    # (request host name, rule) -> open groups; the rule is "" if all events of the name count here
    open: dict[tuple[str, str], set[int]] = field(default_factory=dict)
    seen: set[tuple[str, str]] = field(default_factory=set)  # the same for the events in the last 24 hours
    events: int = 0  # how many those are
    blocked: int = 0
    learning: dict | None = None
    learning_error: bool = False
    does: Effective | None = None  # what happens there in the end
    own: bool = False  # this interface, which the agent never examines
    examined: SiteState | None = None

    @property
    def open_groups(self) -> int:
        """A group with events for several names counts once."""
        return len(set().union(*self.open.values()))

    @property
    def waf(self) -> str:
        """Whether nginx asks the agent about its requests, see ManualConfig.waf."""
        return self.entry.waf if self.entry is not None else ""

    def links(self, **params: str) -> list[str]:
        """The event lists for this row: the host names counted in it, with the rule if other events of
        the name count in another row. Several if one address cannot hold all of them; the rule alone
        if there are none."""
        counted = self.open if params.get("open") else self.seen
        by_rule: dict[str, list[str]] = {}
        for site, rule in sorted(counted, key=lambda key: (key[1] != self.rule, key[1], key[0])):
            by_rule.setdefault(rule, []).append(site)
        found: list[str] = []
        for rule, sites in (by_rule or {self.rule: []}).items():
            base = "/events?" + urlencode({**params, **({"host": rule} if rule else {})})
            if not sites or (not self.kind and sites == [rule]):  # the rule says it already
                found.append(base)
                continue
            names = SITES_MAX
            for site in sites:
                part = ("" if base.endswith("?") else "&") + urlencode({"site": site})
                if names == SITES_MAX or len(found[-1]) + len(part) > URL_MAX:
                    found.append(base)
                    names = 0
                found[-1] += part
                names += 1
        return found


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
                row.own = rule.own
            blocks.append(row)
    others = [
        Site(r.host, [r.host], rule=r.host, own_rule=r is not default, mode=r.mode, exceptions=len(r.exceptions))
        for r in rules
        if (r is default or r.host not in used) and not r.own
    ]
    own = next((r for r in rules if r.own), None)
    if own is not None and not any(row.own for row in blocks):  # one row, also with a rule for each path
        name = Place.of(own.host).name
        others.append(Site(name, [name], rule=own.host, own_rule=True, mode=own.mode, own=True))
    return sorted([*blocks, *others], key=lambda s: (not s.own, s.name == DEFAULT_HOST, s.name == "_", s.name.lower()))


def effects(request: Request, rules: Iterable[HostRule]) -> dict[str, Effective]:
    """Rule -> what happens at its sites in the end."""
    try:
        found = ProtectionFile(policy_file(request)).read()
    except Exception:  # the pages are of use without it
        log.exception("could not read what the rules of the policy say besides their mode")
        return {}
    return {r.host: effective(r.mode, found[r.host]) for r in rules if r.host in found}


def _own_blocked(request: Request) -> list[str]:
    try:
        return may_block(policy_file(request), own_hosts(state(request)))
    except Exception:
        log.exception("could not check whether the policy may block this interface")
        return []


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


def _places(
    rows: list[Site], counted: Iterable[tuple[str, str]]
) -> dict[tuple[str, str], tuple[Site, tuple[str, str]]]:
    """(site name, rule) of events -> the row that counts them, and what its link has to ask for: the
    name and the rule, or only the name if no other row counts events of it (see Site.links)."""
    found = {key: row for key in counted if (row := _row_for(rows, *key)) is not None}
    rows_of: dict[str, set[int]] = {}
    for (name, _rule), row in found.items():
        rows_of.setdefault(name, set()).add(id(row))
    foreign = {(name, id(row)) for (name, rule), row in found.items() if row.kind or rule != row.rule}
    return {
        (name, rule): (row, (name, "" if len(rows_of[name]) == 1 and (name, id(row)) in foreign else rule))
        for (name, rule), row in found.items()
    }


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
        text = read_regular(os.path.join(files.extra_dir, item.filename))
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
    old, quiet = await in_thread(plan, files, OLD), await in_thread(plan, files, SILENT)
    sites = [Site(h.host, [h.host], "form", h, version) for h, version in entries]
    sites += [Site((m.server_names or ["_"])[0], m.server_names or ["_"], "file", m, m.version) for m in manual]
    return sites, {
        "enabled": True,
        "ui_host": host,
        "ui_files": {m.filename for m in manual if manual_covers_ui(m, host)},
        "adoptable": await in_thread(_adoptable, files, settings, manual),
        "extra_dir": settings.proxy_extra_conf_dir,
        "old_files": sorted(old.names),
        "old_refused": old.refused,
        "old_words": sorted({word for m in manual for word in m.outdated if word.startswith(("waf", "cp", "ngx"))}),
        "silent_files": sorted(quiet.names),
        "unsettled": unsettled,
        "invalid_pending": await in_thread(files.has_invalid_pending),
        "labels": {a.key: a.label for a in await in_thread(access_choices, settings)},
        "sign_in_labels": {s.key: s.label for s in sign_ins(settings)},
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
    done = await in_thread(effects, request, rules) if rules else {}
    whole = await in_thread(inspection, state(request).store)
    for row in rows:
        row.does = done.get(row.rule)
        row.examined = site_state(whole, row.waf, row.does, own=row.own, in_nginx=bool(row.kind))
    own_blocked = await in_thread(_own_blocked, request) if rules else []
    own = await in_thread(own_hosts, state(request))

    store = state(request).store
    asked = list(dict.fromkeys(row.rule for row in rows if row.rule))
    day, summary, stats = await asyncio.gather(
        in_thread(store.dashboard_events, datetime.now(UTC) - timedelta(hours=24)),
        open_summary(request, default_since(request)),
        stats_by_rule(state(request).tuning, asked, STATS_SECONDS),
        return_exceptions=True,
    )
    events_error = next((str(r) or type(r).__name__ for r in (day, summary) if isinstance(r, BaseException)), "")
    if events_error:  # nginx and the modes can be managed without them, also after a change just made
        log.warning("cannot count the events of the sites: %s", events_error)
    if not events_error:
        for key, (row, asked_for) in _places(rows, day.by_rule).items():
            row.seen.add(asked_for)
            row.events += day.by_rule[key]["events"]
            row.blocked += day.by_rule[key]["blocked"]
        for key, (row, asked_for) in _places(rows, summary.sites).items():
            row.open.setdefault(asked_for, set()).update(summary.sites[key])
    today = datetime.now(ZoneInfo(state(request).settings.tz)).date()
    for row in rows:
        answer = stats.get(row.rule)
        row.learning_error = isinstance(answer, BaseException)
        row.learning = None if row.learning_error else learning(answer)
    return await render_async(
        request,
        "sites.html",
        {
            "rows": rows,
            "last_day": {"from": (today - timedelta(days=1)).isoformat(), "to": today.isoformat()},
            "sha256": sha256,
            "modes": MODES,
            "mode_choices": mode_choices,
            "default": DEFAULT_HOST,
            "message": message,
            "events_error": events_error,
            "open_unknown": bool(events_error) or summary.partial,
            "policy_error": policy_error,
            "has_learning": state(request).tuning.configured,
            "own_blocked": own_blocked,
            "own_shared": any(Place.of(host).path for host in own),
            "own_site_error": state(request).own_site_error,
            "ui_name": ui_host(request),
            **context,
            **extra,
        },
        status_code=status_code,
    )
