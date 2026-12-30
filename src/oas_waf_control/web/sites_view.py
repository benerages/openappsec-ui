"""The sites page: its rows and how they are put together. The page is also the answer of the
nginx changes on the proxy pages."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import sqlite3
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime, timedelta
from functools import partial
from zoneinfo import ZoneInfo

from fastapi import Request
from fastapi.responses import Response

from ..adopt import adopt
from ..app_state import state
from ..config import Settings
from ..nginx_update import OLD, SILENT, plan
from ..own_site import Place, may_block
from ..policy import DEFAULT_HOST, MODES, mode_choices
from ..protection_state import NOT_EXAMINED, inspection, site_state
from ..proxy_hosts import (
    ManualConfig,
    access_choices,
    certificates,
    covers_host_config,
    nginx_name_matches,
    sign_ins,
)
from ..site_health import STATES
from ..textfiles import read_regular
from ..threads import in_thread
from ..tuning import stats_by_rule
from . import learning_texts
from .common import DEFAULT_LABEL, LOAD_HINT, effects, policy_file, render_async, site_label, ui_host
from .display import learning
from .listing import Column, Facet, Listing, before, remember
from .nginx_changes import proxy_files, required_files
from .open_events import default_since, open_summary
from .own_rule import own_hosts
from .programs_view import look, questions
from .site_rows import Site, blocks_of, rows_of
from .site_states import site_states
from .unused_rules import without_site

log = logging.getLogger(__name__)


STATS_SECONDS = 5.0  # the page waits this long for the learning service, all rules together


DONE = {
    "check-address": "Check address saved. nginx was not loaded again: it has nothing to do with it.",
    "added": "Added; nginx tested and loaded the configuration.",
    "saved": "Saved; nginx tested and loaded the configuration.",
    "moved": "Moved to the form; nginx tested and loaded the configuration.",
    "removed": "Removed; nginx loaded the configuration without it.",
    "removed-all": "Removed, with its protection settings; nginx loaded the configuration without it.",
    "settings-removed": f"The protection settings were removed. {LOAD_HINT}",
    "reloaded": "nginx tested and reloaded the configuration.",
    "same-program": learning_texts.SAID_SAME,
    "updated": "The files were brought up to date; nginx tested and loaded the configuration.",
}


def now_so(mode: str, hosts: str) -> str:
    """What to say after a switch. `hosts`: with commas between them; none for all sites."""
    if not re.fullmatch(r"[A-Za-z0-9.*_:/,-]*", hosts):
        return ""
    many = not hosts or "," in hosts
    what = ", ".join(site_label(host) for host in hosts.split(","))
    what = what[:1].upper() + what[1:] if hosts.split(",")[0] == DEFAULT_HOST else what
    said = {
        "prevent": f"block{'' if many else 's'} attacks",
        "detect": f"{'are' if many else 'is'} set to “{MODES['detect']}”",
        "inactive": f"{'are' if many else 'is'} not checked",
        "default": "has the default settings now",
    }.get(mode.removesuffix("-learn"))
    return f"{what or 'All sites'} {said}. {LOAD_HINT}" if said else ""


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


def access_of(row: Site, labels: Mapping[str, str]) -> tuple[str, ...]:
    """Who may reach the site, in words."""
    if row.kind == "form":
        return tuple(labels.get(key, key) for key in getattr(row.entry, "accesses", ()))
    return (getattr(row.entry, "access", ""),) if row.kind and getattr(row.entry, "access", "") else ()


MODE_WORDS = {"prevent": "blocked", "detect": "found, not blocked", "inactive": "off"}
MODE_RANK = {"prevent": 3, "detect": 2, "inactive": 1}


def columns_of(labels: Mapping[str, str]) -> tuple[Column[Site], ...]:
    def protection(s: Site) -> tuple[int, int]:
        return (0, 0) if s.does is None else (MODE_RANK.get(s.does.attacks, 0), MODE_RANK.get(s.does.known, 0))

    return (
        Column("name", "Site", lambda s: s.name.lower()),
        Column("state", "State", lambda s: s.health.rank if s.health else 9),
        Column("protection", "Protection", protection, falling=True),
        Column("access", "Access", lambda s: ", ".join(access_of(s, labels)).lower()),
        Column("open", "Open events", lambda s: s.open_groups, falling=True),
        Column("events", "Events in 24 h", lambda s: s.events, falling=True),
    )


def facets_of(rows: list[Site], labels: Mapping[str, str]) -> tuple[Facet[Site], ...]:
    def mode(kind: str) -> Callable[[Site], tuple[str, ...]]:
        return lambda s: (getattr(s.does, kind),) if s.does and getattr(s.does, kind) and not s.own else ()

    def states(s: Site) -> set[str]:
        found = {s.health.key} if s.health else set()
        # it can be unreachable and not examined at once
        return found | ({"not-examined"} if s.examined and s.examined.state == NOT_EXAMINED and not s.own else set())

    reached = sorted({word for row in rows for word in access_of(row, labels)})
    return (
        Facet("state", "State", STATES, states),
        Facet("open", "Events", {"1": "with open ones"}, lambda s: ("1",) if s.open_groups else ()),
        Facet("attacks", "Attacks", MODE_WORDS, mode("attacks")),
        Facet("known", "Private files", MODE_WORDS, mode("known")),
        Facet("limits", "Request limit", MODE_WORDS, mode("limits")),
        Facet("countries", "Countries", MODE_WORDS, mode("countries")),
        Facet("access", "Access", {word: word for word in reached}, lambda s: access_of(s, labels)),
        Facet(
            "settings",
            "Settings",
            {"own": "of its own", "default": "the default"},
            lambda s: () if s.own or not s.rule else ("own" if s.own_rule else "default",),
        ),
    )


def _is_default(row: Site) -> bool:
    """The default itself, no site."""
    return row.rule == DEFAULT_HOST and not row.kind


def _text(row: Site) -> str:
    """What the search looks at."""
    r = row.entry
    parts = [
        DEFAULT_LABEL if _is_default(row) else "",
        *row.names,
        row.rule,
        *(getattr(r, "upstreams", None) or [getattr(r, "upstream", "")]),
    ]
    return " ".join([*parts, getattr(r, "cert", ""), getattr(r, "filename", "")])


def _needs_somebody(row: Site) -> int:
    return row.health.rank if row.health and row.health.level in ("bad", "warn") else 9


def _is_no_site(row: Site) -> bool:
    """A file of nginx that surely has no site: no server block, or one that only turns unknown names away."""
    return row.kind == "file" and row.names == ["_"] and not getattr(row.entry, "serves", True) and not row.own


def _has_default(row: Site) -> bool:
    """Whether it is a site that the default decides for. The answer to names that nobody serves is none."""
    return bool(row.kind) and not row.own and not _is_no_site(row) and row.rule == DEFAULT_HOST


def _pinned(row: Site) -> int:
    """This interface stays on top, the block for any other name and the default at the end."""
    return -1 if row.own else 2 if _is_default(row) else 1 if row.name == "_" else 0


async def nginx_context(request: Request) -> tuple[list[Site], dict]:
    """nginx's part of the sites page: the server blocks and what the page says about nginx."""
    files, settings = required_files(request), state(request).settings
    entries = await in_thread(files.entries)
    manual = await in_thread(files.manual_entries)
    # a change that waits for its first answer is recorded too, but there is nothing to report yet
    unsettled = await in_thread(files.unsettled) if not files.applying else None
    host = ui_host(request)
    old, quiet = await in_thread(plan, files, OLD), await in_thread(plan, files, SILENT)
    return await in_thread(blocks_of, files, entries, manual), {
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


def filters_again(request: Request) -> str:
    """After a change of a row: the address with the filters of before, so that they are in it. "" for as it is."""
    if not {"done", "now"} & set(request.query_params):
        return ""
    return before(request, "/sites")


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
        policy_error = f"The protection settings could not be read: {exc}"
    unused = {rule.host: rule for rule in await in_thread(without_site, rules, nginx)}
    other_files = [row.entry for row in rows_of(nginx, rules) if _is_no_site(row)]
    everything = [row for row in rows_of(nginx, rules) if not _is_no_site(row)]
    rows = [row for row in everything if row.kind or row.rule not in unused]  # the others are no sites
    done = await in_thread(effects, request, rules) if rules else {}
    whole = await in_thread(inspection, state(request).store)
    for row in rows:
        row.does = done.get(row.rule)
        row.examined = site_state(whole, row.waf, row.does, own=row.own, in_nginx=bool(row.kind), unread=row.waf_unread)
    try:
        states = await in_thread(site_states, state(request), whole)
        states.fill(rows)
    except sqlite3.Error as exc:  # nginx and the modes can be managed without them
        log.warning("cannot read the state of the sites: %s", exc)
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
        for key, (row, asked_for) in _places(everything, day.by_rule).items():
            row.seen.add(asked_for)
            row.events += day.by_rule[key]["events"]
            row.blocked += day.by_rule[key]["blocked"]
        for key, (row, asked_for) in _places(everything, summary.sites).items():
            row.open.setdefault(asked_for, set()).update(summary.sites[key])
    await in_thread(look, state(request))
    today = datetime.now(ZoneInfo(state(request).settings.tz)).date()
    for row in rows:
        answer = stats.get(row.rule)
        row.learning_error = isinstance(answer, BaseException)
        row.learning = None if row.learning_error else learning(answer)
    labels = context.get("labels", {})
    columns, facets = columns_of(labels), facets_of(rows, labels)
    changed = request.method != "GET" or bool({"done", "now"} & set(request.query_params))
    query = await in_thread(partial(remember, request, "/sites", columns, facets, changed=changed))
    listed = Listing(
        "/sites",
        rows,
        columns,
        facets,
        query,
        tie=lambda s: s.name.lower(),
        text=_text,
        first=_needs_somebody,
        pin=_pinned,
    )
    return await render_async(
        request,
        "sites.html",
        {
            "rows": listed.rows,
            "listed": listed,
            "unused": sorted(unused.values(), key=lambda rule: rule.host.lower()),
            "has_blocks": bool(nginx),
            "other_files": other_files,
            "last_day": {"from": (today - timedelta(days=1)).isoformat(), "to": today.isoformat()},
            "sha256": sha256,
            "modes": MODES,
            "mode_choices": mode_choices,
            "default": DEFAULT_HOST,
            "default_label": DEFAULT_LABEL,
            "with_default": sum(_has_default(row) for row in rows) if nginx else None,
            "message": message,
            "events_error": events_error,
            "open_unknown": bool(events_error) or summary.partial,
            "policy_error": policy_error,
            "has_learning": state(request).tuning.configured,
            "questions": await in_thread(questions, request),
            "t": learning_texts,
            "own_blocked": own_blocked,
            "own_shared": any(Place.of(host).path for host in own),
            "own_site_error": state(request).own_site_error,
            "ui_name": ui_host(request),
            **context,
            **extra,
        },
        status_code=status_code,
    )
