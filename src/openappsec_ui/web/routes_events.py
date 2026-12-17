"""Events: list with filters and a detail view."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Request
from fastapi.responses import Response

from ..db import EventFilter, EventGroup
from ..exception_builder import MatchBudget
from ..policy import DEFAULT_HOST, PolicyException
from ..timefmt import parse_agent_time
from .common import in_thread, policy_exceptions, policy_hosts, render, render_async
from .routes_exceptions import back_param, covering_details, quick_form, safe_back, stored_event

router = APIRouter()

PER_PAGE = 50
# "Only without exception" checks every group on the server: at most this many groups, the
# newest first, and for at most this long in total
OPEN_SCAN_LIMIT = 2000
OPEN_BUDGET_SECONDS = 2.0
# a group counts as covered only if every variant (site, source address, value) is; groups with
# more variants are judged by their newest ones
VARIANT_LIMIT = 50
DEFAULT_DAYS = 7
SITES_MAX = 200  # site names in one address
SEGMENTS = (("open", "Open", "1"), ("covered", "Covered", "0"), ("all", "All", ""))
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
ACTIONS = {"blocked": "Prevent", "detected": "Detect"}

DETAIL_FIELDS = [
    ("event_time", "Time"),
    ("host", "Rule"),
    ("http_host", "Host header"),
    ("method", "Method"),
    ("path", "Path"),
    ("query", "Query"),
    ("source_ip", "Source IP"),
    ("incident_type", "Attack type"),
    ("severity", "Severity"),
    ("action", "Action"),
    ("confidence", "Confidence"),
    ("matched_location", "Matched in"),
    ("matched_parameter", "Parameter"),
    ("matched_sample", "Matched value"),
    ("ref_id", "Reference ID"),
]


FIRST_DAY, LAST_DAY = date(2000, 1, 1), date(9998, 12, 31)  # days outside cannot be converted to UTC
MAX_PAGE = 100_000


def _day(value: str, fallback: date) -> date:
    try:
        day = date.fromisoformat(value)
    except ValueError:
        return fallback
    return min(max(day, FIRST_DAY), LAST_DAY)


def action_label(action: str) -> str:
    return "blocked" if action == "Prevent" else "detected"


@router.get("/events")
async def events_page(request: Request, page: int = 1) -> Response:
    q = request.query_params
    settings = request.app.state.settings
    tz = ZoneInfo(settings.tz)
    today = datetime.now(tz).date()
    default_from = today - timedelta(days=DEFAULT_DAYS)
    day_from = _day(q.get("from", ""), default_from)
    day_to = _day(q.get("to", ""), today)
    since = datetime.combine(day_from, time.min, tz).astimezone(UTC)
    until = datetime.combine(day_to, time.max, tz).astimezone(UTC)
    filters = {
        "from": day_from.isoformat(),
        "to": day_to.isoformat(),
        "host": q.get("host", "").strip(),
        "ip": q.get("ip", "").strip(),
        "type": q.get("type", "").strip(),
        "severity": q.get("severity", "") if q.get("severity", "") in SEVERITIES else "",
        "action": q.get("action", "") if q.get("action", "") in ACTIONS else "",
    }
    if q.get("harmless") == "1":
        filters["harmless"] = "1"  # also the requests in which the agent found nothing
    view = "list" if q.get("view") == "list" else "groups"
    if q.get("open") in ("1", "0"):
        filters["open"] = q["open"]  # kept in every link, so the grouped view gets it back
    # which groups: "open" without an exception, "covered" with one, "all"
    segment = {"1": "open", "0": "covered"}.get(filters.get("open", ""), "all") if view != "list" else "all"
    only_open = segment == "open"
    # None: no filter. "asset" is the exact rule; only group links use it, for events without one
    exact = {
        "path": q.get("path"),
        "param": q.get("param"),
        "itype": q.get("itype"),
        "asset": q.get("asset"),
        "site": q.getlist("site")[:SITES_MAX] or None,
    }  # several for a server block with several names
    if filters["host"]:
        exact["asset"] = None  # a host picked in the filter form wins over "events without a rule"
    store = request.app.state.store
    page = min(max(page, 1), MAX_PAGE)
    event_filter = EventFilter(
        since=since,
        until=until,
        host=filters["host"],
        source_ip=filters["ip"],
        incident=filters["type"],
        severity=filters["severity"],
        action=ACTIONS.get(filters["action"], ""),
        path=exact["path"],
        param=exact["param"],
        incident_exact=exact["itype"],
        host_exact=exact["asset"],
        flagged_only="harmless" not in filters,
        sites=tuple(exact["site"]) if exact["site"] else None,
    )
    per_page = PER_PAGE
    events, groups = [], []
    exceptions, policy_unread = await in_thread(policy_exceptions, request)
    open_scan: tuple[dict, bool] | None = None  # covered, incomplete: for all groups scanned
    scan_capped = variants_capped = False
    totals = counts = None
    if view == "list":
        events, total = await in_thread(store.query_events, event_filter, page, per_page)
    elif segment != "all" and exceptions is not None:
        select = _open_groups if only_open else _covered_groups
        groups, total, totals, scan, page = await select(store, event_filter, exceptions, page, per_page)
        open_scan = (scan.covered, scan.incomplete)
        scan_capped, variants_capped = scan.unchecked > 0, scan.variants_capped
        counts = {"open": len(scan.open) + scan.unchecked, "covered": len(scan.hidden)}
        counts["all"] = sum(counts.values())
    else:
        groups, total = await in_thread(store.query_groups, event_filter, page, per_page)

    harmless = await in_thread(store.count_harmless, event_filter) if event_filter.flagged_only else 0

    # older events are one click away: from the day of the oldest one that matches the filters
    pages = max(1, -(-total // per_page))
    older_from = None
    if page >= pages and not (segment == "covered" and scan_capped):  # that check ends before them
        oldest = parse_agent_time(await in_thread(store.oldest_event, event_filter, since) or "")
        if oldest is not None and oldest < since:
            older_from = oldest.astimezone(tz).date().isoformat()

    gaps = []
    for start, end in await in_thread(store.gaps, since):
        start_dt = parse_agent_time(start)
        if start_dt is None or start_dt <= until:
            gaps.append((start, end))

    crowdsec = request.app.state.crowdsec
    bans: dict[str, bool | None] = {}
    if crowdsec.configured and events:
        ips = sorted({e.source_ip for e in events if e.source_ip})
        bans = dict(zip(ips, await asyncio.gather(*(crowdsec.is_banned(ip) for ip in ips)), strict=True))

    base = [(k, v) for k, v in filters.items() if v]
    narrowed = [(k, v) for k, v in exact.items() if v is not None]

    def url(params: list[tuple[str, str]]) -> str:
        return "/events?" + urlencode(params, doseq=True) if params else "/events"

    view_param = [("view", "list")] if view == "list" else []

    def page_url(n: int) -> str:
        return url([*view_param, *base, *narrowed, ("page", str(n))])

    def days_url(start: str | None) -> str:
        """The same filters from another day on; None: the days the list starts with."""
        days = [("from", start), ("to", filters["to"])] if start else []
        others = [(k, v) for k, v in base if k not in ("from", "to")]
        # the older single events follow on the last page, or on the next one if that is full
        follow = total // per_page + 1
        place = [("page", str(follow))] if start and view == "list" and follow > 1 else []
        return url([*view_param, *days, *others, *narrowed, *place])

    site = [("site", exact["site"])] if exact["site"] is not None else []

    def host_events_url(host: str) -> str:
        """Single events of one host (rule), with the other filters kept."""
        others = [(k, v) for k, v in base if k != "host"]
        return url([("view", "list"), *others, ("host", host) if host else ("asset", ""), *site])

    def group_url(g) -> str:
        """Single events of exactly this group: its host, path, attack type and parameter."""
        others = [(k, v) for k, v in base if k != "host"]
        # an empty host filter means "any host", so a group without one is matched exactly
        host = ("host", g.host) if g.host else ("asset", "")
        return url(
            [
                ("view", "list"),
                *others,
                host,
                ("path", g.path),
                ("param", g.matched_parameter),
                ("itype", g.incident_type),
                *site,
            ]
        )

    sections = []
    if groups:
        if totals is None:
            totals = await in_thread(store.host_totals, event_filter)
        for g in groups:
            if not sections or sections[-1]["host"] != g.host:
                group_count, event_count = totals.get(g.host, (0, 0))
                sections.append(
                    {
                        "host": g.host,
                        "groups": [],
                        "group_count": group_count,
                        "event_count": event_count,
                        "label": host_label(g.host),
                        "events_url": host_events_url(g.host),
                    }
                )
            sections[-1]["groups"].append(g)

    hosts, _err = await in_thread(policy_hosts, request)
    if open_scan is not None:
        covered_all, match_incomplete = open_scan
        covered = {g.latest_id: covered_all.get(g.latest_id, []) for g in groups}
    else:
        if groups:
            latest = await in_thread(store.get_events, [g.latest_id for g in groups])
            checked = [latest[g.latest_id] for g in groups if g.latest_id in latest]
        else:
            checked = events
        # policy patterns run against logged request data: keep that work off the event loop
        covered, match_incomplete = (
            ({}, False) if exceptions is None else await in_thread(_covered, checked, exceptions)
        )
    back = safe_back(f"/events?{request.url.query}")
    pane = None  # the first group, shown next to the list
    if groups:
        newest = await in_thread(store.get_event, groups[0].latest_id)
        if newest is not None:
            pane = await in_thread(quick_form, request, newest, groups[0].count, back)
    return await render_async(
        request,
        "events.html",
        {
            "back_q": back_param(back),
            "saved": q.get("saved", ""),
            "events": events,
            "groups": groups,
            "sections": sections,
            "covered": covered,
            "match_incomplete": match_incomplete,
            "segment": segment,
            "segments": [
                (
                    key,
                    label,
                    url([*[(k, v) for k, v in base if k != "open"], *([("open", value)] if value else []), *narrowed]),
                    counts[key] if counts else total if key == segment else None,
                )
                for key, label, value in SEGMENTS
            ],
            "only_open": only_open,
            "open_not_applied": segment != "all" and exceptions is None,
            "scan_capped": scan_capped,
            "variants_capped": variants_capped,
            "variant_limit": VARIANT_LIMIT,
            "open_scan_limit": OPEN_SCAN_LIMIT,
            "policy_unread": policy_unread,
            "view": view,
            "exact": exact,
            "group_url": group_url,
            "pane": pane,
            "advanced": any(filters[k] for k in ("type", "severity", "action")),
            "grouped_url": url([*base, *narrowed]),
            "list_url": url([("view", "list"), *base, *narrowed]),
            "clear_url": url([*view_param, *base]),
            "total": total,
            "harmless": harmless,
            # the list with them is the one of all groups: an exception matches them, so they are not open
            "harmless_url": url(
                [
                    *view_param,
                    *[(k, v) for k, v in base if k not in ("harmless", "open")],
                    *([("harmless", "1")] if harmless else []),
                    *narrowed,
                ]
            ),
            "page": page,
            "pages": pages,
            "older_url": days_url(older_from) if older_from else "",
            "recent_url": "" if (day_from, day_to) == (default_from, today) else days_url(None),
            "days": DEFAULT_DAYS,
            "day_from": day_from,
            "day_to": day_to,
            "prev_url": page_url(page - 1) if page > 1 else "",
            "next_url": page_url(page + 1) if page * PER_PAGE < total else "",
            "filters": filters,
            "hosts": hosts,
            "severities": SEVERITIES,
            "gaps": gaps,
            "show_bans": crowdsec.configured and view == "list",
            "crowdsec_error": crowdsec.last_error if None in bans.values() else "",
            "bans": bans,
            "action_label": action_label,
        },
    )


def host_label(host: str) -> str:
    if host == DEFAULT_HOST:
        return "Default rule (Any)"
    return host or "No rule"


@dataclass
class Scan:
    """The newest OPEN_SCAN_LIMIT groups, split by whether the policy's exceptions cover them. A
    group is covered only when every one of its variants was checked and matches an exception."""

    open: list[EventGroup]  # newest first
    hidden: list[EventGroup]
    unchecked: int  # older groups that were not looked at
    keys: list[tuple[str, str, str, str]]  # of the groups that were
    covered: dict[int, list[dict[str, str]]]  # event id -> exceptions
    incomplete: bool
    variants_capped: bool
    sites: dict[int, set[tuple[str, str]]]  # latest id of an open group -> (site, rule) of its open events


async def scan_groups(store, event_filter: EventFilter, exceptions: list[PolicyException]) -> Scan:
    scanned, total = await in_thread(store.query_groups, event_filter, 1, OPEN_SCAN_LIMIT, "recent")
    keys = [(g.host, g.path, g.incident_type, g.matched_parameter) for g in scanned]
    variants = await in_thread(store.group_variants, event_filter, VARIANT_LIMIT, keys)
    members = {g.latest_id: variants.get(key, ([g.latest_id], 1)) for g, key in zip(scanned, keys, strict=True)}
    loaded = await in_thread(store.events_for_matching, sorted({i for ids, _n in members.values() for i in ids}))
    covered, incomplete = await in_thread(_covered, list(loaded.values()), exceptions, OPEN_BUDGET_SECONDS)
    open_groups, hidden, sites = [], [], {}
    for g in scanned:
        ids, count = members[g.latest_id]
        uncovered = [i for i in ids if not covered.get(i)]
        if uncovered or count > len(ids):
            open_groups.append(g)
            events = [loaded[i] for i in uncovered if i in loaded]
            sites[g.latest_id] = {(e.http_host or e.host, e.host) for e in events} or {(g.http_host or g.host, g.host)}
        else:
            hidden.append(g)
    return Scan(
        open_groups,
        hidden,
        total - len(scanned),
        keys,
        covered,
        incomplete,
        any(count > len(ids) for ids, count in members.values()),
        sites,
    )


async def _open_groups(store, event_filter, exceptions, page: int, per_page: int):
    """The page of groups for "Open": those without an exception.

    The checked groups come first, in the usual host order; older groups follow unchecked, newest
    first, so nothing is hidden without a check. Returns groups, total, host totals, scan, page.
    """
    scan = await scan_groups(store, event_filter, exceptions)
    checked_open = _by_host(scan.open)
    if scan.unchecked:
        # count again, by key: groups that arrived since the scan are unchecked too
        _none, scan.unchecked = await in_thread(store.query_groups, event_filter, 1, 0, "recent", 0, scan.keys)
    total = len(checked_open) + scan.unchecked
    # saving an exception from the last page can leave that page empty: show the last one
    page = min(page, max(1, -(-total // per_page)))
    start, end = (page - 1) * per_page, page * per_page
    groups = checked_open[start:end]
    if end > len(checked_open) and scan.unchecked:
        # the unchecked groups are those not scanned, wherever new events have moved them since
        skip = max(0, start - len(checked_open))
        more, _n = await in_thread(
            store.query_groups, event_filter, 1, end - max(start, len(checked_open)), "recent", skip, scan.keys
        )
        groups = groups + more

    totals = _host_totals(checked_open)
    if scan.unchecked:
        # the groups not scanned, counted by key: events added to a hidden group meanwhile stay out
        for host, (n_groups, n_events) in (await in_thread(store.host_totals, event_filter, scan.keys)).items():
            old_groups, old_events = totals.get(host, (0, 0))
            totals[host] = (old_groups + n_groups, old_events + n_events)
    return groups, total, totals, scan, page


async def _covered_groups(store, event_filter, exceptions, page: int, per_page: int):
    """The page of groups for "Covered": those whose events all match an exception."""
    scan = await scan_groups(store, event_filter, exceptions)
    hidden = _by_host(scan.hidden)
    page = min(page, max(1, -(-len(hidden) // per_page)))
    return hidden[(page - 1) * per_page : page * per_page], len(hidden), _host_totals(hidden), scan, page


def _host_totals(groups: list[EventGroup]) -> dict[str, tuple[int, int]]:
    """Host -> number of groups and of events."""
    totals: dict[str, tuple[int, int]] = {}
    for g in groups:
        n_groups, n_events = totals.get(g.host, (0, 0))
        totals[g.host] = (n_groups + 1, n_events + g.count)
    return totals


def _by_host(groups: list) -> list:
    """Groups in the grouped view's order: the host with the newest group first, the groups of
    a host together, the most recently seen first. Expects groups newest first."""
    host_last: dict[str, str] = {}
    for g in groups:
        host_last.setdefault(g.host, g.last_seen)
    rank = {host: i for i, host in enumerate(host_last)}
    return sorted(groups, key=lambda g: rank[g.host])  # stable: keeps newest first per host


def _covered(
    events, exceptions: list[PolicyException], seconds: float | None = None
) -> tuple[dict[int, list[dict[str, str]]], bool]:
    """Event id -> the exceptions that match it, with action and scope; and whether some
    match could not be decided (a pattern took too long, or the budget ran out). The budget
    starts here, in the worker thread, not while the call waits for one."""
    budget = MatchBudget() if seconds is None else MatchBudget(seconds)
    covered = {}
    for e in events:
        if budget.exhausted:
            break
        covered[e.id] = covering_details(e, exceptions, budget)
    return covered, budget.incomplete


@router.get("/events/{event_id}/pane")
def event_pane(request: Request, event_id: int, back: str = "", n: int = 0) -> Response:
    """The part next to the event list, for the group the user picked."""
    return render(
        request,
        "_event_pane.html",
        {
            "pane": quick_form(request, stored_event(request, event_id), n, safe_back(back)),
            "action_label": action_label,
        },
    )


@router.get("/events/{event_id}")
def event_detail(request: Request, event_id: int, back: str = "", n: int = 0) -> Response:
    event = stored_event(request, event_id)
    try:
        raw = json.dumps(json.loads(event.raw), indent=2, ensure_ascii=False)
    except (ValueError, TypeError):
        raw = event.raw
    fields = [(label, getattr(event, key)) for key, label in DETAIL_FIELDS]
    return render(
        request,
        "event_detail.html",
        {
            "event": event,
            "fields": fields,
            "raw": raw,
            "action_label": action_label,
            "pane": quick_form(request, event, n, safe_back(back)),
            "back": safe_back(back),
        },
    )
