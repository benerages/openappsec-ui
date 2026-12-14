"""Events: list with filters and a detail view."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, date, datetime, time, timedelta
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from ..db import EventFilter
from ..exception_builder import MatchBudget
from ..policy import DEFAULT_HOST, PolicyException
from ..timefmt import parse_agent_time
from .common import in_thread, policy_exceptions, policy_hosts, render, render_async
from .routes_exceptions import back_param, covering_details, safe_back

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
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
ACTIONS = {"blocked": "Prevent", "detected": "Detect"}

DETAIL_FIELDS = [
    ("event_time", "Time"),
    ("host", "Rule (asset)"),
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


def _day(value: str, fallback: date) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError:
        return fallback


def action_label(action: str) -> str:
    return "blocked" if action == "Prevent" else "detected"


@router.get("/events")
async def events_page(request: Request, page: int = 1) -> Response:
    q = request.query_params
    settings = request.app.state.settings
    tz = ZoneInfo(settings.tz)
    today = datetime.now(tz).date()
    day_from = _day(q.get("from", ""), today - timedelta(days=DEFAULT_DAYS))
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
    view = "list" if q.get("view") == "list" else "groups"
    if q.get("open") == "1":
        filters["open"] = "1"  # kept in every link, so the grouped view gets it back
    only_open = view != "list" and "open" in filters
    # None: no filter. "asset" is the exact rule; only group links use it, for events without one
    exact = {"path": q.get("path"), "param": q.get("param"), "itype": q.get("itype"), "asset": q.get("asset"),
             "site": q.get("site")}
    if filters["host"]:
        exact["asset"] = None  # a host picked in the filter form wins over "events without a rule"
    store = request.app.state.store
    page = max(page, 1)
    event_filter = EventFilter(
        since=since, until=until, host=filters["host"], source_ip=filters["ip"], incident=filters["type"],
        severity=filters["severity"], action=ACTIONS.get(filters["action"], ""),
        path=exact["path"], param=exact["param"], incident_exact=exact["itype"], host_exact=exact["asset"], site=exact["site"])
    per_page = PER_PAGE
    events, groups = [], []
    exceptions, policy_unread = await in_thread(policy_exceptions, request)
    open_scan: tuple[dict, bool] | None = None  # covered, incomplete: for all groups scanned
    scan_capped = variants_capped = False
    totals = None
    if view == "list":
        events, total = await in_thread(store.query_events, event_filter, page, per_page)
    elif only_open and exceptions is not None:
        groups, total, totals, open_scan, scan_capped, variants_capped, page = await _open_groups(
            store, event_filter, exceptions, page, per_page)
    else:
        groups, total = await in_thread(store.query_groups, event_filter, page, per_page)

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
        return "/events?" + urlencode(params) if params else "/events"

    view_param = [("view", "list")] if view == "list" else []

    def page_url(n: int) -> str:
        return url([*view_param, *base, *narrowed, ("page", str(n))])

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
        return url([("view", "list"), *others, host, ("path", g.path),
                    ("param", g.matched_parameter), ("itype", g.incident_type), *site])

    sections = []
    if groups:
        if totals is None:
            totals = await in_thread(store.host_totals, event_filter)
        for g in groups:
            if not sections or sections[-1]["host"] != g.host:
                group_count, event_count = totals.get(g.host, (0, 0))
                sections.append({
                    "host": g.host, "groups": [], "group_count": group_count, "event_count": event_count,
                    "label": host_label(g.host), "events_url": host_events_url(g.host)})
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
        covered, match_incomplete = (({}, False) if exceptions is None
                                     else await in_thread(_covered, checked, exceptions))
    back = safe_back(f"/events?{request.url.query}")
    return await render_async(request, "events.html", {
        "back_q": back_param(back),
        "saved": q.get("saved", ""),
        "events": events,
        "groups": groups,
        "sections": sections,
        "covered": covered,
        "match_incomplete": match_incomplete,
        "only_open": only_open,
        "open_not_applied": only_open and exceptions is None,
        "scan_capped": scan_capped,
        "variants_capped": variants_capped,
        "variant_limit": VARIANT_LIMIT,
        "open_scan_limit": OPEN_SCAN_LIMIT,
        "policy_unread": policy_unread,
        "view": view,
        "exact": exact,
        "group_url": group_url,
        "grouped_url": url([*base, *narrowed]),
        "list_url": url([("view", "list"), *base, *narrowed]),
        "clear_url": url([*view_param, *base]),
        "total": total,
        "page": page,
        "pages": max(1, -(-total // PER_PAGE)),
        "prev_url": page_url(page - 1) if page > 1 else "",
        "next_url": page_url(page + 1) if page * PER_PAGE < total else "",
        "filters": filters,
        "hosts": hosts,
        "severities": SEVERITIES,
        "gaps": gaps,
        "show_bans": crowdsec.configured and view == "list",
        "bans": bans,
        "action_label": action_label,
    })


def host_label(host: str) -> str:
    if host == DEFAULT_HOST:
        return "Default rule (Any)"
    return host or "No rule"


async def _open_groups(store, event_filter, exceptions, page: int, per_page: int):
    """The page of groups for "Only without exception".

    The newest OPEN_SCAN_LIMIT groups are checked: a group is hidden only when every one of its
    variants was checked and matches an exception. They come first, in the usual host order;
    older groups follow unchecked, newest first, so nothing is hidden without a check.
    Returns groups, total, host totals, (covered, incomplete), scan_capped, variants_capped, page.
    """
    scanned, scanned_total = await in_thread(store.query_groups, event_filter, 1, OPEN_SCAN_LIMIT, "recent")
    unchecked = scanned_total - len(scanned)
    keys = [(g.host, g.path, g.incident_type, g.matched_parameter) for g in scanned]
    variants = await in_thread(store.group_variants, event_filter, VARIANT_LIMIT, keys)
    members = {id(g): variants.get(key, ([g.latest_id], 1)) for g, key in zip(scanned, keys, strict=True)}
    loaded = await in_thread(store.get_events, sorted({i for ids, _n in members.values() for i in ids}))
    covered_all, incomplete = await in_thread(_covered, list(loaded.values()), exceptions, OPEN_BUDGET_SECONDS)

    def is_open(g) -> bool:
        ids, count = members[id(g)]
        return count > len(ids) or not all(covered_all.get(i) for i in ids)

    checked_open = _by_host([g for g in scanned if is_open(g)])
    if unchecked:
        # count again, by key: groups that arrived since the scan are unchecked too
        _none, unchecked = await in_thread(store.query_groups, event_filter, 1, 0, "recent", 0, keys)
    total = len(checked_open) + unchecked
    # saving an exception from the last page can leave that page empty: show the last one
    page = min(page, max(1, -(-total // per_page)))
    start, end = (page - 1) * per_page, page * per_page
    groups = checked_open[start:end]
    if end > len(checked_open) and unchecked:
        # the unchecked groups are those not scanned, wherever new events have moved them since
        skip = max(0, start - len(checked_open))
        more, _n = await in_thread(store.query_groups, event_filter, 1, end - max(start, len(checked_open)),
                                   "recent", skip, keys)
        groups = groups + more

    totals: dict[str, tuple[int, int]] = {}

    def add(host: str, n_groups: int, n_events: int) -> None:
        old_groups, old_events = totals.get(host, (0, 0))
        totals[host] = (old_groups + n_groups, old_events + n_events)

    for g in checked_open:
        add(g.host, 1, g.count)
    if unchecked:
        # the groups not scanned, counted by key: events added to a hidden group meanwhile stay out
        for host, (n_groups, n_events) in (await in_thread(store.host_totals, event_filter, keys)).items():
            add(host, n_groups, n_events)
    variants_capped = any(count > len(ids) for ids, count in members.values())
    return groups, total, totals, (covered_all, incomplete), unchecked > 0, variants_capped, page


def _by_host(groups: list) -> list:
    """Groups in the grouped view's order: the host with the newest group first, the groups of
    a host together, the most recently seen first. Expects groups newest first."""
    host_last: dict[str, str] = {}
    for g in groups:
        host_last.setdefault(g.host, g.last_seen)
    rank = {host: i for i, host in enumerate(host_last)}
    return sorted(groups, key=lambda g: rank[g.host])  # stable: keeps newest first per host


def _covered(events, exceptions: list[PolicyException],
             seconds: float | None = None) -> tuple[dict[int, list[dict[str, str]]], bool]:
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


@router.get("/events/{event_id}")
def event_detail(request: Request, event_id: int, back: str = "") -> Response:
    event = request.app.state.store.get_event(event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Event not found")
    try:
        raw = json.dumps(json.loads(event.raw), indent=2, ensure_ascii=False)
    except (ValueError, TypeError):
        raw = event.raw
    fields = [(label, getattr(event, key)) for key, label in DETAIL_FIELDS]
    return render(request, "event_detail.html", {
        "event": event, "fields": fields, "raw": raw, "action_label": action_label,
        "back": safe_back(back), "back_q": back_param(safe_back(back)),
    })
