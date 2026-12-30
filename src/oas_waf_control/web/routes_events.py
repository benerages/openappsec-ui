"""Events: list with filters and a detail view."""

from __future__ import annotations

import asyncio
import re
from dataclasses import replace
from datetime import UTC, date, datetime, time, timedelta
from typing import Any, NamedTuple
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse, Response

from .. import open_groups
from ..attack_names import attack_names, with_technical
from ..db import REFERENCE_LEAST, EventFilter, EventGroup, Hide, Store, StoredEvent
from ..events import exception_id
from ..open_groups import (
    cached_scan,
    count_unchecked,
    covered_by,
    covered_groups_page,
    current_hides,
    hidden_groups_page,
    load_hides,
    open_groups_page,
    open_variants_capped,
    split_hidden,
)
from ..policy import DEFAULT_HOST
from ..threads import in_thread
from ..timefmt import fmt_agent_time, parse_agent_time, to_agent_ts
from .common import known_sites, policy_file, render, render_async
from .display import pretty_json
from .exception_views import back_param, quick_form, safe_back, stored_event
from .hide_views import REASON_CHOICES, REASON_LABELS, hide_view, source_hide
from .listing import Chip, Column, Query, Title, remember
from .overview import TASK_GAP
from .refused import refused_by_nginx
from .site_rows import SITES_MAX

router = APIRouter()

PER_PAGE = 50
SCAN_SOURCES = 20  # addresses in the row that puts the scanners together
SCANS_SHOWN = 100  # and paths
DEFAULT_DAYS = 7
ANY_SITE = "*"  # in the filter form; an empty name is that of events without one
SEGMENTS = (("open", "Open", "1"), ("covered", "With exception", "0"), ("hidden", "Hidden", "h"), ("all", "All", ""))
SEGMENT_OF = {value: key for key, _label, value in SEGMENTS if value}
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
OUTCOMES = {"blocked": "Blocked", "detected": "Found, not blocked", "by_exception": "Let through by an exception"}

FOUND_BY = {"model": "the model", "rule": "a rule", "limit": "a limit", "country": "a country", "check": "a self-test"}
# the titles of the single events that sort; what the rows are is known to the database only
COLUMNS: tuple[Column, ...] = tuple(
    Column(key, label, lambda _row: "", falling=key in ("time", "severity"))
    for key, label in (
        ("time", "Time"),
        ("site", "Site"),
        ("source", "Address"),
        ("type", "Attack type"),
        ("severity", "Severity"),
        ("result", "Result"),
    )
)
# what a chip calls a filter
FILTER_LABELS = {
    "host": "Settings",
    "ip": "Address",
    "type": "Attack type",
    "severity": "Severity",
    "action": "Result",
    "found": "Found by",
    "site": "Site",
    "path": "Path",
    "param": "Parameter",
    "itype": "Attack type",
    "asset": "Settings of",
    "start": "Since",
}

DETAIL_FIELDS = [
    ("event_time", "Time"),
    ("http_host", "Site"),
    ("host", "Settings of"),
    ("method", "Method"),
    ("path", "Path"),
    ("query", "Query"),
    ("source_ip", "Address"),
    ("incident_type", "Attack type"),
    ("details", "Details"),
    ("severity", "Severity"),
    ("confidence", "Confidence"),
    ("matched_location", "Matched in"),
    ("matched_parameter", "Parameter"),
    ("matched_sample", "Matched value"),
    ("ref_id", "Reference number"),
]


FIRST_DAY, LAST_DAY = date(2000, 1, 1), date(9998, 12, 31)  # days outside cannot be converted to UTC
MAX_PAGE = 100_000


def _day(value: str, fallback: date) -> date:
    try:
        day = date.fromisoformat(value)
    except ValueError:
        return fallback
    return min(max(day, FIRST_DAY), LAST_DAY)


class Verdict(NamedTuple):
    css: str
    short: str
    long: str


def verdict(e: StoredEvent | EventGroup) -> Verdict:
    """What happened to a request, or to the newest one of a group."""
    action, override, harmless = (
        (e.last_action, e.last_override, False) if isinstance(e, EventGroup) else (e.action, e.override, e.harmless)
    )
    if action == "Prevent":
        by = "blocked by an exception" if override == "Drop" else "blocked"
        return Verdict("blocked", by, by)
    if override == "Accept":
        short = "let through by an exception"
        return Verdict("exception", short, f"{short}, not checked")
    if override == "Ignore" and not e.incident_type:
        return Verdict(
            "exception", "let through by an exception", "not blocked: an exception leaves out what was found"
        )
    if harmless:
        return Verdict("detected", "not blocked", "nothing found, not blocked")
    if isinstance(e, EventGroup) and not (e.incident_type or e.matched_parameter):
        return Verdict("detected", "not blocked", "not blocked")
    return Verdict("detected", "found, not blocked", "found, not blocked")


@router.get("/events")
async def events_page(request: Request, page: int = 1) -> Response:
    q = request.query_params
    settings = request.app.state.settings
    reference, matching = q.get("ref", "").strip(), []
    if reference:  # whatever the dates and other filters are: somebody who was blocked knows only this number
        matching = await in_thread(request.app.state.store.events_by_reference, reference, PER_PAGE)
        if len(matching) == 1:
            rest = urlencode([(k, v) for k, v in q.multi_items() if k != "ref" and v]) or "open=1"
            back = back_param(safe_back(f"/events?{rest}"))
            return RedirectResponse(f"/events/{matching[0]}?back={back}", status_code=303)
    tz = ZoneInfo(settings.tz)
    today = datetime.now(tz).date()
    default_from = today - timedelta(days=DEFAULT_DAYS)
    # a number of another page counts from a moment on, and the list behind it shows the same events
    start = parse_agent_time(q.get("start", ""))
    if start is not None and not FIRST_DAY < start.date() < LAST_DAY:
        start = None
    day_from = start.astimezone(tz).date() if start else _day(q.get("from", ""), default_from)
    day_to = _day(q.get("to", ""), today)
    since = start or datetime.combine(day_from, time.min, tz).astimezone(UTC)
    # Up to today means no end, as for the menu's number: both use one check. Else up to the start of the
    # next day: where the clock is set back at midnight, the last hour of a day comes twice.
    next_day = datetime.combine(day_to + timedelta(days=1), time.min, tz).astimezone(UTC)
    until = None if day_to >= today else next_day - timedelta(milliseconds=1)
    filters = {
        "from": day_from.isoformat(),
        "to": day_to.isoformat(),
        "host": q.get("host", "").strip(),
        "ip": q.get("ip", "").strip(),
        "type": q.get("type", "").strip(),
        "severity": q.get("severity", "") if q.get("severity", "") in SEVERITIES else "",
        "action": q.get("action", "") if q.get("action", "") in OUTCOMES else "",
        "found": q.get("found", "") if q.get("found", "") in FOUND_BY else "",
    }
    if start:
        filters["start"] = to_agent_ts(start)
    if q.get("harmless") == "1":
        filters["harmless"] = "1"  # also the requests in which the agent found nothing
    view = "list" if q.get("view") == "list" or matching else "groups"
    order = Query()
    if view == "list" and not matching:
        order = await in_thread(remember, request, "/events", COLUMNS, ())
        if order.sort:
            filters["sort"] = ("-" if order.falling else "") + order.sort
    if q.get("open") in SEGMENT_OF:
        filters["open"] = q["open"]  # kept in every link, so the grouped view gets it back
    # which groups: "open" without an exception, "covered" with one, "hidden" by a hide, "all"
    segment = SEGMENT_OF.get(filters.get("open", ""), "all") if view != "list" else "all"
    only_open = segment == "open"
    # None: no filter. "asset" is the exact rule; only group links use it, for events without one
    path, param, itype, asset = q.get("path"), q.get("param"), q.get("itype"), q.get("asset")
    sites = [
        s for s in q.getlist("site")[:SITES_MAX] if s != ANY_SITE
    ] or None  # several for a server block with several names
    if filters["host"]:
        asset = None  # a host picked in the filter form wins over "events without a rule"
    exact: dict[str, str | list[str] | None] = {
        "path": path,
        "param": param,
        "itype": itype,
        "asset": asset,
        "site": sites,
    }
    store = request.app.state.store
    page = min(max(page, 1), MAX_PAGE)
    event_filter = EventFilter(
        since=since,
        until=until,
        host=filters["host"],
        source_ip=filters["ip"],
        incident=filters["type"],
        severity=filters["severity"],
        outcome=filters["action"],
        path=path,
        param=param,
        incident_exact=itype,
        host_exact=asset,
        flagged_only="harmless" not in filters,
        sites=tuple(sites) if sites else None,
        found=filters["found"],
        # the menu counts without them too, as does the page with a number since a moment
        without_checks=(view != "list" or start is not None) and filters["found"] != "check",
    )
    by, falling = order.sort or "time", order.falling or not order.sort
    per_page = PER_PAGE
    events, groups = [], []
    exceptions, sha256, policy_unread = None, "", ""
    try:
        snapshot = await in_thread(policy_file(request).read)
        exceptions, sha256 = snapshot.exceptions, snapshot.sha256
    except Exception as exc:  # noqa: BLE001 - show the reason, keep the page usable
        policy_unread = str(exc)
    open_scan: tuple[dict, bool] | None = None  # covered, incomplete: for all groups scanned
    scan_capped = variants_capped = False
    hidden_unchecked = 0  # older groups with a group hide that the check did not look at
    totals = counts = None
    hide_index = await load_hides(store) if view != "list" else None
    scan = split = list_hides = None
    if hide_index is not None and exceptions is not None and (segment != "all" or hide_index.active):
        # every grouped tab: "All" marks the groups that "Hidden" lists, so it needs the check
        # only when a hide is active
        state = request.app.state
        scan = await cached_scan(state.open_lock, state.open_cache, store, event_filter, exceptions, sha256)
        split = split_hidden(scan, hide_index)
    if view == "list":
        list_hides = await load_hides(store)  # for the marks on the rows
    if matching:
        found = await in_thread(store.get_events, matching)
        events, total, page = [found[i] for i in matching if i in found], len(matching), 1
    elif view == "list":
        events, total = await in_thread(store.query_events, event_filter, page, per_page, by, falling)
        if not events and total:  # past the end, for example after old events were removed
            page = -(-total // per_page)
            events, total = await in_thread(store.query_events, event_filter, page, per_page, by, falling)
    elif segment != "all" and scan is not None and split is not None:
        # the same on every tab: the older groups that were not checked, those no group hide covers first
        unchecked, unchecked_all = await count_unchecked(store, event_filter, scan, split)
        hidden_unchecked = max(0, unchecked_all - unchecked)
        if only_open:
            groups, total, totals, _unchecked, page = await open_groups_page(
                store, event_filter, scan, split, unchecked, page, per_page
            )
        elif segment == "covered":
            groups, total, totals, _unchecked, page = covered_groups_page(scan, page, per_page)
        else:
            groups, total, totals, _unchecked, page = hidden_groups_page(split, page, per_page)
        open_scan = (scan.covered, scan.incomplete)
        # Open lists the older groups that count as open after the checked ones; Covered and
        # Hidden leave out every older group, hidden or not, as the check never looked at them
        scan_capped = (unchecked if only_open else unchecked_all) > 0
        variants_capped = open_variants_capped(scan, split)
        counts = {
            "open": len(split.open) + unchecked,
            "covered": len(scan.covered_groups),
            # older groups with a group hide are listed under "Hidden" too, with the other hides
            "hidden": len(split.hidden) + hidden_unchecked,
        }
        counts["all"] = sum(counts.values()) + len(split.scans)
    else:
        groups, total = await in_thread(store.query_groups, event_filter, page, per_page)
        if not groups and total:
            page = -(-total // per_page)
            groups, total = await in_thread(store.query_groups, event_filter, page, per_page)

    scans, scan_sources = split.scans if split is not None and only_open and page == 1 else [], []
    scan_hidden = 0
    if scans:
        keys = [open_groups.group_key(g) for g in scans]
        bounded = replace(event_filter, upto_id=scan.upto if scan else None)
        scan_sources = await in_thread(store.scan_sources, bounded, keys, SCAN_SOURCES + 1)
        # an address that is hidden leaves the list, also while another one asked for the same files
        gone = [s for s in scan_sources if hide_index is not None and s.source_ip in hide_index.sources]
        scan_sources = [s for s in scan_sources if s not in gone]
        scan_hidden = sum(s.requests for s in gone)
    hidden = await in_thread(_just_hidden, store, event_filter, q.get("hidden", ""))

    left_out = event_filter.flagged_only and not matching
    harmless = await in_thread(store.count_harmless, event_filter) if left_out else 0

    checks = await in_thread(store.count_checks, event_filter) if event_filter.without_checks else 0

    # older events are one click away: from the day of the oldest one that matches the filters
    pages = max(1, -(-total // per_page))
    older_from = None
    if (
        not matching and page >= pages and not (segment in ("covered", "hidden") and scan_capped)
    ):  # that check ends before them
        oldest = parse_agent_time(await in_thread(store.oldest_event, event_filter, since) or "")
        if oldest is not None and oldest < since:
            older_from = oldest.astimezone(tz).date().isoformat()

    gaps = []
    for gap in await in_thread(store.gaps, since):
        start_dt, end_dt = parse_agent_time(gap[0]), parse_agent_time(gap[1])
        if start_dt is not None and end_dt is not None and end_dt - start_dt < TASK_GAP:
            continue  # as after an update; the status page has them
        if start_dt is None or until is None or start_dt <= until:
            gaps.append(gap)

    crowdsec = request.app.state.crowdsec
    bans: dict[str, bool | None] = {}
    if crowdsec.configured and events:
        ips = sorted({e.source_ip for e in events if e.source_ip})
        bans = dict(zip(ips, await asyncio.gather(*(crowdsec.is_banned(ip) for ip in ips)), strict=True))

    base = [(k, v) for k, v in filters.items() if v]
    narrowed = [(k, v) for k, v in exact.items() if v is not None]

    def url(params: list[tuple[str, str | list[str]]]) -> str:
        return "/events?" + urlencode(params, doseq=True) if params else "/events"

    view_param = [("view", "list")] if view == "list" else []

    def page_url(n: int) -> str:
        return url([*view_param, *base, *narrowed, ("page", str(n))])

    def days_url(start: str | None) -> str:
        """The same filters from another day on; None: the days the list starts with."""
        days = [("from", start), ("to", filters["to"])] if start else []
        others = [(k, v) for k, v in base if k not in ("from", "to", "start")]
        # the older single events follow on the last page, or on the next one if that is full
        follow = total // per_page + 1
        place = [("page", str(follow))] if start and view == "list" and follow > 1 and by == "time" and falling else []
        return url([*view_param, *days, *others, *narrowed, *place])

    site = [("site", sites)] if sites is not None else []

    def without(*keys: str) -> list[tuple[str, str | list[str]]]:
        """The address with the filters that are set, but these."""
        return [*view_param, *((k, v) for k, v in [*base, *narrowed] if k not in keys)]

    def only_url(key: str, value: str) -> str:
        """The same list with this value of a row as a filter."""
        return url([*without(key), (key, value)])

    titles = {}
    for column in COLUMNS:
        is_sorted = column.key == by
        turned = not falling if is_sorted else column.falling
        sort = ("-" if turned else "") + column.key
        aria = ("descending" if falling else "ascending") if is_sorted else "none"
        titles[column.key] = Title(column.label, url([*without("sort"), ("sort", sort)]), aria)
    orders = [
        (sort, f"{column.label}, {words}")
        for column in COLUMNS
        for sort, words in ((column.key, "rising"), ("-" + column.key, "falling"))
    ]
    searched = bool(reference or any(k in FILTER_LABELS for k, _v in [*base, *narrowed]))
    names: dict[str, dict[str, str]] = {
        "action": OUTCOMES,
        "found": FOUND_BY,
    }
    chips = []
    for key, value in [*base, *narrowed]:
        if key in FILTER_LABELS:
            shown = ", ".join(v or "(none)" for v in value) if isinstance(value, list) else value
            if isinstance(value, str):
                shown = attack_names(value) if key in ("type", "itype") else names.get(key, {}).get(shown, shown)
                shown = fmt_agent_time(value, settings.tz) if key == "start" else shown
            chips.append(Chip(FILTER_LABELS[key], shown, url(without(key))))

    def site_events_url(name: str) -> str:
        """Single events of one site, with the other filters kept."""
        return url([("view", "list"), *base, ("site", name)])

    def source_url(ip: str) -> str:
        """Single events from one source address, with the other filters kept."""
        others = [(k, v) for k, v in base if k != "ip"]
        return url([("view", "list"), *others, ("ip", ip), *site])

    def group_url(g) -> str:
        """Single events of exactly this group: its site, path, attack type and parameter."""
        return url(
            [
                ("view", "list"),
                *base,
                ("site", g.site),
                ("path", g.path),
                ("param", g.matched_parameter),
                ("itype", g.incident_type),
            ]
        )

    sections: list[dict[str, Any]] = []
    if groups:
        if totals is None:
            totals = await in_thread(store.host_totals, event_filter)
        for g in groups:
            if not sections or sections[-1]["host"] != g.site:
                group_count, event_count = totals.get(g.site, (0, 0))
                sections.append(
                    {
                        "host": g.site,
                        "groups": [],
                        "group_count": group_count,
                        "event_count": event_count,
                        "label": site_label(g.site),
                        "events_url": site_events_url(g.site),
                    }
                )
            sections[-1]["groups"].append(g)

    choices = set(await in_thread(known_sites, request)) | set(sites if sites and len(sites) == 1 else ())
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
            ({}, False) if exceptions is None else await in_thread(covered_by, checked, exceptions)
        )
    back = safe_back(f"/events?{request.url.query}")
    hides = await hide_view(store, event_filter, hide_index, scan, split, segment, groups)
    others_base = [(k, v) for k, v in base if k != "open"]
    pane = None  # the first group, shown next to the list
    if groups:
        newest = await in_thread(store.get_event, groups[0].latest_id)
        if newest is not None:
            pane = await in_thread(quick_form, request, newest, groups[0].count, back)
            # the hides this page loaded: their end was checked once already
            pane["source_hide"] = source_hide(hide_index, newest.source_ip) if hide_index else None
    return await render_async(
        request,
        "events.html",
        {
            **hides,
            # the number on the Hidden tab, also in Open's note
            "hidden_count": counts["hidden"] if counts else 0,
            "hidden_unchecked": hidden_unchecked,
            "hidden_url": url([*others_base, ("open", "h"), *narrowed]),
            "back": back,
            "back_q": back_param(back),
            "saved": q.get("saved", ""),
            "just_hidden": hidden,
            "scans": scans,
            "scan_events": sum(g.count for g in scans) - scan_hidden,
            "scan_paths": len({g.path for g in scans}),
            "scan_sources": scan_sources[:SCAN_SOURCES],
            "more_scan_sources": len(scan_sources) > SCAN_SOURCES,
            "scans_shown": SCANS_SHOWN,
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
                    url([*others_base, *([("open", value)] if value else []), *narrowed]),
                    counts[key] if counts else total if key == segment else None,
                )
                for key, label, value in SEGMENTS
            ],
            "only_open": only_open,
            "open_not_applied": segment != "all" and exceptions is None,
            "scan_capped": scan_capped,
            "variants_capped": variants_capped,
            "variant_limit": open_groups.VARIANT_LIMIT,
            "open_scan_limit": open_groups.OPEN_SCAN_LIMIT,
            "policy_unread": policy_unread,
            "view": view,
            "exact": exact,
            "group_url": group_url,
            "source_url": source_url,
            "pane": pane,
            "event_hide": list_hides.for_event if list_hides else None,
            "filtered": [
                attack_names(filters[k]) if k == "type" else names.get(k, {}).get(filters[k], filters[k])
                for k in ("host", "ip", "type", "severity", "action", "found")
                if filters[k]
            ],
            "chips": chips,
            "titles": titles,
            "orders": orders,
            "order": ("-" if falling else "") + by,
            "by_time": by == "time" and falling,
            "only_url": only_url,
            "found_by": FOUND_BY,
            "outcomes": OUTCOMES,
            "advanced": any(filters[k] for k in ("type", "severity", "action", "found")),
            "grouped_url": url([*base, *narrowed]),
            "list_url": url([("view", "list"), *base, *narrowed]),
            "clear_url": url(without(*FILTER_LABELS)),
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
            "checks": checks,
            "checks_url": url(
                [("view", "list"), *[(k, v) for k, v in base if k != "open"], *narrowed, ("found", "check")]
            ),
            "refused": await in_thread(refused_by_nginx, request, sites or [])
            if searched and not (events or groups or scans)
            else None,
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
            "reference": reference,  # of no event or several, else the page would be the one of the event
            "matching": len(matching),
            "reference_least": REFERENCE_LEAST,
            "site_choices": sorted(choices),
            "severities": SEVERITIES,
            "gaps": gaps,
            "show_bans": crowdsec.configured and view == "list",
            "crowdsec_error": crowdsec.last_error if None in bans.values() else "",
            "bans": bans,
            "verdict": verdict,
        },
    )


def _just_hidden(store: Store, event_filter: EventFilter, hide_id: str) -> tuple[Hide, int] | None:
    """The source address that was hidden a moment ago, and how many events that is; for the notice."""
    hide = store.get_hide(int(hide_id)) if re.fullmatch("[0-9]{1,18}", hide_id) else None
    if hide is None or hide.kind != "source" or hide.expired:
        return None
    return hide, store.count_by_source(event_filter, [hide.source_ip]).get(hide.source_ip, 0)


def site_label(site: str) -> str:
    return "No name" if site in ("", DEFAULT_HOST) else site


@router.get("/events/{event_id}/pane")
def event_pane(request: Request, event_id: int, back: str = "", n: int = 0) -> Response:
    """The part next to the event list, for the group the user picked."""
    event = stored_event(request, event_id)
    pane = quick_form(request, event, n, safe_back(back))
    pane["source_hide"] = source_hide(current_hides(request.app.state.store), event.source_ip)
    return render(
        request,
        "_event_pane.html",
        {"pane": pane, "verdict": verdict, "reason_labels": REASON_LABELS, "reason_choices": REASON_CHOICES},
    )


@router.get("/events/{event_id}")
def event_detail(
    request: Request, event_id: int, back: str = "", n: int = 0, saved: str = "", deleted: str = ""
) -> Response:
    """`saved`: the exception that was just made from this event; `deleted`: "1" if it was just taken back."""
    event = stored_event(request, event_id)
    raw = pretty_json(event.raw)
    fields = [
        (label, with_technical(value) if key == "incident_type" else value)
        for key, label in DETAIL_FIELDS
        if (value := getattr(event, key))
    ]
    fields = [
        (label, "the default" if (label, value) == ("Settings of", DEFAULT_HOST) else value) for label, value in fields
    ]
    pane = quick_form(request, event, n, safe_back(back))
    pane["source_hide"] = source_hide(current_hides(request.app.state.store), event.source_ip)
    return render(
        request,
        "event_detail.html",
        {
            "event": event,
            "fields": fields,
            "raw": raw,
            "verdict": verdict,
            "pane": pane,
            "reason_labels": REASON_LABELS,
            "reason_choices": REASON_CHOICES,
            "back": safe_back(back),
            "saved": next((x for x in pane["existing"] if saved and x["name"] == saved), None),
            "met": request.app.state.store.count_by_exception(exception_id(saved)) if saved else 0,
            "deleted": deleted == "1",
        },
    )
