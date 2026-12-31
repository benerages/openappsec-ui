"""The overview (start page). What it shows is put together in overview.py."""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response

from ..app_state import AppState, state
from ..audit import did
from ..closed_messages import NOBODY_TOLD, OPEN, PAST, Closed
from ..csrf import verify_csrf
from ..db import OverviewEvents, Unexamined
from ..policy import HostRule, PolicySnapshot
from ..protection import Effective
from ..protection_state import answered_with_503, inspection
from ..site_problems import NO_START
from ..threads import in_thread
from ..traffic import NO_LOGS, READING
from . import overview, overview_texts
from .common import effects, nginx_texts, open_to_everybody, policy_file, render_async
from .first_steps import close, first_steps
from .open_events import default_since, open_summary
from .overview import Overview, Todo
from .overview_charts import RANGES, kept_answers
from .overview_hidden import hidden_sites, hide
from .own_rule import own_names
from .site_states import Tile, tiles, traffic_status

log = logging.getLogger(__name__)

router = APIRouter()

CHOOSE = "/dashboard/sites"
MOST_SITES = 5000  # of a form
COOKIE = "oas_sites"  # set by app.js: whether the sites are folded out


@router.post("/dashboard/steps/close")
def close_steps(request: Request, csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    close(state(request))
    return RedirectResponse("/dashboard", status_code=303)


def _sites(
    app: AppState,
    rules: list[HostRule],
    does: Mapping[str, Effective],
    by_site: Mapping[str, int],
    events: OverviewEvents,
) -> list[Tile]:
    """Without this interface: whoever sees the page knows that it runs, and it is never examined."""
    own = own_names(app)
    found = tiles(app, rules, does, by_site, events.sites)
    return [site for site in found if not site.row.own and own.isdisjoint(n.lower() for n in site.row.names)]


@router.get(CHOOSE)
async def choose_sites(request: Request) -> Response:
    """Which sites count on the overview."""
    app, now = state(request), datetime.now(UTC)
    since = overview.first_slot(now)
    events = await in_thread(kept_answers(request).get, ("overview", since), lambda: app.store.overview_events(since))
    by_site = await in_thread(app.store.traffic_by_site, since) if app.settings.nginx_log_dir else {}
    rules: list[HostRule] = []
    try:
        rules = (await in_thread(policy_file(request).read)).rules
    except Exception as exc:  # noqa: BLE001 - the choice does not depend on it
        log.debug("the policy could not be read: %s", exc)
    found = await in_thread(_sites, app, rules, {}, by_site, events)
    context = {
        "sites": sorted(found, key=lambda site: site.name.lower()),
        "hidden": await in_thread(hidden_sites, app.store),
        "is_counted": bool(app.settings.nginx_log_dir),
        "t": overview_texts,
    }
    return await render_async(request, "overview_sites.html", context)


@router.post(CHOOSE)
def save_sites(
    request: Request, site: list[str] = Form([]), shown: list[str] = Form([]), csrf: str | None = Form(None)
) -> Response:
    """`site`: those that the form had, so one that came since stays as it is. `shown`: those with a tick."""
    verify_csrf(request, csrf)
    asked = {name.lower() for name in site[:MOST_SITES]}
    ticked = {name.lower() for name in shown[:MOST_SITES]}
    store = state(request).store
    before = hidden_sites(store)
    after = (before - asked) | (asked - ticked)
    if after != before:
        hide(store, after)
        hid, back = sorted(after - before), sorted(before - after)
        did(request, [f"hidden: {name}" for name in hid] + [f"shown again: {name}" for name in back])
    return RedirectResponse("/dashboard#sites", status_code=303)


async def _overview(request: Request) -> tuple[Overview, PolicySnapshot | None, list[Effective], bool]:
    """With the policy, what its rules do, and whether any site was seen, for the first steps."""
    app = state(request)
    settings, store, now = app.settings, app.store, datetime.now(UTC)
    since, kept = overview.first_slot(now), kept_answers(request)
    events: OverviewEvents = await in_thread(kept.get, ("overview", since), lambda: store.overview_events(since))
    requests: dict[str, int] = {}
    hours: dict[str, dict[str, tuple[int, int, int]]] = {}
    gaps: list[Unexamined] = []
    logs_said = await in_thread(traffic_status, app) if settings.nginx_log_dir else ""
    is_counted, logs_unread = bool(settings.nginx_log_dir), logs_said not in ("", READING, NO_LOGS)
    by_site: dict[str, int] = {}
    try:
        gaps = await in_thread(store.unexamined, since)
        hours = await in_thread(store.site_hours, now - timedelta(hours=overview.HOURS - 1))
        if is_counted:
            requests = await in_thread(store.traffic_slots, since)
            by_site = await in_thread(store.traffic_by_site, since)
    except sqlite3.Error as exc:  # the rest of the page does not depend on it
        log.warning("cannot read the counts for the overview: %s", exc)
        is_counted, logs_unread = False, True

    policy: PolicySnapshot | None = None
    does: dict[str, Effective] = {}
    try:
        policy = await in_thread(policy_file(request).read)
        does = await in_thread(effects, request, policy.rules)
    except Exception as exc:  # noqa: BLE001 - the page works without the policy, and says so
        log.debug("the policy could not be read: %s", exc)
    rules = policy.rules if policy else []
    everything = await in_thread(_sites, app, rules, does, by_site, events)
    hidden = await in_thread(hidden_sites, store)
    # a site without its container is not hidden: it keeps nginx from starting, for all sites
    found = [site for site in everything if site.name.lower() not in hidden or site.health.key in NO_START]
    whole = await in_thread(inspection, store, now)
    is_down = any(row[2] for site in hours.values() for row in site.values())
    closed = frozenset(await in_thread(lambda: answered_with_503(nginx_texts(app))) if gaps and is_down else ())
    sites = overview.sites_of(found, hours, now, settings.tz, closed=closed, gaps=gaps)
    slots = overview.slots_of(now, settings.tz, requests, events, gaps)

    lines = overview.problem_lines(whole, sites, gaps, now, settings.tz)
    messages = Closed(store, getattr(request.state, "user", ""), now)
    past = overview.past_gaps(whole, gaps, now)
    said = messages.standing(PAST, past[-1].start.isoformat() if past else "")
    if said is not None and not said.closed:
        lines.append(overview.past_line(past, now, settings.tz, said))
    if policy is None:
        lines.append(Todo("bad", overview_texts.POLICY, overview_texts.POLICY_UNREAD, "/agent"))
    if logs_unread:
        lines.append(Todo("warn", overview_texts.LOGS, overview_texts.LOGS_UNREAD, "/events/numbers"))
    said = messages.standing(OPEN, await in_thread(open_to_everybody, app))
    if said is not None and not said.closed:
        lines.append(Todo("warn", overview_texts.CONTROL, overview_texts.OPEN_TO_EVERYBODY, "/settings/devices", said))
    said = messages.standing(NOBODY_TOLD, not await in_thread(app.notifier.somebody_hears))
    if said is not None and not said.closed:
        lines.append(
            Todo(
                "look", overview_texts.NOTIFICATIONS, overview_texts.NOBODY_TOLD, "/settings/notifications#notify", said
            )
        )
    await in_thread(messages.settle)
    waiting = await open_summary(request, default_since(request))
    shown, more = overview.lines_of(lines, waiting.groups, waiting.total)

    first = overview.first_tile(whole, sites, policy is not None, len(everything) - len(found))
    chart = overview.chart
    passed, blocked = ("passed", overview_texts.PASSED), ("blocked", overview_texts.WAS_BLOCKED)
    reported = ("reported", overview_texts.REPORTED)
    total = sum(s.requests for s in slots)
    return (
        Overview(
            overview_texts.clock(now.astimezone(ZoneInfo(settings.tz))),
            overview.tiles_of(first, slots, is_counted, None if waiting.error else waiting.total),
            shown,
            more,
            chart("requests", overview_texts.requests_chart(total), slots, (passed, blocked)) if is_counted else None,
            chart(
                "found",
                overview_texts.found_chart(events.blocked, events.reported),
                slots,
                (blocked, reported),
                "/events?" + urlencode({"view": "list"}),
            ),
            any(s.gap for s in slots),
            sites.lines,
            overview.counts_of(sites),
            len(everything) - len(found),
            overview.hour_times(now, settings.tz),
            overview.kind_rows(events, slots),
            await in_thread(overview.country_rows, events, app.geoip) if app.geoip.enabled else [],
        ),
        policy,
        [e for host, e in does.items() if host not in {r.host for r in rules if r.own}],
        bool(by_site or events.sites),
    )


@router.get("/_status/overview")
async def overview_part(request: Request) -> Response:
    """For an overview that stays open."""
    found, *_rest = await _overview(request)
    return await render_async(request, "_overview.html", _context(request, found))


def _context(request: Request, found: Overview) -> dict:
    return {"o": found, "t": overview_texts, "is_open": request.cookies.get(COOKIE) == "open"}


@router.get("/")
@router.get("/dashboard")
async def dashboard(request: Request) -> Response:
    asked = request.query_params.get("range", "")
    if asked in RANGES:  # a bookmark from before, when this page had the longer periods
        return RedirectResponse(f"/events/numbers?{urlencode({'range': asked})}", status_code=303)
    found, policy, does, seen = await _overview(request)
    steps, _no_site = await in_thread(first_steps, request, policy, does, seen)
    return await render_async(request, "dashboard.html", {**_context(request, found), "steps": steps})
