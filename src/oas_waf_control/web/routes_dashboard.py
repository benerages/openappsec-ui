"""Overview (start page): what waits for a decision, what the agent did, traffic from nginx access logs."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import math
import sqlite3
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response

from ..app_state import state
from ..csrf import verify_csrf
from ..policy import DEFAULT_HOST, HostRule, PolicySnapshot, rule_for_host
from ..protection import Effective
from ..site_health import STATES
from ..threads import in_thread
from ..traffic import NO_LOGS, READING
from ..trusted import Network, is_trusted
from ..tuning import stats_by_rule
from .common import policy_file, render_async
from .display import compact, learning
from .first_steps import close, first_steps
from .listing import Column, Facet, Listing, remember
from .listing import Query as ListQuery
from .open_events import OpenSummary, open_summary
from .overview_charts import ADDRESSES, Slow, compared, countries_chart, kinds_chart, sparkline
from .overview_charts import Tile as Number
from .refused import refused_by_nginx
from .site_rows import SITES_MAX
from .site_states import Tile, tiles, traffic_status
from .sites_view import effects

log = logging.getLogger(__name__)

router = APIRouter()

# range key -> (label, length, bucket)
RANGES = {
    "24h": ("24 hours", timedelta(hours=24), "hour"),
    "7d": ("7 days", timedelta(days=7), "6h"),
    "30d": ("30 days", timedelta(days=30), "day"),
}
DEFAULT_RANGE = "24h"
# what happened to a flagged request; the order in which the bars are stacked
VERDICTS = (
    ("by_exception", "let through by an exception", "exception"),
    ("detected", "reported only", "detected"),
    ("blocked", "blocked", "blocked"),
)
WAITING_SHOWN = 5
STATS_SECONDS = 2.0  # the start page does not wait longer for the learning service

# chart geometry (SVG user units)
WIDTH, HEIGHT = 400, 150
LEFT, RIGHT, TOP, BOTTOM = 36, 4, 10, 22
BAR_MAX, GAP, RADIUS = 24, 2, 3


@dataclass
class Buckets:
    starts: list[datetime]  # local start of each bucket
    labels: list[str]
    of_hour: dict[str, int]  # UTC hour "YYYY-MM-DDTHH" -> bucket index
    since: datetime  # UTC, start of the first hour


def buckets(now: datetime, range_key: str, tz: str) -> Buckets:
    """The time buckets of a range in the UI time zone: hours, 6 hours or local days. Every UTC hour
    of the range is mapped to its bucket, so days with a DST switch simply have 23 or 25 hours."""
    _label, length, unit = RANGES[range_key]
    zone = ZoneInfo(tz)
    last = now.astimezone(UTC).replace(minute=0, second=0, microsecond=0)
    first = last - length + timedelta(hours=1)  # 24 hours: 24 bars, the last one the current hour
    starts: list[datetime] = []
    keys: list[object] = []
    of_hour: dict[str, int] = {}
    hour = first
    while hour <= last:
        local = hour.astimezone(zone)
        if unit == "hour":
            key: object = (local.replace(tzinfo=None), local.utcoffset())  # the repeated hour in autumn is its own
        elif unit == "6h":
            key = (local.date(), local.hour // 6)
        else:
            key = local.date()
        if not keys or keys[-1] != key:
            keys.append(key)
            starts.append(local)
        of_hour[hour.strftime("%Y-%m-%dT%H")] = len(keys) - 1
        hour += timedelta(hours=1)
    if unit == "hour":
        labels = [s.strftime("%H:%M") for s in starts]
    elif unit == "6h":
        labels = [s.strftime("%-d.%-m. %H:00") for s in starts]  # numeric like the other dates
    else:
        labels = [s.strftime("%-d.%-m.") for s in starts]
    return Buckets(starts, labels, of_hour, first)


def _nice_max(value: int) -> int:
    if value <= 0:
        return 1
    exp = 10 ** math.floor(math.log10(value))
    for m in (1, 2, 5, 10):
        if m * exp >= value:
            return m * exp
    return 10 * exp


def _top_path(x: float, y: float, w: float, h: float) -> str:
    """A bar segment with rounded top corners and a square bottom."""
    r = min(RADIUS, h, w / 2)
    return (
        f"M{x:.1f},{y + h:.1f}V{y + r:.1f}Q{x:.1f},{y:.1f} {x + r:.1f},{y:.1f}"
        f"H{x + w - r:.1f}Q{x + w:.1f},{y:.1f} {x + w:.1f},{y + r:.1f}V{y + h:.1f}Z"
    )


@dataclass
class Chart:
    bars: list[dict] = field(default_factory=list)
    ticks: list[dict] = field(default_factory=list)
    xlabels: list[dict] = field(default_factory=list)
    empty: bool = True
    width: int = WIDTH
    height: int = HEIGHT
    left: int = LEFT
    right_edge: int = WIDTH - RIGHT
    baseline: int = HEIGHT - BOTTOM


def _day_url(start: datetime) -> str:
    """The events of the day of a column; the list knows no hours."""
    day = start.date().isoformat()
    return "/events?" + urlencode([("view", "list"), ("from", day), ("to", day)])


def bar_chart(
    values: list[list[int]], series: tuple[str, ...], labels: list[str], unit: str, hrefs: list[str] | None = None
) -> Chart:
    """Stacked columns, bottom series first. values[i] holds one number per series for bucket i, hrefs[i] its link."""
    n = len(values)
    chart = Chart()
    if not n:
        return chart
    top = _nice_max(max((sum(v) for v in values), default=0))
    chart.empty = all(sum(v) == 0 for v in values)
    plot_w, plot_h = WIDTH - LEFT - RIGHT, HEIGHT - TOP - BOTTOM
    band = plot_w / n
    w = min(BAR_MAX, max(band - GAP, 1.0), band * 0.72)
    for t in (0, top // 2 if top >= 2 else None, top):
        if t is None:
            continue
        chart.ticks.append({"y": round(TOP + plot_h - plot_h * t / top, 1), "label": compact(t)})
    step = max(1, math.ceil(n / 4))
    for i in range(0, n, step):
        chart.xlabels.append({"x": round(LEFT + band * (i + 0.5), 1), "label": labels[i]})
    for i, row in enumerate(values):
        x = LEFT + band * i + (band - w) / 2
        base: float = TOP + plot_h  # the top of the segment below
        segments = []
        drawn = [(k, v) for k, v in enumerate(row) if v > 0]
        for pos, (k, v) in enumerate(drawn):
            h = plot_h * v / top
            gap = GAP if pos > 0 else 0
            h_draw = max(h - gap, 1.0)
            y = base - gap - h_draw
            if pos == len(drawn) - 1:
                d = _top_path(x, y, w, h_draw)
            else:
                d = f"M{x:.1f},{y:.1f}h{w:.1f}v{h_draw:.1f}h{-w:.1f}Z"
            segments.append({"d": d, "series": k})
            base = y
        total = sum(row)
        parts = ", ".join(f"{compact(v)} {series[k]}" for k, v in enumerate(row) if v) if len(series) > 1 else ""
        title = f"{labels[i]}: {compact(total)} {unit}" + (f" ({parts})" if parts else "")
        column = {"x": round(LEFT + band * i, 1), "w": round(band, 1), "segments": segments, "title": title}
        chart.bars.append({**column, "href": hrefs[i] if hrefs and total else ""})
    return chart


def plural(n: int, one: str, many: str) -> str:
    return one if n == 1 else many


def what_happened(totals: dict[str, int], requests: int | None, sites: int, period: str) -> str:
    """The requests of the period in a sentence or two. `requests`: None if they are not counted."""
    blocked, reported = totals["blocked"], totals["detected"]
    if requests:
        start = f"In the last {period}, {compact(requests)} {plural(requests, 'request', 'requests')} reached {sites} {plural(sites, 'site', 'sites')}."
        noun = ""
    elif not (blocked or reported):
        return f"Nothing was blocked or reported in the last {period}."
    else:
        start, noun = f"In the last {period},", " request" if (blocked or reported) == 1 else " requests"
    was = "was" if (blocked or reported) == 1 else "were"
    if blocked and reported:
        return f"{start} {compact(blocked)}{noun} {was} blocked and {compact(reported)} only reported."
    if blocked:
        return f"{start} {compact(blocked)}{noun} {was} blocked."
    if reported:
        return f"{start} {compact(reported)}{noun} {was} only reported."
    return f"{start} Nothing was blocked or reported."


def _only_reports(effects: Iterable[Effective]) -> bool:
    """Whether every site looks for attacks and nothing can block."""
    every = list(effects)
    return bool(every) and all(
        e.attacks == "detect" and "prevent" not in (e.known, e.limits, e.countries) for e in every
    )


def _trusted_networks(policy: PolicySnapshot | None) -> list[Network]:
    """The addresses that are trusted, somewhere at least."""
    found: list[Network] = []
    for exc in policy.exceptions if policy is not None else ():
        for value in exc.conditions["sourceIp"] if is_trusted(exc) else ():
            with contextlib.suppress(ValueError):  # written by hand
                found.append(ipaddress.ip_network(value.strip(), strict=False))
    return found


def _is_in(ip: str, networks: Iterable[Network]) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in networks)


@router.post("/dashboard/steps/close")
def close_steps(request: Request, csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    close(state(request))
    return RedirectResponse("/dashboard", status_code=303)


def _period(bs: Buckets, now: datetime, tz: str) -> list[tuple[str, str]]:
    """What the lists of events ask for; they show whole days."""
    zone = ZoneInfo(tz)
    return [
        ("from", bs.since.astimezone(zone).date().isoformat()),
        ("to", now.astimezone(zone).date().isoformat()),
    ]


def _events_url(bs: Buckets, now: datetime, tz: str) -> Callable[..., str]:
    period = _period(bs, now, tz)
    return lambda *params: "/events?" + urlencode([*params, *period])


def _kept(request: Request) -> Slow:
    """One for the program, so that reading 30 days again and again does not keep the database busy."""
    app = request.app.state
    if getattr(app, "overview_kept", None) is None:
        app.overview_kept = Slow()
    return app.overview_kept


def _open_groups(waiting: OpenSummary) -> dict[str, int]:
    """Site -> groups that wait for a decision."""
    found: dict[str, int] = {}
    for (site, _rule), groups in waiting.sites.items():
        found[site] = found.get(site, 0) + len(groups)
    return found


TILE_COLUMNS = [
    Column[Tile]("name", "Site", lambda t: t.name.lower()),
    Column[Tile]("requests", "Requests", lambda t: t.requests, falling=True),
    Column[Tile]("found", "Found", lambda t: t.found, falling=True),
]
TILE_FACETS = [Facet[Tile]("state", "State", STATES, lambda t: [t.health.key])]
MANY_TILES = 8  # with more of them there are filters


def _tile_context(
    found: list[Tile], range_key: str, traffic_counts: bool, url: Callable[..., str], query: ListQuery
) -> dict[str, Any]:
    """What _site_tiles.html needs."""
    keep = [("range", range_key)]
    listed = Listing(
        "/dashboard",
        found,
        TILE_COLUMNS,
        TILE_FACETS,
        query,
        tie=lambda t: 0,  # tiles() puts what needs somebody first
        text=lambda t: " ".join(t.row.names),
        keep=keep,
        anchor="#sites",
    )

    def events_of(tile: Tile) -> str:
        return url(("view", "list"), *(("site", name) for name in sorted(tile.counted)[:SITES_MAX]))

    return {
        "tiles": found,
        "tiles_listed": listed,
        "tiles_filter": len(found) > MANY_TILES or listed.query.is_narrowed,
        "tiles_url": "/_status/sites?" + urlencode([*keep, *query.pairs()]),
        "range_key": range_key,
        "traffic_counts": traffic_counts,
        "events_of": events_of,
        "compact": compact,
        "plural": plural,
    }


@router.get("/_status/sites")
async def site_tiles(request: Request) -> Response:
    """The states of the sites, for an overview that stays open."""
    settings, store = state(request).settings, state(request).store
    range_key = request.query_params.get("range", DEFAULT_RANGE)
    if range_key not in RANGES:
        range_key = DEFAULT_RANGE
    now = datetime.now(UTC)
    bs = buckets(now, range_key, settings.tz)
    kept, geoip = _kept(request), state(request).geoip
    ev = await in_thread(
        kept.get,
        ("events", bs.since),
        lambda: store.dashboard_events(bs.since, ADDRESSES if geoip.enabled else 5),
    )
    by_site: dict[str, int] = {}
    traffic_counts = bool(settings.nginx_log_dir)
    if traffic_counts:
        try:
            by_site = await in_thread(store.traffic_by_site, bs.since)
        except sqlite3.Error:  # the page itself says why
            traffic_counts = False
    rules: list[HostRule] = []
    does: dict[str, Effective] = {}
    try:
        rules = (await in_thread(policy_file(request).read)).rules
        does = await in_thread(effects, request, rules)
    except Exception as exc:  # noqa: BLE001 - the page itself says why
        log.debug("the policy could not be read: %s", exc)
    found = await in_thread(tiles, request, rules, does, by_site, ev.sites)
    query = ListQuery.read(request.query_params.multi_items(), TILE_COLUMNS, TILE_FACETS)
    context = _tile_context(found, range_key, traffic_counts, _events_url(bs, now, settings.tz), query)
    return await render_async(request, "_site_tiles.html", {**context, "again": True})


@router.get("/")
@router.get("/dashboard")
async def dashboard(request: Request) -> Response:
    settings = request.app.state.settings
    store = request.app.state.store
    range_key = request.query_params.get("range", DEFAULT_RANGE)
    if range_key not in RANGES:
        range_key = DEFAULT_RANGE
    now = datetime.now(UTC)
    bs = buckets(now, range_key, settings.tz)
    kept, geoip = _kept(request), state(request).geoip
    ev = await in_thread(
        kept.get,
        ("events", bs.since),
        lambda: store.dashboard_events(bs.since, ADDRESSES if geoip.enabled else 5),
    )
    traffic_on = bool(settings.nginx_log_dir)
    follower_says = await in_thread(traffic_status, request) if traffic_on else ""
    requests, addresses, by_hour, by_site = 0, 0, {}, {}
    traffic_read = True
    if traffic_on:
        try:
            (requests, addresses), by_hour, by_site = await in_thread(
                kept.get, ("traffic", bs.since), lambda: store.traffic_summary(bs.since)
            )
        except sqlite3.Error as exc:  # the events do not depend on the traffic counts
            log.warning("cannot read the traffic counts: %s", exc)
            requests, addresses, by_hour, by_site = 0, 0, {}, {}
            follower_says = f"cannot read the traffic counts: {exc}"
            traffic_read = False

    n = len(bs.starts)
    kinds = [key for key, _label, _css in VERDICTS]
    flagged_values = [[0, 0, 0] for _ in range(n)]
    for (hour, kind), count in ev.by_hour.items():
        i = bs.of_hour.get(hour)
        if i is not None:
            flagged_values[i][kinds.index(kind)] += count
    request_values = [[0] for _ in range(n)]
    for hour, count in by_hour.items():
        i = bs.of_hour.get(hour)
        if i is not None:
            request_values[i][0] += count

    crowdsec = request.app.state.crowdsec
    bans: dict[str, bool | None] = {}
    if crowdsec.configured and ev.top_ips:
        ips = [ip for ip, _n in ev.top_ips]
        bans = dict(zip(ips, await asyncio.gather(*(crowdsec.is_banned(ip) for ip in ips)), strict=True))

    policy: PolicySnapshot | None = None
    does: dict[str, Effective] = {}  # rule -> what happens at its sites
    policy_error = ""
    try:
        policy = await in_thread(policy_file(request).read)
        does = await in_thread(effects, request, policy.rules)
    except Exception as exc:  # noqa: BLE001 - the page works without the policy
        policy_error = str(exc)
    own = {rule.host for rule in policy.rules if rule.own} if policy else set()
    judged = [e for host, e in does.items() if host not in own]
    waiting = await open_summary(request, bs.since)

    events_url = _events_url(bs, now, settings.tz)
    open_groups = _open_groups(waiting)
    counts_by_site = {site: numbers[0] for site, numbers in by_site.items()}
    shown = await in_thread(tiles, request, policy.rules if policy else [], does, counts_by_site, ev.sites)
    tile_query = await in_thread(remember, request, "/dashboard", TILE_COLUMNS, TILE_FACETS)
    tile_of = {name: tile for tile in shown for name in (tile.name, *tile.counted)}
    sites = []
    for name in set(ev.sites) | set(by_site):
        counts = ev.sites.get(name, {})
        # the rule the site's events matched; without events, one named like the site, else the default rule
        rule = rule_for_host(does, name)  # the one of now; the events may name the one before
        sites.append(
            {
                "name": name,
                "health": tile_of[name].health if name in tile_of else None,
                "rule": rule,
                "does": does.get(rule),
                "own": rule in own,
                "default_rule": rule == DEFAULT_HOST and rule in does,
                "requests": by_site.get(name, (0, 0, 0))[0],
                "events": counts.get("events", 0),
                "reported": counts.get("detected", 0),
                "blocked": counts.get("blocked", 0),
                "by_exception": counts.get("by_exception", 0),
                "open": open_groups.get(name, 0),
                "url": events_url(("view", "list"), ("site", name)),
                "open_url": events_url(("open", "1"), ("site", name)),
            }
        )
    sites.sort(key=lambda s: (-s["requests"], -s["events"], s["name"]))
    stats = await stats_by_rule(
        state(request).tuning, sorted({s["rule"] for s in sites if s["rule"] in does and not s["own"]}), STATS_SECONDS
    )
    for entry in sites:
        answer = stats.get(entry["rule"])
        entry["learning_error"] = isinstance(answer, BaseException)
        entry["learning"] = None if isinstance(answer, BaseException) else learning(answer)

    steps, no_site = await in_thread(first_steps, request, policy, judged, bool(by_site or ev.sites))
    trusted = _trusted_networks(policy)

    def group_url(g) -> str:
        back = events_url(("open", "1"))
        return f"/events/{g.latest_id}?" + urlencode({"n": g.count, "back": back})

    period = RANGES[range_key][0]
    earlier, requests_before = None, None
    try:
        first = bs.since - RANGES[range_key][1]
        earlier, requests_before = await in_thread(
            kept.get, ("before", bs.since), lambda: store.period_before(first, bs.since)
        )
    except sqlite3.Error as exc:  # only the comparison is missing then
        log.warning("cannot read the period before: %s", exc)
    numbers = []
    if traffic_on and traffic_read:
        said = compared(requests, requests_before, period)
        line = sparkline([v[0] for v in request_values]) if requests else ""
        numbers.append(Number("requests", "Requests", compact(requests), said, line, "#requests"))
    for key, label, action in (("blocked", "Blocked", "blocked"), ("detected", "Reported only", "detected")):
        count, i = ev.totals[key], kinds.index(key)
        said = compared(count, earlier[key] if earlier is not None else None, period)
        line = sparkline([v[i] for v in flagged_values]) if count else ""
        url = events_url(("view", "list"), ("action", action))
        numbers.append(Number(key, label, compact(count), said, line, url))
    found_kinds, more_kinds = kinds_chart(ev.kinds, _period(bs, now, settings.tz))
    countries: tuple[list, int] = ([], 0)
    if geoip.enabled:
        countries = await in_thread(countries_chart, ev.addresses, geoip)

    top_ip_max = max((c for _ip, c in ev.top_ips), default=1)
    table = [{"label": bs.labels[i], "requests": request_values[i][0], "flagged": flagged_values[i]} for i in range(n)]
    return await render_async(
        request,
        "dashboard.html",
        {
            "has_learning": state(request).tuning.configured,
            "ranges": [(key, label) for key, (label, _l, _u) in RANGES.items()],
            "traffic_on": traffic_on,
            "traffic_error": follower_says if follower_says not in ("", READING, NO_LOGS) else "",
            "requests": requests,
            "addresses": addresses,
            "totals": ev.totals,
            # only answers count: an address CrowdSec could not be asked about is neither banned nor not
            "banned": sum(1 for b in bans.values() if b),
            "banned_of": sum(1 for b in bans.values() if b is not None),
            "bans_unknown": sum(1 for b in bans.values() if b is None),
            "crowdsec_error": crowdsec.last_error if None in bans.values() else "",
            "steps": steps,
            "nobody_told": not await in_thread(state(request).notifier.somebody_hears),
            "no_site": no_site,
            "waiting": waiting,
            "refused": await in_thread(refused_by_nginx, request),
            "happened": what_happened(
                ev.totals, requests if traffic_read else None, len(by_site), RANGES[range_key][0]
            ),
            "waiting_shown": waiting.groups[:WAITING_SHOWN],
            "group_url": group_url,
            "open_url": events_url(("open", "1")),
            "flagged_url": events_url(("view", "list")),
            "range_label": RANGES[range_key][0],
            "verdicts": VERDICTS,
            "only_reports": _only_reports(judged),
            "top_ips": [
                {
                    "ip": ip,
                    "count": c,
                    "pct": round(100 * c / top_ip_max, 1),
                    "banned": bans.get(ip),
                    "trusted": _is_in(ip, trusted),
                    "url": events_url(("view", "list"), ("ip", ip)),
                }
                for ip, c in ev.top_ips
            ],
            "sites": sites,
            "requests_chart": bar_chart(request_values, ("requests",), bs.labels, "requests"),
            "flagged_chart": bar_chart(
                flagged_values,
                tuple(label for _k, label, _c in VERDICTS),
                bs.labels,
                "in all",
                [_day_url(start) for start in bs.starts],
            ),
            "numbers": numbers,
            "kinds": found_kinds,
            "more_kinds": more_kinds,
            "countries": countries[0],
            "more_countries": countries[1],
            "asked_addresses": len(ev.addresses) if ev.totals["ips"] > len(ev.addresses) else 0,
            "table": table,
            "policy_error": policy_error,
            # unavailable counts are left out, not shown as 0
            **_tile_context(shown, range_key, traffic_on and traffic_read, events_url, tile_query),
        },
    )
