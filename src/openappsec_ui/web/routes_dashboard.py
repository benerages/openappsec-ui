"""Overview (start page): what waits for a decision, what the agent did, traffic from nginx access logs."""

from __future__ import annotations

import asyncio
import logging
import math
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Request
from fastapi.responses import Response

from ..app_state import state
from ..policy import DEFAULT_HOST, MODES, PolicyException
from ..threads import in_thread
from ..tuning import stats_by_rule
from .common import policy_file, render_async
from .display import learning
from .exception_views import too_wide
from .open_events import open_summary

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
    ("by_exception", "let through by exception", "exception"),
    ("detected", "detected only", "detected"),
    ("blocked", "blocked", "blocked"),
)
WAITING_SHOWN = 5
STATS_SECONDS = 2.0  # the start page does not wait longer for the tuning service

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


def compact(n: int) -> str:
    if n < 1000:
        return str(n)
    for size, suffix in ((1_000_000_000, "G"), (1_000_000, "M"), (1000, "K")):
        if n >= size:
            value = f"{n / size:.1f}".removesuffix(".0")
            return f"{value}{suffix}"
    return str(n)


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


def bar_chart(values: list[list[int]], series: tuple[str, ...], labels: list[str], unit: str) -> Chart:
    """Stacked columns, bottom series first. values[i] holds one number per series for bucket i."""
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
        chart.bars.append({"x": round(LEFT + band * i, 1), "w": round(band, 1), "segments": segments, "title": title})
    return chart


def plural(n: int, one: str, many: str) -> str:
    return one if n == 1 else many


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
    ev = await in_thread(store.dashboard_events, bs.since)
    traffic_on = bool(settings.nginx_log_dir)
    traffic_status = None
    if traffic_on:
        # the running follower knows its last status even when the database refused to store it
        follower = getattr(request.app.state, "access_log_follower", None)
        traffic_status = getattr(follower, "status", None) or await in_thread(store.get_state, "traffic_status")
    requests, addresses, by_hour, by_site = 0, 0, {}, {}
    traffic_read = True
    if traffic_on:
        try:
            (requests, addresses), by_hour, by_site = await in_thread(store.traffic_summary, bs.since)
        except sqlite3.Error as exc:  # the events do not depend on the traffic counts
            log.warning("cannot read the traffic counts: %s", exc)
            requests, addresses, by_hour, by_site = 0, 0, {}, {}
            traffic_status = f"cannot read the traffic counts: {exc}"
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

    modes: dict[str, str] = {}  # rule -> mode as in the policy
    wide: list[PolicyException] = []  # exceptions that apply to more requests than they say
    policy_error = ""
    try:
        policy = await in_thread(policy_file(request).read)
        modes = {rule.host: rule.mode for rule in policy.rules}
        wide = too_wide(policy.exceptions)
    except Exception as exc:  # noqa: BLE001 - the page works without the policy
        policy_error = str(exc)
    waiting = await open_summary(request, bs.since)

    local_now = now.astimezone(ZoneInfo(settings.tz))
    period = [
        ("from", bs.since.astimezone(ZoneInfo(settings.tz)).date().isoformat()),
        ("to", local_now.date().isoformat()),
    ]

    def events_url(*params: tuple[str, str]) -> str:
        return "/events?" + urlencode([*params, *period])

    open_groups: dict[str, int] = {}
    for (site, _rule), groups in waiting.sites.items():
        open_groups[site] = open_groups.get(site, 0) + len(groups)
    sites = []
    for name in set(ev.sites) | set(by_site):
        counts = ev.sites.get(name, {})
        # the rule the site's events matched; without events, one named like the site, else the default rule
        rule = ev.rules.get(name) or (name if name in modes else DEFAULT_HOST)
        mode = modes.get(rule, "")
        sites.append(
            {
                "name": name,
                "rule": rule,
                "mode": MODES.get(mode, mode or ("not set" if rule in modes else "–")),
                "default_rule": rule == DEFAULT_HOST and rule in modes,
                "requests": by_site.get(name, (0, 0, 0))[0],
                "events": counts.get("events", 0),
                "blocked": counts.get("blocked", 0),
                "by_exception": counts.get("by_exception", 0),
                "open": open_groups.get(name, 0),
                "url": events_url(("view", "list"), ("site", name)),
                "open_url": events_url(("open", "1"), ("site", name)),
            }
        )
    sites.sort(key=lambda s: (-s["requests"], -s["events"], s["name"]))
    stats = await stats_by_rule(
        state(request).tuning, sorted({s["rule"] for s in sites if s["rule"] in modes}), STATS_SECONDS
    )
    for entry in sites:
        answer = stats.get(entry["rule"])
        entry["learning_error"] = isinstance(answer, BaseException)
        entry["learning"] = None if isinstance(answer, BaseException) else learning(answer)

    def group_url(g) -> str:
        back = events_url(("open", "1"))
        return f"/events/{g.latest_id}?" + urlencode({"n": g.count, "back": back})

    top_ip_max = max((c for _ip, c in ev.top_ips), default=1)
    table = [{"label": bs.labels[i], "requests": request_values[i][0], "flagged": flagged_values[i]} for i in range(n)]
    return await render_async(
        request,
        "dashboard.html",
        {
            "ranges": [(key, label) for key, (label, _l, _u) in RANGES.items()],
            "range_key": range_key,
            "traffic_on": traffic_on,
            "traffic_counts": traffic_on and traffic_read,  # unavailable counts are left out, not shown as 0
            "traffic_error": traffic_status if traffic_status and traffic_status != "reading" else "",
            "requests": requests,
            "addresses": addresses,
            "totals": ev.totals,
            # only answers count: an address CrowdSec could not be asked about is neither banned nor not
            "banned": sum(1 for b in bans.values() if b),
            "banned_of": sum(1 for b in bans.values() if b is not None),
            "bans_unknown": sum(1 for b in bans.values() if b is None),
            "crowdsec_error": crowdsec.last_error if None in bans.values() else "",
            "waiting": waiting,
            "waiting_shown": waiting.groups[:WAITING_SHOWN],
            "group_url": group_url,
            "open_url": events_url(("open", "1")),
            "flagged_url": events_url(("view", "list")),
            "range_label": RANGES[range_key][0],
            "verdicts": VERDICTS,
            "only_detects": bool(modes) and all(m in ("detect", "detect-learn") for m in modes.values()),
            "top_ips": [
                {
                    "ip": ip,
                    "count": c,
                    "pct": round(100 * c / top_ip_max, 1),
                    "banned": bans.get(ip),
                    "url": events_url(("view", "list"), ("ip", ip)),
                }
                for ip, c in ev.top_ips
            ],
            "sites": sites,
            "requests_chart": bar_chart(request_values, ("requests",), bs.labels, "requests"),
            "flagged_chart": bar_chart(
                flagged_values, tuple(label for _k, label, _c in VERDICTS), bs.labels, "flagged"
            ),
            "table": table,
            "policy_error": policy_error,
            "wide": wide,
            "compact": compact,
            "plural": plural,
        },
    )
