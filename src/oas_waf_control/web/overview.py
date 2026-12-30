"""What the overview shows: four tiles, what there is to do, two charts, the sites, the kinds of attacks and the
countries. The words are in overview_texts.py."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import quote, urlencode
from zoneinfo import ZoneInfo

from ..attack_names import attack_name, attack_types, with_technical
from ..closed_messages import Standing
from ..db import EventGroup, OverviewEvents, Unexamined, slot_of
from ..geoip import GeoIP
from ..protection import Effective
from ..protection_state import EXAMINED, NOT_EXAMINED, Inspection
from ..site_health import Health, hour_state
from ..site_problems import NO_START, Problem, answers, problem_of, problems
from ..timefmt import to_agent_ts
from . import overview_texts as t
from .site_states import Tile as SiteTile

HALF = timedelta(minutes=30)
SLOTS = 48
HOURS = 24
LEAST_GAP = timedelta(minutes=1)  # shorter times without examination are not shown
TASK_GAP = timedelta(minutes=5)  # and shorter ones than this, as after a restart, are only in the charts
NOW = timedelta(minutes=3)  # one that ended so lately is still going on, if nothing is examined
SHOWN = 3  # problems and open events that have a line
ROWS = 5  # kinds and countries that have a bar of their own
LEAST_BAR = 1.5  # percent of the height, so that one request is visible
SPACE = 1.0  # percent between the parts of a bar


@dataclass(frozen=True)
class Tile:
    key: str
    css: str
    label: str
    number: str
    symbol: str
    foot: str
    href: str
    sign: str = ""
    small: str = ""


@dataclass(frozen=True)
class Todo:
    level: str  # bad, warn or look
    who: str
    what: str
    href: str
    closing: Standing | None = None  # what this user can close


@dataclass(frozen=True)
class SiteLine:
    name: str
    level: str  # its sign: ok, warn, bad or unknown
    word: str
    hours: str  # a letter for each hour: o, w, b or u
    said: str
    href: str
    why: str


@dataclass(frozen=True)
class Slot:
    start: datetime  # in the time zone of the pages
    requests: int = 0
    blocked: int = 0
    reported: int = 0
    gap: bool = False
    part: bool = False

    @property
    def passed(self) -> int:
        return max(0, self.requests - self.blocked)

    @property
    def label(self) -> str:
        return t.span(f"{self.start:%H:%M}", f"{(self.start + HALF).astimezone(self.start.tzinfo):%H:%M}")


@dataclass(frozen=True)
class Piece:
    css: str
    y: float
    height: float


@dataclass(frozen=True)
class Column:
    x: float
    said: str
    tip: str
    pieces: tuple[Piece, ...]
    gap: bool
    href: str


@dataclass(frozen=True)
class Chart:
    """In percent of the plot, so that the page needs no script to draw it in any width."""

    key: str
    label: str
    columns: tuple[Column, ...]
    ticks: tuple[tuple[float, str], ...]
    times: tuple[tuple[float, str, bool], ...]  # place, label, and whether a phone has room for it
    band: float = 100 / SLOTS


@dataclass(frozen=True)
class Row:
    label: str
    count: int
    share: float
    said: str
    href: str = ""
    code: str | None = None  # of the country; "" for the others
    other: bool = False


@dataclass(frozen=True)
class Overview:
    now: str
    tiles: list[Tile]
    todo: list[Todo]
    more: list[Todo]  # for those without a line
    requests: Chart | None
    found: Chart
    has_gap: bool
    sites: list[SiteLine]
    counts: list[tuple[str, str]]  # sign and words
    hidden: int  # sites that are left out here
    hours: list[str] = field(default_factory=list)
    kinds: list[Row] = field(default_factory=list)
    countries: list[Row] = field(default_factory=list)


def first_slot(now: datetime) -> datetime:
    return datetime.fromisoformat(slot_of(now)).replace(tzinfo=UTC) - (SLOTS - 1) * HALF


def slots_of(
    now: datetime, tz: str, requests: Mapping[str, int], events: OverviewEvents, gaps: Sequence[Unexamined]
) -> list[Slot]:
    found = []
    for n in range(SLOTS):
        start = first_slot(now) + n * HALF
        key = slot_of(start)
        blocked, reported = events.slots.get(key, (0, 0))
        inside = [g for g in gaps if min(g.end, start + HALF) - max(g.start, start) >= LEAST_GAP]
        part = bool(inside) and all(g.part for g in inside)
        local = start.astimezone(ZoneInfo(tz))
        found.append(Slot(local, requests.get(key, 0), blocked, reported, bool(inside), part))
    return found


def _step(top: int) -> int:
    """The distance of the lines: three to six of them for the highest bar, and whole numbers."""
    if top <= 2:
        return 1
    size = 10 ** math.floor(math.log10(top))
    share = top / size
    step = size * (0.5 if share <= 1.5 else 1 if share <= 3 else 2 if share <= 6 else 2.5)
    if share / (step / size) < 2.2:
        step /= 2
    return max(1, math.ceil(step))


def chart(key: str, label: str, slots: Sequence[Slot], parts: Sequence[tuple[str, str]], url: str = "") -> Chart:
    """`parts`: attribute of a slot, which is its class too, and its name; the lowest first."""
    top = max((sum(getattr(s, part) for part, _name in parts) for s in slots), default=0)
    step = _step(top)
    end = max(1, math.ceil(top / step)) * step
    columns = []
    for i, slot in enumerate(slots):
        values = [(part, name, getattr(slot, part)) for part, name in parts]
        y = 100.0
        pieces: list[Piece] = []
        for part, _name, n in values:
            if n:
                space = SPACE if pieces else 0.0
                height = max(100 * n / end - space, LEAST_BAR)
                y -= height + space
                pieces.append(Piece(part, round(y, 2), round(height, 2)))
        upper = [(name, n) for _part, name, n in reversed(values)]
        missing = [t.PART_NOT_CHECKED if slot.part else t.NOT_CHECKED] if slot.gap else []
        said = ", ".join([t.bar(slot.label, list(reversed(upper))), *missing])
        tip = "\n".join([slot.label, *missing, *(f"{name}\t{n:,}" for name, n in upper)])
        day = slot.start.date().isoformat()
        href = f"{url}&from={day}&to={day}" if url and (slot.blocked or slot.reported) else ""
        columns.append(Column(round(100 * i / len(slots), 3), said, tip, tuple(pieces), slot.gap, href))
    ticks = tuple((round(100 - 100 * v / end, 2), f"{v:,}") for v in range(0, end + 1, step))
    on_the_hour = [i for i, s in enumerate(slots) if s.start.minute == 0 and s.start.hour % 3 == 0]
    times = tuple(
        (round(100 * i / len(slots), 3), f"{slots[i].start:%H:%M}", slots[i].start.hour % 6 == 0) for i in on_the_hour
    )
    return Chart(key, label, tuple(columns), ticks, times)


# --- sites ----------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Sites:
    """The sites by what is said about them."""

    lines: list[SiteLine]
    problems: list[Problem]
    running: int
    down: int
    unknown: int
    unclear: int  # they answer, but it is not known whether they are examined
    blocking: int
    reporting: int
    left_out: int  # they run, and are not examined on purpose


def _hours(site: SiteTile, hours: Mapping[str, Mapping[str, tuple[int, int, int]]], names: Sequence[str]) -> list[str]:
    order = ("unknown", "ok", "warn", "bad")
    kept = [hours[log] for log in site.row.logs if log in hours]
    return [max((hour_state(k.get(hour)) for k in kept), key=order.index, default="unknown") for hour in names]


def _said(states: Sequence[str], times: Sequence[str]) -> str:
    """The hours that were not good, neighbours together."""
    found: dict[str, list[str]] = {"bad": [], "warn": [], "unknown": []}
    start = 0
    for i in range(1, len(states) + 1):
        if i == len(states) or states[i] != states[start]:
            if states[start] in found:
                found[states[start]].append(t.span(times[start], times[i]))
            start = i
    return t.hours_said(found)


def sites_of(
    tiles: Sequence[SiteTile],
    hours: Mapping[str, Mapping[str, tuple[int, int, int]]],
    now: datetime,
    tz: str,
    *,
    closed: frozenset[str] = frozenset(),
    gaps: Sequence[Unexamined] = (),
) -> Sites:
    """`closed`: the sites that answer with an error page while OAS WAF is away; `gaps`: when that was."""
    zone = ZoneInfo(tz)
    last = now.astimezone(UTC).replace(minute=0, second=0, microsecond=0)
    starts = [last - timedelta(hours=HOURS - 1 - n) for n in range(HOURS)]
    names, times = [f"{s:%Y-%m-%dT%H}" for s in starts], hour_times(now, tz)
    away = {n for n, s in enumerate(starts) if any(not g.part and g.start < s + 2 * HALF and g.end > s for g in gaps)}
    lines: list[tuple[tuple[int, int, str], SiteLine]] = []
    count = dict.fromkeys(("ok", "warn", "bad", "unknown", "unclear", "blocks", "reports", "off"), 0)
    for site in tiles:
        health, state = site.health, answers(site.health)
        problem = problem_of(site.name, health)
        does: Effective | None = site.row.does
        examined = site.row.examined.state if site.row.examined is not None else ""
        is_off = site.row.examined is not None and site.row.examined.meant
        blocks = does is not None and does.attacks == "prevent" and not is_off
        reports = does is not None and not blocks and does.attacks == "detect" and not is_off
        count[state] += 1
        count["unclear"] += state == "ok" and examined not in (EXAMINED, NOT_EXAMINED)
        count["blocks"] += blocks
        count["reports"] += reports
        count["off"] += is_off
        states = _hours(site, hours, names)
        if not closed.isdisjoint(site.row.names):
            states = ["bad" if state == "warn" and n in away else state for n, state in enumerate(states)]
        if problem is not None:
            level, word = problem.level, t.WORDS[problem.kind]
        elif state == "unknown":
            level = state
            word = t.last_answer(_when(health.last, now, zone))
        else:
            level, word = state, t.ONLY_REPORTS if reports else t.NOT_CHECKED if is_off else ""
        rank = ("bad", "warn", "unknown", "ok").index(level)
        line = SiteLine(
            site.name,
            level,
            word,
            "".join(s[0] for s in states),
            _said(states, times),
            f"/sites#site-{quote(site.name)}",
            health.why,
        )
        lines.append(((rank, 0 if problem is None or problem.is_down else 1, site.name.lower()), line))
    named: list[tuple[str, Health]] = [(site.name, site.health) for site in tiles]
    return Sites(
        [line for _key, line in sorted(lines, key=lambda item: item[0])],
        problems(named),
        count["ok"],
        count["warn"] + count["bad"],
        count["unknown"],
        count["unclear"],
        count["blocks"],
        count["reports"],
        count["off"],
    )


def _when(at: datetime | None, now: datetime, zone: ZoneInfo) -> str:
    """The time, with the day if it was not in the last 24 hours."""
    if at is None:
        return ""
    return f"{at.astimezone(zone):%H:%M}" if now - at < timedelta(hours=24) else f"{at.astimezone(zone):%d.%m.%Y}"


def hour_times(now: datetime, tz: str) -> list[str]:
    """The ends of the bars of a site: 25 times for 24 hours."""
    last = now.astimezone(UTC).replace(minute=0, second=0, microsecond=0)
    zone = ZoneInfo(tz)
    return [f"{(last + timedelta(hours=n - HOURS + 1)).astimezone(zone):%H:%M}" for n in range(HOURS + 1)]


def counts_of(sites: Sites) -> list[tuple[str, str]]:
    found = [("ok", t.running(sites.running))]
    if sites.down:
        found.append(
            ("bad" if any(p.is_down and p.level == "bad" for p in sites.problems) else "warn", t.no_answer(sites.down))
        )
    if sites.reporting:
        found.append(("look", t.only_report(sites.reporting)))
    if sites.unknown:
        found.append(("unknown", t.not_known(sites.unknown)))
    return found


# --- tiles ----------------------------------------------------------------------------------------------


def first_tile(whole: Inspection, sites: Sites, is_policy_read: bool, hidden: int = 0) -> Tile:
    """Green only if every site answers and is examined, and if both are known."""
    total = len(sites.lines)
    keys = {alarm.key for alarm in whole.alarms}
    worst = next(iter(sites.problems), None)
    if whole.state == NOT_EXAMINED:
        css, foot = "bad", t.NOTHING_EXAMINED
    elif worst is not None and (worst.is_down or worst.kind in NO_START):
        same = sum(p.kind == worst.kind for p in sites.problems)
        css, foot = worst.level, t.of_kind(worst.kind, same)
    elif not total:
        css, foot = "calm", t.hidden(hidden) if hidden else t.NO_SITE
    elif whole.state != EXAMINED:
        css, foot = "calm", t.MAYBE_EXAMINED
    elif "alarm-refused" in keys:
        css, foot = "warn", t.REFUSED
    elif "alarm-alone" in keys:
        css, foot = "warn", t.SOME_NOT_EXAMINED
    elif worst is not None:
        css, foot = worst.level, t.of_kind(worst.kind, len(sites.problems))
    elif sites.unknown or sites.unclear:
        css, foot = "calm", t.not_known(sites.unknown + sites.unclear)
    elif not is_policy_read:
        css, foot = "calm", t.NO_POLICY
    else:
        css, foot = "ok", t.protected(sites.blocking, sites.reporting, sites.left_out)
    sign = "unknown" if css == "calm" else css
    return Tile("sites", css, t.SITES_RUNNING, f"{sites.running:,} / {total:,}", "gate", foot, "/sites", sign)


def _since(slots: Sequence[Slot]) -> tuple[str, str]:
    """So that the list has the events that were counted."""
    return "start", to_agent_ts(slots[0].start)


def tiles_of(first: Tile, slots: Sequence[Slot], is_counted: bool, open_events: int | None) -> list[Tile]:
    requests, blocked = sum(s.requests for s in slots), sum(s.blocked for s in slots)
    share = f"{100 * blocked / requests:.1f} %" if is_counted and requests >= blocked > 0 else ""
    url = "/events?" + urlencode([("view", "list"), ("action", "blocked"), _since(slots)])
    return [
        first,
        Tile(
            "requests",
            "requests",
            t.REQUESTS,
            f"{requests:,}" if is_counted else "–",
            "requests",
            t.ALL_NUMBERS if is_counted else t.NOT_COUNTED,
            "/events/numbers",
        ),
        Tile("blocked", "blocked", t.BLOCKED, f"{blocked:,}", "blocked", t.SHOW_BLOCKED, url, small=share),
        Tile(
            "open",
            "calm",
            t.OPEN_EVENTS,
            "–" if open_events is None else f"{open_events:,}",
            "open",
            t.OPEN_UNKNOWN if open_events is None else t.SHOW_OPEN if open_events else t.NOTHING_OPEN,
            "/events?open=1",
        ),
    ]


# --- what needs attention -------------------------------------------------------------------------------


def lines_of(problems: Sequence[Todo], groups: Sequence[EventGroup], open_events: int) -> tuple[list[Todo], list[Todo]]:
    """The first few, problems before events, and a link for the rest of each, so that every number says what it counts."""
    # the page of the sites has the others about a site; any other problem would be nowhere
    shown = [p for n, p in enumerate(problems) if n < SHOWN or not p.href.startswith("/sites")]
    events = [group_line(g) for g in groups[: max(0, SHOWN - len(shown))]]
    more = []
    if len(problems) > len(shown):
        more.append(Todo("", "", t.more_problems(len(problems) - len(shown)), "/sites"))
    if open_events > len(events):
        more.append(Todo("", "", t.more_events(open_events - len(events), bool(events)), "/events?open=1"))
    return shown + events, more


def problem_lines(whole: Inspection, sites: Sites, gaps: Sequence[Unexamined], now: datetime, tz: str) -> list[Todo]:
    zone = ZoneInfo(tz)
    found = []
    if whole.state == NOT_EXAMINED:
        going_on = next((g for g in reversed(gaps) if not g.part and now - g.end <= NOW), None)
        since = _when(going_on.start, now, zone) if going_on else ""
        found.append(Todo("bad", t.ALL, t.still_not_examined(since, whole.why), "/agent"))
    for p in sites.problems:
        if p.is_down or p.kind in NO_START or whole.state != NOT_EXAMINED:
            href = f"/sites#site-{quote(p.site)}"
            found.append(Todo(p.level, p.site, t.site_since(p.kind, _when(p.since, now, zone)), href))
    return found


def past_gaps(whole: Inspection, gaps: Sequence[Unexamined], now: datetime) -> list[Unexamined]:
    """The times without examination of the last 24 hours that are over and long enough to be looked at."""
    return [
        g
        for g in gaps
        if g.end - g.start >= TASK_GAP
        and now - g.end <= timedelta(hours=24)
        and not (whole.state == NOT_EXAMINED and not g.part and now - g.end <= NOW)
    ]


def past_line(gaps: Sequence[Unexamined], now: datetime, tz: str, closing: Standing) -> Todo:
    last = gaps[-1]
    at = _when(last.start, now, ZoneInfo(tz))
    if len(gaps) == 1:
        text = t.gap(last.end - last.start, at, last.part)
    else:
        text = t.gaps(len(gaps), sum((g.end - g.start for g in gaps), timedelta()), at)
    return Todo("warn", t.ALL, text, "/agent#gaps", closing)


def group_line(g: EventGroup) -> Todo:
    kind = attack_name(next(iter(attack_types(g.incident_type)), ""))
    href = f"/events/{g.latest_id}?" + urlencode({"n": g.count, "back": "/events?open=1"})
    return Todo("look", g.site, t.group(g.count, g.last_action == "Prevent", kind), href)


# --- kinds and countries --------------------------------------------------------------------------------


def _rows(counts: Mapping[tuple[str, str], int], total: int, href: str = "", codes: bool = False) -> list[Row]:
    """Of countries (`codes`) or attack types, by their technical word. The most first, and what has no bar of its own in one for the rest."""
    ranked = sorted((item for item in counts.items() if item[0][0]), key=lambda item: (-item[1], item[0]))
    rows = [(label, code, n, False) for (label, code), n in ranked[:ROWS]]
    rest = total - sum(n for *_names, n, _other in rows) if codes else sum(n for _key, n in ranked[ROWS:])
    if rest > 0:
        rows.append((t.OTHERS, "", rest, True))
    top, every = max((n for *_names, n, _other in rows), default=1), sum(n for *_names, n, _other in rows) or 1
    return [
        Row(
            label if codes else attack_name(label),
            n,
            round(100 * n / top, 1),
            f"{label if codes else with_technical(label)}\n{n:,} · {100 * n / every:.0f} %",
            f"{href}&{urlencode({'type': label})}" if href and not other else "",
            code if codes else None,
            other,
        )
        for label, code, n, other in rows
    ]


def kind_rows(events: OverviewEvents, slots: Sequence[Slot]) -> list[Row]:
    """An event with several types counts for each of them."""
    counts: dict[tuple[str, str], int] = {}
    for text, n in events.kinds.items():
        for name in dict.fromkeys(attack_types(text)):
            counts[(name, "")] = counts.get((name, ""), 0) + n
    return _rows(counts, 0, "/events?" + urlencode([("view", "list"), _since(slots)]))


def country_rows(events: OverviewEvents, geoip: GeoIP) -> list[Row]:
    """An address without a country, and those that were not asked for because they sent little, are in the rest."""
    counts: dict[tuple[str, str], int] = {}
    for ip, n in events.addresses:
        found = geoip.country(ip)
        if found is not None:
            counts[(found.name, found.code)] = counts.get((found.name, found.code), 0) + n
    return _rows(counts, events.blocked + events.reported, codes=True) if counts else []
