"""What the pages about the learning show, put together from what the agent said, see ../learned.py, and the rules of
the policy. The words are in learning_texts.py."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from fastapi import Request

from .. import learned
from ..agents import AgentState
from ..app_state import state
from ..field_names import visible
from ..learned import FEW, KNOWN_WELL, LEARNING, STARTED, UNKNOWN, WAITING, Group
from ..policy import DEFAULT_HOST, asset_of
from ..protection import Effective
from ..timefmt import parse_agent_time
from . import learning_texts as t
from .common import DEFAULT_LABEL, effects, policy_file

RANK = {FEW: 0, UNKNOWN: 1, STARTED: 2, LEARNING: 3, KNOWN_WELL: 4}
BARS = {FEW: 1, UNKNOWN: 0, STARTED: 1, LEARNING: 2, KNOWN_WELL: 3}  # of three
NAMED = 20  # sites that are off
SHOWN_WORDS = 40  # of one entry
SILENT = timedelta(days=1)  # the agent says its numbers once a minute


@dataclass(frozen=True)
class Row:
    asset: str
    name: str
    rules: tuple[str, ...]  # they differ in port or scheme only
    state: str
    site: learned.Site | None
    note: str = ""
    as_of: str = ""  # the day of the numbers, if they are of before
    watches: bool = False  # it blocks no attacks, it only lists them

    @property
    def rule(self) -> str:
        return self.rules[0]

    @property
    def visitors(self) -> int | None:
        return self.site.visitors if self.site and not self.as_of else None

    @property
    def new(self) -> int | None:
        return self.site.new if self.site and not self.as_of else None

    @property
    def word(self) -> str:
        return t.STATES[self.state]

    @property
    def bars(self) -> int:
        return BARS[self.state]

    @property
    def rank(self) -> int:
        return RANK[self.state]


@dataclass(frozen=True)
class Sites:
    rows: list[Row]
    off: list[str]
    has_own: bool  # a rule for this interface
    error: str
    said: bool  # whether the agent has told anything
    silent_since: str = ""  # the day of the last numbers of an agent that has stopped

    @property
    def assets(self) -> list[str] | None:
        """The sites to look at; None if nobody knows which there are."""
        return None if self.error else [row.asset for row in self.rows]


@dataclass(frozen=True)
class Entry:
    """A line of a list of fields."""

    at: str
    name: str
    rule: str
    asset: str
    field: str
    place: str
    words: list[tuple[str, str]]  # as it is shown, and as the agent names it
    more: int
    kinds: list[str]
    state: int
    seen: str
    word: str  # for the state
    is_all_html: bool  # it stands for every field with HTML, so `field` is no name
    key: tuple[str, str] = ("", "")  # place and name as the agent names them
    is_forgotten: bool = False


@dataclass(frozen=True)
class Model:
    name: str = ""
    signs: int | None = None
    pairs: int | None = None
    sha256: str = ""
    own: bool = False
    version: str = ""  # of the agent
    is_older: bool = False  # the agent does not know names of models, nor lines about the learning

    @property
    def number(self) -> str:
        found = re.search(r"-([0-9]{1,4}(?:\.[0-9]{1,4}){0,2})$", self.name)
        return found[1] if found else self.name


@dataclass
class Clock:
    tz: str
    now: datetime = field(default_factory=lambda: datetime.now(UTC))

    def _here(self, at: datetime) -> datetime:
        return at.astimezone(ZoneInfo(self.tz))

    def moment(self, at: str) -> str:
        then = parse_agent_time(at)
        return t.moment(self._here(then), self._here(self.now)) if then else t.NOTHING

    def day(self, at: str, later: timedelta = timedelta()) -> str:
        then = parse_agent_time(at)
        try:
            return t.day(self._here(then + later)) if then else t.NOTHING
        except OverflowError:  # at the end of the years there are
            return t.NOTHING


def clock(request: Request) -> Clock:
    return Clock(state(request).settings.tz)


def label(asset: str) -> str:
    return DEFAULT_LABEL if asset == DEFAULT_HOST else asset


def _last_word(request: Request, now: datetime) -> tuple[bool, str]:
    """Whether what the agent told about the sites is of before, and since when it has said nothing at all. The age of
    a line about a site does not tell: without anything new there is none."""
    stats = AgentState(state(request).store).stats()
    then = parse_agent_time(stats[0]) if stats else None
    if stats and then and now - then > SILENT:
        return True, stats[0]
    used = model(request)
    return used is not None and used.is_older, ""


def _note(site: learned.Site | None, how: str, at: Clock, as_of: str) -> str:
    if as_of:
        return t.as_of(as_of)
    if site is not None and how == FEW:
        return t.too_few(site.visitors)
    return t.started(at.day(site.since, learned.FIRST_DAYS)) if site is not None and how == STARTED else ""


def _is_off(mode: str, does: Effective | None) -> bool:
    return (does.attacks if does is not None else mode) == "inactive"


def sites(request: Request, at: Clock) -> Sites:
    """The sites of the policy, each with what is known about it. Rules that differ in port or scheme only learn
    together, so they are one site."""
    known = learned.sites(state(request).store, at.now)
    off: list[str] = []
    places: dict[str, tuple[str, ...]] = {}  # asset -> the rules for it
    has_own, error = False, ""
    does: dict[str, Effective] = {}
    try:
        rules = policy_file(request).read().rules
        does = effects(request, rules)
    except Exception as exc:  # noqa: BLE001 - what was learned can be shown without it
        error = f"The protection settings could not be read: {exc}"
        places = {asset: (asset,) for asset in known}
    else:
        for rule in rules:
            asset = asset_of(rule.host)
            if rule.own:
                has_own = True
            elif _is_off(rule.mode, does.get(rule.host)):
                off.append(label(asset))
            else:
                places[asset] = (*places.get(asset, ()), rule.host)
        others = len(places) > 1
        default = known.get(DEFAULT_HOST)
        if others and not (
            default and (default.visitors or default.visitors_full or default.learned or default.waiting)
        ):
            places.pop(DEFAULT_HOST, None)  # every site has settings of its own
    rows = []
    is_past, silent_since = _last_word(request, at.now)
    for asset, hosts in places.items():
        site = known.get(asset)
        how = learned.state_of(site, at.now, not is_past)
        as_of = at.day(max(site.at, silent_since)) if site and is_past else ""
        watches = all(host in does and does[host].attacks == "detect" for host in hosts)
        rows.append(Row(asset, label(asset), hosts, how, site, _note(site, how, at, as_of), as_of, watches))
    off = sorted(set(off) - {row.name for row in rows}, key=str.lower)
    told = any(row.site for row in rows) if rows else bool(known)
    return Sites(rows, off, has_own, error, told, at.day(silent_since) if silent_since else "")


def kinds_of(group: Group) -> list[str]:
    """What the words and types are about, without saying one twice."""
    found = [t.TYPES.get(kind, kind.replace("_", " ")) for kind in group.types]
    found += [
        t.WORD_KINDS[begin] for word in group.words if (begin := word.partition("_")[0]) in t.WORD_KINDS and "_" in word
    ]
    return list(dict.fromkeys(found))


def plain_word(word: str) -> str:
    """Without how it begins, which kinds_of() says."""
    begin, _, rest = word.partition("_")
    return rest.replace("_", " ") if begin in t.WORD_KINDS and rest else word


def _is_all_html(place: str, name: str) -> bool:
    return place.replace("_", " ").lower() == t.ALL_HTML and not name


def field_label(place: str, name: str) -> str:
    return t.ALL_HTML_FIELDS if _is_all_html(place, name) else visible(name) or t.NO_NAME


def place_label(place: str) -> str:
    return t.PLACES.get(place.replace("_", " ").lower(), place)


def entry(group: Group, rules: Mapping[str, str], at: Clock, *, since_first: bool = False) -> Entry:
    """`since_first`: the time stands for a whole field, so it says nothing about what is new."""
    seen, word = t.ENOUGH, t.WORD_STATES[group.state]
    if group.state == WAITING:
        seen, word = t.waits_for(group.sources, group.days)
    is_all_html = _is_all_html(group.place, group.name)
    return Entry(
        at.day(group.at) if since_first else at.moment(group.at),
        label(group.asset),
        rules.get(group.asset, ""),
        group.asset,
        t.ALL_HTML_FIELDS if is_all_html else group.name or t.NO_NAME,
        "" if is_all_html else place_label(group.place),
        [(plain_word(word), word) for word in group.words[:SHOWN_WORDS]],
        max(0, len(group.words) - SHOWN_WORDS),
        kinds_of(group),
        group.state,
        seen,
        word,
        is_all_html,
        (group.place, group.name),
        group.forgotten,
    )


def entries(groups: Iterable[Group], found: Sites, at: Clock, *, since_first: bool = False) -> list[Entry]:
    rules = {row.asset: row.rule for row in found.rows}
    return [entry(group, rules, at, since_first=since_first) for group in groups]


def _text(value: Any, most: int) -> str:
    return value.encode("utf-8", "replace").decode()[:most] if isinstance(value, str) else ""


def _count(value: Any) -> int | None:
    return value if type(value) is int and 0 <= value <= learned.MOST_NUMBER else None


def model(request: Request) -> Model | None:
    """What the agent says in its numbers about its model. None: nothing yet."""
    stats = AgentState(state(request).store).stats()
    if stats is None:
        return None
    try:
        versions = json.loads(stats[1])["versions"]
        said = versions["model"]
        if not isinstance(said, dict):
            return None
        return Model(
            _text(said.get("name"), 60),
            _count(said.get("signs")),
            _count(said.get("pairs")),
            _text(said.get("sha256"), 64),
            said.get("from") == "option",
            _text(versions.get("agent"), 40),
            "name" not in said,
        )
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return None


@dataclass(frozen=True)
class Tile:
    key: str
    css: str
    label: str
    number: str
    foot: str
    href: str
    small: str = ""


def tiles(found: Sites, used: Model | None) -> list[Tile]:
    told = [row.site for row in found.rows if row.site is not None]
    well = sum(row.state == KNOWN_WELL for row in found.rows)
    total, rest = len(found.rows), len(found.rows) - well
    if not told:
        first = Tile("known", "calm", t.KNOWN, t.NOTHING, t.NOT_TOLD if total else t.NO_SITE, "/learning#sites")
        second = Tile("words", "requests", t.WORDS, t.NOTHING, t.NOT_TOLD, "/learning/words")
    else:
        waiting = sum(site.waiting for site in told)
        if any(row.as_of for row in found.rows):
            first = Tile("known", "calm", t.KNOWN, t.NOTHING, t.NOT_NOW, "/learning#sites")
        else:
            foot = t.still_learning(rest) if rest else t.ALL_KNOWN
            first = Tile("known", "ok" if well else "calm", t.KNOWN, str(well), foot, "/learning#sites", f"/ {total}")
        number = t.number(sum(site.learned for site in told))
        foot = t.still_wait(waiting) if waiting else t.NOTHING_WAITS
        second = Tile("words", "requests", t.WORDS, number, foot, "/learning/words")
    if used is None:
        said = (t.NOTHING, t.NOT_TOLD)
    elif used.own:
        said = (t.OWN, t.OWN_FOOT)
    else:
        said = (used.number, t.model_foot(used.name)) if used.name else (t.NOTHING, t.WITHOUT_NAME)
    found_tiles = [first, second]
    counted = [row for row in found.rows if row.site and row.site.avoided is not None]
    if counted and not any(row.as_of for row in found.rows):
        number = t.number(sum(row.site.avoided or 0 for row in counted if row.site))
        foot = t.WITHOUT_LEARNING_LISTED if all(row.watches for row in counted) else t.WITHOUT_LEARNING
        found_tiles.append(Tile("avoided", "blocked", t.AVOIDED, number, foot, "/learning#avoided", t.IN_A_WEEK))
    return [*found_tiles, Tile("model", "calm", t.MODEL, *said, "/learning/model")]
