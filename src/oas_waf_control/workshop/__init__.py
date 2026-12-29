"""The workshop: what the agent reported again and again, put together for somebody to look at.

It does not judge. Whether a finding was an attack or a false alarm is not in the events: a request that was blocked
never got an answer, and one that passed got the same answer with an attack in it. Whoever has a few networks can also
look like visitors. So this counts, says where, and leads to the events. It asks nothing of the agent and changes
nothing."""

from __future__ import annotations

import functools
import ipaddress
import re
from collections import Counter
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from dataclasses import field as made
from datetime import datetime, timedelta

from ..db import Store
from ..events import GEO_FILTER, NOT_AN_ATTACK
from ..exception_builder import MatchBudget, Matcher
from ..policy import DEFAULT_HOST, PolicyException, RulePlace
from ..timefmt import to_agent_ts

ATTACKS, RULES, LIMITS, COUNTRIES = "attacks", "rules", "limits", "countries"
KINDS = (ATTACKS, RULES, LIMITS, COUNTRIES)
PERIODS = (1, 7, 30)  # days
AGAIN = 2  # different days that make a finding a repeated one
PLACES_OF_ONE = 200  # that count of one sender in the list, the newest first: nobody fills it alone
PLACES = 50_000  # in memory
EXAMPLES = 4  # that are remembered of each severity
SPELLINGS = 200  # of the paths and of the name of a site that are kept for a finding
COMPARED = 200  # findings whose newest event is compared with the exceptions
MATCHING = 1.0  # seconds for that
PRIVATE = "private addresses"  # one sender: behind a proxy they are its addresses
_PRIVATE = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "fc00::/7", "fe80::/10")
]
# the names of the parts of a value that the agent divides, see docs/behaviour/deep.md there
_PARTS = re.compile(r"(?:\.(?:pipe|sem|asterisk|comma|amp))+$")
_NUMBER = re.compile(r"(?<=/)[0-9]+(?=/|$)")


@dataclass(eq=False)
class Repeated:
    """One field of one path, reported with one method and in one part of the request."""

    site: str  # "" for a name that no site has
    method: str
    route: str
    place: str
    field: str
    requests: int = 0
    blocked: int = 0
    severities: Counter[str] = made(default_factory=Counter)
    networks: set[str] = made(default_factory=set)
    on_days: set[str] = made(default_factory=set)
    paths: set[str] = made(default_factory=set)
    fields: set[str] = made(default_factory=set)  # as the agent wrote them
    names: set[str] = made(default_factory=set)  # of the site, as they were sent
    examples: list[int] = made(default_factory=list)  # ids of events, the most severe first
    last: str = ""
    state: str = ""  # of the newest event: "exception", "hidden" or ""

    @property
    def senders(self) -> int:
        return len(self.networks)

    @property
    def days(self) -> int:
        return len(self.on_days)


@dataclass
class Count:
    requests: int = 0
    blocked: int = 0
    senders: int = 0
    severities: Counter[str] = made(default_factory=Counter)


@dataclass
class Site:
    periods: dict[int, dict[str, Count]]
    paths: dict[str, list[tuple[str, int]]]  # kind -> the most frequent ones


@dataclass
class Findings:
    at: datetime
    repeated: list[Repeated]
    sites: dict[str, Site]  # with something that was reported; "" for the names that no site has
    left_out: int  # senders of which only a part is in the list
    is_full: bool  # there were more places than the list can hold


def network_of(address: str) -> str:
    """What one customer of a provider can easily have: a /24 of IPv4, a /48 of IPv6, and all private addresses."""
    # neighbours in IPv4 have the same answer, and there can be very many of them
    first, _dot, last = address.rpartition(".")
    return _network(f"{first}.0" if first.count(".") == 2 and last.isdecimal() else address)


@functools.lru_cache(maxsize=65536)
def _network(address: str) -> str:
    try:
        found = ipaddress.ip_address(address.strip().partition("%")[0])
    except ValueError:
        return address
    if isinstance(found, ipaddress.IPv6Address) and found.ipv4_mapped:
        found = found.ipv4_mapped
    if any(found.version == n.version and found in n for n in _PRIVATE):
        return PRIVATE
    return str(ipaddress.ip_network((found, 24 if found.version == 4 else 48), strict=False))


def kind_of(types: str, has_rule: bool) -> str:
    if has_rule:
        return RULES
    named = {part.strip() for part in types.split(",") if part.strip()}
    if named <= {GEO_FILTER}:
        return COUNTRIES
    return LIMITS if named <= NOT_AN_ATTACK else ATTACKS


def site_of(sent: str, rule: str, sites: Collection[str]) -> str:
    """The site of an event. A client can write any name, so only one that is known counts, or that of the rule."""
    name = re.sub(r":[0-9]*$", "", sent.strip().lower()).rstrip(".")
    if name in sites:
        return name
    return "" if rule == DEFAULT_HOST else RulePlace.of(rule).name


class _Sum:
    """The events of a site and a kind. They come newest first."""

    def __init__(self) -> None:
        self.requests, self.blocked = [0] * len(PERIODS), [0] * len(PERIODS)
        self.severities: list[Counter[str]] = [Counter() for _ in PERIODS]
        self.newest: list[set[str]] = [set() for _ in PERIODS]
        self.paths: Counter[str] = Counter()

    def counts(self) -> Iterable[Count]:
        count, senders = Count(), set[str]()
        for n in range(len(PERIODS)):
            senders |= self.newest[n]
            count = Count(
                count.requests + self.requests[n],
                count.blocked + self.blocked[n],
                len(senders),
                count.severities + self.severities[n],
            )
            yield count


def look(store: Store, sites: Collection[str], exceptions: Iterable[PolicyException], now: datetime) -> Findings:
    """`sites`: the names that are known."""
    route = functools.lru_cache(maxsize=65536)(lambda path: _NUMBER.sub("<number>", path))
    kind_named = functools.lru_cache(maxsize=4096)(kind_of)
    name_of = functools.lru_cache(maxsize=65536)(lambda sent, rule: site_of(sent, rule, sites))
    day, week = (to_agent_ts(now - timedelta(days=days)) for days in PERIODS[:2])
    sums: dict[tuple[str, str], _Sum] = {}
    places: dict[tuple[str, ...], Repeated] = {}
    of_one: Counter[str] = Counter()  # places of a sender
    left_out: set[str] = set()
    is_full = False
    for row in store.reported(now - timedelta(days=PERIODS[-1]), now):
        number, at, method, rule, sent, path, place, name, types, severity, action, source, signature = row
        site, kind, sender = name_of(sent or rule, rule), kind_named(types, signature != ""), network_of(source)
        where, is_blocked = route(path), action == "Prevent"
        total = sums.get((site, kind)) or sums.setdefault((site, kind), _Sum())
        period = 0 if at >= day else 1 if at >= week else 2
        total.requests[period] += 1
        total.blocked[period] += is_blocked
        total.severities[period][severity] += 1
        total.newest[period].add(sender)
        if where in total.paths or len(total.paths) < PLACES:
            total.paths[where] += 1
        if kind != ATTACKS:
            continue
        key = (site, method, where, place, _PARTS.sub("", name) or name)
        one = places.get(key)
        if one is None or sender not in one.networks:
            if of_one[sender] >= PLACES_OF_ONE:
                left_out.add(sender)
                continue
            if one is None:
                if len(places) >= PLACES:
                    is_full = True
                    continue
                one = places[key] = Repeated(*key, last=at)
            of_one[sender] += 1
            one.networks.add(sender)
        one.requests += 1
        one.blocked += is_blocked
        one.on_days.add(at[:10])
        if one.severities[severity] < EXAMPLES:
            one.examples.append(number)
        one.severities[severity] += 1
        one.fields.add(name)
        if len(one.paths) < SPELLINGS:
            one.paths.add(path)
        if len(one.names) < SPELLINGS:
            one.names.add(sent or rule)
    repeated = [one for one in places.values() if one.days >= AGAIN]
    for one in repeated:
        if len(one.paths) == 1:  # a number that never changes stays as it is
            one.route = next(iter(one.paths))
    repeated.sort(key=lambda one: (-one.senders, -one.days, -one.requests, one.last, one.route, one.field))
    _compare(store, repeated[:COMPARED], exceptions)
    repeated.sort(key=lambda one: one.state != "")
    nothing = _Sum()
    found = {}
    for site in sorted({site for site, _kind in sums}):
        of_kind = {kind: sums.get((site, kind), nothing) for kind in KINDS}
        by_kind = {kind: list(total.counts()) for kind, total in of_kind.items()}
        periods = {days: {kind: by_kind[kind][n] for kind in KINDS} for n, days in enumerate(PERIODS)}
        found[site] = Site(periods, {kind: total.paths.most_common(3) for kind, total in of_kind.items()})
    return Findings(now, repeated, found, len(left_out), is_full)


def _compare(store: Store, found: list[Repeated], exceptions: Iterable[PolicyException]) -> None:
    """Whether somebody has dealt with a finding already, by its newest event."""
    matcher = Matcher([e for e in exceptions if e.action in ("skip", "accept")], MatchBudget(MATCHING))
    hides = [hide for hide in store.hides() if not hide.expired_at]
    groups = {(h.host, h.path, h.incident_type, h.matched_parameter) for h in hides if h.kind == "group"}
    sources = {h.source_ip for h in hides if h.kind == "source"}
    events = store.events_for_matching([max(one.examples) for one in found])
    for one in found:
        event = events.get(max(one.examples))
        if event is None:  # it has been removed meanwhile
            continue
        if matcher.covering(event):
            one.state = "exception"
        elif event.source_ip in sources or (
            (event.site, event.path, event.incident_type, event.matched_parameter) in groups
        ):
            one.state = "hidden"
