"""What blocking would have done at a site, and how far the agent can be with learning there.

Control knows who came and what was reported, not what the agent has learned. So this names what the documentation of
the agent asks for (docs/operate.md there, "What teaches the agent") and what is missing of it."""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from ..policy import HostRule, rule_for_host
from ..protection import Effective, Protection, effective
from ..protection_state import EXAMINED, NOT_EXAMINED, SiteState
from .records import DAYS, Record, Traffic, Use
from .senders import Senders, network_of, sender_of
from .suggestions import would_block

PERIODS = (1, 7, DAYS)
PAGES = 3  # of one day that make a visit
VISITORS = 3  # the agent takes what so many have sent for ordinary
WEEK = 7
SMALL_SITE = 21  # days after which few visitors are no reason to wait any longer
_LEARNING = ((20, 7), (5, 21), (0, 56))  # visitors a day, and the days it took in a simulation of the agent
ONE_SENDER = 0.95  # of all requests
ENOUGH_TO_TELL = 50  # requests
TOP_PATHS = 3


@dataclass
class Count:
    """Requests that were reported and would have been blocked, or were."""

    requests: int = 0
    senders: int = 0
    visitors: int = 0  # networks of those that are no scanners and use the site as visitors do
    paths: list[tuple[str, int]] = field(default_factory=list)


@dataclass
class Affected:
    model: Count
    rules: Count
    limits: Count  # and countries

    @property
    def requests(self) -> int:
        return self.model.requests + self.rules.requests + self.limits.requests


@dataclass
class Site:
    name: str
    host: str  # the rule of the policy
    mode: str
    does: Effective | None
    affected: dict[int, Affected]
    logged: bool = False
    requests: int = 0  # in the last week, from the access log
    since: str = ""  # the first day with requests, "" if none is known
    days: int = 0  # whole ones from then on
    cut_off: bool = False  # it may be older than what is read here
    visitors: int = 0  # different ones in the last week
    visitors_a_day: int = 0
    one_sender: str = ""  # nearly all requests come from there
    suggestions: int = 0


class _Counter:
    def __init__(self) -> None:
        self.requests = 0
        self.senders: set[str] = set()
        self.visitors: set[str] = set()
        self.paths: Counter[str] = Counter()

    def add(self, r: Record, is_visitor: bool) -> None:
        self.requests += r.count
        self.senders.add(sender_of(r.source))
        if is_visitor:
            self.visitors.add(network_of(r.source))
        self.paths[r.path] += r.count

    def count(self) -> Count:
        return Count(self.requests, len(self.senders), len(self.visitors), self.paths.most_common(TOP_PATHS))


def _part(r: Record, severities: tuple[str, ...], does: Effective) -> str:
    """Which part would block a request, "" for none."""
    if r.signature:  # the least confidence that blocks does not matter for a rule
        return "rules" if does.known == "prevent" or r.action == "Prevent" else ""
    if r.is_limit:
        return "limits" if "prevent" in (does.limits, does.countries) or r.action == "Prevent" else ""
    return "model" if does.attacks == "prevent" and r.severity in severities else ""


def survey(
    records: Iterable[Record],
    traffic: Traffic,
    senders: Senders,
    rules: Iterable[HostRule],
    protection: Mapping[str, Protection],
    logs: Mapping[str, str],
    covered: Callable[[Record], bool],
    now: datetime,
) -> dict[str, Site]:
    """Each site of `logs` that has a rule."""
    by_host = {rule.host: rule for rule in rules}
    sites: dict[str, Site] = {}
    for name, log in logs.items():
        rule = by_host.get(rule_for_host(by_host, name))
        if rule is None or rule.own:
            continue
        p = protection.get(rule.host)
        sites[name] = Site(name, rule.host, rule.mode, effective(rule.mode, p) if p else None, {})
        _use(sites[name], traffic.get(log, {}), senders, now)
    starts = {days: (now - timedelta(days=days)).strftime("%Y-%m-%dT%H") for days in PERIODS}
    counted: dict[tuple[str, int, str], _Counter] = {}
    would: dict[str, tuple[tuple[str, ...], Effective]] = {}
    for host, p in protection.items():
        would[host] = would_block(p.confidence), effective("prevent-learn", p)
    for r in records:
        if r.site not in sites or r.host not in would:
            continue
        part = _part(r, *would[r.host])
        if not part or covered(r):
            continue
        visitor = not senders.is_scanner(r.source) and senders.is_visitor(r.site, r.source)
        for days, start in starts.items():
            if r.hour >= start:
                counted.setdefault((r.site, days, part), _Counter()).add(r, visitor)
    nothing = _Counter()
    for site in sites.values():
        for days in PERIODS:
            parts = (counted.get((site.name, days, part), nothing).count() for part in ("model", "rules", "limits"))
            site.affected[days] = Affected(*parts)
    return sites


def _use(site: Site, uses: Mapping[str, Use], senders: Senders, now: datetime) -> None:
    """Who came, from the access log."""
    first, start = "", (now - timedelta(days=WEEK - 1)).strftime("%Y-%m-%d")
    by_sender: Counter[str] = Counter()
    on_day: dict[str, set[str]] = {}
    for address, use in uses.items():
        first = min(filter(None, (first, min(use.by_day))))
        who = sender_of(address)
        for day, (answered, refused) in use.by_day.items():
            if day < start:
                continue
            by_sender[who] += answered + refused
            if answered >= PAGES and not senders.is_scanner(address):
                on_day.setdefault(day, set()).add(who)
    site.logged = bool(uses)
    site.requests = sum(by_sender.values())
    if first:
        site.since = first
        site.days = (now.date() - datetime.strptime(first, "%Y-%m-%d").date()).days
        site.cut_off = site.days >= DAYS - 1
    visitors = set[str]().union(*on_day.values())
    site.visitors = len(visitors)
    site.visitors_a_day = round(sum(map(len, on_day.values())) / min(site.days + 1, WEEK))
    if by_sender:
        who, most = by_sender.most_common(1)[0]
        if most >= ENOUGH_TO_TELL and most >= ONE_SENDER * site.requests:
            site.one_sender = who


@dataclass
class Advice:
    """Whether a site can block, as sentences."""

    blocks: bool = False  # it does so already
    ready: bool = False
    unknown: bool = False  # Control cannot tell whether anything is learned
    blockers: list[str] = field(default_factory=list)  # nothing is learned
    missing: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)  # for blocking


def _plural(number: int, one: str, more: str = "") -> str:
    return f"{number} {one if number == 1 else more or one + 's'}"


def days_needed(visitors_a_day: int) -> int:
    return next(days for visitors, days in _LEARNING if visitors_a_day >= visitors)


def advice(site: Site, examined: SiteState) -> Advice:
    said = Advice(blocks=site.does is not None and site.does.attacks == "prevent")
    if examined.state == NOT_EXAMINED:
        said.blockers.append(f"Requests to this site are not examined: {examined.why}.")
    elif examined.state != EXAMINED:
        said.unknown = True
        said.blockers.append(f"It is not known whether requests to this site are examined: {examined.why}.")
    if not site.logged:
        said.unknown = examined.state != NOT_EXAMINED
        if site.affected[DAYS].requests:
            said.blockers.append(
                "Control finds no access log of this site, so it cannot tell visitors from scanners. "
                "nginx has to write one with the name of the site."
            )
        else:
            said.blockers.append("No requests to this site are known yet.")
    elif not site.requests:
        said.blockers.append("No requests came to this site in the last 7 days.")
    elif site.one_sender:
        said.blockers.append(
            f"Nearly all requests come from one address ({site.one_sender}), and the agent needs several senders. If a "
            "proxy stands in front of nginx, set set_real_ip_from and real_ip_header there. If you are the only visitor, "
            "enter your address among those that teach the agent."
        )
    if said.blockers or said.blocks:
        return said
    if site.visitors < VISITORS:
        said.missing.append(
            f"{_plural(VISITORS - site.visitors, 'more visitor')} in a week: the agent takes for ordinary what at least "
            f"{VISITORS} of them send."
        )
    needed = days_needed(site.visitors_a_day)
    enough = min(needed, SMALL_SITE)
    if site.days < enough:
        said.missing.append(
            f"{_plural(enough - site.days, 'more day')}: with about {_plural(site.visitors_a_day, 'visitor')} a day, "
            f"learning took {_weeks(needed)} in tests."
        )
    hit = site.affected[WEEK].model.visitors + site.affected[WEEK].limits.visitors
    if hit:
        said.missing.append(
            f"{_plural(hit, 'visitor')} would have been blocked in the last 7 days. Look at these requests first."
        )
    else:
        said.reasons.append("In the last 7 days no visitor would have been blocked.")
    if site.days >= enough:
        since = "at least " if site.cut_off else ""
        said.reasons.append(
            f"There have been requests for {since}{site.days} days, with about "
            f"{_plural(site.visitors_a_day, 'visitor')} a day."
        )
    said.ready = not said.missing
    return said


def _weeks(days: int) -> str:
    return "about a week" if days <= WEEK else f"about {math.ceil(days / WEEK)} weeks"
