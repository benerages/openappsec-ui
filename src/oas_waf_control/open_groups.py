"""Groups of flagged events that wait for a decision: those no exception in the policy covers.

Checking a group means matching its events against every exception, which is slow, so a check is
kept: per period (event filter) with the policy's SHA-256 and the highest event id it saw. When
events have only been added since, the groups they joined are checked again and the others keep
their result; a removal of events, another policy or other limits check every group again.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from dataclasses import dataclass, field, replace
from time import monotonic

from .db import EventFilter, EventGroup, Hide
from .events import NOT_AN_ATTACK
from .exception_builder import MatchBudget, Matcher
from .exception_limits import has_ended
from .policy import PolicyException, rules_left_out
from .threads import in_thread
from .web.exception_views import applied, describe

# every group is checked on the server: at most this many groups, the newest first, and for at
# most this long in total
OPEN_SCAN_LIMIT = 2000
OPEN_BUDGET_SECONDS = 2.0
# a group counts as covered only if every variant (source address, value) is; groups with
# more variants stay open, unless an exception on what all of its events share covers it
VARIANT_LIMIT = 50
GROUP_CONDITIONS = {"url", "paramName"}  # part of the group's key, so the same for all of its events
SCANNER_FILES = 3  # that no site offers: whoever asks for so many is a scanner
CACHED = 8  # periods kept: the overview's three, the menu's and those of the event list
INCOMPLETE_SECONDS = 60  # an incomplete check is done again after this time, not on every page

Key = tuple[str, str, str, str]  # site, path, attack type, parameter


def group_key(g: EventGroup) -> Key:
    return (g.site, g.path, g.incident_type, g.matched_parameter)


@dataclass
class GroupCheck:
    """One group as it was checked."""

    group: EventGroup
    ids: list[int]  # the newest event of each variant that was looked at
    variants: int
    covered: dict[int, list[dict[str, str]]]  # event id -> exceptions; ids missing were not decided
    open: bool
    sites: set[tuple[str, str]]  # (site, rule) of its open events, if open
    sources: frozenset[str] = (
        frozenset()
    )  # source addresses of the uncovered events, "" if one was not loaded; with more variants than were
    # looked at those of all its events, and none if they are too many as well


@dataclass
class Scan:
    """The newest OPEN_SCAN_LIMIT groups, split by whether the policy's exceptions cover them. A
    group is covered only when every one of its variants was checked and matches an exception."""

    open: list[EventGroup]  # newest first
    covered_groups: list[EventGroup]
    unchecked: int  # older groups that were not looked at
    keys: list[Key]  # of the groups that were
    covered: dict[int, list[dict[str, str]]]  # event id -> exceptions
    incomplete: bool
    variants_capped: bool
    sites: dict[int, set[tuple[str, str]]]  # latest id of an open group -> (site, rule) of its open events
    upto: int = 0  # the highest event id the check saw
    total: int = 0  # groups, checked or not
    checks: dict[Key, GroupCheck] = field(default_factory=dict)  # the checked groups, newest first


def covered_by(
    events, exceptions: list[PolicyException], seconds: float | None = None
) -> tuple[dict[int, list[dict[str, str]]], bool]:
    """Event id -> the exceptions that match it, with action and scope; and whether some
    match could not be decided (a pattern took too long, or the budget ran out). The budget
    starts here, in the worker thread, not while the call waits for one."""
    budget = MatchBudget() if seconds is None else MatchBudget(seconds)
    matcher = Matcher(exceptions, budget)
    left_out = rules_left_out(exceptions)
    described = {id(exc): describe(exc, left_out.get(exc.name, ())) for exc in exceptions}
    covered = {}
    for e in events:
        if budget.exhausted:
            break
        found = [described[id(exc)] for exc in matcher.covering(e)]
        covered[e.id] = found or applied(e, exceptions) if e.settled else found
    return covered, budget.incomplete


async def _check(
    store, event_filter: EventFilter, exceptions: list[PolicyException], groups: list[EventGroup]
) -> tuple[dict[Key, GroupCheck], bool]:
    """Check these groups; and whether some match could not be decided."""
    keys = [group_key(g) for g in groups]
    variants = await in_thread(store.group_variants, event_filter, VARIANT_LIMIT, keys)
    members = {key: variants.get(key, ([g.latest_id], 1)) for g, key in zip(groups, keys, strict=True)}
    order = list(dict.fromkeys(i for key in keys for i in members[key][0]))  # the newest groups first
    loaded = await in_thread(store.events_for_matching, order)
    events = [loaded[i] for i in order if i in loaded]
    covered, incomplete = await in_thread(covered_by, events, exceptions, OPEN_BUDGET_SECONDS)
    # by name, as in `covered`; a policy written by hand may have two exceptions of one name
    whole = {exc.name for exc in exceptions if exc.conditions.keys() <= GROUP_CONDITIONS}
    whole -= {exc.name for exc in exceptions if not exc.conditions.keys() <= GROUP_CONDITIONS}
    capped = {
        key
        for g, key in zip(groups, keys, strict=True)
        if members[key][1] > len(members[key][0]) and g.source_ips <= VARIANT_LIMIT
    }
    addresses = await in_thread(store.group_sources, event_filter, list(capped)) if capped else {}
    checks = {}
    for g, key in zip(groups, keys, strict=True):
        ids, count = members[key]
        uncovered = [i for i in ids if not covered.get(i)]
        is_open = bool(uncovered or count > len(ids))
        if g.settled or is_open and any(exc["name"] in whole for i in ids for exc in covered.get(i, ())):
            is_open = False
        sites: set[tuple[str, str]] = set()
        if count > len(ids):
            sources = frozenset(addresses.get(key, ()))
        else:
            sources = frozenset(loaded[i].source_ip if i in loaded else "" for i in uncovered)
        if is_open:
            sites = {(e.site, e.host) for i in uncovered if (e := loaded.get(i))} or {(g.site, g.host)}
        checks[key] = GroupCheck(g, ids, count, {i: covered[i] for i in ids if i in covered}, is_open, sites, sources)
    return checks, incomplete


async def scan_groups(
    store,
    event_filter: EventFilter,
    exceptions: list[PolicyException],
    previous: Scan | None = None,
    upto: int | None = None,
) -> Scan:
    """Check the newest OPEN_SCAN_LIMIT groups of the events up to id `upto` (the newest event if
    not given). With `previous`, a check of the same filter and exceptions for which no events were
    removed since, only the groups that got events after it are checked again."""
    if upto is None:
        upto = (await in_thread(store.events_stamp))[0]
    bounded = replace(event_filter, upto_id=upto)
    if previous is None:
        groups, total = await in_thread(store.query_groups, bounded, 1, OPEN_SCAN_LIMIT, "recent")
        checks, incomplete = await _check(store, bounded, exceptions, groups)
    else:
        # A group's place (last seen, then newest id) only moves up when events join it, so the
        # newest groups now are among the ones checked before and the ones that changed.
        changed, new_groups = await in_thread(store.changed_groups, bounded, previous.upto)
        total = previous.total + new_groups
        pool = {key: check.group for key, check in previous.checks.items()}
        pool.update((group_key(g), g) for g in changed)
        groups = sorted(pool.values(), key=lambda g: (g.last_seen, g.latest_id), reverse=True)[:OPEN_SCAN_LIMIT]
        renewed = {group_key(g) for g in changed}
        fresh, incomplete = await _check(store, bounded, exceptions, [g for g in groups if group_key(g) in renewed])
        checks = {key: fresh.get(key) or previous.checks[key] for key in map(group_key, groups)}
        incomplete = incomplete or previous.incomplete
    return _scan(checks, total, incomplete, upto)


def _scan(checks: dict[Key, GroupCheck], total: int, incomplete: bool, upto: int) -> Scan:
    open_groups, covered_groups, sites, covered = [], [], {}, {}
    for check in checks.values():
        covered.update(check.covered)
        if check.open:
            open_groups.append(check.group)
            sites[check.group.latest_id] = check.sites
        else:
            covered_groups.append(check.group)
    return Scan(
        open_groups,
        covered_groups,
        total - len(checks),
        list(checks),
        covered,
        incomplete,
        any(c.variants > len(c.ids) for c in checks.values()),
        sites,
        upto,
        total,
        checks,
    )


@dataclass
class _Kept:
    stamp: tuple  # policy, how many exceptions have ended, removals of events, limits: what the result depends on besides new events
    scan: Scan
    until: float | None  # monotonic() after which an incomplete result is checked again


async def cached_scan(
    lock: asyncio.Lock,
    cache: dict,
    store,
    event_filter: EventFilter,
    exceptions: list[PolicyException],
    policy_sha256: str,
) -> Scan:
    """scan_groups, done again only for what changed since the last call with the same filter.
    `cache` (filter -> kept check) and `lock` are the application's; one check runs at a time."""
    async with lock:
        upto, removals = await in_thread(store.events_stamp)
        ended = sum(map(has_ended, exceptions))  # what these covered is open again
        stamp = (policy_sha256, ended, removals, OPEN_SCAN_LIMIT, VARIANT_LIMIT, OPEN_BUDGET_SECONDS)
        kept = cache.pop(event_filter, None)
        if kept is not None and (
            kept.stamp != stamp
            or kept.scan.upto > upto  # the newest events are gone: not a state that only grew
            or (kept.until is not None and monotonic() >= kept.until)
        ):
            kept = None
        if kept is not None and kept.scan.upto == upto:
            scan = kept.scan
        else:
            scan = await scan_groups(store, event_filter, exceptions, kept.scan if kept else None, upto)
        if kept is not None and kept.until is not None:
            until = kept.until  # an incomplete result stays incomplete until it is checked again
        else:
            until = monotonic() + INCOMPLETE_SECONDS if scan.incomplete else None
        while len(cache) >= CACHED:
            cache.pop(next(iter(cache)))
        cache[event_filter] = _Kept(stamp, scan, until)  # the most recently used last
        return scan


@dataclass
class OpenSummary:
    """Groups of events that no exception in the policy covers."""

    groups: list[EventGroup] = field(default_factory=list)  # checked ones, newest first
    total: int = 0  # with the older groups that were not checked
    events: int = 0  # of the checked groups
    unchecked: int = 0  # older groups that were not checked; part of the total
    variants_capped: bool = False  # some groups had too many events to look at each; they count as open
    sites: dict[tuple[str, str], set[int]] = field(default_factory=dict)  # (site, rule) -> latest ids of its groups
    covered_events: int = 0  # of the checked groups that exceptions cover
    hidden_events: int = 0  # of the checked groups that a hide covers
    scan_events: int = 0  # of the groups that asked for what no site offers; they need no decision
    error: str = ""  # why the policy could not be read; nothing is counted then

    @property
    def partial(self) -> bool:
        """Whether a site that is not in `sites` may still have open groups."""
        return bool(self.error or self.unchecked)  # a group is of one site, also one with too many events


@dataclass
class HideIndex:
    """The hides by what they hide; the ended ones apart, to tell when a group came back."""

    groups: dict[Key, Hide]
    sources: dict[str, Hide]
    expired_groups: dict[Key, Hide]
    expired_sources: dict[str, Hide]

    @classmethod
    def of(cls, hides: list[Hide]) -> HideIndex:
        index = cls({}, {}, {}, {})
        for h in hides:
            if h.kind == "group":
                (index.expired_groups if h.expired else index.groups)[h.key] = h
            else:
                (index.expired_sources if h.expired else index.sources)[h.source_ip] = h
        return index

    @property
    def active(self) -> bool:
        """Whether a hide takes anything out of "Open"; ended hides do not."""
        return bool(self.groups or self.sources)

    def for_group(self, g: EventGroup) -> Hide | None:
        """The active hide of this group, not one of its source addresses."""
        return self.groups.get(group_key(g))

    def for_event(self, e) -> Hide | None:
        """The active hide of the event's group, else of its source address."""
        return self.groups.get((e.site, e.path, e.incident_type, e.matched_parameter)) or self.sources.get(e.source_ip)


@dataclass
class Split:
    """The open groups of a scan, split by the hides and by what they need."""

    open: list[EventGroup]
    hidden: list[tuple[EventGroup, Hide]]
    came_back: dict[int, Hide]  # latest id of an open group -> the ended hide that would have hidden it
    group_keys: list[Key]  # of the active group hides: left out of the groups that were not checked
    scans: list[EventGroup] = field(default_factory=list)  # requests for what no site offers: apart from `open`


def split_hidden(scan: Scan, index: HideIndex) -> Split:
    """Groups that a hide covers leave "Open". A source hide counts only when every uncovered event is
    from a hidden address, see GroupCheck.sources. Covered groups are never looked at: an exception
    beats a hide."""
    open_groups: list[EventGroup] = []
    hidden: list[tuple[EventGroup, Hide]] = []
    came_back: dict[int, Hide] = {}
    for g in scan.open:
        key = group_key(g)
        c = scan.checks[key]
        hide = index.groups.get(key)
        if hide is None and c.sources and all(a in index.sources for a in c.sources):
            hide = index.sources[min(c.sources)]
        if hide is not None:
            hidden.append((g, hide))
            continue
        open_groups.append(g)
        ended = index.expired_groups.get(key)
        # by a source hide only if the ended hides, with the active ones, would have hidden it: as above
        if ended is None and c.sources:
            if all(a in index.sources or a in index.expired_sources for a in c.sources):
                ended = index.expired_sources[min(a for a in c.sources if a in index.expired_sources)]
        if ended is not None:
            came_back[g.latest_id] = ended
    noise = _scans(scan, open_groups)
    return Split(
        [g for g in open_groups if g.latest_id not in noise],
        hidden,
        came_back,
        list(index.groups),
        [g for g in open_groups if g.latest_id in noise],
    )


def _scans(scan: Scan, groups: list[EventGroup]) -> set[int]:
    """The newest events of the groups that are noise of scanners: requests for what no site offers, and what the
    engine finds in other paths that only addresses ask for which have asked for several such files."""
    found = {g.latest_id for g in groups if g.is_scan}
    asked = Counter(
        source
        for source, _path in {(a, g.path) for g in groups if g.is_scan for a in scan.checks[group_key(g)].sources}
    )
    scanners = {source for source, files in asked.items() if source and files >= SCANNER_FILES}
    for g in groups:
        sources = scan.checks[group_key(g)].sources
        if not g.matched_parameter and g.incident_type and g.incident_type not in NOT_AN_ATTACK:
            if sources and sources <= scanners:
                found.add(g.latest_id)
    return found


def current_hides(store) -> HideIndex:
    """The hides, after ending the Bad actor hides that an unblocked attack ended since the last look."""
    store.expire_hides()
    return HideIndex.of(store.hides())


async def load_hides(store) -> HideIndex:
    return await in_thread(current_hides, store)


async def count_unchecked(store, event_filter: EventFilter, scan: Scan, split: Split) -> tuple[int, int]:
    """The older groups that were not checked: those no group hide covers, which count as open, and
    all of them. The check counted them; only the hides are looked up, as of the same moment."""
    if not scan.unchecked:
        return 0, 0
    older = [key for key in split.group_keys if key not in scan.checks]
    hidden = await in_thread(store.count_existing, replace(event_filter, upto_id=scan.upto), older)
    return max(0, scan.unchecked - hidden), scan.unchecked


def open_variants_capped(scan: Scan, split: Split) -> bool:
    """Whether an open group had more variants than were checked; hidden groups do not matter."""
    return any(scan.checks[group_key(g)].variants > len(scan.checks[group_key(g)].ids) for g in split.open)


async def summarize(store, event_filter: EventFilter, scan: Scan, split: Split) -> OpenSummary:
    sites: dict[tuple[str, str], set[int]] = {}
    for g in split.open:  # without the scans, as the menu and the list of events count
        for place in scan.sites.get(g.latest_id, ()):
            sites.setdefault(place, set()).add(g.latest_id)
    unchecked, _all = await count_unchecked(store, event_filter, scan, split)
    return OpenSummary(
        split.open,
        len(split.open) + unchecked,
        sum(g.count for g in split.open),
        unchecked,
        open_variants_capped(scan, split),
        sites,
        covered_events=sum(g.count for g in scan.covered_groups),
        hidden_events=sum(g.count for g, _hide in split.hidden),
        scan_events=sum(g.count for g in split.scans),
    )


async def open_groups_page(
    store, event_filter: EventFilter, scan: Scan, split: Split, unchecked: int, page: int, per_page: int
):
    """The page of groups for "Open": those without an exception that no hide covers.

    The checked groups come first, in the usual host order; older groups follow unchecked, newest
    first: a group leaves "Open" only when a check found it covered, or by a group hide. `unchecked`
    is the first number of count_unchecked. Returns groups, total, host totals, unchecked, page.
    Everything is as of the check: a group that arrives meanwhile waits for the next one.
    """
    event_filter = replace(event_filter, upto_id=scan.upto)
    checked_open = by_host(split.open)
    skipped = scan.keys + split.group_keys
    total = len(checked_open) + unchecked
    # saving an exception from the last page can leave that page empty: show the last one
    page = min(page, max(1, -(-total // per_page)))
    start, end = (page - 1) * per_page, page * per_page
    groups = checked_open[start:end]
    if end > len(checked_open) and unchecked:
        # the unchecked groups are those not scanned, wherever new events have moved them since
        skip = max(0, start - len(checked_open))
        more, _n = await in_thread(
            store.query_groups, event_filter, 1, end - max(start, len(checked_open)), "recent", skip, skipped
        )
        groups = groups + more

    totals = host_totals(checked_open)
    if unchecked:
        # the groups not scanned, counted by key: events added meanwhile to a checked group, or to one
        # that a group hide covers, stay out
        for host, (n_groups, n_events) in (await in_thread(store.host_totals, event_filter, skipped)).items():
            old_groups, old_events = totals.get(host, (0, 0))
            totals[host] = (old_groups + n_groups, old_events + n_events)
    return groups, total, totals, unchecked, page


def covered_groups_page(scan: Scan, page: int, per_page: int):
    """The page of groups for "Covered": those whose events all match an exception. Returns
    groups, total, host totals, unchecked, page."""
    covered = by_host(scan.covered_groups)
    page = min(page, max(1, -(-len(covered) // per_page)))
    groups = covered[(page - 1) * per_page : page * per_page]
    return groups, len(covered), host_totals(covered), scan.unchecked, page


def hidden_groups_page(split: Split, page: int, per_page: int):
    """The page of groups for "Hidden": open groups that a hide covers. Returns groups, total,
    host totals, unchecked, page."""
    hidden = by_host([g for g, _hide in split.hidden])
    page = min(page, max(1, -(-len(hidden) // per_page)))
    groups = hidden[(page - 1) * per_page : page * per_page]
    return groups, len(hidden), host_totals(hidden), 0, page


def host_totals(groups: list[EventGroup]) -> dict[str, tuple[int, int]]:
    """Site -> number of groups and of events."""
    totals: dict[str, tuple[int, int]] = {}
    for g in groups:
        n_groups, n_events = totals.get(g.site, (0, 0))
        totals[g.site] = (n_groups + 1, n_events + g.count)
    return totals


def by_host(groups: list) -> list:
    """Groups in the grouped view's order: the host with the newest group first, the groups of
    a host together, the most recently seen first. Expects groups newest first."""
    host_last: dict[str, str] = {}
    for g in groups:
        host_last.setdefault(g.site, g.last_seen)
    rank = {host: i for i, host in enumerate(host_last)}
    return sorted(groups, key=lambda g: rank[g.site])  # stable: keeps newest first per host
