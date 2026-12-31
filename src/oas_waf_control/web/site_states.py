"""Whether each site runs, for the overview and the list of sites. The words come from site_health.py."""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime

from ..app_containers import Gone, app_names
from ..app_state import AppState
from ..asked_sites import BY_NGINX, ELSEWHERE, asked, servers_of
from ..policy import DEFAULT_HOST, HostRule, rule_for_host
from ..protection import Effective
from ..protection_state import NOT_EXAMINED, Inspection, answered_with_503, inspection, site_state
from ..proxy_hosts import HOST_RE, nginx_name_matches
from ..site_asker import START_PAGE, Question, check_paths, door, is_on, path_of
from ..site_health import Answers, Health, health, stored, without_container
from ..traffic import NO_LOGS, READING, site_of
from .common import nginx_texts
from .own_rule import own_names
from .site_rows import Site, nginx_sites, rows_of
from .unused_rules import no_sites


def find(rows: Iterable[Site], name: str) -> Site | None:
    """The server block that answers for this name: one that has it, else one whose pattern matches."""
    blocks = [row for row in rows if row.kind]
    return next((r for r in blocks if name.lower() in (n.lower() for n in r.names)), None) or next(
        (r for r in blocks if any(n != "_" and nginx_name_matches(n, name) for n in r.names)), None
    )


def _block(row: Site) -> int:
    return id(row.entry if row.entry is not None else row)


def logs_of(rows: Sequence[Site], names: Iterable[str]) -> dict[int, list[str]]:
    """Which of these names, of access logs or of answers, belong to each server block."""
    # rows with parts of the same server block, for example with a rule each, share its log
    found: dict[int, list[str]] = {}
    for name in names:
        row = find(rows, name)
        if row is not None:
            found.setdefault(_block(row), []).append(name)
    return found


def answers_of(app: AppState, names: Sequence[str]) -> dict[str, Answers]:
    """The answers of the site with these names in nginx, by what they are kept under."""
    rows, kept = nginx_sites(app.proxy_files) if app.proxy_files is not None else [], stored(app.store)
    row = next((found for name in names if (found := find(rows, name)) is not None), None)
    return {key: kept[key] for key in (logs_of(rows, kept).get(_block(row), ()) if row is not None else ())}


def traffic_status(app: AppState) -> str:
    """What the follower of the access logs says. The running one knows it also when the database refused to store it."""
    return getattr(app.access_log_follower, "status", None) or app.store.get_state("traffic_status") or ""


@dataclass(frozen=True)
class SiteStates:
    """What is known about all sites at one time."""

    whole: Inspection
    answers: Mapping[str, Answers]
    logs: frozenset[str]  # sites with an access log
    reading: bool  # whether the logs can be read
    closed: frozenset[str]  # sites that answer with 503 now, because the agent is away
    now: datetime
    asking: bool = False  # whether Control asks sites without visitors
    gone: Mapping[str, Gone] = field(default_factory=dict)  # name of a site -> the container that is gone behind it

    def of(self, row: Site, logs: Iterable[str]) -> Health:
        """`logs`: the names whose access log belongs to the row. One server block writes one, so the newest counts."""
        known = [self.answers[name] for name in logs if name in self.answers]
        return health(
            max(known, key=lambda a: a.line, default=None),
            row.examined,
            self.now,
            own=row.own,
            closed=not self.closed.isdisjoint(row.names),
            log=not self.logs.isdisjoint(logs),
            reading=self.reading,
            can_ask=self.asking and not row.own and any(HOST_RE.fullmatch(n.lower()) for n in row.names),
        )

    def fill(self, rows: list[Site]) -> None:
        """Give every row that is a site its state. A rule of the policy that no site is known for has none."""
        names = self.logs | self.answers.keys()
        belongs = logs_of(rows, names)
        for row in rows:
            if row.kind or row.name in names:
                row.logs = tuple(sorted(belongs.get(_block(row), [row.name])))
                row.health = self.of(row, row.logs)
                gone = next((self.gone[n.lower()] for n in row.names if n != "_" and n.lower() in self.gone), None)
                if row.kind and gone is not None:
                    row.health = without_container(row.health, gone.name, gone.is_stopped, gone.since, gone.nginx_runs)


def behind_sites(app: AppState) -> dict[str, set[str]]:
    """Name of a site -> the names behind it that can be those of containers."""
    return app_names(nginx_texts(app), app.settings)


def _without_container(app: AppState) -> dict[str, Gone]:
    """By the files as they are now, so that a change of the site counts at once."""
    gone = app.container_watch.gone
    if not gone:
        return {}
    found = {site: [gone[n] for n in sorted(names) if n in gone] for site, names in behind_sites(app).items()}
    return {site: min(those, key=lambda g: g.is_stopped) for site, those in found.items() if those}


def site_states(app: AppState, whole: Inspection | None = None) -> SiteStates:
    whole = whole or inspection(app.store)
    logs: set[str] = set()
    reading = bool(app.settings.nginx_log_dir) and traffic_status(app) in ("", READING, NO_LOGS)
    if reading:
        try:
            logs = {site for name in os.listdir(app.settings.nginx_log_dir) if (site := site_of(name))}
        except OSError:
            reading = False
    closed = answered_with_503(nginx_texts(app)) if whole.state == NOT_EXAMINED else []
    asking = app.proxy_files is not None and is_on(app.store) and door(app.settings, app.store) is not None
    gone = _without_container(app)
    return SiteStates(
        whole, stored(app.store), frozenset(logs), reading, frozenset(closed), datetime.now(UTC), asking, gone
    )


@dataclass
class Tile:
    """A site on the overview."""

    row: Site
    requests: int = 0
    blocked: int = 0
    reported: int = 0
    counted: list[str] = field(default_factory=list)  # the names in these numbers

    @property
    def name(self) -> str:
        return self.row.name

    @property
    def found(self) -> int:
        return self.blocked + self.reported

    @property
    def health(self) -> Health:
        assert self.row.health is not None  # tiles() gives every row one
        return self.row.health


def tiles(
    app: AppState,
    rules: list[HostRule],
    does: Mapping[str, Effective],
    requests: Mapping[str, int],
    events: Mapping[str, Mapping[str, int]],
) -> list[Tile]:
    """The sites that are there, those that need somebody first. nginx says which these are; without its files the
    access logs and the events do. A name that only a scanner asked for is none."""
    states = site_states(app)
    files = app.proxy_files
    blocks_there = nginx_sites(files) if files is not None else []
    found = [r for r in rows_of(blocks_there, rules) if r.kind and r.names != ["_"]]
    if files is None:
        hosts = [rule.host for rule in rules]
        named = {n for n in events if rule_for_host(hosts, n) not in ("", DEFAULT_HOST)}
        names = requests.keys() | states.logs | named
    else:  # a log without a server block here, such as one of an nginx on another host; default.access.log is no site
        left_out = no_sites(app.store, rules, blocks_there, states.answers)
        names = {n for n in requests if "." in n and find(found, n) is None and n.lower() not in left_out}
    found += [r for r in rows_of([Site(n, [n], "log") for n in sorted(names)], rules) if r.kind]
    for row in found:
        row.does = does.get(row.rule)
        row.examined = site_state(
            states.whole, row.waf, row.does, own=row.own, in_nginx=row.kind != "log", unread=row.waf_unread
        )
    states.fill(found)
    blocks: dict[int, list[Site]] = {}
    for row in found:
        blocks.setdefault(_block(row), []).append(row)
    by_name: dict[str, Tile] = {}
    for parts in blocks.values():  # one for each server block, with the state of its worst part
        worst = min(parts, key=lambda row: row.health.rank if row.health else 0)
        served = [name for row in parts for name in row.names]
        first = getattr(worst.entry, "server_names", None) or [worst.name]
        name = first[0] if first[0] in served else served[0]
        by_name.setdefault(name, Tile(replace(worst, name=name, names=served)))
    for name in {*requests, *events}:
        site = find((tile.row for tile in by_name.values()), name)
        if site is None:
            continue
        tile = by_name[site.name]
        tile.counted.append(name)
        tile.requests += requests.get(name, 0)
        tile.blocked += events.get(name, {}).get("blocked", 0)
        tile.reported += events.get(name, {}).get("detected", 0)
    return sorted(by_name.values(), key=lambda t: (t.health.rank, t.name.lower()))


def askable(app: AppState) -> dict[str, Question]:
    """The sites that site_asker.py can ask: what their answers are kept under -> what it asks for. Only names that
    nginx has a server block for at the address that is asked: for any other one its default server would answer."""
    files = app.proxy_files
    if files is None:
        return {}
    rows = nginx_sites(files)
    own = own_names(app)
    way = door(app.settings, app.store)
    paths, answers = check_paths(app.store), stored(app.store)
    servers, logs = servers_of(nginx_texts(app), app.settings), logs_of(rows, answers)
    found = {}
    for row in rows:
        names = plain_names(row.names)
        if not names or not own.isdisjoint(n.lower() for n in row.names):
            continue
        path = path_of(paths, row.names) or START_PAGE
        name, in_the_way = asked(servers, names, path, way.url) if way is not None else (names[0], "")
        if in_the_way not in (ELSEWHERE, BY_NGINX):
            newest = max(logs.get(_block(row), ()), key=lambda key: (answers[key].line, key), default=name)
            found[newest] = Question(name, path)
    return found


def plain_names(names: Iterable[str]) -> list[str]:
    """Without patterns and the like: a question needs a name."""
    return [name for name in names if HOST_RE.fullmatch(name.lower())]
