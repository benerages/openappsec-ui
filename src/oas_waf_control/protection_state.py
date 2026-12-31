"""Whether requests are examined. The one place that says so, for the whole installation and for each site: every
page takes its words from here.

It goes by what the agent says about itself: whether its container runs, and the numbers that it writes into its log
once a minute, with the connections of nginx. nginx opens these when it starts, also without visitors, so none means
that no request reaches the agent. A log that can be read says nothing of the kind."""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from .agents import MISSING, STOPPED, AgentState
from .db import Store
from .nginx_syntax import ParseError, Statement, parse
from .protection import Effective
from .timefmt import parse_agent_time

EXAMINED, NOT_EXAMINED, UNKNOWN = "examined", "not examined", "unknown"
STALE = timedelta(seconds=150)  # the agent writes its numbers once a minute
RECENTLY = timedelta(minutes=10)  # so long a gap that has ended stays visible
# words of the agent for a last minute in which nginx decided without it
NGINX_ALONE = frozenset({"module", "connections"})


@dataclass(frozen=True)
class Numbers:
    """What the agent wrote last. Requests count from its start on."""

    at: str
    state: str = ""
    why: tuple[str, ...] = ()
    connections: int = 0
    requests: int = 0
    passed: int = 0
    blocked: int = 0
    not_judged: int = 0  # not examined to their end
    events_lost: int = 0
    exception_keys: frozenset[str] = frozenset()  # what it reads in an exception; an older version does not say it


@dataclass(frozen=True)
class Alarm:
    """Something that has to stand on every page. `level`: bad, warn or info."""

    level: str
    title: str
    text: str
    link: tuple[str, str] = ("/agent", "Status")
    way_out: tuple[str, str] | None = None
    at: str = ""  # until when, for something that is over
    key: str = ""  # its name in closed_messages.py
    since: str = ""  # tells one time from the next, if the words are the same


@dataclass(frozen=True)
class Inspection:
    """For the whole installation. `why` is short, for a place beside a site."""

    state: str
    why: str = ""
    numbers: Numbers | None = None
    alarms: tuple[Alarm, ...] = ()

    @property
    def label(self) -> str:
        return {
            EXAMINED: "Requests are checked",
            NOT_EXAMINED: "Requests are not checked",
            UNKNOWN: "Not known whether requests are checked",
        }[self.state]

    @property
    def level(self) -> str:
        return {EXAMINED: "ok", NOT_EXAMINED: "bad", UNKNOWN: "warn"}[self.state]


@dataclass(frozen=True)
class SiteState:
    state: str
    why: str = ""
    meant: bool = False  # not examined on purpose: somebody switched it off for this site


def _count(value: Any) -> int:
    return value if isinstance(value, int) and value > 0 else 0


def read_numbers(at: str, line: str) -> Numbers | None:
    try:
        data = json.loads(line)
        decisions = data.get("decisions") or {}
        not_judged = decisions.get("not_judged") or {}
        return Numbers(
            at,
            str(data.get("state") or ""),
            tuple(str(word) for word in data.get("why") or ()),
            _count(data["connections"]),
            _count(decisions.get("requests")),
            _count(decisions.get("passed")),
            _count(decisions.get("blocked")),
            sum(map(_count, not_judged.values())),
            _count(data.get("events_lost")),
            frozenset(map(str, data.get("exception_keys") or ())),
        )
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return None


def is_gap(numbers: Numbers) -> bool:
    """Whether requests went past the agent in the minute before."""
    return numbers.connections == 0 or bool(NGINX_ALONE & set(numbers.why))


def not_examined(before: str, numbers: Numbers, started: str, created: str) -> list[tuple[datetime, datetime, bool]]:
    """The times without examination until these numbers: begin, end, and whether it was only a part of the requests.
    `before`: when the agent wrote the last ones. `started`: its last start. A hole in the log alone proves nothing,
    and neither does the log of a container that was `created` later: what the one before wrote may be lost."""
    at = parse_agent_time(numbers.at)
    if at is None:
        return []
    last, start = parse_agent_time(before) if before else None, parse_agent_time(started) if started else None
    found = []
    is_same = bool(created) and created <= before
    if is_same and last is not None and start is not None and last < start <= at and at - last > STALE:
        found.append((last, start, False))
    if is_gap(numbers) or numbers.state == "not_ready":
        minute = at - timedelta(minutes=1)
        is_part = numbers.connections > 0 and numbers.state != "not_ready"
        found.append((max(last or minute, minute), at, is_part))
    return found


def _is_within(at: str, length: timedelta, now: datetime) -> bool:
    then = parse_agent_time(at) if at else None
    return then is not None and now - then <= length


def _whole(agent: AgentState, numbers: Numbers | None, now: datetime) -> tuple[str, str, Alarm | None]:
    started = agent.get("agent_started_at") or ""
    running, ingest = agent.get("agent_running"), agent.get("ingest_status") or "not started"
    if running == STOPPED:
        return (
            NOT_EXAMINED,
            "OAS WAF is stopped",
            Alarm("bad", "OAS WAF is stopped", "No request is checked.", key="alarm-stopped", since=started),
        )
    if running == MISSING:
        text = "Its container is not there, so no request is checked."
        return (
            NOT_EXAMINED,
            "OAS WAF is not there",
            Alarm("bad", "OAS WAF is not there", text, key="alarm-missing", since=started),
        )
    if ingest != "connected":
        title = "It is not known whether requests are checked"
        if ingest == "not started":
            alarm = Alarm("info", title, "The log of OAS WAF is not read yet.", key="alarm-log-not-yet")
        else:
            alarm = Alarm(
                "bad",
                title,
                f"The log of OAS WAF cannot be read: {ingest}. New events are missing too.",
                key="alarm-log",
            )
        return UNKNOWN, "the log of OAS WAF cannot be read", alarm
    if agent.get("agent_health") == "unhealthy":
        text = "It runs, but does not answer its health check, so no request is checked."
        return (
            NOT_EXAMINED,
            "OAS WAF does not answer",
            Alarm("bad", "OAS WAF does not answer", text, key="alarm-unhealthy", since=started),
        )
    if numbers is None:
        text = "OAS WAF writes its numbers once a minute, and has not done so yet."
        return (
            UNKNOWN,
            "no numbers yet",
            Alarm("info", "Not known yet whether requests are checked", text, key="alarm-no-numbers"),
        )
    if not _is_within(numbers.at, STALE, now):
        text = "OAS WAF writes its numbers once a minute, and the last ones are older."
        return (
            UNKNOWN,
            "no new numbers",
            Alarm("bad", "It is not known whether requests are checked", text, key="alarm-old-numbers"),
        )
    if numbers.state == "not_ready":
        text = "OAS WAF runs without protection settings, so no request is checked."
        return (
            NOT_EXAMINED,
            "no protection settings are in force",
            Alarm("bad", "No protection settings are in force", text, key="alarm-no-policy"),
        )
    if numbers.connections == 0:
        text = (
            "OAS WAF runs, but no request reaches it. Check that nginx runs, and in nginx.conf the module, "
            "waf_agent_socket and the volume with the socket."
        )
        title = "nginx has no connection to OAS WAF"
        return NOT_EXAMINED, "nginx has no connection to OAS WAF", Alarm("bad", title, text, key="alarm-no-connection")
    return EXAMINED, "", None


def numbers_now(store: Store) -> Numbers | None:
    """What the agent wrote since it was started last; None before its first numbers."""
    agent = AgentState(store)
    found = agent.stats()
    numbers = read_numbers(*found) if found else None
    return None if numbers is not None and numbers.at < (agent.get("agent_started_at") or "") else numbers


def inspection(store: Store, now: datetime | None = None) -> Inspection:
    now = now or datetime.now(UTC)
    agent = AgentState(store)
    numbers = numbers_now(store)
    state, why, alarm = _whole(agent, numbers, now)
    alarms = [alarm] if alarm else []
    if agent.refused_at:
        text = "The ones before stay in force, so what the pages show here does not count yet."
        back = ("/settings/backups", "Restore an earlier version")
        alarms.append(
            Alarm(
                "bad",
                "New protection settings refused",
                text,
                ("/agent#policy-problems", "Why"),
                back,
                key="alarm-refused",
                since=agent.refused_at,
            )
        )
    if state == EXAMINED and numbers is not None:
        if NGINX_ALONE & set(numbers.why):
            text = (
                "In the last minute not every worker of nginx had a connection to OAS WAF. What the others got was not "
                "checked."
                if "connections" in numbers.why
                else "In the last minute nginx decided about requests without OAS WAF."
            )
            alarms.append(Alarm("warn", "Some requests were not checked", text, key="alarm-alone"))
        elif _is_within(agent.get("unexamined_at") or "", RECENTLY, now):
            text = (
                "OAS WAF or nginx was away for a time, for example because it was started again. Now requests are "
                "checked."
            )
            until = agent.get("unexamined_at") or ""
            alarms.append(Alarm("warn", "Requests were not checked", text, at=until, key="alarm-gap"))
        if "geo" in numbers.why:
            text = (
                "The protection settings name countries, and OAS WAF's database of countries is missing, refused or older than "
                "45 days. Without a database, requests from every country pass."
            )
            alarms.append(Alarm("warn", "Countries may not be in force", text, key="alarm-countries"))
    return Inspection(state, why, numbers, tuple(alarms))


def site_state(
    whole: Inspection,
    waf: str,
    does: Effective | None,
    *,
    own: bool = False,
    in_nginx: bool = True,
    unread: Sequence[str] = (),
) -> SiteState:
    """`waf`: what the file of nginx says, see ManualConfig.waf. `in_nginx`: whether that file is known here.
    `unread`: files it includes that cannot be read here."""
    if own:
        return SiteState(NOT_EXAMINED, "OAS WAF Control itself, so that you never lock yourself out")
    if waf == "off":
        return SiteState(NOT_EXAMINED, "switched off in nginx (waf off;)", True)
    if does is not None and does.attacks == does.known == "inactive" and not (does.limits or does.countries):
        return SiteState(NOT_EXAMINED, "its protection is off", True)
    if whole.state != EXAMINED:
        return SiteState(whole.state, whole.why)
    if in_nginx and not waf:
        return SiteState(UNKNOWN, "its nginx file does not say whether it is checked (waf on;)")
    if waf == "some":
        return SiteState(EXAMINED, "but not a part of it (waf off;)")
    if unread:
        return SiteState(EXAMINED, f"unless a file says otherwise that cannot be read here: {', '.join(unread)}")
    return SiteState(EXAMINED)


def answered_with_503(texts: Iterable[str]) -> list[str]:
    """The sites in these files of nginx that nobody reaches while the agent is away."""
    found: set[str] = set()

    def says_block(statements: Iterable[Statement]) -> bool:
        return any(s.values[:2] == ["waf_agent_down", "block"] or says_block(s.children) for s in statements)

    for text in texts:
        try:
            servers = [s for s in parse(text) if s.values[0] == "server"]
        except ParseError:
            continue
        for server in servers:
            if says_block(server.children):
                names = [n for s in server.children if s.values[0] == "server_name" for n in s.values[1:]]
                found.update(names or ["_"])
    return sorted(found)
