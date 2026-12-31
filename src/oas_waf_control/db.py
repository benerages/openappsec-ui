"""SQLite storage for events, ingest state, gaps and the admin allow list."""

from __future__ import annotations

import json
import logging
import math
import os
import re
import sqlite3
import threading
import time
from collections import Counter
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from urllib.request import pathname2url

from . import learned
from .attack_names import NAMES, searched
from .events import (
    GEO_FILTER,
    NOT_AN_ATTACK,
    RATE_LIMIT,
    Event,
    country_of,
    exception_ids,
    is_check,
    read_line,
    rule_id,
)
from .log_secrets import line_for_storage, path_for_storage, query_for_storage
from .timefmt import normalize_ts, parse_agent_time, to_agent_ts

log = logging.getLogger(__name__)

ENDED_EXCEPTION = "ended-exception:"  # begins the state about a deleted temporary exception; its id follows

# The columns of the events table that hold an Event, in the order of its fields. Written out, not
# derived from the dataclass: a new field needs a migration step (see _MIGRATIONS), and a test
# checks that both agree.
_EVENT_COLUMNS = (
    "ref_id",
    "event_time",
    "host",
    "http_host",
    "method",
    "path",
    "query",
    "source_ip",
    "incident_type",
    "severity",
    "action",
    "confidence",
    "matched_location",
    "matched_parameter",
    "matched_sample",
    "raw",
    "override",
    "signature",
    "country",
    "details",
    "exceptions",
)

# What 0.1 to 0.14 created with CREATE ... IF NOT EXISTS; 0.6 added the override column by hand.
_BASELINE = (
    f"""CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        docker_ts TEXT NOT NULL,
        line_hash TEXT NOT NULL UNIQUE,
        {", ".join(f"{c} TEXT NOT NULL DEFAULT ''" for c in _EVENT_COLUMNS)})""",
    "CREATE INDEX IF NOT EXISTS events_time ON events(event_time)",
    "CREATE INDEX IF NOT EXISTS events_host ON events(host, event_time)",
    "CREATE INDEX IF NOT EXISTS events_group ON events(host, path, incident_type, matched_parameter, event_time)",
    "CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS gaps (id INTEGER PRIMARY KEY AUTOINCREMENT, start TEXT NOT NULL, end TEXT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS agent_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        docker_ts TEXT NOT NULL,
        line_hash TEXT NOT NULL UNIQUE,
        log_time TEXT NOT NULL,
        kind TEXT NOT NULL,
        name TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL DEFAULT '',
        raw TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS agent_log_time ON agent_log(log_time)",
    """CREATE TABLE IF NOT EXISTS traffic (
        hour TEXT NOT NULL,
        site TEXT NOT NULL,
        ip TEXT NOT NULL,
        requests INTEGER NOT NULL,
        c4xx INTEGER NOT NULL,
        c5xx INTEGER NOT NULL,
        PRIMARY KEY (hour, site, ip)
    ) WITHOUT ROWID""",
    "CREATE TABLE IF NOT EXISTS admin_allow (pos INTEGER PRIMARY KEY, network TEXT NOT NULL, label TEXT NOT NULL)",
)

# an event time in the agent's format, as the retention compares it
_AGENT_TIME_GLOB = "[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*"


def _baseline(db: sqlite3.Connection) -> None:
    """Version 1: the schema of 0.14, for a new database and for one an earlier version created."""
    for statement in _BASELINE:
        db.execute(statement)
    if "override" not in {r[1] for r in db.execute("PRAGMA table_info(events)")}:
        db.execute("ALTER TABLE events ADD COLUMN override TEXT NOT NULL DEFAULT ''")


def _indexes_and_unique_admin_list(db: sqlite3.Connection) -> None:
    """Version 2: indexes for the source address filter, the agent log's kind filter and the
    search for similar requests; an address is in the admin list once (the first entry of a
    duplicate stays)."""
    db.execute("CREATE INDEX IF NOT EXISTS events_source ON events(source_ip, event_time)")
    db.execute("CREATE INDEX IF NOT EXISTS agent_log_kind ON agent_log(kind, log_time)")
    db.execute("CREATE INDEX IF NOT EXISTS events_similar ON events(host, matched_parameter, path, event_time)")
    db.execute("DELETE FROM admin_allow WHERE pos NOT IN (SELECT min(pos) FROM admin_allow GROUP BY network)")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS admin_allow_network ON admin_allow(network)")


def _normalize_event_times(db: sqlite3.Connection) -> None:
    """Version 3: event times the agent wrote in another format, or not at all, take the time
    Docker logged the line at, so the retention removes them in time."""
    db.create_function("normalize_ts", 1, normalize_ts, deterministic=True)
    db.execute(
        f"UPDATE events SET event_time = normalize_ts(docker_ts) "
        f"WHERE event_time NOT GLOB '{_AGENT_TIME_GLOB}' AND normalize_ts(docker_ts) != ''"
    )


def _traffic_per_site_and_hour(db: sqlite3.Connection) -> None:
    """Version 4: requests per hour and site, without the client address, for the charts and the
    sums of the overview. The table per address stays for the number of different addresses."""
    db.execute(
        """CREATE TABLE IF NOT EXISTS traffic_site_hour (
            hour TEXT NOT NULL,
            site TEXT NOT NULL,
            requests INTEGER NOT NULL,
            c4xx INTEGER NOT NULL,
            c5xx INTEGER NOT NULL,
            PRIMARY KEY (hour, site)
        ) WITHOUT ROWID"""
    )
    db.execute(
        "INSERT INTO traffic_site_hour (hour, site, requests, c4xx, c5xx) "
        "SELECT hour, site, sum(requests), sum(c4xx), sum(c5xx) FROM traffic GROUP BY hour, site"
    )


def _hides(db: sqlite3.Connection) -> None:
    """Version 5: event groups and source addresses hidden from the open list without an exception."""
    db.execute(
        """CREATE TABLE IF NOT EXISTS hides (
            id INTEGER PRIMARY KEY,
            kind TEXT NOT NULL,
            host TEXT NOT NULL DEFAULT '',
            path TEXT NOT NULL DEFAULT '',
            incident_type TEXT NOT NULL DEFAULT '',
            matched_parameter TEXT NOT NULL DEFAULT '',
            source_ip TEXT NOT NULL DEFAULT '',
            reason TEXT NOT NULL,
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            upto_id INTEGER NOT NULL,
            expired_at TEXT NOT NULL DEFAULT '',
            expired_event_id INTEGER NOT NULL DEFAULT 0
        )"""
    )
    db.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS hides_key "
        "ON hides(kind, host, path, incident_type, matched_parameter, source_ip)"
    )


def _service_profiles(db: sqlite3.Connection) -> None:
    """Version 6: per site the source of its service, the profile an AI wrote and its last report."""
    db.execute(
        """CREATE TABLE IF NOT EXISTS service_profiles (
            site TEXT PRIMARY KEY,
            repos TEXT NOT NULL,
            ref TEXT NOT NULL,
            prefix TEXT NOT NULL,
            answer BLOB NOT NULL DEFAULT x'',
            answered_by TEXT NOT NULL DEFAULT '',
            answered_at TEXT NOT NULL DEFAULT '',
            report TEXT NOT NULL DEFAULT '',
            reported_at TEXT NOT NULL DEFAULT ''
        )"""
    )


def _rules_countries_references(db: sqlite3.Connection) -> None:
    """Version 7: which rule or country was the reason of an event, for exceptions; and a quick way from the
    reference number on a block page to its event."""
    present = {r[1] for r in db.execute("PRAGMA table_info(events)")}
    for column in ("signature", "country"):
        if column not in present:
            db.execute(f"ALTER TABLE events ADD COLUMN {column} TEXT NOT NULL DEFAULT ''")
    db.create_function("rule_id", 1, rule_id, deterministic=True)
    db.create_function("country_of", 2, country_of, deterministic=True)
    db.execute(
        "UPDATE events SET signature = rule_id(json_extract(raw, '$.eventData.matchedSignature')), "
        "country = country_of(incident_type, json_extract(raw, '$.eventData.waapIncidentDetails')) "
        "WHERE (raw LIKE '%matchedSignature%' OR incident_type = 'Geo Filter') AND json_valid(raw)"
    )
    db.execute("CREATE INDEX IF NOT EXISTS events_ref ON events(ref_id)")


def _sites_details_exceptions(db: sqlite3.Connection) -> None:
    """Version 8: events belong to the site that was asked for, not to the rule, which several sites can share; what
    a limit was about; and which exceptions matched. A hidden group stays hidden for each site that it was about."""
    present = {r[1] for r in db.execute("PRAGMA table_xinfo(events)")}
    for column in ("details", "exceptions"):
        if column not in present:
            db.execute(f"ALTER TABLE events ADD COLUMN {column} TEXT NOT NULL DEFAULT ''")
    if "site" not in present:
        db.execute(
            "ALTER TABLE events ADD COLUMN site TEXT GENERATED ALWAYS AS (coalesce(nullif(http_host, ''), host)) VIRTUAL"
        )
    db.create_function(
        "exception_ids", 1, lambda text: exception_ids(json.loads(text)) if text else "", deterministic=True
    )
    db.execute(
        "UPDATE events SET details = coalesce(json_extract(raw, '$.eventData.waapIncidentDetails'), ''), "
        "exceptions = exception_ids(json_extract(raw, '$.eventSource.exceptionIdList')) "
        "WHERE (raw LIKE '%waapIncidentDetails%' OR raw LIKE '%exceptionIdList%') AND json_valid(raw)"
    )
    db.execute("DROP INDEX IF EXISTS events_group")
    db.execute(
        "CREATE INDEX IF NOT EXISTS events_site ON events(site, path, incident_type, matched_parameter, event_time)"
    )
    same = "e.host = h.host AND e.path = h.path AND e.incident_type = h.incident_type"
    db.execute(
        f"""INSERT OR IGNORE INTO hides (kind, host, path, incident_type, matched_parameter, source_ip, reason,
                created_by, created_at, upto_id, expired_at, expired_event_id)
            SELECT DISTINCT h.kind, e.site, h.path, h.incident_type, h.matched_parameter, h.source_ip, h.reason,
                h.created_by, h.created_at, h.upto_id, h.expired_at, h.expired_event_id
            FROM hides h JOIN events e ON {same} AND e.matched_parameter = h.matched_parameter
            WHERE h.kind = 'group' AND e.site != h.host"""
    )


def _notifications(db: sqlite3.Connection) -> None:
    """Version 9: what each user wants to be told and where, and the messages that wait or went out. See notify/."""
    db.execute(
        """CREATE TABLE IF NOT EXISTS notify_users (
            account TEXT PRIMARY KEY,
            prefs TEXT NOT NULL,
            summary_at REAL NOT NULL DEFAULT 0
        )"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS notify_queue (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account TEXT NOT NULL,
            channel TEXT NOT NULL,
            occasion TEXT NOT NULL,
            key TEXT NOT NULL,
            body TEXT NOT NULL,
            created REAL NOT NULL,
            first_due REAL NOT NULL,
            due REAL NOT NULL,
            state TEXT NOT NULL DEFAULT 'waiting',
            tries INTEGER NOT NULL DEFAULT 0,
            tried REAL NOT NULL DEFAULT 0,
            error TEXT NOT NULL DEFAULT '',
            UNIQUE (account, channel, key)
        )"""
    )
    db.execute("CREATE INDEX IF NOT EXISTS notify_queue_due ON notify_queue(channel, state, due)")


def _hours_and_times(db: sqlite3.Connection) -> None:
    """Version 10: for the overview, what each site answered in each hour, all requests of each half hour, and the
    times in which requests were not examined. The hours before come from the counts. An hour with nothing but errors
    of the server stays open there: the counts do not say which ones."""
    db.execute(
        """CREATE TABLE IF NOT EXISTS site_hours (
            hour TEXT NOT NULL,
            site TEXT NOT NULL,
            answers INTEGER NOT NULL,
            failures INTEGER NOT NULL,
            down INTEGER NOT NULL,
            PRIMARY KEY (hour, site)
        ) WITHOUT ROWID"""
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS traffic_slots (slot TEXT PRIMARY KEY, requests INTEGER NOT NULL) WITHOUT ROWID"
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS unexamined (
            id INTEGER PRIMARY KEY, start TEXT NOT NULL, end TEXT NOT NULL, part INTEGER NOT NULL)"""
    )
    db.execute("CREATE INDEX IF NOT EXISTS unexamined_end ON unexamined(end)")
    db.execute(
        "INSERT OR IGNORE INTO site_hours (hour, site, answers, failures, down) "
        "SELECT hour, site, requests - c4xx - c5xx, c5xx, 0 FROM traffic_site_hour WHERE requests > c4xx + c5xx"
    )
    for half, share in (("00", "sum(requests) - sum(requests) / 2"), ("30", "sum(requests) / 2")):
        db.execute(
            "INSERT OR IGNORE INTO traffic_slots (slot, requests) "
            f"SELECT hour || ':{half}', {share} FROM traffic_site_hour GROUP BY hour"
        )


# Numbered steps: step n brings the database from user_version n - 1 to n. A released step is never
# changed; a new one is appended.
def _audit(db: sqlite3.Connection) -> None:
    """Version 11: who changed what, see audit.py."""
    db.execute(
        """CREATE TABLE IF NOT EXISTS audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            at TEXT NOT NULL,
            user TEXT NOT NULL,
            ip TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT NOT NULL,
            result TEXT NOT NULL
        )"""
    )
    db.execute("CREATE INDEX IF NOT EXISTS audit_at ON audit(at)")


def _learned(db: sqlite3.Connection) -> None:
    """Version 12: what the agent has learned about each site, see learned.py."""
    learned.create_tables(db)


def _learning_orders(db: sqlite3.Connection) -> None:
    """Version 13: what was forgotten because a person said so."""
    learned.add_orders(db)


_MIGRATIONS: tuple[Callable[[sqlite3.Connection], None], ...] = (
    _baseline,
    _indexes_and_unique_admin_list,
    _normalize_event_times,
    _traffic_per_site_and_hour,
    _hides,
    _service_profiles,
    _rules_countries_references,
    _sites_details_exceptions,
    _notifications,
    _hours_and_times,
    _audit,
    _learned,
    _learning_orders,
)
SCHEMA_VERSION = len(_MIGRATIONS)
HEALTH_WRITE_SECONDS = 15.0  # Store.check_health writes at most this often


@dataclass(frozen=True)
class AuditLine:
    id: int
    at: str
    user: str
    ip: str
    action: str
    details: str  # with a line for each
    result: str  # see audit.py


class NewerDatabase(RuntimeError):
    """The database was written by a newer version, which may store things this one does not know."""


@dataclass
class StoredEvent(Event):
    id: int = 0
    docker_ts: str = ""


@dataclass(frozen=True)
class EventFilter:
    since: datetime | None
    until: datetime | None
    host: str = ""
    source_ip: str = ""
    incident: str = ""
    severity: str = ""
    outcome: str = ""  # blocked, detected or by_exception, as they are counted, see _OUTCOME
    path: str | None = None  # None: no filter; "" matches only events without a path
    param: str | None = None  # matched parameter, same rule
    incident_exact: str | None = None  # attack type, exact; `incident` is a substring search
    host_exact: str | None = None  # rule (asset), exact; unlike `host`, "" matches only events without one
    flagged_only: bool = False  # without the requests in which the agent found nothing (Event.harmless)
    without_checks: bool = False  # without the checks from this server (Event.is_check)
    sites: tuple[str, ...] | None = None  # any of these request host names, exact; for events without one, their rule
    found: str = ""  # what found it: a key of FOUND_BY
    upto_id: int | None = None  # only events stored up to this id: what was there at one moment


@dataclass
class EventGroup:
    """Events with the same site, path, attack type and matched parameter."""

    host: str  # the rule of the newest one
    http_host: str
    path: str
    incident_type: str
    matched_parameter: str
    count: int
    first_seen: str
    last_seen: str
    source_ips: int
    last_action: str
    latest_id: int
    latest_source: str  # source address of the newest event
    signature: str = ""  # the rule that found the newest one
    last_override: str = ""  # what an exception did to the newest one, see Event.override
    settled: int = 0  # whether an exception decided about each of them, see Event.settled

    @property
    def site(self) -> str:
        return self.http_host or self.host

    @property
    def is_scan(self) -> bool:
        """Somebody asked for a file that no site offers, such as /.env: a base rule found the path itself. Rules
        that look at what visitors send are another matter, because that can be ordinary."""
        return self.signature.startswith("base-") and not self.matched_parameter


@dataclass
class ScanSource:
    """What an address has asked for of all that no site offers."""

    source_ip: str
    requests: int
    paths: int
    sites: int
    blocked: int
    last_seen: str


@dataclass
class Reported:
    """Requests that were reported and not blocked."""

    site: str
    path: str
    incident_type: str
    signature: str
    count: int
    latest_id: int


REASONS = ("bad_actor", "noise")
HIDE_KINDS = ("group", "source")


@dataclass
class Hide:
    """An event group (kind "group") or a source address (kind "source") hidden from the open list.
    A hide ends (`expired_at` set) when an attack from it was not blocked after `upto_id`; only
    Bad actor hides do."""

    id: int
    kind: str
    host: str  # the site
    path: str
    incident_type: str
    matched_parameter: str
    source_ip: str
    reason: str
    created_by: str
    created_at: str
    upto_id: int
    expired_at: str
    expired_event_id: int

    @property
    def key(self) -> tuple[str, str, str, str]:
        return (self.host, self.path, self.incident_type, self.matched_parameter)

    @property
    def expired(self) -> bool:
        return self.expired_at != ""


@dataclass
class ServiceProfile:
    """What is stored for the service behind a site; the times are in the agent's format."""

    site: str
    repos: str  # one per line
    ref: str
    prefix: str
    answer: bytes  # as the AI wrote it, b"" if there is none yet
    answered_by: str
    answered_at: str
    report: str  # JSON, "" if there is none
    reported_at: str


@dataclass
class AgentLine:
    """One line of the agent's log output; log_time is the Docker timestamp in agent format."""

    id: int
    log_time: str
    kind: str
    name: str
    severity: str
    raw: str


@dataclass
class AgentLogSummary:
    """Counts and recent non-security errors/warnings from agent_log over a time window."""

    lines_24h: int = 0
    security_24h: int = 0
    system_24h: int = 0
    text_24h: int = 0
    errors_24h: int = 0
    warnings_24h: int = 0
    last_line_time: str = ""
    recent_issues: list[AgentLine] = field(default_factory=list)


_HIDE_COLUMNS = (
    "id, kind, host, path, incident_type, matched_parameter, source_ip, reason, created_by, created_at, "
    "upto_id, expired_at, expired_event_id"
)
_AGENT_COLUMNS = "id, log_time, kind, name, severity, raw"

_GROUP_KEY = "site, path, incident_type, matched_parameter"
# From m (id, group key, event_time, source_ip of the matching events): g, one row per group, and
# newest, the id of each group's newest event (latest time, then highest id)
_GROUPS_OF_M = f"""
    g AS (
        SELECT {_GROUP_KEY}, count(*) AS n, min(event_time) AS first_seen, max(event_time) AS last_seen,
               count(DISTINCT source_ip) AS source_ips, min(id) AS first_id, min(settled) AS settled
        FROM m GROUP BY {_GROUP_KEY}),
    newest AS (
        SELECT {_GROUP_KEY}, max(m.id) AS id FROM m JOIN g USING ({_GROUP_KEY})
        WHERE m.event_time = g.last_seen GROUP BY {_GROUP_KEY})"""


# Event.settled in SQL
# what happened to a request: every count and the filter for it take this
_OUTCOME = (
    "CASE WHEN action = 'Prevent' THEN 'blocked' WHEN override IN ('Accept', 'Ignore') THEN 'by_exception' "
    "ELSE 'detected' END"
)
_SETTLED = "(override IN ('Accept', 'Drop') OR (override = 'Ignore' AND incident_type = ''))"
# Event.harmless in SQL
_HARMLESS = (
    "(incident_type = '' AND matched_location = '' AND matched_parameter = '' AND matched_sample = '' "
    "AND action = 'Detect' AND severity = 'Info' AND override IN ('Accept', 'None'))"
)
# Event.is_check in SQL. The first part keeps its work to the few events that can be one.
_CHECK = (
    "(CASE WHEN source_ip IN ('127.0.0.1', '::1') AND path IN ('/.env', '/') THEN is_check(source_ip, method, path, "
    "query, action, override, incident_type, matched_parameter, matched_sample, raw) ELSE 0 END)"
)


def _keep(exclude) -> str:
    """SQL leaving out the groups in temp.excluded_groups; {t} names the table with the key."""
    if not exclude:
        return ""
    # excluded keys go to a temporary table with a primary key, so each group is one lookup
    x_cols = " AND ".join(f"x.{c} = {{t}}.{c}" for c in _GROUP_KEY.split(", "))
    return f"AND NOT EXISTS (SELECT 1 FROM temp.excluded_groups x WHERE {x_cols})"


_LIMITS = ", ".join(f"'{name}'" for name in sorted(NOT_AN_ATTACK - {GEO_FILTER}))
# what found something: the condition for each
FOUND_BY = {
    "limit": f"incident_type IN ({_LIMITS})",
    "country": f"incident_type = '{GEO_FILTER}'",
    "rule": f"signature != '' AND incident_type NOT IN ({_LIMITS}, '{GEO_FILTER}')",
    "check": _CHECK,
    "model": f"signature = '' AND incident_type NOT IN ({_LIMITS}, '{GEO_FILTER}', '')",
}
# what may be part of a larger attack: found or limited by rate, and not let through by an exception
_ATTACK = (
    f"NOT {_HARMLESS} AND NOT {_CHECK} AND override != 'Accept' AND NOT (override = 'Ignore' AND incident_type = '') "
    f"AND incident_type NOT IN ({', '.join(repr(name) for name in sorted(NOT_AN_ATTACK - {RATE_LIMIT}))})"
)
WINDOW_MINUTES = 10  # of usual_events
# the orders of single events; the newest first among equal ones
# by the names that the page shows
_TYPE_NAME = "incident_type"  # can have several types
for _word, _names in NAMES.items():
    _TYPE_NAME = f"replace({_TYPE_NAME}, '{_word}', '{_names[0]}')"
EVENT_ORDERS = {
    "time": "event_time",
    "site": "site",
    "source": "source_ip",
    "type": _TYPE_NAME,
    "severity": "CASE severity WHEN 'Critical' THEN 5 WHEN 'High' THEN 4 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 2 "
    "WHEN 'Info' THEN 1 ELSE 0 END",
    "result": "action",
}


def _where(f: EventFilter) -> tuple[str, list]:
    where: list[str] = []
    params: list[str | int] = []
    if f.since:
        where.append("event_time >= ?")
        params.append(to_agent_ts(f.since))
    if f.until:
        where.append("event_time <= ?")
        params.append(to_agent_ts(f.until))
    for col, value in (("host", f.host), ("source_ip", f.source_ip), ("severity", f.severity)):
        if value:
            where.append(f"{col} = ?")
            params.append(value)
    for col, exact in (
        ("path", f.path),
        ("matched_parameter", f.param),
        ("incident_type", f.incident_exact),
        ("host", f.host_exact),
    ):
        if exact is not None:
            where.append(f"{col} = ?")
            params.append(exact)
    if f.outcome:
        where.append(f"{_OUTCOME} = ?")
        params.append(f.outcome)
    if f.sites is not None:
        where.append(f"site IN ({', '.join('?' * len(f.sites))})")
        params.extend(f.sites)
    if f.flagged_only:
        where.append(f"NOT {_HARMLESS}")
    if f.without_checks:
        where.append(f"NOT {_CHECK}")
    if f.incident:
        wanted = searched(f.incident)
        where.append(f"({' OR '.join(['instr(lower(incident_type), lower(?)) > 0'] * len(wanted))})")
        params.extend(wanted)
    if f.found:
        where.append(f"({FOUND_BY[f.found]})")
    if f.upto_id is not None:
        where.append("+id <= ?")  # "+": a filter on the rows read, never the way to find them
        params.append(f.upto_id)
    return (f"WHERE {' AND '.join(where)}" if where else ""), params


@dataclass
class DashboardEvents:
    """Event aggregates for the dashboard. A site is the request's host name, else the rule."""

    totals: dict[str, int]
    by_hour: dict[tuple[str, str], int]  # (UTC hour "YYYY-MM-DDTHH", "by_exception" | "detected" | "blocked")
    top_ips: list[tuple[str, int]]
    sites: dict[str, dict[str, int]]
    rules: dict[str, str]  # site -> the rule most of its events matched
    by_rule: dict[tuple[str, str], dict[str, int]]  # (site, rule) -> the same numbers as in sites
    kinds: dict[str, int] = field(default_factory=dict, compare=False)  # attack type as the event has it
    addresses: list[tuple[str, int]] = field(default_factory=list, compare=False)  # as many as were asked for


@dataclass
class OverviewEvents:
    """What was blocked or only reported. What an exception let through is not in it."""

    slots: dict[str, tuple[int, int]] = field(default_factory=dict)  # half hour -> blocked, only reported
    kinds: dict[str, int] = field(default_factory=dict)  # attack type as the event has it
    addresses: list[tuple[str, int]] = field(default_factory=list)  # the busiest ones
    sites: dict[str, dict[str, int]] = field(default_factory=dict)

    @property
    def blocked(self) -> int:
        return sum(n for n, _reported in self.slots.values())

    @property
    def reported(self) -> int:
        return sum(n for _blocked, n in self.slots.values())


@dataclass(frozen=True)
class Unexamined:
    """A time in which requests were not examined. `part`: only some of them."""

    start: datetime
    end: datetime
    part: bool = False


TOUCH = timedelta(seconds=90)  # the agent writes once a minute: times closer than this are one


PURGE_BATCH = 5000
MASK_BATCH = 2000


def slot_of(when: datetime) -> str:
    """The half hour, as the table traffic_slots names it."""
    at = when.astimezone(UTC)
    return f"{at:%Y-%m-%dT%H}:{'00' if at.minute < 30 else '30'}"


REFERENCE_LEAST = 6  # characters of a reference number that are enough to look for it
SIMILAR_DAYS = 30  # how far back pattern suggestions look for similar requests


class Store:
    def __init__(self, path: str) -> None:
        self._lock = threading.Lock()
        self.answers_lock = threading.Lock()  # read, change and write what is known of a site are one step
        self._path = path
        self._health_written = float("-inf")  # time.monotonic() of the last write by check_health
        self._removals = 0  # times events were removed; see events_stamp
        # Before anything is written. Only here: closing the file later would drop SQLite's lock on it, and another
        # process would then delete the write-ahead log of the running UI.
        os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
        self._make_private()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.create_function("is_check", 10, is_check, deterministic=True)
        self._db.execute("PRAGMA journal_mode=WAL")
        try:
            self._migrate()
            self._fill_override()
            self._take_learned()
            self._cleaned = self._mask_credentials()
            self._make_private()  # the files beside a database of somebody else are ours
            # Every request reads the admin list and the state. On a connection of its own that does not
            # wait for a long query: with WAL it sees what was committed last.
            self._small_lock = threading.Lock()
            self._small = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
            try:
                self._small.execute("PRAGMA query_only=ON")
                # What runs in the background asks on a third one, so that no page and no new event waits for it.
                self._aside_lock = threading.Lock()
                self._aside = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
                try:
                    self._aside.execute("PRAGMA query_only=ON")
                    self._aside.create_function("is_check", 10, is_check, deterministic=True)
                except BaseException:
                    self._aside.close()
                    raise
            except BaseException:
                self._small.close()
                raise
        except BaseException:
            self._db.close()
            raise

    def _make_private(self) -> None:
        """Only the UI's user may read the database: it holds addresses and requests. SQLite gives its other files the
        mode of the database."""
        for path in (self._path, f"{self._path}-wal", f"{self._path}-shm"):
            try:
                os.chmod(path, 0o600)
            except FileNotFoundError:
                pass
            except OSError as exc:  # it belongs to somebody else
                log.warning("could not make %s private: %s", path, exc)

    def _migrate(self) -> None:
        """Run the steps the database has not had yet, each in its own transaction with the version
        it reaches, so an interrupted start continues where it stopped."""
        while True:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                version = self._db.execute("PRAGMA user_version").fetchone()[0]
                if version > SCHEMA_VERSION:
                    raise NewerDatabase(
                        f"The database {self._path} has schema version {version}; this version of OAS WAF "
                        f"knows versions up to {SCHEMA_VERSION}. A newer version wrote it: run that one again, "
                        "or restore a copy of the database from before the update (see README, Backups)."
                    )
                if version == SCHEMA_VERSION:
                    self._db.execute("COMMIT")
                    return
                _MIGRATIONS[version](self._db)
                self._db.execute(f"PRAGMA user_version = {version + 1}")
                self._db.execute("COMMIT")
            except BaseException:
                self._rollback()
                raise
            log.info("database schema is now at version %d", version + 1)

    def _fill_override(self) -> None:
        """The override column (0.6) is filled from the stored lines. Rows written without it (an
        older version run on this database) are filled at the next start."""
        self._db.execute("BEGIN IMMEDIATE")
        try:
            row = self._db.execute("SELECT value FROM state WHERE key = 'override_checked_id'").fetchone()
            checked = int(row[0]) if row and row[0].isdigit() else 0
            self._db.execute(
                "UPDATE events SET override = coalesce(json_extract(raw, '$.eventData.waapOverride'), '') "
                "WHERE id > ? AND override = '' AND raw LIKE '%waapOverride%' AND json_valid(raw)",
                (checked,),
            )
            self._db.execute(
                "INSERT INTO state (key, value) SELECT 'override_checked_id', CAST(coalesce(max(id), 0) AS TEXT) "
                "FROM events WHERE true ON CONFLICT(key) DO UPDATE SET value = excluded.value"
            )
            self._db.execute("COMMIT")
        except BaseException:
            self._rollback()
            raise

    def _take_learned(self) -> None:
        """A version before kept the lines about the learning in the log of the agent."""
        if not self._db.execute(f"SELECT 1 FROM agent_log WHERE {learned.IN_THE_LOG} LIMIT 1").fetchone():
            return
        now = datetime.now(UTC)
        with self.change() as db:
            for row in learned.lines_to_take(db, now):
                said = read_line(db.execute("SELECT raw FROM agent_log WHERE id = ?", (row,)).fetchone()["raw"])[1]
                if isinstance(said, learned.LearnedLine) and said.said is not None:
                    learned.take(db, said.said, to_agent_ts(now + learned.CLOCK_TOLERANCE))
            db.execute(f"DELETE FROM agent_log WHERE {learned.IN_THE_LOG}")

    def _mask_credentials(self) -> bool:
        """Versions before 0.27.1 stored the headers with sessions and tokens. Rows are looked at once; those an older
        version writes later on this database, at the next start. Whether it got through."""
        secure = self._db.execute("PRAGMA secure_delete").fetchone()[0]
        self._db.execute("PRAGMA secure_delete = ON")  # overwrite what is replaced, do not only release it
        try:
            changed = self._mask_table(
                "events", "raw, query, path", (line_for_storage, query_for_storage, path_for_storage)
            )
            changed += self._mask_table("agent_log", "raw", (line_for_storage,))
            self._mask_hides()
            if changed:
                log.info("took credentials out of %d stored lines", changed)
            # The old text is in the write-ahead log and the file until the log is written back completely.
            if self._db.execute("SELECT 1 FROM state WHERE key = 'mask_checkpoint_due'").fetchone():
                if self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
                    log.warning("the database is in use; old credentials leave its files at the next start")
                else:
                    self._db.execute("DELETE FROM state WHERE key = 'mask_checkpoint_due'")
            return True
        except sqlite3.DatabaseError as exc:  # a full disk, a damaged page: the UI is of more use with the old rows
            log.warning(
                "could not take the credentials out of all stored lines, trying again at the next start: %s", exc
            )
            return False
        finally:
            self._db.execute(f"PRAGMA secure_delete = {secure}")

    def _mask_hides(self) -> None:
        """The key of a hidden group must stay the one of its events."""
        updates, removed, keys = [], [], set()
        for id, path, *key in self._db.execute(
            "SELECT id, path, kind, host, incident_type, matched_parameter, source_ip FROM hides "
            "ORDER BY upto_id DESC, id DESC"
        ):
            masked = path_for_storage(path)
            if (masked, *key) in keys:  # of several that are the same now, the latest stays
                removed.append((id,))
            elif masked != path:
                updates.append((masked, id))
            keys.add((masked, *key))
        if not updates and not removed:
            return
        self._db.execute("BEGIN IMMEDIATE")
        try:
            self._db.executemany("DELETE FROM hides WHERE id = ?", removed)
            self._db.executemany("UPDATE hides SET path = ? WHERE id = ?", updates)
            self._db.execute("INSERT OR REPLACE INTO state (key, value) VALUES ('mask_checkpoint_due', '1')")
            self._db.execute("COMMIT")
        except BaseException:
            self._rollback()
            raise

    def _mask_table(self, table: str, columns: str, masks: tuple[Callable[[str], str], ...]) -> int:
        key = f"{table}_masked_id"
        row = self._db.execute("SELECT value FROM state WHERE key = ?", (key,)).fetchone()
        last = int(row[0]) if row and row[0].isdigit() else 0
        assignments = ", ".join(f"{column} = ?" for column in columns.split(", "))
        changed = 0
        while rows := self._db.execute(
            f"SELECT id, {columns} FROM {table} WHERE id > ? ORDER BY id LIMIT ?", (last, MASK_BATCH)
        ).fetchall():
            updates = []
            for id, *old in rows:
                new = [mask(text) for mask, text in zip(masks, old, strict=True)]
                if new != old:
                    updates.append((*new, id))
            last = rows[-1][0]
            state = [(key, str(last))] + ([("mask_checkpoint_due", "1")] if updates else [])
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.executemany(f"UPDATE {table} SET {assignments} WHERE id = ?", updates)
                self._db.executemany(
                    "INSERT INTO state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    state,
                )
                self._db.execute("COMMIT")
            except BaseException:
                self._rollback()
                raise
            changed += len(updates)
        return changed

    def _rollback(self) -> None:
        """Roll back, unless SQLite already did (it does on some errors, such as a full disk);
        a second rollback would replace the original error."""
        if self._db.in_transaction:
            self._db.execute("ROLLBACK")

    def close(self) -> None:
        with self._small_lock:
            self._small.close()
        with self._aside_lock:
            self._aside.close()
        with self._lock:
            self._db.close()

    def _q(self, sql: str, params: tuple | list = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, params).fetchall()

    def _q_small(self, sql: str, params: tuple = ()) -> list[tuple]:
        """A short read of what is committed, see __init__."""
        with self._small_lock:
            return self._small.execute(sql, params).fetchall()

    def short(self, sql: str, params: tuple = ()) -> list[tuple]:
        """The same for the parts beside this one, for what a page asks. A page never uses aside()."""
        return self._q_small(sql, params)

    def longer(self, sql: str, params: tuple = ()) -> list[tuple]:
        """What a page asks that may take longer, so that no other request waits for its short reads."""
        return [tuple(row) for row in self._q(sql, params)]

    def aside(self, sql: str, params: tuple | list = ()) -> list[tuple]:
        """A read for the background that may take longer, of what is committed, see __init__."""
        with self._aside_lock:
            return self._aside.execute(sql, params).fetchall()

    @contextmanager
    def change(self) -> Iterator[sqlite3.Connection]:
        """Several short statements that count all or not at all."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
                self._db.execute("COMMIT")
            except BaseException:
                self._rollback()
                raise

    @contextmanager
    def _excluding(self, exclude: list[tuple[str, str, str, str]] | None):
        """Hold the lock with the group keys to leave out in temp.excluded_groups (see _keep)."""
        with self._lock:
            self._set_excluded(exclude)
            try:
                yield
            finally:
                if exclude:
                    self._db.execute("DELETE FROM temp.excluded_groups")

    def _set_excluded(self, exclude: list[tuple[str, str, str, str]] | None) -> None:
        """Put these keys in temp.excluded_groups; the caller holds the lock."""
        if exclude:
            self._db.execute(
                f"CREATE TEMP TABLE IF NOT EXISTS excluded_groups ({_GROUP_KEY}, "
                f"PRIMARY KEY ({_GROUP_KEY})) WITHOUT ROWID"
            )
            self._db.execute("DELETE FROM temp.excluded_groups")
            self._db.executemany("INSERT OR IGNORE INTO temp.excluded_groups VALUES (?, ?, ?, ?)", exclude)

    # for the messages, see notify/watch.py
    def attack_counts(self, since: datetime, until: datetime) -> list[tuple[str, str, str, int, int, str]]:
        """Site, sender, attack type, events, blocked ones of them and the time of the first."""
        return self.aside(
            f"SELECT site, source_ip, incident_type, count(*), sum(action = 'Prevent'), min(event_time) FROM events "
            f"WHERE event_time >= ? AND event_time <= ? AND {_ATTACK} GROUP BY site, source_ip, incident_type",
            (to_agent_ts(since), to_agent_ts(until)),
        )

    def usual_events(self, site: str, since: datetime, until: datetime) -> int:
        """So many events or fewer had 95 % of all windows of ten minutes at this site, those without one included."""
        rows = self.aside(
            f"SELECT count(*) AS n FROM events WHERE site = ? AND event_time >= ? AND event_time < ? AND {_ATTACK} "
            "GROUP BY substr(event_time, 1, 15) ORDER BY n DESC",  # 2026-12-29T12:3 stands for ten minutes
            (site, to_agent_ts(since), to_agent_ts(until)),
        )
        windows = int((until - since).total_seconds() // (WINDOW_MINUTES * 60))
        above = windows - math.ceil(windows * 0.95)
        return rows[above][0] if len(rows) > above else 0

    def blocked_clients(self, since: datetime) -> list[tuple[str, str, int, int, str, str]]:
        """Site, sender, blocked requests, the newest event with its attack type and time. Without the checks from this
        server and without what an exception blocks on purpose."""
        return self.aside(
            f"SELECT site, source_ip, count(*), max(id), incident_type, event_time FROM events "
            f"WHERE event_time >= ? AND action = 'Prevent' AND override != 'Drop' AND source_ip != '' AND NOT {_CHECK} "
            "GROUP BY site, source_ip",
            (to_agent_ts(since),),
        )

    def good_days(self, site: str, ip: str, since: datetime, until: datetime) -> tuple[int, int, int]:
        """On how many days this address got good answers of the site, how many, and of how many requests."""
        hours, hour = [], since.astimezone(UTC).replace(minute=0, second=0, microsecond=0)
        while hour < until:
            hours.append(self._hour(hour))
            hour += timedelta(hours=1)
        rows = self.aside(
            "SELECT substr(hour, 1, 10), sum(requests - c4xx - c5xx), sum(requests) FROM traffic "
            f"WHERE hour IN ({', '.join('?' * len(hours))}) AND site = ? AND ip = ? GROUP BY 1",
            [*hours, site, ip],
        )
        return sum(good > 0 for _day, good, _all in rows), sum(r[1] for r in rows), sum(r[2] for r in rows)

    def summary_counts(self, since: datetime, until: datetime) -> tuple[dict[str, tuple[int, int]], dict[str, int]]:
        """Site -> blocked and only reported events, and site -> requests."""
        span = (to_agent_ts(since), to_agent_ts(until))
        events = self.aside(
            "SELECT site, sum(action = 'Prevent'), sum(action != 'Prevent') FROM events WHERE event_time >= ? "
            f"AND event_time < ? AND NOT {_HARMLESS} AND NOT {_CHECK} "
            "AND (action = 'Prevent' OR override NOT IN ('Accept', 'Ignore')) GROUP BY site",
            span,
        )
        requests = self.aside(
            "SELECT site, sum(requests) FROM traffic_site_hour WHERE hour >= ? AND hour < ? GROUP BY site",
            (self._hour(since), self._hour(until)),
        )
        return {site: (blocked, reported) for site, blocked, reported in events}, dict(requests)

    # events
    @staticmethod
    def _row(row: sqlite3.Row) -> StoredEvent:
        return StoredEvent(**{c: row[c] for c in _EVENT_COLUMNS}, id=row["id"], docker_ts=row["docker_ts"])

    def query_events(
        self, f: EventFilter, page: int = 1, per_page: int = 50, order: str = "time", falling: bool = True
    ) -> tuple[list[StoredEvent], int]:
        """One page of the matching events and how many there are. `order`: a key of EVENT_ORDERS."""
        clause, params = _where(f)
        total = self._q(f"SELECT count(*) FROM events {clause}", params)[0][0]
        way = "DESC" if falling else "ASC"
        first = "" if order == "time" else f"{EVENT_ORDERS[order]} {way}, "
        by = f"{first}event_time {way if order == 'time' else 'DESC'}, id {way if order == 'time' else 'DESC'}"
        # the ids are sorted by themselves: the stored lines are long, and only those of the page are read
        ids = self._q(
            f"SELECT id FROM events {clause} ORDER BY {by} LIMIT ? OFFSET ?",
            [*params, per_page, (max(page, 1) - 1) * per_page],
        )
        found = self.get_events([r[0] for r in ids])
        return [found[r[0]] for r in ids if r[0] in found], total

    def count_by_source(self, f: EventFilter, ips: list[str]) -> dict[str, int]:
        """Events per source address within the filter; addresses without events are missing."""
        if not ips:
            return {}
        clause, params = _where(f)
        result = {}
        for start in range(0, len(ips), 900):  # stay below SQLite's limit on bound parameters
            chunk = ips[start : start + 900]
            rows = self._q(
                f"SELECT source_ip, count(*) FROM events {clause or 'WHERE 1'} "
                f"AND source_ip IN ({', '.join('?' * len(chunk))}) GROUP BY source_ip",
                [*params, *chunk],
            )
            result.update({r[0]: r[1] for r in rows})
        return result

    def count_harmless(self, f: EventFilter) -> int:
        """How many of the matching events are requests in which the agent found nothing."""
        clause, params = _where(replace(f, flagged_only=False))
        return self._q(f"SELECT count(*) FROM events {clause or 'WHERE 1'} AND {_HARMLESS}", params)[0][0]

    def count_checks(self, f: EventFilter) -> int:
        """How many of the matching events are checks from this server."""
        clause, params = _where(replace(f, without_checks=False))
        return self._q(f"SELECT count(*) FROM events {clause or 'WHERE 1'} AND {_CHECK}", params)[0][0]

    def oldest_event(self, f: EventFilter, before: datetime) -> str | None:
        """The time of the oldest matching event before this one. Events without a valid time do not count."""
        clause, params = _where(replace(f, since=None))
        return self._q(
            f"""SELECT min(event_time) FROM events {clause or "WHERE 1"} AND event_time > '1' AND event_time < ?
                           AND event_time GLOB '[1-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]*'""",
            [*params, to_agent_ts(before)],
        )[0][0]

    def query_groups(
        self,
        f: EventFilter,
        page: int = 1,
        per_page: int = 50,
        order: str = "host",
        offset: int | None = None,
        exclude: list[tuple[str, str, str, str]] | None = None,
    ) -> tuple[list[EventGroup], int]:
        """Groups of matching events and the number of groups. order "host" keeps the groups of
        one host together: the host with the newest event first, within a host the most recently
        seen group first. order "recent": the most recently seen group first, whatever its host.
        offset, if given, replaces the page: skip that many groups, then return per_page.
        exclude: group keys (site, path, attack type, parameter) left out, also from the count."""
        if order not in ("host", "recent"):
            raise ValueError(f"unknown order: {order}")
        order_by = (
            "host_last DESC, r.site, r.last_seen DESC, r.id DESC" if order == "host" else "r.last_seen DESC, r.id DESC"
        )
        clause, params = _where(f)
        keep = _keep(exclude)
        count_sql = f"""
            WITH g AS (SELECT {_GROUP_KEY} FROM events {clause} GROUP BY {_GROUP_KEY})
            SELECT count(*) FROM g WHERE 1 {keep.format(t="g")}"""
        page = max(page, 1)
        # Only the columns a group needs go through grouping and sorting, never the stored line
        # (raw); the newest event of each group (latest time, then highest id) is read by its id
        # for the groups of the page only.
        rows_sql = f"""
            WITH m AS MATERIALIZED (
                SELECT id, {_GROUP_KEY}, event_time, source_ip, {_SETTLED} AS settled FROM events {clause}),
            {_GROUPS_OF_M},
            ranked AS (
                SELECT g.*, newest.id, max(g.last_seen) OVER (PARTITION BY g.site) AS host_last
                FROM g JOIN newest USING ({_GROUP_KEY}))
            SELECT e.host, e.http_host, r.path, r.incident_type, r.matched_parameter, r.n, r.first_seen,
                   r.last_seen, r.source_ips, e.action, r.id, e.source_ip, e.signature, e.override, r.settled
            FROM ranked r JOIN events e ON e.id = r.id
            WHERE 1 {keep.format(t="r")}
            ORDER BY {order_by}
            LIMIT ? OFFSET ?"""
        rows_params = [*params, per_page, (page - 1) * per_page if offset is None else offset]
        with self._excluding(exclude):
            total = self._db.execute(count_sql, params).fetchone()[0]
            rows = self._db.execute(rows_sql, rows_params).fetchall()
        return [EventGroup(*r) for r in rows], total

    def count_existing(self, f: EventFilter, keys: list[tuple[str, str, str, str]]) -> int:
        """How many of these groups have matching events."""
        clause, params = _where(f)
        count = 0
        for start in range(0, len(keys), 500):  # stay below SQLite's limit on terms in VALUES
            part = keys[start : start + 500]
            rows = self._q(
                f"""
                WITH k(h, p, i, m) AS (VALUES {", ".join(["(?, ?, ?, ?)"] * len(part))})
                SELECT count(*) FROM k WHERE EXISTS (
                    SELECT 1 FROM events INDEXED BY events_site {clause or "WHERE 1"}
                    AND site = h AND path = p AND incident_type = i AND matched_parameter = m)""",
                [*[v for key in part for v in key], *params],
            )
            count += rows[0][0]
        return count

    def group_sources(
        self, f: EventFilter, keys: list[tuple[str, str, str, str]]
    ) -> dict[tuple[str, str, str, str], set[str]]:
        """For the given groups (site, path, attack type, parameter): the source addresses of their events."""
        clause, params = _where(f)
        result: dict[tuple[str, str, str, str], set[str]] = {}
        for start in range(0, len(keys), 500):
            part = keys[start : start + 500]
            rows = self._q(
                f"""
                WITH k({_GROUP_KEY}) AS (VALUES {", ".join(["(?, ?, ?, ?)"] * len(part))})
                SELECT DISTINCT {_GROUP_KEY}, source_ip FROM events JOIN k USING ({_GROUP_KEY}) {clause}""",
                [*[v for key in part for v in key], *params],
            )
            for site, path, itype, param, source in rows:
                result.setdefault((site, path, itype, param), set()).add(source)
        return result

    def scan_sources(self, f: EventFilter, keys: list[tuple[str, str, str, str]], limit: int) -> list[ScanSource]:
        """Who sent the events of these groups, the busiest addresses first; at most `limit`."""
        if not keys:
            return []
        clause, params = _where(f)
        with self._excluding(keys):
            rows = self._db.execute(
                f"""
                SELECT source_ip, count(*) AS n, count(DISTINCT path),
                       count(DISTINCT site), sum(action = 'Prevent'), max(event_time)
                FROM temp.excluded_groups CROSS JOIN events USING ({_GROUP_KEY}) {clause}
                GROUP BY source_ip ORDER BY n DESC, source_ip LIMIT ?""",
                [*params, limit],
            ).fetchall()
        return [ScanSource(*row) for row in rows]

    def changed_groups(self, f: EventFilter, after_id: int) -> tuple[list[EventGroup], int]:
        """The groups that matching events with an id above after_id belong to, as query_groups
        gives them (with all of their matching events), most recently seen first; and how many of
        them had no matching event up to after_id. Only the newer events and the events of these
        groups are read."""
        clause, params = _where(f)
        newer = f"{clause} AND id > ?" if clause else "WHERE id > ?"
        sql = f"""
            WITH k AS MATERIALIZED (SELECT DISTINCT {_GROUP_KEY} FROM events NOT INDEXED {newer}),
            m AS MATERIALIZED (
                SELECT id, {_GROUP_KEY}, event_time, source_ip, {_SETTLED} AS settled FROM k JOIN events USING ({_GROUP_KEY}) {clause}),
            {_GROUPS_OF_M}
            SELECT e.host, e.http_host, g.path, g.incident_type, g.matched_parameter, g.n, g.first_seen,
                   g.last_seen, g.source_ips, e.action, newest.id, e.source_ip, e.signature, e.override, g.settled, g.first_id > ?
            FROM g JOIN newest USING ({_GROUP_KEY}) JOIN events e ON e.id = newest.id
            ORDER BY g.last_seen DESC, newest.id DESC"""
        rows = self._q(sql, [*params, after_id, *params, after_id])
        return [EventGroup(*r[:-1]) for r in rows], sum(r[-1] for r in rows)

    def group_variants(
        self, f: EventFilter, limit: int, keys: list[tuple[str, str, str, str]]
    ) -> dict[tuple[str, str, str, str], tuple[list[int], int]]:
        """For the given groups (site, path, attack type, parameter): the ids of the newest event
        of each variant, newest first, at most `limit`, and the number of variants. A variant is
        what an exception can tell apart within a group: the source address, the value, the place and the
        method. Only events of these groups are read, some hundred groups at a time: others can use the
        database in between."""
        found: dict[tuple[str, str, str, str], tuple[list[int], int]] = {}
        for start in range(0, len(keys), 500):
            found |= self._variants(f, limit, keys[start : start + 500])
        return found

    def _variants(
        self, f: EventFilter, limit: int, keys: list[tuple[str, str, str, str]]
    ) -> dict[tuple[str, str, str, str], tuple[list[int], int]]:
        clause, params = _where(f)
        variant = f"{_GROUP_KEY}, source_ip, matched_sample, matched_location, method"
        values = ", ".join(["(?, ?, ?, ?)"] * len(keys))
        rows = self._q(
            f"""
            WITH k({_GROUP_KEY}) AS (VALUES {values}),
            v AS (
                SELECT id, {_GROUP_KEY}, event_time,
                       row_number() OVER (PARTITION BY {variant} ORDER BY event_time DESC, id DESC) AS vn
                FROM events JOIN k USING ({_GROUP_KEY}) {clause}),
            w AS (
                SELECT id, {_GROUP_KEY},
                       row_number() OVER (PARTITION BY {_GROUP_KEY} ORDER BY event_time DESC, id DESC) AS gn,
                       count(*) OVER (PARTITION BY {_GROUP_KEY}) AS nv
                FROM v WHERE vn = 1)
            SELECT {_GROUP_KEY}, id, nv FROM w WHERE gn <= ?
            ORDER BY gn""",
            [*[v for key in keys for v in key], *params, limit],
        )
        result: dict[tuple[str, str, str, str], tuple[list[int], int]] = {}
        for site, path, itype, param, event_id, count in rows:
            ids, _count = result.setdefault((site, path, itype, param), ([], count))
            ids.append(event_id)
        return result

    def host_totals(
        self, f: EventFilter, exclude: list[tuple[str, str, str, str]] | None = None
    ) -> dict[str, tuple[int, int]]:
        """Site -> (groups, events) of the events matching the filter.
        exclude: group keys (site, path, attack type, parameter) left out."""
        clause, params = _where(f)
        sql = f"""
            SELECT site, count(*), sum(n) FROM
                (SELECT {_GROUP_KEY}, count(*) AS n FROM events {clause} GROUP BY {_GROUP_KEY}) g
            WHERE 1 {_keep(exclude).format(t="g")}
            GROUP BY site"""
        with self._excluding(exclude):
            rows = self._db.execute(sql, params).fetchall()
        return {r[0]: (r[1], r[2]) for r in rows}

    def get_event(self, event_id: int) -> StoredEvent | None:
        rows = self._q("SELECT * FROM events WHERE id = ?", (event_id,))
        return self._row(rows[0]) if rows else None

    def only_reported(self, since: datetime, severities: tuple[str, ...] | None = None) -> list[Reported]:
        """What was reported and not blocked since then, for each site. `severities`: of what the engine finds.
        None: what base rules find, whatever the severity."""
        found = "signature LIKE 'base-%'"
        if severities is not None:
            found = f"signature = '' AND severity IN ({', '.join('?' * len(severities))})"
        rows = self._q(
            f"""SELECT site, path, incident_type, signature, count(*) AS n, max(id) FROM events
                WHERE event_time >= ? AND action = 'Detect' AND NOT {_SETTLED} AND NOT {_HARMLESS} AND NOT {_CHECK} AND {found}
                GROUP BY site, path, incident_type, signature ORDER BY n DESC LIMIT 5000""",
            [to_agent_ts(since), *(severities or ())],
        )
        return [Reported(*row) for row in rows]

    def events_by_reference(self, reference: str, limit: int) -> list[int]:
        """The ids of the events with this number, as the agent shows it to a client that it blocks, newest first.
        Its first REFERENCE_LEAST characters or more are enough, with or without its hyphens."""
        digits = re.sub(r"[\s-]", "", reference).lower()
        if not re.fullmatch(f"[0-9a-f]{{{REFERENCE_LEAST},32}}", digits):
            rows = self._q(
                "SELECT id FROM events WHERE ref_id != '' AND ref_id = ? LIMIT ?", [reference.strip(), limit]
            )
            return [r[0] for r in rows]
        parts = (digits[:8], digits[8:12], digits[12:16], digits[16:20], digits[20:])
        ranges = [bound for form in ("-".join(filter(None, parts)), digits) for bound in (form, form + "g")]
        rows = self._q(
            "SELECT id FROM events WHERE (ref_id >= ? AND ref_id < ?) OR (ref_id >= ? AND ref_id < ?) "
            "ORDER BY id DESC LIMIT ?",
            [*ranges, limit],
        )
        return [r[0] for r in rows]

    def get_events(self, ids: list[int]) -> dict[int, StoredEvent]:
        if not ids:
            return {}
        result = {}
        for start in range(0, len(ids), 900):  # stay below SQLite's limit on bound parameters
            chunk = ids[start : start + 900]
            rows = self._q(f"SELECT * FROM events WHERE id IN ({', '.join('?' * len(chunk))})", chunk)
            result.update({r["id"]: self._row(r) for r in rows})
        return result

    def events_for_matching(self, ids: list[int]) -> dict[int, StoredEvent]:
        """Like get_events, without the stored line (raw is ""): what matching against exceptions
        reads, for many events at a time."""
        if not ids:
            return {}
        columns = ", ".join(c for c in _EVENT_COLUMNS if c != "raw")
        result = {}
        for start in range(0, len(ids), 900):  # stay below SQLite's limit on bound parameters
            chunk = ids[start : start + 900]
            rows = self._q(
                f"SELECT id, docker_ts, {columns} FROM events WHERE id IN ({', '.join('?' * len(chunk))})", chunk
            )
            result.update(
                {
                    r["id"]: StoredEvent(
                        **{c: r[c] for c in r.keys() if c not in ("id", "docker_ts")},
                        raw="",
                        id=r["id"],
                        docker_ts=r["docker_ts"],
                    )
                    for r in rows
                }
            )
        return result

    def events_stamp(self) -> tuple[int, int]:
        """The highest event id and how often events were removed: the events with an id up to the
        first are the same as long as the second is. Events are only added (with a higher id)
        and removed by purge_older_than. Read from the index, not by counting the events."""
        with self._lock:  # both at once: a purge counts each batch under the lock
            newest = self._db.execute("SELECT coalesce(max(id), 0) FROM events").fetchone()[0]
            return newest, self._removals

    def count_by_exception(self, exception_id: str) -> int:
        """How many events name this exception."""
        return self._q("SELECT count(*) FROM events WHERE instr(exceptions, ?) > 0", (exception_id,))[0][0]

    def counts_by_exception(self) -> dict[str, int]:
        """How many events name each exception, by its id."""
        found: dict[str, int] = {}
        for ids, count in self._q("SELECT exceptions, count(*) FROM events WHERE exceptions != '' GROUP BY exceptions"):
            for one in set(ids.split()):
                found[one] = found.get(one, 0) + count
        return found

    @staticmethod
    def _similar_since(event_time: str) -> str:
        """SIMILAR_DAYS before the event, or before now for an event without a time."""
        now = datetime.now(UTC)
        return to_agent_ts(min(parse_agent_time(event_time) or now, now) - timedelta(days=SIMILAR_DAYS))

    def similar_paths(
        self,
        host: str,
        http_host: str,
        matched_parameter: str,
        incident_type: str,
        limit: int = 200,
        event_time: str = "",
    ) -> list[tuple[str, int]]:
        """Distinct paths seen since SIMILAR_DAYS before the event (at event_time) on the same rule/site with the same parameter
        (or, without one, the same attack type), newest first, with their event counts."""
        site = http_host or host
        where = ["host = ?", "site = ?", "path != ''", "event_time >= ?"]
        params: list[object] = [host, site, self._similar_since(event_time)]
        if matched_parameter:
            where.append("matched_parameter = ?")
            params.append(matched_parameter)
        elif incident_type:
            where.append("incident_type = ?")
            params.append(incident_type)
        else:
            return []
        rows = self._q(
            f"SELECT path, count(*) AS n FROM events WHERE {' AND '.join(where)} "
            "GROUP BY path ORDER BY max(event_time) DESC, n DESC LIMIT ?",
            [*params, limit],
        )
        return [(r[0], r[1]) for r in rows]

    def similar_parameters(
        self, host: str, http_host: str, path: str, incident_type: str, limit: int = 10, event_time: str = ""
    ) -> list[tuple[str, int]]:
        """Distinct matched parameters seen since SIMILAR_DAYS before the event on the same rule/site
        and exact path, newest first."""
        if not path:
            return []
        site = http_host or host
        where = [
            "host = ?",
            "site = ?",
            "path = ?",
            "matched_parameter != ''",
            "event_time >= ?",
        ]
        params: list[object] = [host, site, path, self._similar_since(event_time)]
        if incident_type:
            where.append("incident_type = ?")
            params.append(incident_type)
        rows = self._q(
            f"SELECT matched_parameter, count(*) AS n FROM events WHERE {' AND '.join(where)} "
            "GROUP BY matched_parameter ORDER BY max(event_time) DESC, n DESC LIMIT ?",
            [*params, limit],
        )
        return [(r[0], r[1]) for r in rows]

    def has_similar(self, e: Event) -> bool:
        """Whether similar_paths or similar_parameters would find more than this event's own path or
        parameter: a quick look for the hint in the event pane, which stops at the first one."""
        site = e.http_host or e.host
        common = "host = ? AND site = ? AND event_time >= ?"
        params: list[object] = [e.host, site, self._similar_since(e.event_time)]
        checks = []
        if e.path.startswith("/") and (e.matched_parameter or e.incident_type):
            same = "matched_parameter = ?" if e.matched_parameter else "incident_type = ?"
            checks.append(
                (f"{same} AND path != ? AND path LIKE '/%'", [e.matched_parameter or e.incident_type, e.path])
            )
        if e.matched_parameter and e.path:
            params_check = "path = ? AND matched_parameter NOT IN ('', ?)"
            if e.incident_type:
                params_check += " AND incident_type = ?"
            checks.append(
                (params_check, [e.path, e.matched_parameter, *([e.incident_type] if e.incident_type else [])])
            )
        return any(
            self._q(f"SELECT EXISTS (SELECT 1 FROM events WHERE {common} AND {check})", [*params, *more])[0][0]
            for check, more in checks
        )

    def seen_elsewhere(self, e: Event) -> tuple[bool, bool]:
        """Whether the site had findings in this parameter in a body too, and critical ones on the same path."""
        if not e.matched_parameter:
            return False, False
        common = "host = ? AND site = ? AND matched_parameter = ? AND event_time >= ?"
        params: list[object] = [e.host, e.http_host or e.host, e.matched_parameter, self._similar_since(e.event_time)]
        checks = [("matched_location = 'body'", []), ("path = ? AND severity = 'Critical'", [e.path])]
        in_bodies, critical = (
            bool(self._q(f"SELECT EXISTS (SELECT 1 FROM events WHERE {common} AND {check})", [*params, *more])[0][0])
            for check, more in checks
        )
        return in_bodies, critical

    def last_docker_ts(self) -> str | None:
        rows = self._q("SELECT max(docker_ts) FROM events")
        return rows[0][0]

    def _purge(self, sql: str, cutoff: str, events: bool = False) -> int:
        """Delete in batches of PURGE_BATCH rows (sql deletes at most that many), releasing the
        lock between them, so a large purge never holds up reading or the log follower for long.
        With `events`, each batch that removed any counts as a removal (events_stamp) in the same step."""
        removed = 0
        while True:
            with self._lock:
                count = self._db.execute(sql, (cutoff, PURGE_BATCH)).rowcount
                if events and count:
                    self._removals += 1
            removed += count
            if count < PURGE_BATCH:
                return removed

    def add_hide(self, kind: str, key: tuple[str, str, str, str] | None, source_ip: str, reason: str, user: str) -> int:
        """Hide a group (by key) or a source address; on the same target, replace the reason and start
        over (also "Hide again"): events up to now do not end it, and an earlier end is cleared."""
        if kind not in HIDE_KINDS:
            raise ValueError(f"unknown kind {kind!r}")
        if reason not in REASONS:
            raise ValueError(f"unknown reason {reason!r}")
        # a source hide of "" would match the events _check could not load
        if kind == "source" and not source_ip:
            raise ValueError("a source hide needs an address")
        if kind == "group" and key is None:
            raise ValueError("a group hide needs a key")
        host, path, incident_type, param = key if kind == "group" and key else ("", "", "", "")
        ip = source_ip if kind == "source" else ""
        with self._lock:
            upto = self._db.execute("SELECT coalesce(max(id), 0) FROM events").fetchone()[0]
            self._db.execute(
                "INSERT INTO hides (kind, host, path, incident_type, matched_parameter, source_ip, reason, "
                "created_by, created_at, upto_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(kind, host, path, incident_type, matched_parameter, source_ip) DO UPDATE SET "
                "reason = excluded.reason, created_by = excluded.created_by, created_at = excluded.created_at, "
                "upto_id = excluded.upto_id, expired_at = '', expired_event_id = 0",
                (kind, host, path, incident_type, param, ip, reason, user, to_agent_ts(datetime.now(UTC)), upto),
            )
            return self._db.execute(
                "SELECT id FROM hides WHERE kind = ? AND host = ? AND path = ? AND incident_type = ? "
                "AND matched_parameter = ? AND source_ip = ?",
                (kind, host, path, incident_type, param, ip),
            ).fetchone()[0]

    def remove_hide(self, hide_id: int) -> None:
        with self._lock:
            self._db.execute("DELETE FROM hides WHERE id = ?", (hide_id,))

    def get_hide(self, hide_id: int) -> Hide | None:
        rows = self._q(f"SELECT {_HIDE_COLUMNS} FROM hides WHERE id = ?", (hide_id,))
        return Hide(*rows[0]) if rows else None

    def hides(self) -> list[Hide]:
        rows = self._q(f"SELECT {_HIDE_COLUMNS} FROM hides ORDER BY created_at DESC, id DESC")
        return [Hide(*r) for r in rows]

    def expire_hides(self) -> int:
        """End the Bad actor hides that an attack after them was not blocked in: an event the agent
        flagged, no exception changed and not prevented. The event is stored with the hide, so the
        end outlives the event's retention. Returns how many ended now."""
        # One query per kind, each with plain equalities, so the events are found by address
        # (events_source) or by group (events_site); a CASE between them read every newer event.
        # "+e.id": the id only filters, it must not be the way to the rows.
        breaking = f"+e.id > h.upto_id AND e.override IN ('', 'None') AND e.action != 'Prevent' AND NOT {_HARMLESS}"
        active = "h.reason = 'bad_actor' AND h.expired_at = ''"
        group = " AND ".join(f"e.{c} = h.{'host' if c == 'site' else c}" for c in _GROUP_KEY.split(", "))
        with self._lock:
            found = self._db.execute(
                f"""SELECT h.id, (SELECT min(e.id) FROM events e WHERE e.source_ip = h.source_ip AND {breaking})
                    FROM hides h WHERE h.kind = 'source' AND {active}
                    UNION ALL
                    SELECT h.id, (SELECT min(e.id) FROM events e WHERE {group} AND {breaking})
                    FROM hides h WHERE h.kind = 'group' AND {active}"""
            ).fetchall()
            ended = [(r[0], r[1]) for r in found if r[1] is not None]
            if ended:
                now = to_agent_ts(datetime.now(UTC))
                self._db.executemany(
                    "UPDATE hides SET expired_at = ?, expired_event_id = ? WHERE id = ?",
                    [(now, event_id, hide_id) for hide_id, event_id in ended],
                )
            return len(ended)

    def purge_older_than(self, days: int, now: datetime | None = None) -> int:
        cutoff = to_agent_ts((now or datetime.now(UTC)) - timedelta(days=days))
        return self._purge(
            "DELETE FROM events WHERE id IN (SELECT id FROM events WHERE event_time < ? LIMIT ?)", cutoff, events=True
        )

    def ingest(
        self,
        agent_lines: list[tuple[str, str, str, str, str, str, str]],
        events: list[tuple[str, str, Event]],
        state: dict[str, str],
        said: Sequence[learned.Learned] = (),
        horizon: str = "",
    ) -> None:
        """Store what the log follower read from one chunk in one transaction: agent lines (docker_ts,
        line_hash, log_time, kind, name, severity, raw), events (docker_ts, line_hash, event), what the agent
        `said` about its learning, with the time after which no clock is right, and its read position in `state`.
        Either all of it is stored or nothing, so the position never moves past lines that were not stored.
        Lines stored before are ignored by their hash."""
        cols = ["docker_ts", "line_hash", *_EVENT_COLUMNS]
        horizon = horizon or to_agent_ts(datetime.now(UTC) + learned.CLOCK_TOLERANCE)
        with self._lock:
            self._db.execute("BEGIN")
            try:
                self._db.executemany(
                    "INSERT OR IGNORE INTO agent_log (docker_ts, line_hash, log_time, kind, name, severity, raw) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    agent_lines,
                )
                self._db.executemany(
                    f"INSERT OR IGNORE INTO events ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                    [
                        (docker_ts, line_hash, *(getattr(e, c) for c in _EVENT_COLUMNS))
                        for docker_ts, line_hash, e in events
                    ],
                )
                for one in said:
                    learned.take(self._db, one, horizon)
                self._db.executemany(
                    "INSERT INTO state (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    list(state.items()),
                )
                # these lines have no credentials, see _mask_credentials
                for table in ("events", "agent_log") if self._cleaned else ():
                    self._db.execute(
                        "INSERT INTO state (key, value) "
                        f"SELECT '{table}_masked_id', CAST(coalesce(max(id), 0) AS TEXT) FROM {table} WHERE true "
                        "ON CONFLICT(key) DO UPDATE SET value = excluded.value"
                    )
                self._db.execute("COMMIT")
            except BaseException:
                self._rollback()
                raise

    # agent log: exclude Security-audience system events, common negations ("0 errors", "no error", ...)
    _ISSUE_ERROR_SQL = (
        "(kind = 'system' AND lower(severity) IN ('error', 'critical', 'fatal', 'high') "
        "AND NOT (json_valid(raw) AND json_extract(raw, '$.eventAudience') = 'Security')) OR "
        "(kind = 'text' AND ("
        "lower(raw) LIKE '%error%' OR lower(raw) LIKE '%failed%' OR lower(raw) LIKE '%fatal%' "
        "OR lower(raw) LIKE '%panic%' OR lower(raw) LIKE '%timed out%' OR lower(raw) LIKE '%cannot %' "
        "OR lower(raw) LIKE '%unable to %' OR lower(raw) LIKE '%refused%')"
        " AND lower(raw) NOT LIKE '%0 error%' AND lower(raw) NOT LIKE '%no error%'"
        " AND lower(raw) NOT LIKE '%without error%' AND lower(raw) NOT LIKE '%0 failed%'"
        " AND lower(raw) NOT LIKE '%no failed%')"
    )
    _ISSUE_WARN_SQL = (
        "(kind = 'system' AND lower(severity) IN ('warning', 'warn', 'medium') "
        "AND NOT (json_valid(raw) AND json_extract(raw, '$.eventAudience') = 'Security')) OR "
        "(kind = 'text' AND (lower(raw) LIKE '%warn%' OR lower(raw) LIKE '%timeout%')"
        " AND lower(raw) NOT LIKE '%0 warning%' AND lower(raw) NOT LIKE '%no warning%')"
    )

    AGENT_LOG_ORDERS: Mapping[str, str] = {
        "time": "log_time",
        "kind": "kind",
        "severity": "CASE lower(severity) WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 "
        "WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END",
    }

    def query_agent_log(
        self,
        kind: str = "",
        page: int = 1,
        per_page: int = 100,
        *,
        severity: str = "",
        text: str = "",
        order: str = "time",
        falling: bool = True,
    ) -> tuple[list[AgentLine], int]:
        """`order`: a key of AGENT_LOG_ORDERS; lines that are equal in it come newest first."""
        if kind == "issues":
            clause, params = (
                f"WHERE kind IN ('system', 'text') AND (({self._ISSUE_ERROR_SQL}) OR ({self._ISSUE_WARN_SQL}))",
                [],
            )
        elif kind:
            clause, params = "WHERE kind = ?", [kind]
        else:
            clause, params = "", []
        for more, value in (("lower(severity) = lower(?)", severity), ("instr(lower(raw), lower(?)) > 0", text)):
            if value:
                clause, params = f"{clause} AND {more}" if clause else f"WHERE {more}", [*params, value]
        way = "DESC" if falling else "ASC"
        ordered = f"log_time {way}, id {way}"
        if order != "time":
            ordered = f"{self.AGENT_LOG_ORDERS[order]} {way}, log_time DESC, id DESC"
        total = self._q(f"SELECT count(*) FROM agent_log {clause}", params)[0][0]
        rows = self._q(
            f"SELECT {_AGENT_COLUMNS} FROM agent_log {clause} ORDER BY {ordered} LIMIT ? OFFSET ?",
            [*params, per_page, (max(page, 1) - 1) * per_page],
        )
        return [AgentLine(*r) for r in rows], total

    def last_agent_line(self) -> AgentLine | None:
        rows = self._q(f"SELECT {_AGENT_COLUMNS} FROM agent_log ORDER BY log_time DESC, id DESC LIMIT 1")
        return AgentLine(*rows[0]) if rows else None

    def count_agent_lines_since(self, since: datetime) -> int:
        return self._q("SELECT count(*) FROM agent_log WHERE log_time >= ?", (to_agent_ts(since),))[0][0]

    def agent_log_summary(self, since: datetime, recent_limit: int = 5) -> AgentLogSummary:
        """Counts by kind and non-security error/warning counts since `since`, plus the newest issues."""
        cutoff = to_agent_ts(since)
        with self._lock:
            row = self._db.execute(
                f"""SELECT count(*),
                           coalesce(sum(CASE WHEN kind = 'security' THEN 1 ELSE 0 END), 0),
                           coalesce(sum(CASE WHEN kind = 'system' THEN 1 ELSE 0 END), 0),
                           coalesce(sum(CASE WHEN kind = 'text' THEN 1 ELSE 0 END), 0),
                           coalesce(sum(CASE WHEN ({self._ISSUE_ERROR_SQL}) THEN 1 ELSE 0 END), 0),
                           coalesce(sum(CASE WHEN NOT ({self._ISSUE_ERROR_SQL})
                                             AND ({self._ISSUE_WARN_SQL}) THEN 1 ELSE 0 END), 0)
                    FROM agent_log WHERE log_time >= ?""",
                (cutoff,),
            ).fetchone()
            last_row = self._db.execute(
                "SELECT log_time FROM agent_log ORDER BY log_time DESC, id DESC LIMIT 1"
            ).fetchone()
            issue_rows = self._db.execute(
                f"SELECT {_AGENT_COLUMNS} FROM agent_log "
                f"WHERE log_time >= ? AND kind IN ('system', 'text') "
                f"AND (({self._ISSUE_ERROR_SQL}) OR ({self._ISSUE_WARN_SQL})) "
                "ORDER BY log_time DESC, id DESC LIMIT ?",
                (cutoff, recent_limit),
            ).fetchall()
        return AgentLogSummary(
            lines_24h=row[0],
            security_24h=row[1],
            system_24h=row[2],
            text_24h=row[3],
            errors_24h=row[4],
            warnings_24h=row[5],
            last_line_time=last_row[0] if last_row else "",
            recent_issues=[AgentLine(*r) for r in issue_rows],
        )

    def traffic_requests_since(self, since: datetime) -> int:
        """Total nginx requests recorded from the hour of `since` onward."""
        return self._q(self._TRAFFIC_REQUESTS, (self._hour(since),))[0][0]

    def purge_agent_log_older_than(self, days: int, now: datetime | None = None) -> int:
        cutoff = to_agent_ts((now or datetime.now(UTC)) - timedelta(days=days))
        return self._purge(
            "DELETE FROM agent_log WHERE id IN (SELECT id FROM agent_log WHERE log_time < ? LIMIT ?)", cutoff
        )

    # state
    def set_state(self, key: str, value: str) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def check_health(self, timeout: float = 3.0) -> None:
        """Read and write the database file once; raises if it cannot. A connection of its own does
        it, so a long query holding the lock does not make the UI look broken, while a missing,
        full or locked database does."""
        db = sqlite3.connect(
            f"file:{pathname2url(os.path.abspath(self._path))}?mode=rw", uri=True, timeout=timeout, isolation_level=None
        )
        try:
            db.execute("SELECT count(*) FROM state").fetchone()
            # /healthz needs no sign-in: write at most every HEALTH_WRITE_SECONDS, so a flood of
            # requests cannot turn into a flood of writes
            now = time.monotonic()
            if now - self._health_written >= HEALTH_WRITE_SECONDS:
                db.execute(
                    "INSERT INTO state (key, value) VALUES ('health_checked_at', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (to_agent_ts(datetime.now(UTC)),),
                )
                self._health_written = now
        finally:
            db.close()

    def size(self) -> int:
        """Bytes a copy of the database takes: its pages without the free ones."""
        return self._q(
            "SELECT (page_count - freelist_count) * page_size FROM pragma_page_count, pragma_freelist_count, "
            "pragma_page_size"
        )[0][0]

    def snapshot(self, target: str) -> None:
        """Write a consistent copy of the database to `target` (which must not exist). A connection
        of its own reads it, so the copy does not hold the lock: with WAL, writing goes on meanwhile."""
        source = sqlite3.connect(self._path, isolation_level=None)
        try:
            source.execute("VACUUM INTO ?", (target,))
        finally:
            source.close()

    def purge_ended_exceptions_older_than(self, days: int, now: datetime | None = None) -> int:
        """What is kept about deleted temporary exceptions; the values begin with the time of that."""
        cutoff = to_agent_ts((now or datetime.now(UTC)) - timedelta(days=days))
        return self._purge(
            f"DELETE FROM state WHERE key IN (SELECT key FROM state WHERE key GLOB '{ENDED_EXCEPTION}*' "
            "AND value < ? LIMIT ?)",
            cutoff,
        )

    def get_state(self, key: str) -> str | None:
        rows = self._q_small("SELECT value FROM state WHERE key = ?", (key,))
        return rows[0][0] if rows else None

    def states(self, prefix: str) -> dict[str, str]:
        """Every value whose key begins like this."""
        rows = self._q("SELECT key, value FROM state WHERE substr(key, 1, ?) = ?", (len(prefix), prefix))
        return {row[0]: row[1] for row in rows}

    def dashboard_events(self, since: datetime, addresses: int = 5) -> DashboardEvents:
        """Blocked: action Prevent. By exception: the agent overrode its verdict (waapOverride
        Accept or Ignore). Detected only: the rest. Requests in which it found nothing and checks
        from this server do not count.

        Every number comes out of SQL in one statement, which reads the events once: per hour and
        kind, per site, rule and kind, per attack type, the busiest addresses and the number of addresses.
        Nothing grows with the number of addresses on the way to Python."""
        rows = self._q(
            f"""
            WITH m AS MATERIALIZED (
                SELECT site, host, source_ip, incident_type,
                       substr(event_time, 1, 13) AS hour,
                       {_OUTCOME} AS kind
                FROM events WHERE event_time >= ? AND NOT {_HARMLESS} AND NOT {_CHECK})
            SELECT 'hour', hour, '', kind, count(*) FROM m GROUP BY hour, kind
            UNION ALL
            SELECT 'site', site, host, kind, count(*) FROM m GROUP BY site, host, kind
            UNION ALL
            SELECT * FROM (SELECT 'ip', source_ip, '', '', count(*) AS n FROM m GROUP BY source_ip
                           ORDER BY n DESC, source_ip LIMIT ?)
            UNION ALL
            SELECT 'type', incident_type, '', '', count(*) FROM m GROUP BY incident_type
            UNION ALL
            SELECT 'ips', '', '', '', count(DISTINCT source_ip) FROM m""",
            (to_agent_ts(since), max(5, addresses)),
        )
        totals = {"events": 0, "sites": 0, "ips": 0, "blocked": 0, "detected": 0, "by_exception": 0}
        by_hour: dict[tuple[str, str], int] = {}
        top_ips: list[tuple[str, int]] = []
        kinds: dict[str, int] = {}
        sites: dict[str, dict[str, int]] = {}
        by_rule: dict[tuple[str, str], dict[str, int]] = {}
        for tag, a, rule, kind, n in rows:
            if tag == "hour":
                by_hour[(a, kind)] = n
                totals["events"] += n
                totals[kind] += n
            elif tag == "site":
                none = {"events": 0, "blocked": 0, "detected": 0, "by_exception": 0}
                for row in (sites.setdefault(a, dict(none)), by_rule.setdefault((a, rule), none)):
                    row["events"] += n
                    row[kind] += n
            elif tag == "ip":
                top_ips.append((a, n))
            elif tag == "type":
                kinds[a] = n
            else:
                totals["ips"] = n
        totals["sites"] = len(sites)
        top_ips.sort(key=lambda item: (-item[1], item[0]))  # the order of a part of UNION ALL is not kept
        rules: dict[str, str] = {}
        for site, rule in sorted(by_rule, key=lambda key: (-by_rule[key]["events"], key[1])):
            rules.setdefault(site, rule)
        return DashboardEvents(totals, by_hour, top_ips[:5], sites, rules, by_rule, kinds, top_ips)

    def overview_events(self, since: datetime, addresses: int = 1000) -> OverviewEvents:
        """In one statement that reads the events once, like dashboard_events."""
        rows = self._q(
            f"""
            WITH m AS MATERIALIZED (
                SELECT site, source_ip, incident_type, action = 'Prevent' AS blocked,
                       substr(event_time, 1, 14) || iif(substr(event_time, 15, 1) < '3', '00', '30') AS slot
                FROM events WHERE event_time >= ? AND (action = 'Prevent' OR override NOT IN ('Accept', 'Ignore'))
                    AND NOT {_HARMLESS} AND NOT {_CHECK})
            SELECT 'slot', slot, sum(blocked), sum(NOT blocked) FROM m GROUP BY slot
            UNION ALL
            SELECT 'site', site, sum(blocked), sum(NOT blocked) FROM m GROUP BY site
            UNION ALL
            SELECT 'type', incident_type, count(*), 0 FROM m GROUP BY incident_type
            UNION ALL
            SELECT * FROM (SELECT 'ip', source_ip, count(*) AS n, 0 FROM m GROUP BY source_ip
                           ORDER BY n DESC, source_ip LIMIT ?)""",
            (to_agent_ts(since), addresses),
        )
        found = OverviewEvents()
        for tag, key, n, reported in rows:
            if tag == "slot":
                found.slots[key] = (n, reported)
            elif tag == "site":
                found.sites[key] = {"blocked": n, "detected": reported}
            elif tag == "type":
                found.kinds[key] = n
            else:
                found.addresses.append((key, n))
        return found

    # traffic from nginx access logs; hour is UTC, "YYYY-MM-DDTHH", and a slot is its half hour, "YYYY-MM-DDTHH:30"
    def add_traffic(
        self,
        counts: dict[tuple[str, str, str], tuple[int, int, int]],
        state: dict[str, str],
        slots: Mapping[str, int] | None = None,
        hours: Mapping[tuple[str, str], Sequence[int]] | None = None,
    ) -> None:
        """Add (requests, 4xx, 5xx) per (hour, site, address), requests per slot, and answers, failures and down (0 to
        2) per (hour, site), and write the read positions in the same transaction, so a restart neither loses nor
        repeats lines. Without `slots` the requests count in the first half of their hour."""
        if slots is None:
            slots = Counter()
            for (hour, _site, _ip), (n, _n4, _n5) in counts.items():
                slots[f"{hour}:00"] += n
        with self._lock:
            self._db.execute("BEGIN")
            try:
                self._db.executemany(
                    "INSERT INTO traffic (hour, site, ip, requests, c4xx, c5xx) VALUES (?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(hour, site, ip) DO UPDATE SET requests = requests + excluded.requests, "
                    "c4xx = c4xx + excluded.c4xx, c5xx = c5xx + excluded.c5xx",
                    [(*key, *value) for key, value in counts.items()],
                )
                per_site: dict[tuple[str, str], list[int]] = {}
                for (hour, site, _ip), value in counts.items():
                    sums = per_site.setdefault((hour, site), [0, 0, 0])
                    for i, n in enumerate(value):
                        sums[i] += n
                self._db.executemany(
                    "INSERT INTO traffic_site_hour (hour, site, requests, c4xx, c5xx) VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(hour, site) DO UPDATE SET requests = requests + excluded.requests, "
                    "c4xx = c4xx + excluded.c4xx, c5xx = c5xx + excluded.c5xx",
                    [(*key, *value) for key, value in per_site.items()],
                )
                self._db.executemany(
                    "INSERT INTO traffic_slots (slot, requests) VALUES (?, ?) "
                    "ON CONFLICT(slot) DO UPDATE SET requests = requests + excluded.requests",
                    list(slots.items()),
                )
                self._db.executemany(
                    "INSERT INTO site_hours (hour, site, answers, failures, down) VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(hour, site) DO UPDATE SET answers = answers + excluded.answers, "
                    "failures = failures + excluded.failures, down = max(down, excluded.down)",
                    [(*key, *value) for key, value in (hours or {}).items()],
                )
                self._db.executemany(
                    "INSERT INTO state (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    list(state.items()),
                )
                self._db.execute("COMMIT")
            except BaseException:
                self._rollback()  # also after a failed COMMIT: never leave the shared connection inside it
                raise

    @staticmethod
    def _hour(since: datetime) -> str:
        return since.astimezone(UTC).strftime("%Y-%m-%dT%H")

    # sums come from the table per site and hour; only the number of addresses needs the one per address
    _TRAFFIC_REQUESTS = "SELECT coalesce(sum(requests), 0) FROM traffic_site_hour WHERE hour >= ?"
    # not count(DISTINCT ip), which takes three times as long
    _TRAFFIC_ADDRESSES = "SELECT count(*) FROM (SELECT ip FROM traffic WHERE hour >= ? GROUP BY ip)"
    _TRAFFIC_BY_HOUR = "SELECT hour, sum(requests) FROM traffic_site_hour WHERE hour >= ? GROUP BY hour"
    _TRAFFIC_BY_SITE = (
        "SELECT site, sum(requests), sum(c4xx), sum(c5xx) FROM traffic_site_hour WHERE hour >= ? GROUP BY site"
    )

    def traffic_summary(
        self, since: datetime
    ) -> tuple[tuple[int, int], dict[str, int], dict[str, tuple[int, int, int]]]:
        """From the hour of `since` on: (requests, distinct source addresses), requests per hour,
        and (requests, 4xx, 5xx) per site. Read under one lock, so the headline and its breakdown
        never see different states of the table."""
        params = (self._hour(since),)
        with self._lock:
            requests = self._db.execute(self._TRAFFIC_REQUESTS, params).fetchone()[0]
            addresses = self._db.execute(self._TRAFFIC_ADDRESSES, params).fetchone()[0]
            by_hour = self._db.execute(self._TRAFFIC_BY_HOUR, params).fetchall()
            by_site = self._db.execute(self._TRAFFIC_BY_SITE, params).fetchall()
        return ((requests, addresses), {r[0]: r[1] for r in by_hour}, {r[0]: (r[1], r[2], r[3]) for r in by_site})

    def period_before(self, since: datetime, until: datetime) -> tuple[dict[str, int] | None, int | None]:
        """Flagged events per kind (blocked, detected, by_exception) and requests from `since` until `until`; None if
        the numbers do not go back that far."""
        first, end = to_agent_ts(since), to_agent_ts(until)
        events: dict[str, int] | None = None
        if self._q("SELECT 1 FROM events WHERE event_time <= ? LIMIT 1", (first,)):
            events = {"blocked": 0, "detected": 0, "by_exception": 0}
            rows = self._q(
                f"""SELECT {_OUTCOME}, count(*)
                        FROM events WHERE event_time >= ? AND event_time < ? AND NOT {_HARMLESS} AND NOT {_CHECK}
                        GROUP BY 1""",
                (first, end),
            )
            events |= {kind: n for kind, n in rows}
        hours = (self._hour(since), self._hour(until))
        requests = None
        if self._q("SELECT 1 FROM traffic_site_hour WHERE hour <= ? LIMIT 1", hours[:1]):
            total = "SELECT coalesce(sum(requests), 0) FROM traffic_site_hour WHERE hour >= ? AND hour < ?"
            requests = self._q(total, hours)[0][0]
        return events, requests

    def traffic_by_site(self, since: datetime) -> dict[str, int]:
        """Requests per site from the hour of `since` on."""
        return {r[0]: r[1] for r in self._q(self._TRAFFIC_BY_SITE, (self._hour(since),))}

    def traffic_slots(self, since: datetime) -> dict[str, int]:
        """Requests of all sites per half hour."""
        rows = self._q("SELECT slot, requests FROM traffic_slots WHERE slot >= ?", (slot_of(since),))
        return {r[0]: r[1] for r in rows}

    def site_hours(self, since: datetime) -> dict[str, dict[str, tuple[int, int, int]]]:
        """Site -> hour -> answers, failures and down, from the hour of `since` on."""
        found: dict[str, dict[str, tuple[int, int, int]]] = {}
        for hour, site, *row in self._q(
            "SELECT hour, site, answers, failures, down FROM site_hours WHERE hour >= ?", (self._hour(since),)
        ):
            found.setdefault(site, {})[hour] = (row[0], row[1], row[2])
        return found

    def forget_sites(self, names: Collection[str], state: Mapping[str, str]) -> None:
        """The hours of these sites go, in one step with what is stored instead. `names`: in lower case. Events and
        counts of requests stay."""
        with self.change() as db:
            db.executemany("DELETE FROM site_hours WHERE lower(site) = ?", [(name,) for name in names])
            db.executemany(
                "INSERT INTO state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                list(state.items()),
            )

    def add_unexamined(self, start: datetime, end: datetime, part: bool = False) -> None:
        """One that touches others becomes one with them, so the same time can be noted again and again."""
        if end <= start:
            return
        first, last = to_agent_ts(start), to_agent_ts(end)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                near = self._db.execute(
                    "SELECT id, start, end FROM unexamined WHERE part = ? AND end >= ? AND start <= ?",
                    (int(part), to_agent_ts(start - TOUCH), to_agent_ts(end + TOUCH)),
                ).fetchall()
                first, last = min([first, *(r[1] for r in near)]), max([last, *(r[2] for r in near)])
                self._db.executemany("DELETE FROM unexamined WHERE id = ?", [(r[0],) for r in near])
                self._db.execute("INSERT INTO unexamined (start, end, part) VALUES (?, ?, ?)", (first, last, int(part)))
                self._db.execute("COMMIT")
            except BaseException:
                self._rollback()
                raise

    def unexamined(self, since: datetime) -> list[Unexamined]:
        """The times that ended after `since`, the first one first."""
        found = []
        for start, end, part in self._q(
            "SELECT start, end, part FROM unexamined WHERE end >= ? ORDER BY start", (to_agent_ts(since),)
        ):
            first, last = parse_agent_time(start), parse_agent_time(end)
            if first is not None and last is not None:
                found.append(Unexamined(first, last, bool(part)))
        return found

    def purge_traffic_older_than(self, days: int, now: datetime | None = None) -> int:
        """Rows per address removed; the sums per site and hour go with them."""
        cutoff = self._hour((now or datetime.now(UTC)) - timedelta(days=days))
        removed = self._purge(
            "DELETE FROM traffic WHERE (hour, site, ip) IN (SELECT hour, site, ip FROM traffic WHERE hour < ? LIMIT ?)",
            cutoff,
        )
        self._purge(
            "DELETE FROM traffic_site_hour WHERE (hour, site) IN "
            "(SELECT hour, site FROM traffic_site_hour WHERE hour < ? LIMIT ?)",
            cutoff,
        )
        self._purge(
            "DELETE FROM site_hours WHERE (hour, site) IN (SELECT hour, site FROM site_hours WHERE hour < ? LIMIT ?)",
            cutoff,
        )
        self._purge(
            "DELETE FROM traffic_slots WHERE slot IN (SELECT slot FROM traffic_slots WHERE slot < ? LIMIT ?)", cutoff
        )
        self._purge("DELETE FROM unexamined WHERE id IN (SELECT id FROM unexamined WHERE end < ? LIMIT ?)", cutoff)
        return removed

    # service profiles
    def service_profiles(self) -> list[ServiceProfile]:
        """All of them, sorted by site, without the answers."""
        return [
            ServiceProfile(*r)
            for r in self._q(
                "SELECT site, repos, ref, prefix, x'', answered_by, answered_at, report, reported_at "
                "FROM service_profiles ORDER BY site"
            )
        ]

    def service_profile(self, site: str) -> ServiceProfile | None:
        rows = self._q("SELECT * FROM service_profiles WHERE site = ?", (site,))
        return ServiceProfile(*rows[0]) if rows else None

    def add_service(self, site: str, repos: str, ref: str, prefix: str) -> bool:
        """False if the site is there already."""
        with self._lock:
            return (
                self._db.execute(
                    "INSERT INTO service_profiles (site, repos, ref, prefix) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
                    (site, repos, ref, prefix),
                ).rowcount
                > 0
            )

    def set_service_source(self, site: str, repos: str, ref: str, prefix: str) -> bool:
        """An answer already there stays; the page says if it is for another source. Its report goes
        with the old prefix. False if the site was removed."""
        with self._lock:
            return (
                self._db.execute(
                    "UPDATE service_profiles SET report = CASE prefix WHEN ?4 THEN report ELSE '' END, "
                    "reported_at = CASE prefix WHEN ?4 THEN reported_at ELSE '' END, "
                    "repos = ?2, ref = ?3, prefix = ?4 WHERE site = ?1",
                    (site, repos, ref, prefix),
                ).rowcount
                > 0
            )

    def set_service_answer(self, site: str, answer: bytes, user: str) -> None:
        """Replace the answer; the report was about the old one."""
        with self._lock:
            self._db.execute(
                "UPDATE service_profiles SET answer = ?, answered_by = ?, answered_at = ?, report = '', "
                "reported_at = '' WHERE site = ?",
                (answer, user, to_agent_ts(datetime.now(UTC)), site),
            )

    def set_service_report(self, site: str, report: str, about: ServiceProfile) -> bool:
        """Store a report, unless the answer or the prefix it is about was replaced meanwhile."""
        with self._lock:
            return (
                self._db.execute(
                    "UPDATE service_profiles SET report = ?, reported_at = ? "
                    "WHERE site = ? AND answer = ? AND prefix = ?",
                    (report, to_agent_ts(datetime.now(UTC)), site, about.answer, about.prefix),
                ).rowcount
                > 0
            )

    def remove_service_profile(self, site: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM service_profiles WHERE site = ?", (site,))

    def purge_service_reports_older_than(self, days: int, now: datetime | None = None) -> int:
        """Reports hold addresses and paths of visitors, so they go when the events would."""
        cutoff = to_agent_ts((now or datetime.now(UTC)) - timedelta(days=days))
        with self._lock:
            return self._db.execute(
                "UPDATE service_profiles SET report = '', reported_at = '' WHERE report != '' AND reported_at < ?",
                (cutoff,),
            ).rowcount

    def replace_states(self, removed: list[str], state: dict[str, str], gaps: list[tuple[str, str]]) -> None:
        """Take out the keys that match one of the GLOB patterns, then set `state` and add `gaps`, all or nothing."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.executemany("DELETE FROM state WHERE key GLOB ?", [(pattern,) for pattern in removed])
                self._db.executemany(
                    "INSERT INTO state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    list(state.items()),
                )
                self._db.executemany("INSERT INTO gaps (start, end) VALUES (?, ?)", gaps)
                self._db.execute("COMMIT")
            except BaseException:
                self._rollback()
                raise

    # gaps
    def add_gap(self, start: str, end: str) -> None:
        with self._lock:
            self._db.execute("INSERT INTO gaps (start, end) VALUES (?, ?)", (start, end))

    def gaps(self, since: datetime) -> list[tuple[str, str]]:
        rows = self._q("SELECT start, end FROM gaps WHERE end >= ? ORDER BY start DESC", (to_agent_ts(since),))
        return [(r[0], r[1]) for r in rows]

    # audit log
    def add_audit(
        self, user: str, ip: str, action: str, details: str, result: str, now: datetime | None = None
    ) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO audit (at, user, ip, action, details, result) VALUES (?, ?, ?, ?, ?, ?)",
                (to_agent_ts(now or datetime.now(UTC)), user, ip, action, details, result),
            )

    def audit(self, limit: int) -> list[AuditLine]:
        """The newest first."""
        rows = self._q_small(
            "SELECT id, at, user, ip, action, details, result FROM audit ORDER BY id DESC LIMIT ?", (limit,)
        )
        return [AuditLine(*row) for row in rows]

    def audit_since(self, since: datetime) -> int:
        return self._q_small("SELECT count(*) FROM audit WHERE at >= ?", (to_agent_ts(since),))[0][0]

    def audit_count(self, since: datetime, ip: str, action: str) -> int:
        """Those from this address that did not succeed."""
        return self._q_small(
            "SELECT count(*) FROM audit WHERE at >= ? AND ip = ? AND action = ? AND result != 'done'",
            (to_agent_ts(since), ip, action),
        )[0][0]

    def purge_audit_older_than(self, days: int, now: datetime | None = None) -> int:
        cutoff = to_agent_ts((now or datetime.now(UTC)) - timedelta(days=days))
        return self._purge("DELETE FROM audit WHERE id IN (SELECT id FROM audit WHERE at < ? LIMIT ?)", cutoff)

    # admin allow list
    def admin_list(self) -> list[tuple[str, str]]:
        return [(r[0], r[1]) for r in self._q_small("SELECT network, label FROM admin_allow ORDER BY pos")]

    def replace_admin_list(self, items: list[tuple[str, str]], only_if_empty: bool = False) -> None:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                if only_if_empty and self._db.execute("SELECT 1 FROM admin_allow LIMIT 1").fetchone():
                    self._db.execute("COMMIT")
                    return
                self._db.execute("DELETE FROM admin_allow")
                unique: dict[str, str] = {}
                for network, label in items:
                    unique.setdefault(network, label)  # an address is listed once; the first entry wins
                self._db.executemany(
                    "INSERT INTO admin_allow (pos, network, label) VALUES (?, ?, ?)",
                    [(i, n, label) for i, (n, label) in enumerate(unique.items())],
                )
                self._db.execute("COMMIT")
            except Exception:
                self._rollback()
                raise
