"""SQLite storage for events, ingest state, gaps and the admin allow list."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass, fields, replace
from datetime import UTC, datetime, timedelta

from .events import Event
from .timefmt import to_agent_ts

_EVENT_COLUMNS = [f.name for f in fields(Event)]

_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    docker_ts TEXT NOT NULL,
    line_hash TEXT NOT NULL UNIQUE,
    {", ".join(f"{c} TEXT NOT NULL DEFAULT ''" for c in _EVENT_COLUMNS)}
);
CREATE INDEX IF NOT EXISTS events_time ON events(event_time);
CREATE INDEX IF NOT EXISTS events_host ON events(host, event_time);
CREATE INDEX IF NOT EXISTS events_group ON events(host, path, incident_type, matched_parameter, event_time);
CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS gaps (id INTEGER PRIMARY KEY AUTOINCREMENT, start TEXT NOT NULL, end TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    docker_ts TEXT NOT NULL,
    line_hash TEXT NOT NULL UNIQUE,
    log_time TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT '',
    raw TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS agent_log_time ON agent_log(log_time);
CREATE TABLE IF NOT EXISTS traffic (
    hour TEXT NOT NULL,
    site TEXT NOT NULL,
    ip TEXT NOT NULL,
    requests INTEGER NOT NULL,
    c4xx INTEGER NOT NULL,
    c5xx INTEGER NOT NULL,
    PRIMARY KEY (hour, site, ip)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS admin_allow (pos INTEGER PRIMARY KEY, network TEXT NOT NULL, label TEXT NOT NULL);
"""


@dataclass
class StoredEvent(Event):
    id: int = 0
    docker_ts: str = ""


@dataclass
class EventFilter:
    since: datetime | None
    until: datetime | None
    host: str = ""
    source_ip: str = ""
    incident: str = ""
    severity: str = ""
    action: str = ""
    path: str | None = None  # None: no filter; "" matches only events without a path
    param: str | None = None  # matched parameter, same rule
    incident_exact: str | None = None  # attack type, exact; `incident` is a substring search
    host_exact: str | None = None  # rule (asset), exact; unlike `host`, "" matches only events without one
    flagged_only: bool = False  # without the requests in which the agent found nothing (Event.harmless)
    sites: tuple[str, ...] | None = None  # any of these request host names, exact; for events without one, their rule


@dataclass
class EventGroup:
    """Events with the same host, path, attack type and matched parameter."""
    host: str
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


@dataclass
class AgentLine:
    """One line of the agent's log output; log_time is the Docker timestamp in agent format."""
    id: int
    log_time: str
    kind: str
    name: str
    severity: str
    raw: str


_AGENT_COLUMNS = "id, log_time, kind, name, severity, raw"

_GROUP_KEY = "host, path, incident_type, matched_parameter"


# Event.harmless in SQL
_HARMLESS = ("(incident_type = '' AND matched_location = '' AND matched_parameter = '' AND matched_sample = '' "
             "AND action = 'Detect' AND severity = 'Info' AND override IN ('Accept', 'None'))")


def _keep(exclude) -> str:
    """SQL leaving out the groups in temp.excluded_groups; {t} names the table with the key."""
    if not exclude:
        return ""
    # excluded keys go to a temporary table with a primary key, so each group is one lookup
    x_cols = " AND ".join(f"x.{c} = {{t}}.{c}" for c in _GROUP_KEY.split(", "))
    return f"AND NOT EXISTS (SELECT 1 FROM temp.excluded_groups x WHERE {x_cols})"


def _where(f: EventFilter) -> tuple[str, list]:
    where, params = [], []
    if f.since:
        where.append("event_time >= ?")
        params.append(to_agent_ts(f.since))
    if f.until:
        where.append("event_time <= ?")
        params.append(to_agent_ts(f.until))
    for col, value in (("host", f.host), ("source_ip", f.source_ip), ("severity", f.severity), ("action", f.action)):
        if value:
            where.append(f"{col} = ?")
            params.append(value)
    for col, exact in (("path", f.path), ("matched_parameter", f.param), ("incident_type", f.incident_exact),
                       ("host", f.host_exact)):
        if exact is not None:
            where.append(f"{col} = ?")
            params.append(exact)
    if f.sites is not None:
        where.append(f"coalesce(nullif(http_host, ''), host) IN ({', '.join('?' * len(f.sites))})")
        params.extend(f.sites)
    if f.flagged_only:
        where.append(f"NOT {_HARMLESS}")
    if f.incident:
        where.append("instr(lower(incident_type), lower(?)) > 0")
        params.append(f.incident)
    return (f"WHERE {' AND '.join(where)}" if where else ""), params


@dataclass
class DashboardEvents:
    """Event aggregates for the dashboard. A site is the request's host name, else the rule."""
    totals: dict[str, int]
    by_hour: dict[tuple[str, str], int]  # (UTC hour "YYYY-MM-DDTHH", "by_exception" | "detected" | "blocked")
    top_ips: list[tuple[str, int]]
    sites: dict[str, dict[str, int]]
    rules: dict[str, str]  # site -> the rule most of its events matched


def _top(counts: dict[str, int], n: int = 5) -> list[tuple[str, int]]:
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:n]


class Store:
    def __init__(self, path: str) -> None:
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(_SCHEMA)
        self._migrate()

    def _migrate(self) -> None:
        """The override column (0.6) is filled from the stored lines, in one transaction with the
        column. Rows written since the last start without it (an interrupted start, or an older
        version run on this database) are filled at the next start."""
        self._db.execute("BEGIN IMMEDIATE")
        try:
            columns = {r[1] for r in self._db.execute("PRAGMA table_info(events)")}
            if "override" not in columns:
                self._db.execute("ALTER TABLE events ADD COLUMN override TEXT NOT NULL DEFAULT ''")
            row = self._db.execute("SELECT value FROM state WHERE key = 'override_checked_id'").fetchone()
            checked = int(row[0]) if row and row[0].isdigit() else 0
            self._db.execute(
                "UPDATE events SET override = coalesce(json_extract(raw, '$.eventData.waapOverride'), '') "
                "WHERE id > ? AND override = '' AND raw LIKE '%waapOverride%' AND json_valid(raw)", (checked,))
            self._db.execute(
                "INSERT INTO state (key, value) SELECT 'override_checked_id', CAST(coalesce(max(id), 0) AS TEXT) "
                "FROM events WHERE true ON CONFLICT(key) DO UPDATE SET value = excluded.value")
            self._db.execute("COMMIT")
        except BaseException:
            self._rollback()
            raise

    def _rollback(self) -> None:
        """Roll back, unless SQLite already did (it does on some errors, such as a full disk);
        a second rollback would replace the original error."""
        if self._db.in_transaction:
            self._db.execute("ROLLBACK")

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _q(self, sql: str, params: tuple | list = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, params).fetchall()

    @contextmanager
    def _excluding(self, exclude: list[tuple[str, str, str, str]] | None):
        """Hold the lock with the group keys to leave out in temp.excluded_groups (see _keep)."""
        with self._lock:
            if exclude:
                self._db.execute(f"CREATE TEMP TABLE IF NOT EXISTS excluded_groups ({_GROUP_KEY}, "
                                 f"PRIMARY KEY ({_GROUP_KEY})) WITHOUT ROWID")
                self._db.execute("DELETE FROM temp.excluded_groups")
                self._db.executemany("INSERT OR IGNORE INTO temp.excluded_groups VALUES (?, ?, ?, ?)", exclude)
            try:
                yield
            finally:
                if exclude:
                    self._db.execute("DELETE FROM temp.excluded_groups")

    # events
    def insert_event(self, docker_ts: str, line_hash: str, e: Event) -> bool:
        cols = ["docker_ts", "line_hash", *_EVENT_COLUMNS]
        values = [docker_ts, line_hash, *(getattr(e, c) for c in _EVENT_COLUMNS)]
        with self._lock:
            cur = self._db.execute(
                f"INSERT OR IGNORE INTO events ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                values,
            )
            return cur.rowcount == 1

    @staticmethod
    def _row(row: sqlite3.Row) -> StoredEvent:
        return StoredEvent(**{c: row[c] for c in _EVENT_COLUMNS}, id=row["id"], docker_ts=row["docker_ts"])

    def query_events(self, f: EventFilter, page: int = 1, per_page: int = 50) -> tuple[list[StoredEvent], int]:
        clause, params = _where(f)
        total = self._q(f"SELECT count(*) FROM events {clause}", params)[0][0]
        page = max(page, 1)
        rows = self._q(
            f"SELECT * FROM events {clause} ORDER BY event_time DESC, id DESC LIMIT ? OFFSET ?",
            [*params, per_page, (page - 1) * per_page],
        )
        return [self._row(r) for r in rows], total

    def count_harmless(self, f: EventFilter) -> int:
        """How many of the matching events are requests in which the agent found nothing."""
        clause, params = _where(replace(f, flagged_only=False))
        return self._q(f"SELECT count(*) FROM events {clause or 'WHERE 1'} AND {_HARMLESS}", params)[0][0]

    def oldest_event(self, f: EventFilter, before: datetime) -> str | None:
        """The time of the oldest matching event before this one. Events without a valid time do not count."""
        clause, params = _where(replace(f, since=None))
        return self._q(f"""SELECT min(event_time) FROM events {clause or 'WHERE 1'} AND event_time > '1' AND event_time < ?
                           AND event_time GLOB '[1-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]*'""",
                       [*params, to_agent_ts(before)])[0][0]

    def query_groups(self, f: EventFilter, page: int = 1, per_page: int = 50,
                     order: str = "host", offset: int | None = None,
                     exclude: list[tuple[str, str, str, str]] | None = None) -> tuple[list[EventGroup], int]:
        """Groups of matching events and the number of groups. order "host" keeps the groups of
        one host together: the host with the newest event first, within a host the most recently
        seen group first. order "recent": the most recently seen group first, whatever its host.
        offset, if given, replaces the page: skip that many groups, then return per_page.
        exclude: group keys (host, path, attack type, parameter) left out, also from the count."""
        if order not in ("host", "recent"):
            raise ValueError(f"unknown order: {order}")
        order_by = ("host_last DESC, ranked.host, last_seen DESC, id DESC" if order == "host"
                    else "last_seen DESC, id DESC")
        clause, params = _where(f)
        keep = _keep(exclude)
        count_sql = f"""
            WITH g AS (SELECT {_GROUP_KEY} FROM events {clause} GROUP BY {_GROUP_KEY})
            SELECT count(*) FROM g WHERE 1 {keep.format(t="g")}"""
        page = max(page, 1)
        rows_sql = f"""
            WITH matching AS (SELECT * FROM events {clause}),
            ranked AS (
                SELECT *, row_number() OVER (PARTITION BY {_GROUP_KEY} ORDER BY event_time DESC, id DESC) AS rn,
                       count(*) OVER (PARTITION BY {_GROUP_KEY}) AS n,
                       min(event_time) OVER (PARTITION BY {_GROUP_KEY}) AS first_seen,
                       max(event_time) OVER (PARTITION BY host) AS host_last
                FROM matching
            ),
            ips AS (SELECT {_GROUP_KEY}, count(DISTINCT source_ip) AS source_ips FROM matching GROUP BY {_GROUP_KEY})
            SELECT ranked.host, http_host, ranked.path, ranked.incident_type, ranked.matched_parameter, n, first_seen,
                   event_time AS last_seen, source_ips, action, id
            FROM ranked JOIN ips USING ({_GROUP_KEY})
            WHERE rn = 1 {keep.format(t="ranked")}
            ORDER BY {order_by}
            LIMIT ? OFFSET ?"""
        rows_params = [*params, per_page, (page - 1) * per_page if offset is None else offset]
        with self._excluding(exclude):
            total = self._db.execute(count_sql, params).fetchone()[0]
            rows = self._db.execute(rows_sql, rows_params).fetchall()
        return [EventGroup(*r) for r in rows], total

    def group_variants(self, f: EventFilter, limit: int,
                       keys: list[tuple[str, str, str, str]]) -> dict[tuple[str, str, str, str], tuple[list[int], int]]:
        """For the given groups (host, path, attack type, parameter): the ids of the newest event
        of each variant, newest first, at most `limit`, and the number of variants. A variant is
        what an exception can tell apart within a group: the site, the source address and the
        value. Only events of these groups are read."""
        if not keys:
            return {}
        clause, params = _where(f)
        variant = f"{_GROUP_KEY}, http_host, source_ip, matched_sample"
        values = ", ".join(["(?, ?, ?, ?)"] * len(keys))
        rows = self._q(f"""
            WITH k(host, path, incident_type, matched_parameter) AS (VALUES {values}),
            v AS (
                SELECT id, host, path, incident_type, matched_parameter, event_time,
                       row_number() OVER (PARTITION BY {variant} ORDER BY event_time DESC, id DESC) AS vn
                FROM events JOIN k USING ({_GROUP_KEY}) {clause}),
            w AS (
                SELECT id, host, path, incident_type, matched_parameter,
                       row_number() OVER (PARTITION BY {_GROUP_KEY} ORDER BY event_time DESC, id DESC) AS gn,
                       count(*) OVER (PARTITION BY {_GROUP_KEY}) AS nv
                FROM v WHERE vn = 1)
            SELECT host, path, incident_type, matched_parameter, id, nv FROM w WHERE gn <= ?
            ORDER BY gn""", [*[v for key in keys for v in key], *params, limit])
        result: dict[tuple[str, str, str, str], tuple[list[int], int]] = {}
        for host, path, itype, param, event_id, count in rows:
            ids, _count = result.setdefault((host, path, itype, param), ([], count))
            ids.append(event_id)
        return result

    def host_totals(self, f: EventFilter,
                    exclude: list[tuple[str, str, str, str]] | None = None) -> dict[str, tuple[int, int]]:
        """Host -> (groups, events) of the events matching the filter.
        exclude: group keys (host, path, attack type, parameter) left out."""
        clause, params = _where(f)
        sql = f"""
            SELECT host, count(*), sum(n) FROM
                (SELECT {_GROUP_KEY}, count(*) AS n FROM events {clause} GROUP BY {_GROUP_KEY}) g
            WHERE 1 {_keep(exclude).format(t="g")}
            GROUP BY host"""
        with self._excluding(exclude):
            rows = self._db.execute(sql, params).fetchall()
        return {r[0]: (r[1], r[2]) for r in rows}

    def get_event(self, event_id: int) -> StoredEvent | None:
        rows = self._q("SELECT * FROM events WHERE id = ?", (event_id,))
        return self._row(rows[0]) if rows else None

    def get_events(self, ids: list[int]) -> dict[int, StoredEvent]:
        if not ids:
            return {}
        result = {}
        for start in range(0, len(ids), 900):  # stay below SQLite's limit on bound parameters
            chunk = ids[start:start + 900]
            rows = self._q(f"SELECT * FROM events WHERE id IN ({', '.join('?' * len(chunk))})", chunk)
            result.update({r["id"]: self._row(r) for r in rows})
        return result

    def events_stamp(self) -> tuple[int, int]:
        """Differs once events were added (a higher id) or removed (fewer of them)."""
        newest, count = self._q("SELECT coalesce(max(id), 0), count(*) FROM events")[0]
        return newest, count

    def similar_paths(self, host: str, http_host: str, matched_parameter: str,
                      incident_type: str, limit: int = 200) -> list[tuple[str, int]]:
        """Distinct paths seen on the same rule/site with the same parameter (or, without one,
        the same attack type), newest first, with their event counts."""
        site = http_host or host
        where = ["host = ?", "coalesce(nullif(http_host, ''), host) = ?", "path != ''"]
        params: list[object] = [host, site]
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

    def similar_parameters(self, host: str, http_host: str, path: str,
                           incident_type: str, limit: int = 10) -> list[tuple[str, int]]:
        """Distinct matched parameters seen on the same rule/site and exact path, newest first."""
        if not path:
            return []
        site = http_host or host
        where = ["host = ?", "coalesce(nullif(http_host, ''), host) = ?", "path = ?", "matched_parameter != ''"]
        params: list[object] = [host, site, path]
        if incident_type:
            where.append("incident_type = ?")
            params.append(incident_type)
        rows = self._q(
            f"SELECT matched_parameter, count(*) AS n FROM events WHERE {' AND '.join(where)} "
            "GROUP BY matched_parameter ORDER BY max(event_time) DESC, n DESC LIMIT ?",
            [*params, limit],
        )
        return [(r[0], r[1]) for r in rows]

    def last_docker_ts(self) -> str | None:
        rows = self._q("SELECT max(docker_ts) FROM events")
        return rows[0][0]

    def purge_older_than(self, days: int, now: datetime | None = None) -> int:
        cutoff = to_agent_ts((now or datetime.now(UTC)) - timedelta(days=days))
        with self._lock:
            return self._db.execute("DELETE FROM events WHERE event_time < ?", (cutoff,)).rowcount

    # agent log
    def insert_agent_line(self, docker_ts: str, line_hash: str, log_time: str, kind: str, name: str,
                          severity: str, raw: str) -> bool:
        with self._lock:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO agent_log (docker_ts, line_hash, log_time, kind, name, severity, raw) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)", (docker_ts, line_hash, log_time, kind, name, severity, raw))
            return cur.rowcount == 1

    def query_agent_log(self, kind: str = "", page: int = 1, per_page: int = 100) -> tuple[list[AgentLine], int]:
        clause, params = ("WHERE kind = ?", [kind]) if kind else ("", [])
        total = self._q(f"SELECT count(*) FROM agent_log {clause}", params)[0][0]
        rows = self._q(f"SELECT {_AGENT_COLUMNS} FROM agent_log {clause} ORDER BY log_time DESC, id DESC "
                       "LIMIT ? OFFSET ?", [*params, per_page, (max(page, 1) - 1) * per_page])
        return [AgentLine(*r) for r in rows], total

    def last_agent_line(self) -> AgentLine | None:
        rows = self._q(f"SELECT {_AGENT_COLUMNS} FROM agent_log ORDER BY log_time DESC, id DESC LIMIT 1")
        return AgentLine(*rows[0]) if rows else None

    def count_agent_lines_since(self, since: datetime) -> int:
        return self._q("SELECT count(*) FROM agent_log WHERE log_time >= ?", (to_agent_ts(since),))[0][0]

    def purge_agent_log_older_than(self, days: int, now: datetime | None = None) -> int:
        cutoff = to_agent_ts((now or datetime.now(UTC)) - timedelta(days=days))
        with self._lock:
            return self._db.execute("DELETE FROM agent_log WHERE log_time < ?", (cutoff,)).rowcount

    # state
    def set_state(self, key: str, value: str) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def get_state(self, key: str) -> str | None:
        rows = self._q("SELECT value FROM state WHERE key = ?", (key,))
        return rows[0][0] if rows else None

    def dashboard_events(self, since: datetime) -> DashboardEvents:
        """Blocked: action Prevent. By exception: the agent overrode its verdict (waapOverride
        Accept or Ignore). Detected only: the rest. Requests in which it found nothing do not count."""
        rows = self._q(f"""
            SELECT coalesce(nullif(http_host, ''), host) AS site, source_ip, substr(event_time, 1, 13) AS hour,
                   action = 'Prevent' AS blocked, override IN ('Accept', 'Ignore') AS by_exception, host,
                   count(*) AS n
            FROM events WHERE event_time >= ? AND NOT {_HARMLESS}
            GROUP BY 1, 2, 3, 4, 5, 6""", (to_agent_ts(since),))
        totals = {"events": 0, "sites": 0, "ips": 0, "blocked": 0, "detected": 0, "by_exception": 0}
        by_hour: dict[tuple[str, str], int] = {}
        ips: dict[str, int] = {}
        sites: dict[str, dict[str, int]] = {}
        rule_counts: dict[str, dict[str, int]] = {}
        for site, ip, hour, blocked, by_exception, rule, n in rows:
            per_rule = rule_counts.setdefault(site, {})
            per_rule[rule] = per_rule.get(rule, 0) + n
            kind = "blocked" if blocked else "by_exception" if by_exception else "detected"
            totals["events"] += n
            totals[kind] += n
            by_hour[(hour, kind)] = by_hour.get((hour, kind), 0) + n
            ips[ip] = ips.get(ip, 0) + n
            row = sites.setdefault(site, {"events": 0, "blocked": 0, "detected": 0, "by_exception": 0})
            row["events"] += n
            row[kind] += n
        totals["sites"], totals["ips"] = len(sites), len(ips)
        rules = {site: _top(counts, 1)[0][0] for site, counts in rule_counts.items()}
        return DashboardEvents(totals, by_hour, _top(ips), sites, rules)

    # traffic from nginx access logs; hour is UTC, "YYYY-MM-DDTHH"
    def add_traffic(self, counts: dict[tuple[str, str, str], tuple[int, int, int]], state: dict[str, str]) -> None:
        """Add (requests, 4xx, 5xx) per (hour, site, address) and write the read positions in
        the same transaction, so a restart neither loses nor repeats lines."""
        with self._lock:
            self._db.execute("BEGIN")
            try:
                self._db.executemany(
                    "INSERT INTO traffic (hour, site, ip, requests, c4xx, c5xx) VALUES (?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(hour, site, ip) DO UPDATE SET requests = requests + excluded.requests, "
                    "c4xx = c4xx + excluded.c4xx, c5xx = c5xx + excluded.c5xx",
                    [(*key, *value) for key, value in counts.items()])
                self._db.executemany(
                    "INSERT INTO state (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value", list(state.items()))
                self._db.execute("COMMIT")
            except BaseException:
                self._rollback()  # also after a failed COMMIT: never leave the shared connection inside it
                raise

    @staticmethod
    def _hour(since: datetime) -> str:
        return since.astimezone(UTC).strftime("%Y-%m-%dT%H")

    _TRAFFIC_TOTALS = "SELECT coalesce(sum(requests), 0), count(DISTINCT ip) FROM traffic WHERE hour >= ?"
    _TRAFFIC_BY_HOUR = "SELECT hour, sum(requests) FROM traffic WHERE hour >= ? GROUP BY hour"
    _TRAFFIC_BY_SITE = "SELECT site, sum(requests), sum(c4xx), sum(c5xx) FROM traffic WHERE hour >= ? GROUP BY site"

    def traffic_totals(self, since: datetime) -> tuple[int, int]:
        """(requests, distinct source addresses) from the hour of `since` on."""
        row = self._q(self._TRAFFIC_TOTALS, (self._hour(since),))[0]
        return row[0], row[1]

    def traffic_by_hour(self, since: datetime) -> dict[str, int]:
        return {r[0]: r[1] for r in self._q(self._TRAFFIC_BY_HOUR, (self._hour(since),))}

    def traffic_by_site(self, since: datetime) -> dict[str, tuple[int, int, int]]:
        """Site -> (requests, 4xx, 5xx)."""
        return {r[0]: (r[1], r[2], r[3]) for r in self._q(self._TRAFFIC_BY_SITE, (self._hour(since),))}

    def traffic_summary(self, since: datetime) -> tuple[tuple[int, int], dict[str, int],
                                                       dict[str, tuple[int, int, int]]]:
        """traffic_totals, traffic_by_hour and traffic_by_site read under one lock, so the
        headline and its breakdown never see different states of the table."""
        params = (self._hour(since),)
        with self._lock:
            totals = self._db.execute(self._TRAFFIC_TOTALS, params).fetchone()
            by_hour = self._db.execute(self._TRAFFIC_BY_HOUR, params).fetchall()
            by_site = self._db.execute(self._TRAFFIC_BY_SITE, params).fetchall()
        return ((totals[0], totals[1]), {r[0]: r[1] for r in by_hour},
                {r[0]: (r[1], r[2], r[3]) for r in by_site})

    def purge_traffic_older_than(self, days: int, now: datetime | None = None) -> int:
        cutoff = self._hour((now or datetime.now(UTC)) - timedelta(days=days))
        with self._lock:
            return self._db.execute("DELETE FROM traffic WHERE hour < ?", (cutoff,)).rowcount

    # gaps
    def add_gap(self, start: str, end: str) -> None:
        with self._lock:
            self._db.execute("INSERT INTO gaps (start, end) VALUES (?, ?)", (start, end))

    def gaps(self, since: datetime) -> list[tuple[str, str]]:
        rows = self._q("SELECT start, end FROM gaps WHERE end >= ? ORDER BY start DESC", (to_agent_ts(since),))
        return [(r[0], r[1]) for r in rows]

    # admin allow list
    def admin_list(self) -> list[tuple[str, str]]:
        return [(r[0], r[1]) for r in self._q("SELECT network, label FROM admin_allow ORDER BY pos")]

    def replace_admin_list(self, items: list[tuple[str, str]]) -> None:
        with self._lock:
            self._db.execute("BEGIN")
            try:
                self._db.execute("DELETE FROM admin_allow")
                self._db.executemany(
                    "INSERT INTO admin_allow (pos, network, label) VALUES (?, ?, ?)",
                    [(i, n, label) for i, (n, label) in enumerate(items)],
                )
                self._db.execute("COMMIT")
            except Exception:
                self._rollback()
                raise
