"""What is kept for the overview: hours of each site, half hours of all, and times without examination."""

from datetime import UTC, datetime, timedelta

import pytest

from oas_waf_control.config import Settings
from oas_waf_control.db import SCHEMA_VERSION, Store
from oas_waf_control.ingest import LogFollower
from oas_waf_control.site_health import NGINX_GONE, Answers, health, read_answers
from oas_waf_control.timefmt import to_agent_ts
from oas_waf_control.traffic import AccessLogFollower
from support import ev

NOW = datetime(2026, 12, 15, 12, tzinfo=UTC)
SINCE = NOW - timedelta(hours=24)


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "x.db"))
    yield s
    s.close()


def hours_of(*items):
    """(hour and minute, status) of the day, in order -> hour -> (answers, failures, down)."""
    hours = {}
    lines = [(NOW.replace(hour=h, minute=m), status) for h, m, status in items]
    read_answers(lines, Answers(), NOW, hours)
    return {hour[-2:]: tuple(row) for hour, row in hours.items()}


def test_an_hour_is_down_by_the_same_rule_as_the_state_of_the_site():
    assert hours_of((8, 0, 200), (8, 30, 502), (8, 31, 200)) == {"08": (2, 1, 0)}  # one error is no outage
    assert hours_of((8, 0, 200), (8, 59, 502), (9, 10, 502)) == {"08": (1, 1, 1), "09": (0, 1, 1)}
    assert hours_of((8, 0, 301), (8, 5, 403)) == {}  # nginx alone says nothing


def test_the_log_fills_hours_and_half_hours_in_one_step_with_its_position(store, tmp_path):
    line = '{ip} - - [15/Dec/2026:{at} +0000] "GET / HTTP/1.1" {status} 1 "-" "{agent}"\n'
    log = tmp_path / "logs"
    log.mkdir()
    (log / "app.example.com.access.log").write_text(
        "".join(
            line.format(ip="203.0.113.9", at=at, status=s, agent="x")
            for at, s in (("10:29:59", 200), ("10:30:00", 404), ("11:10:00", 502), ("11:11:00", 502))
        )
    )
    follower = AccessLogFollower(
        Settings(base_url="https://ui.example.com", nginx_log_dir=str(log)), store, lambda: NOW
    )
    follower.poll_once()
    follower.poll_once()
    assert store.traffic_slots(SINCE) == {"2026-12-15T10:00": 1, "2026-12-15T10:30": 1, "2026-12-15T11:00": 2}
    assert store.site_hours(SINCE) == {"app.example.com": {"2026-12-15T10": (2, 0, 0), "2026-12-15T11": (0, 2, 1)}}


def test_old_hours_half_hours_and_times_without_examination_go(store):
    store.add_traffic(
        {},
        {},
        slots={"2026-01-01T10:00": 5, "2026-12-15T10:00": 1},
        hours={("2026-01-01T10", "a"): (1, 0, 0), ("2026-12-15T10", "a"): (1, 0, 0)},
    )
    store.add_unexamined(datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 2, tzinfo=UTC))
    store.purge_traffic_older_than(90, NOW)
    long_ago = datetime(2025, 1, 1, tzinfo=UTC)
    assert store.traffic_slots(long_ago) == {"2026-12-15T10:00": 1}
    assert store.site_hours(long_ago) == {"a": {"2026-12-15T10": (1, 0, 0)}}
    assert store.unexamined(long_ago) == []


def test_times_without_examination_that_touch_are_one(store):
    def add(start, end, part=False):
        store.add_unexamined(NOW + timedelta(seconds=start), NOW + timedelta(seconds=end), part=part)

    add(0, 60)
    add(60, 120)
    add(150, 200)
    add(30, 90)  # a line that was read again
    add(1000, 1060)
    add(1060, 1100, part=True)
    found = [((g.start - NOW).total_seconds(), (g.end - NOW).total_seconds(), g.part) for g in store.unexamined(SINCE)]
    assert found == [(0, 200, False), (1000, 1060, False), (1060, 1100, True)]


def test_a_database_of_the_version_before_gets_its_hours_from_the_counts(tmp_path):
    path = str(tmp_path / "old.db")
    s = Store(path)
    s.add_traffic({("2026-12-15T10", "a", "192.0.2.1"): (9, 1, 2), ("2026-12-15T11", "a", "192.0.2.1"): (4, 0, 4)}, {})
    for table in ("site_hours", "traffic_slots", "unexamined"):
        s._db.execute(f"DROP TABLE {table}")
    s._db.execute("PRAGMA user_version = 8")
    s.close()
    s = Store(path)
    assert s._db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    assert s.site_hours(SINCE) == {"a": {"2026-12-15T10": (6, 2, 0)}}  # an hour with nothing but errors stays open
    assert sum(s.traffic_slots(SINCE).values()) == 13
    s.close()


# --- the log of the agent ---------------------------------------------------------------------------


def stats(second, connections=4, state="ready", why="[]"):
    at = (NOW + timedelta(seconds=second)).strftime("%Y-%m-%dT%H:%M:%S.000000000Z")
    return f'{at} {{"kind": "stats", "state": "{state}", "why": {why}, "connections": {connections}}}'


@pytest.fixture
def follower(store, monkeypatch):
    monkeypatch.setattr("oas_waf_control.ingest._utcnow", lambda: NOW + timedelta(hours=2))
    return LogFollower(Settings(base_url="https://ui.example.com"), store)


def times(store):
    return [((g.start - NOW).total_seconds(), (g.end - NOW).total_seconds(), g.part) for g in store.unexamined(SINCE)]


def test_minutes_without_a_connection_of_nginx_have_a_begin_and_an_end(store, follower):
    lines = [stats(0), stats(60, connections=0), stats(120, connections=0), stats(180), stats(240, why='["module"]')]
    follower._handle_lines(lines)
    follower._handle_lines(lines)  # read again after a restart
    assert times(store) == [(0, 120, False), (180, 240, True)]


def test_a_stop_of_the_agent_that_nobody_watched_is_known_by_its_new_start(store, follower):
    store.set_state("agent_created_at", to_agent_ts(NOW - timedelta(days=1)))
    store.set_state("agent_started_at", to_agent_ts(NOW + timedelta(seconds=1800)))
    follower._handle_lines([stats(0), stats(1860)])
    assert times(store) == [(0, 1800, False)]


def test_a_new_container_says_nothing_about_the_time_of_the_one_before(store, follower, monkeypatch):
    """Control was away for a day, and the agent got a new container meanwhile: the log of the old one is gone."""
    import httpx

    clock = [NOW + timedelta(days=1)]
    monkeypatch.setattr("oas_waf_control.ingest._utcnow", lambda: clock[0])
    follower._handle_lines([stats(0)])
    store.set_state("last_seen_at", to_agent_ts(NOW))
    new = {"Created": to_agent_ts(clock[0]) + "Z"}
    follower._note_running(
        httpx.Response(200, json={**new, "State": {"Running": False, "FinishedAt": "0001-01-01T00:00:00Z"}})
    )
    clock[0] += timedelta(seconds=20)
    started = to_agent_ts(clock[0]) + "Z"
    follower._note_running(httpx.Response(200, json={**new, "State": {"Running": True, "StartedAt": started}}))
    follower._handle_lines([stats(86400 + 80)])
    assert times(store) == [(86400, 86420, False)]


def test_a_hole_in_the_log_alone_proves_nothing(store, follower):
    follower._handle_lines([stats(0), stats(1860)])
    assert times(store) == []


def test_a_stopped_container_counts_until_it_starts_again(store, follower, monkeypatch):
    import httpx

    clock = [NOW + timedelta(seconds=600)]
    monkeypatch.setattr("oas_waf_control.ingest._utcnow", lambda: clock[0])

    def note(running, **state):
        follower._note_running(httpx.Response(200, json={"State": {"Running": running, **state}}))

    note(True, StartedAt="2026-12-15T11:00:00Z")
    note(False, FinishedAt="2026-12-15T12:05:00Z")
    clock[0] += timedelta(seconds=600)
    note(False, FinishedAt="2026-12-15T12:05:00Z")
    assert times(store) == [(300, 1200, False)]
    clock[0] += timedelta(seconds=300)
    note(True, StartedAt="2026-12-15T12:24:00Z")
    assert times(store) == [(300, 1440, False)]


# --- what Control asked itself ----------------------------------------------------------------------


def test_an_answer_that_control_got_itself_counts_like_one_of_a_visitor():
    a = Answers()
    a.add(NOW - timedelta(hours=3), 200)
    a.note_asked(NOW - timedelta(minutes=2), 301)
    h = health(a, None, NOW)
    assert h.marks[1].state == "ok" and "2 minutes" in h.why
    assert a.visited == int((NOW - timedelta(hours=3)).timestamp())  # nobody has visited it since


def test_a_refusal_of_nginx_itself_is_no_proof_either_way():
    a = Answers()
    a.add(NOW - timedelta(hours=3), 200)
    a.note_asked(NOW - timedelta(minutes=2), 403, by_nginx=True)
    h = health(a, None, NOW)
    assert h.key == "unknown" and "403" in h.why and "access list" in h.todo
    assert h.last == NOW - timedelta(hours=3)


def test_two_questions_without_an_answer_are_an_outage():
    a = Answers()
    a.note_asked(NOW - timedelta(minutes=6), 504)
    assert health(a, None, NOW).level == "warn"
    a.note_asked(NOW - timedelta(minutes=1), 0)
    h = health(a, None, NOW)
    assert h.key == "unreachable" and h.since == NOW - timedelta(minutes=6)


def test_without_nginx_the_site_itself_is_down():
    a = Answers()
    a.note_asked(NOW - timedelta(minutes=6), NGINX_GONE)
    a.note_asked(NOW - timedelta(minutes=1), NGINX_GONE)
    assert health(a, None, NOW).key == "nginx-gone"


def test_what_control_asked_is_known_also_without_access_logs():
    a = Answers()
    a.note_asked(NOW - timedelta(minutes=2), 200)
    assert health(a, None, NOW, log=False, reading=False).marks[1].state == "ok"
    assert Answers.load(a.dump()) == a


def test_events_of_the_half_hours(store):
    def one(n, at, **kw):
        store.ingest([], [(f"t{n}", f"h{n}", ev(event_time=at, **kw))], {})

    one(1, "2026-12-15T10:29:59.999", action="Prevent", incident_type="SQL Injection", source_ip="192.0.2.1")
    one(2, "2026-12-15T10:30:00.000", action="Detect", override="None", incident_type="Path Traversal")
    one(3, "2026-12-15T10:31:00.000", action="Detect", override="Accept")  # an exception let it through
    found = store.overview_events(SINCE)
    assert found.slots == {"2026-12-15T10:00": (1, 0), "2026-12-15T10:30": (0, 1)}
    assert found.kinds == {"SQL Injection": 1, "Path Traversal": 1}
    assert dict(found.addresses) == {"192.0.2.1": 1, "192.0.2.7": 1}
    assert found.sites == {"app.example.com": {"blocked": 1, "detected": 1}}
