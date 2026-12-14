from datetime import UTC, datetime, timedelta

import pytest

from openappsec_ui.db import EventFilter, Store
from openappsec_ui.events import Event


def ev(host="a.example.com", action="Detect", incident="SQL Injection", t="2026-12-13T10:00:00.000", ip="192.0.2.7", sev="Critical"):
    return Event(
        ref_id="r", event_time=t, host=host, http_host=host, method="GET", path="/", query="",
        source_ip=ip, incident_type=incident, severity=sev, action=action, confidence="High",
        matched_location="", matched_parameter="", matched_sample="", raw="{}",
    )


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "t.db"))
    yield s
    s.close()


def test_insert_dedupe(store):
    assert store.insert_event("2026-12-13T10:00:00.1Z", "h1", ev()) is True
    assert store.insert_event("2026-12-13T10:00:00.1Z", "h1", ev()) is False


def test_filter_host_action_incident(store):
    store.insert_event("t1", "h1", ev(host="a.example.com", action="Detect", incident="SQL Injection"))
    store.insert_event("t2", "h2", ev(host="a.example.com", action="Prevent", incident="Cross Site Scripting"))
    store.insert_event("t3", "h3", ev(host="b.example.com", action="Prevent", incident="Cross Site Scripting, SQL Injection"))
    rows, total = store.query_events(EventFilter(None, None, host="a.example.com"))
    assert total == 2 and {r.host for r in rows} == {"a.example.com"}
    rows, total = store.query_events(EventFilter(None, None, action="Prevent"))
    assert total == 2
    rows, total = store.query_events(EventFilter(None, None, incident="sql injection"))
    assert total == 2
    rows, total = store.query_events(EventFilter(None, None, host="b.example.com", incident="sql"))
    assert total == 1 and rows[0].docker_ts == "t3" and isinstance(rows[0].id, int)


def test_filter_time_range_and_order(store):
    store.insert_event("t1", "h1", ev(t="2026-12-10T10:00:00.000"))
    store.insert_event("t2", "h2", ev(t="2026-12-12T10:00:00.000"))
    store.insert_event("t3", "h3", ev(t="2026-12-13T10:00:00.000"))
    rows, total = store.query_events(EventFilter(datetime(2026, 12, 11, tzinfo=UTC), datetime(2026, 12, 13, 9, tzinfo=UTC)))
    assert total == 1 and rows[0].event_time.startswith("2026-12-12")
    rows, _ = store.query_events(EventFilter(None, None))
    assert [r.event_time[:10] for r in rows] == ["2026-12-13", "2026-12-12", "2026-12-10"]


def test_pagination_total(store):
    for i in range(120):
        store.insert_event(f"t{i}", f"h{i}", ev(t=f"2026-12-13T10:{i // 60:02d}:{i % 60:02d}.000"))
    rows, total = store.query_events(EventFilter(None, None), page=3, per_page=50)
    assert len(rows) == 20 and total == 120


def test_get_event(store):
    store.insert_event("t1", "h1", ev())
    rows, _ = store.query_events(EventFilter(None, None))
    got = store.get_event(rows[0].id)
    assert got is not None and got.host == "a.example.com" and got.raw == "{}"
    assert store.get_event(9999) is None


def test_counts_by_host(store):
    store.insert_event("t1", "h1", ev(action="Detect", t="2026-12-13T10:00:00.000"))
    store.insert_event("t2", "h2", ev(action="Prevent", t="2026-12-13T11:00:00.000"))
    store.insert_event("t3", "h3", ev(action="Prevent", t="2026-12-01T11:00:00.000"))
    assert store.counts_by_host(datetime(2026, 12, 12, tzinfo=UTC)) == {"a.example.com": (2, 1)}


def test_last_docker_ts(store):
    assert store.last_docker_ts() is None
    store.insert_event("2026-12-13T10:00:00.000000001Z", "h1", ev())
    store.insert_event("2026-12-13T10:00:01.000000001Z", "h2", ev())
    assert store.last_docker_ts() == "2026-12-13T10:00:01.000000001Z"


def test_purge(store):
    now = datetime(2026, 12, 13, tzinfo=UTC)
    store.insert_event("t1", "h1", ev(t=(now - timedelta(days=91)).strftime("%Y-%m-%dT%H:%M:%S.000")))
    store.insert_event("t2", "h2", ev(t=(now - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%S.000")))
    assert store.purge_older_than(90, now=now) == 1
    assert store.query_events(EventFilter(None, None))[1] == 1


def test_admin_list_roundtrip(store):
    assert store.admin_list() == []
    store.replace_admin_list([("192.0.2.10", "laptop"), ("2001:db8::/64", "admins")])
    assert store.admin_list() == [("192.0.2.10", "laptop"), ("2001:db8::/64", "admins")]
    store.replace_admin_list([("192.0.2.11", "")])
    assert store.admin_list() == [("192.0.2.11", "")]


def test_state_and_gaps(store):
    assert store.get_state("agent_container_id") is None
    store.set_state("agent_container_id", "abc")
    store.set_state("agent_container_id", "def")
    assert store.get_state("agent_container_id") == "def"
    store.add_gap("2026-12-01T10:00:00.000", "2026-12-01T10:05:00.000")
    store.add_gap("2026-12-12T10:00:00.000", "2026-12-12T10:05:00.000")
    assert store.gaps(datetime(2026, 12, 10, tzinfo=UTC)) == [("2026-12-12T10:00:00.000", "2026-12-12T10:05:00.000")]


def test_persists_across_instances(tmp_path):
    first = Store(str(tmp_path / "p.db"))
    first.insert_event("t1", "h1", ev())
    first.close()
    second = Store(str(tmp_path / "p.db"))
    assert second.query_events(EventFilter(None, None))[1] == 1
    second.close()
