import sqlite3
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from oas_waf_control.db import SCHEMA_VERSION, EventFilter, Store
from oas_waf_control.events import Event
from support import insert_agent_line, insert_event


def ev(
    host="a.example.com",
    action="Detect",
    incident="SQL Injection",
    t="2026-12-13T10:00:00.000",
    ip="192.0.2.7",
    sev="Critical",
):
    return Event(
        ref_id="r",
        event_time=t,
        host=host,
        http_host=host,
        method="GET",
        path="/",
        query="",
        source_ip=ip,
        incident_type=incident,
        severity=sev,
        action=action,
        confidence="High",
        matched_location="",
        matched_parameter="",
        matched_sample="",
        raw="{}",
    )


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "t.db"))
    yield s
    s.close()


def test_insert_dedupe(store):
    assert insert_event(store, "2026-12-13T10:00:00.1Z", "h1", ev()) is True
    assert insert_event(store, "2026-12-13T10:00:00.1Z", "h1", ev()) is False


def test_filter_host_action_incident(store):
    insert_event(store, "t1", "h1", ev(host="a.example.com", action="Detect", incident="SQL Injection"))
    insert_event(store, "t2", "h2", ev(host="a.example.com", action="Prevent", incident="Cross Site Scripting"))
    insert_event(
        store, "t3", "h3", ev(host="b.example.com", action="Prevent", incident="Cross Site Scripting, SQL Injection")
    )
    rows, total = store.query_events(EventFilter(None, None, host="a.example.com"))
    assert total == 2 and {r.host for r in rows} == {"a.example.com"}
    rows, total = store.query_events(EventFilter(None, None, outcome="blocked"))
    assert total == 2
    rows, total = store.query_events(EventFilter(None, None, incident="sql injection"))
    assert total == 2
    rows, total = store.query_events(EventFilter(None, None, host="b.example.com", incident="sql"))
    assert total == 1 and rows[0].docker_ts == "t3" and isinstance(rows[0].id, int)


def test_filter_time_range_and_order(store):
    insert_event(store, "t1", "h1", ev(t="2026-12-10T10:00:00.000"))
    insert_event(store, "t2", "h2", ev(t="2026-12-12T10:00:00.000"))
    insert_event(store, "t3", "h3", ev(t="2026-12-13T10:00:00.000"))
    rows, total = store.query_events(
        EventFilter(datetime(2026, 12, 11, tzinfo=UTC), datetime(2026, 12, 13, 9, tzinfo=UTC))
    )
    assert total == 1 and rows[0].event_time.startswith("2026-12-12")
    rows, _ = store.query_events(EventFilter(None, None))
    assert [r.event_time[:10] for r in rows] == ["2026-12-13", "2026-12-12", "2026-12-10"]


def test_pagination_total(store):
    for i in range(120):
        insert_event(store, f"t{i}", f"h{i}", ev(t=f"2026-12-13T10:{i // 60:02d}:{i % 60:02d}.000"))
    rows, total = store.query_events(EventFilter(None, None), page=3, per_page=50)
    assert len(rows) == 20 and total == 120


def test_get_event(store):
    insert_event(store, "t1", "h1", ev())
    rows, _ = store.query_events(EventFilter(None, None))
    got = store.get_event(rows[0].id)
    assert got is not None and got.host == "a.example.com" and got.raw == "{}"
    assert store.get_event(9999) is None


def test_last_docker_ts(store):
    assert store.last_docker_ts() is None
    insert_event(store, "2026-12-13T10:00:00.000000001Z", "h1", ev())
    insert_event(store, "2026-12-13T10:00:01.000000001Z", "h2", ev())
    assert store.last_docker_ts() == "2026-12-13T10:00:01.000000001Z"


def test_purge(store):
    now = datetime(2026, 12, 13, tzinfo=UTC)
    insert_event(store, "t1", "h1", ev(t=(now - timedelta(days=91)).strftime("%Y-%m-%dT%H:%M:%S.000")))
    insert_event(store, "t2", "h2", ev(t=(now - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%S.000")))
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
    insert_event(first, "t1", "h1", ev())
    first.close()
    second = Store(str(tmp_path / "p.db"))
    assert second.query_events(EventFilter(None, None))[1] == 1
    second.close()


# --- groups -----------------------------------------------------------------------------------
def gev(t, path="/search", param="id", ip="192.0.2.7", host="a.example.com", action="Detect"):
    from dataclasses import replace

    return replace(ev(host=host, t=t, ip=ip, action=action), path=path, matched_parameter=param)


def fill(store, *events):
    for i, e in enumerate(events):
        insert_event(store, f"t{i}", f"h{i}", e)


def test_groups_count_and_latest(store):
    fill(
        store,
        gev("2026-12-13T10:00:00.000", ip="192.0.2.7"),
        gev("2026-12-13T12:00:00.000", ip="192.0.2.8", action="Prevent"),
        gev("2026-12-13T11:00:00.000", ip="192.0.2.7"),
        gev("2026-12-13T09:00:00.000", path="/other"),
    )
    groups, total = store.query_groups(EventFilter(since=None, until=None))
    assert total == 2
    first, second = groups
    assert (first.path, first.count, first.source_ips) == ("/search", 3, 2)
    assert (first.first_seen, first.last_seen) == ("2026-12-13T10:00:00.000", "2026-12-13T12:00:00.000")
    assert first.latest_id == 2 and first.last_action == "Prevent" and first.latest_source == "192.0.2.8"
    assert first.http_host == "a.example.com" and first.incident_type == "SQL Injection"
    assert (second.path, second.count, second.latest_id) == ("/other", 1, 4)


def test_groups_respect_filters(store):
    fill(store, gev("2026-12-13T10:00:00.000"), gev("2026-12-13T10:00:00.000", host="b.example.com"))
    groups, total = store.query_groups(EventFilter(since=None, until=None, host="b.example.com"))
    assert total == 1 and groups[0].host == "b.example.com"


def test_groups_pagination(store):
    fill(store, gev("2026-12-13T10:00:00.000"), gev("2026-12-13T11:00:00.000", path="/b"))
    groups, total = store.query_groups(EventFilter(since=None, until=None), page=2, per_page=1)
    assert total == 2 and [g.path for g in groups] == ["/search"]


def test_path_param_filters(store):
    fill(
        store,
        gev("2026-12-13T10:00:00.000"),
        gev("2026-12-13T10:00:01.000", path="/b"),
        gev("2026-12-13T10:00:02.000", param="q"),
    )
    events, total = store.query_events(EventFilter(since=None, until=None, path="/search", param="id"))
    assert total == 1 and events[0].path == "/search" and events[0].matched_parameter == "id"


def test_param_filter_empty_matches_only_empty(store):
    fill(store, gev("2026-12-13T10:00:00.000", param=""), gev("2026-12-13T10:00:01.000", param="id"))
    events, total = store.query_events(EventFilter(since=None, until=None, param=""))
    assert total == 1 and events[0].matched_parameter == ""
    _events, total_all = store.query_events(EventFilter(since=None, until=None))
    assert total_all == 2


# --- agent log --------------------------------------------------------------------------------
def agent(store, n, log_time, kind="system", name="Web AppSec Policy Loaded Successfully", raw="{}"):
    return insert_agent_line(store, f"d{n}", f"a{n}", log_time, kind, name, "Info", raw)


def test_agent_log_insert_dedupe_query_kind_filter(store):
    assert agent(store, 1, "2026-12-13T10:00:00.000") is True
    assert agent(store, 1, "2026-12-13T10:00:00.000") is False
    agent(store, 2, "2026-12-13T11:00:00.000", kind="text", name="", raw="the agent has started")
    agent(store, 3, "2026-12-13T09:00:00.000", kind="security", name="Web Request")
    lines, total = store.query_agent_log()
    assert total == 3 and [line.kind for line in lines] == ["text", "system", "security"]
    assert lines[0].raw == "the agent has started" and lines[0].log_time == "2026-12-13T11:00:00.000"
    text, total = store.query_agent_log("text")
    assert total == 1 and text[0].name == ""
    page2, total = store.query_agent_log(page=2, per_page=2)
    assert total == 3 and [line.kind for line in page2] == ["security"]


def test_agent_log_purge(store):
    agent(store, 1, "2026-11-01T10:00:00.000")
    agent(store, 2, "2026-12-13T10:00:00.000")
    assert store.purge_agent_log_older_than(30, now=datetime(2026, 12, 14, tzinfo=UTC)) == 1
    assert store.query_agent_log()[1] == 1


def test_last_agent_line_and_count_since(store):
    assert store.last_agent_line() is None
    agent(store, 1, "2026-12-13T10:00:00.000")
    agent(store, 2, "2026-12-13T12:00:00.000", kind="text", name="")
    assert store.last_agent_line().log_time == "2026-12-13T12:00:00.000"
    assert store.count_agent_lines_since(datetime(2026, 12, 13, 11, tzinfo=UTC)) == 1


def test_groups_ordered_by_host_activity(store):
    fill(
        store,
        gev("2026-12-13T10:00:00.000", host="a.example.com", path="/a1"),
        gev("2026-12-13T12:00:00.000", host="a.example.com", path="/a2"),
        gev("2026-12-13T11:00:00.000", host="b.example.com", path="/b1"),
        gev("2026-12-13T13:00:00.000", host="b.example.com", path="/b2"),
        gev("2026-12-13T09:00:00.000", host="b.example.com", path="/b3"),
    )
    groups, total = store.query_groups(EventFilter(since=None, until=None))
    assert total == 5
    assert [g.path for g in groups] == ["/b2", "/b1", "/b3", "/a2", "/a1"]


def test_host_totals_counts_groups_and_events_under_filter(store):
    fill(
        store,
        gev("2026-12-13T10:00:00.000", host="a.example.com"),
        gev("2026-12-13T11:00:00.000", host="a.example.com"),
        gev("2026-12-13T12:00:00.000", host="a.example.com", path="/other"),
        gev("2026-12-13T12:00:00.000", host="b.example.com", action="Prevent"),
        gev("2026-12-13T12:00:00.000", host="b.example.com", path="/x", action="Detect"),
    )
    assert store.host_totals(EventFilter(since=None, until=None)) == {"a.example.com": (2, 3), "b.example.com": (2, 2)}
    assert store.host_totals(EventFilter(since=None, until=None, outcome="blocked")) == {"b.example.com": (1, 1)}


def test_groups_recent_order_ignores_hosts(store):
    fill(
        store,
        gev("2026-12-07T10:00:00.000", host="a.example.com", path="/old1"),
        gev("2026-12-08T10:00:00.000", host="a.example.com", path="/old2"),
        gev("2026-12-13T12:00:00.000", host="a.example.com", path="/new"),
        gev("2026-12-13T11:59:00.000", host="b.example.com", path="/b"),
    )
    groups, total = store.query_groups(EventFilter(since=None, until=None), 1, 3, order="recent")
    assert total == 4 and [g.path for g in groups] == ["/new", "/b", "/old2"]


def test_group_variants_newest_first_with_count(store):
    fill(
        store,
        gev("2026-12-13T10:00:00.000", ip="192.0.2.1"),
        gev("2026-12-13T11:00:00.000", ip="192.0.2.2"),
        gev("2026-12-13T12:00:00.000", ip="192.0.2.1"),
        gev("2026-12-13T09:00:00.000", path="/other"),
    )
    key = ("a.example.com", "/search", "SQL Injection", "id")
    variants = store.group_variants(EventFilter(since=None, until=None), limit=5, keys=[key, ("x", "/", "", "")])
    ids, count = variants[key]
    assert count == 2 and len(ids) == 2
    events = store.get_events(ids)
    assert [events[i].source_ip for i in ids] == ["192.0.2.1", "192.0.2.2"]
    assert events[ids[0]].event_time == "2026-12-13T12:00:00.000"
    ids, count = store.group_variants(EventFilter(since=None, until=None), limit=1, keys=[key])[key]
    assert count == 2 and len(ids) == 1


def test_group_variants_only_for_given_groups(store):
    fill(
        store,
        gev("2026-12-13T10:00:00.000", ip="192.0.2.1"),
        gev("2026-12-13T11:00:00.000", ip="192.0.2.2"),
        gev("2026-12-13T09:00:00.000", path="/other"),
    )
    key = ("a.example.com", "/search", "SQL Injection", "id")
    variants = store.group_variants(EventFilter(since=None, until=None), limit=1, keys=[key])
    assert list(variants) == [key] and variants[key][1] == 2 and len(variants[key][0]) == 1


# query_groups as it was until 0.15, with whole rows through window functions: the reference the
# aggregating query must agree with
_OLD_GROUPS = """
    WITH matching AS (SELECT * FROM events {clause}),
    ranked AS (
        SELECT *, row_number() OVER (PARTITION BY {key} ORDER BY event_time DESC, id DESC) AS rn,
               count(*) OVER (PARTITION BY {key}) AS n,
               min(event_time) OVER (PARTITION BY {key}) AS first_seen,
               max(event_time) OVER (PARTITION BY site) AS host_last
        FROM matching
    ),
    ips AS (SELECT {key}, count(DISTINCT source_ip) AS source_ips FROM matching GROUP BY {key})
    SELECT ranked.host, http_host, ranked.path, ranked.incident_type, ranked.matched_parameter, n, first_seen,
           event_time AS last_seen, source_ips, action, id, ranked.source_ip, signature, override, 0
    FROM ranked JOIN ips USING ({key})
    WHERE rn = 1
    ORDER BY {order}"""


def _random_events(rng, n):
    times = [f"2026-12-13T{h:02d}:00:00.000" for h in range(8, 12)]  # few times: many ties
    for _ in range(n):
        e = gev(
            rng.choice(times),
            path=rng.choice(["/a", "/b", "/c"]),
            param=rng.choice(["id", ""]),
            ip=rng.choice(["192.0.2.1", "192.0.2.2", "192.0.2.3"]),
            host=rng.choice(["a.example.com", "b.example.com", "", "Any"]),
            action=rng.choice(["Detect", "Prevent"]),
        )
        yield replace(e, http_host=rng.choice([e.host, "x.example.com"]), incident_type=rng.choice(["SQLi", ""]))


@pytest.mark.parametrize("seed", range(5))
def test_groups_are_the_same_as_with_the_query_before(store, seed):
    import random

    from oas_waf_control.db import EventGroup, _where

    rng = random.Random(seed)
    fill(store, *_random_events(rng, 300))
    key = "site, path, incident_type, matched_parameter"
    for f in (
        EventFilter(since=None, until=None),
        EventFilter(since=None, until=None, outcome="blocked"),
        EventFilter(since=None, until=None, source_ip="192.0.2.2"),
    ):
        clause, params = _where(f)
        for order, sql_order in (
            ("host", "host_last DESC, ranked.site, last_seen DESC, id DESC"),
            ("recent", "last_seen DESC, id DESC"),
        ):
            old = [
                EventGroup(*r) for r in store._q(_OLD_GROUPS.format(clause=clause, key=key, order=sql_order), params)
            ]
            new, total = store.query_groups(f, 1, 1000, order)
            assert new == old and total == len(old)
            assert store.query_groups(f, 2, 7, order)[0] == old[7:14]


def test_groups_offset(store):
    fill(
        store,
        gev("2026-12-13T10:00:00.000", path="/a"),
        gev("2026-12-13T11:00:00.000", path="/b"),
        gev("2026-12-13T12:00:00.000", path="/c"),
    )
    groups, total = store.query_groups(EventFilter(since=None, until=None), per_page=5, order="recent", offset=1)
    assert total == 3 and [g.path for g in groups] == ["/b", "/a"]


def _plans(store, monkeypatch, call):
    """The query plans of the statements `call` runs."""
    statements = []
    real_q = store._q

    def record(sql, params=()):
        statements.append((sql, params))
        return real_q(sql, params)

    monkeypatch.setattr(store, "_q", record)
    call()
    monkeypatch.undo()
    return [" ".join(r[3] for r in store._q("EXPLAIN QUERY PLAN " + sql, params)) for sql, params in statements]


def test_group_variants_looks_groups_up_by_their_key(store, monkeypatch):
    """Without an index on the whole group key, each group scans its host's events: thousands of
    groups on one host took seconds while holding the store lock."""
    fill(store, gev("2026-12-13T10:00:00.000"))
    key = ("a.example.com", "/search", "SQL Injection", "id")
    plans = _plans(
        store, monkeypatch, lambda: store.group_variants(EventFilter(since=None, until=None), limit=5, keys=[key])
    )
    assert any("events_site" in p for p in plans), plans


def test_groups_exclude(store):
    fill(
        store,
        gev("2026-12-13T10:00:00.000", path="/a"),
        gev("2026-12-13T11:00:00.000", path="/b"),
        gev("2026-12-13T12:00:00.000", path="/c"),
    )
    groups, total = store.query_groups(
        EventFilter(since=None, until=None),
        per_page=5,
        order="recent",
        exclude=[("a.example.com", "/b", "SQL Injection", "id")],
    )
    assert total == 2 and [g.path for g in groups] == ["/c", "/a"]


def test_excluded_groups_are_looked_up_by_key(store):
    """Comparing every group with every excluded key took seconds for 2,000 keys."""
    fill(store, gev("2026-12-13T10:00:00.000", path="/a"), gev("2026-12-13T11:00:00.000", path="/b"))
    statements = []
    store._db.set_trace_callback(statements.append)
    store.query_groups(
        EventFilter(since=None, until=None),
        per_page=5,
        order="recent",
        exclude=[("a.example.com", "/b", "SQL Injection", "id")],
    )
    store._db.set_trace_callback(None)
    selects = [s for s in statements if s.lstrip().upper().startswith(("WITH", "SELECT"))]
    plans = [" ".join(r[3] for r in store._db.execute("EXPLAIN QUERY PLAN " + s)) for s in selects]
    assert len(plans) == 2 and all("SEARCH x USING PRIMARY KEY" in p for p in plans), plans
    assert all("temp.excluded_groups x" in s for s in selects)


def test_host_totals_exclude(store):
    fill(
        store,
        gev("2026-12-13T10:00:00.000", host="a.example.com"),
        gev("2026-12-13T11:00:00.000", host="a.example.com"),
        gev("2026-12-13T12:00:00.000", host="a.example.com", path="/other"),
        gev("2026-12-13T12:00:00.000", host="b.example.com", path="/x"),
    )
    f = EventFilter(since=None, until=None)
    groups, _n = store.query_groups(f)
    main = next(g for g in groups if g.host == "a.example.com" and g.path != "/other")
    excluded = [(main.host, main.path, main.incident_type, main.matched_parameter)]
    assert store.host_totals(f, exclude=excluded) == {"a.example.com": (1, 1), "b.example.com": (1, 1)}
    assert store.host_totals(f) == {"a.example.com": (2, 3), "b.example.com": (1, 1)}


# --- traffic -------------------------------------------------------------------------------------
def test_add_traffic_increments_and_writes_state(store):
    store.add_traffic({("2026-12-14T08", "a.example.com", "192.0.2.1"): (3, 1, 0)}, {"accesslog:a": "1:100"})
    store.add_traffic(
        {
            ("2026-12-14T08", "a.example.com", "192.0.2.1"): (2, 0, 1),
            ("2026-12-14T09", "b.example.com", "192.0.2.2"): (5, 0, 0),
        },
        {"accesslog:a": "1:200"},
    )
    assert store.get_state("accesslog:a") == "1:200"
    since = datetime(2026, 12, 14, 0, tzinfo=UTC)
    assert store.traffic_summary(since)[0] == (10, 2)
    assert store.traffic_summary(since)[1] == {"2026-12-14T08": 5, "2026-12-14T09": 5}
    assert store.traffic_summary(since)[2] == {"a.example.com": (5, 1, 1), "b.example.com": (5, 0, 0)}
    assert store.traffic_summary(datetime(2026, 12, 14, 9, tzinfo=UTC))[0] == (5, 1)


def test_add_traffic_is_one_transaction(store, monkeypatch):
    store.add_traffic({}, {"accesslog:a": "1:100"})
    with pytest.raises(sqlite3.Error):
        store.add_traffic(
            {("2026-12-14T08", "a.example.com", "192.0.2.1"): (1, 0, 0)}, {"accesslog:a": object()}
        )  # the state write fails
    assert store.get_state("accesslog:a") == "1:100"
    assert store.traffic_summary(datetime(2026, 12, 1, tzinfo=UTC))[0] == (0, 0)


def test_purge_traffic(store):
    store.add_traffic(
        {
            ("2026-11-01T08", "a.example.com", "192.0.2.1"): (1, 0, 0),
            ("2026-12-14T08", "a.example.com", "192.0.2.1"): (1, 0, 0),
        },
        {},
    )
    assert store.purge_traffic_older_than(30, now=datetime(2026, 12, 15, tzinfo=UTC)) == 1
    assert store.traffic_summary(datetime(2026, 1, 1, tzinfo=UTC))[0] == (1, 1)


# --- dashboard aggregates ------------------------------------------------------------------------
def dev(t, site="a.example.com", ip="192.0.2.7", sev="Critical", action="Detect", override="None", rule=None):
    import json
    from dataclasses import replace

    raw = json.dumps({"eventData": {"waapOverride": override}})
    return replace(
        ev(host=rule or site, t=t, ip=ip, action=action, sev=sev), http_host=site, raw=raw, override=override
    )


def test_dashboard_events(store):
    fill(
        store,
        dev("2026-12-14T08:10:00.000", action="Prevent"),
        dev("2026-12-14T08:20:00.000", ip="192.0.2.8", sev="High"),
        dev("2026-12-14T09:00:00.000", site="b.example.com", sev="Medium", override="Accept", rule="Any"),
        dev("2026-12-14T09:30:00.000", site="b.example.com", sev="Critical", override="Ignore", rule="Any"),
        dev("2026-12-14T09:40:00.000", site="", rule="c.example.com"),
        dev("2026-12-01T00:00:00.000"),
    )  # before the range
    d = store.dashboard_events(datetime(2026, 12, 14, tzinfo=UTC))
    assert d.totals == {"events": 5, "sites": 3, "ips": 2, "blocked": 1, "detected": 2, "by_exception": 2}
    assert d.by_hour == {
        ("2026-12-14T08", "blocked"): 1,
        ("2026-12-14T08", "detected"): 1,
        ("2026-12-14T09", "by_exception"): 2,
        ("2026-12-14T09", "detected"): 1,
    }
    assert d.top_ips == [("192.0.2.7", 4), ("192.0.2.8", 1)]
    assert d.sites["a.example.com"] == {"events": 2, "blocked": 1, "detected": 1, "by_exception": 0}
    assert d.sites["b.example.com"]["by_exception"] == 2
    assert d.sites["c.example.com"]["events"] == 1


def _old_dashboard_events(store, since):
    """dashboard_events as it was until 0.15, summing rows per site, address, hour, kind and rule
    in Python: the reference for the numbers SQL works out now."""
    from oas_waf_control.db import _HARMLESS, DashboardEvents
    from oas_waf_control.timefmt import to_agent_ts

    def top(counts, n=5):
        return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:n]

    rows = store._q(
        f"""
        SELECT coalesce(nullif(http_host, ''), host) AS site, source_ip, substr(event_time, 1, 13) AS hour,
               action = 'Prevent' AS blocked, override IN ('Accept', 'Ignore') AS by_exception, host,
               count(*) AS n
        FROM events WHERE event_time >= ? AND NOT {_HARMLESS}
        GROUP BY 1, 2, 3, 4, 5, 6""",
        (to_agent_ts(since),),
    )
    totals = {"events": 0, "sites": 0, "ips": 0, "blocked": 0, "detected": 0, "by_exception": 0}
    by_hour, ips, sites, rule_counts, by_rule = {}, {}, {}, {}, {}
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
        both = by_rule.setdefault((site, rule), {"events": 0, "blocked": 0, "detected": 0, "by_exception": 0})
        both["events"] += n
        both[kind] += n
    totals["sites"], totals["ips"] = len(sites), len(ips)
    rules = {site: top(counts, 1)[0][0] for site, counts in rule_counts.items()}
    return DashboardEvents(totals, by_hour, top(ips), sites, rules, by_rule)


@pytest.mark.parametrize("seed", range(5))
def test_dashboard_numbers_are_the_same_as_before(store, seed):
    import random

    rng = random.Random(seed)
    events = [
        replace(
            e,
            source_ip=f"192.0.2.{rng.randrange(12)}",
            override=rng.choice(["", "Accept", "Ignore", "None"]),
            severity=rng.choice(["Info", "High"]),
            incident_type=rng.choice(["SQLi", ""]),
            matched_parameter=rng.choice(["id", ""]),
        )
        for e in _random_events(rng, 400)
    ]
    fill(store, *events)
    for since in (datetime(2026, 12, 1, tzinfo=UTC), datetime(2026, 12, 13, 10, tzinfo=UTC)):
        assert store.dashboard_events(since) == _old_dashboard_events(store, since)


def test_dashboard_events_empty(store):
    d = store.dashboard_events(datetime(2026, 12, 14, tzinfo=UTC))
    assert d.totals["events"] == 0 and d.by_hour == {} and d.top_ips == [] and d.sites == {}


def test_override_column_added_and_filled_for_old_databases(tmp_path):
    import json

    path = str(tmp_path / "old.db")
    store = Store(path)
    insert_event(store, "t", "h", ev())
    store._db.execute("UPDATE events SET raw = ?", (json.dumps({"eventData": {"waapOverride": "Accept"}}),))
    store._db.execute("ALTER TABLE events DROP COLUMN override")
    store._db.execute("PRAGMA user_version = 0")  # versions before 0.15 do not set it
    store.close()
    store = Store(path)
    assert store.get_events([1])[1].override == "Accept"
    store.close()


def test_override_filled_for_rows_an_older_version_wrote(tmp_path):
    """A start interrupted before the backfill, or an older version run on the same database,
    leaves rows without the override; the next start fills them."""
    import json

    path = str(tmp_path / "old.db")
    store = Store(path)
    insert_event(store, "t", "h", ev())
    store.close()
    store = Store(path)
    insert_event(store, "t", "h2", ev(t="2026-12-13T11:00:00.000"))  # as written by 0.5: no override
    store._db.execute(
        "UPDATE events SET raw = ?, override = ''", (json.dumps({"eventData": {"waapOverride": "Accept"}}),)
    )
    store.close()
    store = Store(path)
    assert {i: e.override for i, e in store.get_events([1, 2]).items()} == {1: "", 2: "Accept"}
    store.close()


def test_dashboard_names_the_rule_of_each_site(store):
    fill(
        store,
        dev("2026-12-14T08:10:00.000", site="api.example.com", rule="*.example.com"),
        dev("2026-12-14T08:20:00.000", site="api.example.com", rule="*.example.com"),
        dev("2026-12-14T08:30:00.000", site="api.example.com", rule="Any"),
    )
    d = store.dashboard_events(datetime(2026, 12, 14, tzinfo=UTC))
    assert d.rules == {"api.example.com": "*.example.com"}


def test_full_database_keeps_its_error(store):
    """SQLite may roll back by itself when the disk is full; the error must still say why."""
    import sqlite3

    pages = store._db.execute("PRAGMA page_count").fetchone()[0]
    store._db.execute(f"PRAGMA max_page_count = {pages}")
    counts = {("2026-12-14T08", f"site{i}.example.com" + "x" * 200, "192.0.2.1"): (1, 0, 0) for i in range(500)}
    with pytest.raises(sqlite3.OperationalError, match="full"):
        store.add_traffic(counts, {"accesslog:a": "1:100"})
    assert not store._db.in_transaction
    assert store.traffic_summary(datetime(2026, 1, 1, tzinfo=UTC))[0] == (0, 0)


def test_failed_commit_leaves_no_open_transaction(store):
    """If COMMIT fails, the shared connection must not stay inside the transaction."""
    import sqlite3

    real = store._db

    class FailingCommit:
        def __getattr__(self, name):
            return getattr(real, name)

        def execute(self, sql, *args):
            if sql == "COMMIT":
                raise sqlite3.OperationalError("disk I/O error")
            return real.execute(sql, *args)

    store._db = FailingCommit()
    with pytest.raises(sqlite3.OperationalError, match="disk I/O"):
        store.add_traffic({("2026-12-14T08", "a.example.com", "192.0.2.1"): (1, 0, 0)}, {"accesslog:a": "1:1"})
    store._db = real
    assert not real.in_transaction
    assert store.traffic_summary(datetime(2026, 1, 1, tzinfo=UTC))[0] == (0, 0)


def test_traffic_summary_reads_all_aggregates_under_one_lock(store):
    """Totals, hours and sites of one dashboard come from the same state of the table."""
    store.add_traffic(
        {
            ("2026-12-14T08", "a.example.com", "192.0.2.1"): (3, 1, 0),
            ("2026-12-14T09", "b.example.com", "192.0.2.2"): (5, 0, 1),
        },
        {},
    )
    real_lock = store._lock
    acquired = []

    class CountingLock:
        def __enter__(self):
            acquired.append(1)
            return real_lock.__enter__()

        def __exit__(self, *exc):
            return real_lock.__exit__(*exc)

    store._lock = CountingLock()
    summary = store.traffic_summary(datetime(2026, 12, 14, tzinfo=UTC))
    store._lock = real_lock
    assert len(acquired) == 1
    assert summary == (
        (8, 2),
        {"2026-12-14T08": 3, "2026-12-14T09": 5},
        {"a.example.com": (3, 1, 0), "b.example.com": (5, 0, 1)},
    )


def test_requests_without_a_finding_can_be_left_out(store):
    """What the agent logs for a request that an exception matches although nothing was found in it."""
    from dataclasses import replace

    empty = replace(ev(incident="", sev="Info"), path="/fine")
    insert_event(store, "t1", "h1", replace(empty, override="Accept"))
    insert_event(store, "t2", "h2", replace(empty, override="None"))
    insert_event(
        store, "t3", "h3", replace(empty, path="/skipped-attack", override="Ignore")
    )  # the agent had found something
    insert_event(
        store, "t4", "h4", replace(empty, path="/dropped", override="Drop", action="Prevent", severity="Medium")
    )
    insert_event(store, "t5", "h5", replace(empty, path="/parameter", matched_parameter="q"))
    insert_event(store, "t6", "h6", replace(ev(), path="/attack"))
    # anything that does not look exactly like it stays in the lists
    for i, other in enumerate(
        (
            {"override": ""},
            {"override": "Other"},
            {"severity": "", "override": "Accept"},
            {"matched_location": "header", "override": "Accept"},
        )
    ):
        insert_event(store, f"o{i}", f"o{i}", replace(empty, path=f"/other{i}", **other))
    flagged = EventFilter(None, None, flagged_only=True)
    rows, total = store.query_events(flagged)
    assert total == 8 and "/fine" not in {r.path for r in rows}
    assert not any(r.harmless for r in rows)
    everything, total = store.query_events(EventFilter(None, None))
    assert total == 10 and {r.path for r in everything if r.harmless} == {"/fine"}
    assert store.count_harmless(flagged) == store.count_harmless(EventFilter(None, None)) == 2
    assert store.count_harmless(EventFilter(None, None, path="/attack")) == 0
    assert store.query_groups(flagged)[1] == 8
    assert store.dashboard_events(datetime(2026, 12, 1, tzinfo=UTC)).totals["events"] == 8


def test_event_columns_match_the_event_fields():
    from dataclasses import fields

    from oas_waf_control.db import _EVENT_COLUMNS

    assert list(_EVENT_COLUMNS) == [f.name for f in fields(Event)]


OLD_SCHEMA = """
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, docker_ts TEXT NOT NULL, line_hash TEXT NOT NULL UNIQUE,
    ref_id TEXT NOT NULL DEFAULT '', event_time TEXT NOT NULL DEFAULT '', host TEXT NOT NULL DEFAULT '',
    http_host TEXT NOT NULL DEFAULT '', method TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '',
    query TEXT NOT NULL DEFAULT '', source_ip TEXT NOT NULL DEFAULT '', incident_type TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT '', action TEXT NOT NULL DEFAULT '', confidence TEXT NOT NULL DEFAULT '',
    matched_location TEXT NOT NULL DEFAULT '', matched_parameter TEXT NOT NULL DEFAULT '',
    matched_sample TEXT NOT NULL DEFAULT '', raw TEXT NOT NULL DEFAULT '');
CREATE INDEX events_time ON events(event_time);
CREATE TABLE state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE gaps (id INTEGER PRIMARY KEY AUTOINCREMENT, start TEXT NOT NULL, end TEXT NOT NULL);
CREATE TABLE admin_allow (pos INTEGER PRIMARY KEY, network TEXT NOT NULL, label TEXT NOT NULL);
INSERT INTO admin_allow VALUES (0, '192.0.2.0/24', 'office'), (1, '198.51.100.7/32', 'home'),
                               (2, '192.0.2.0/24', 'again');
INSERT INTO events (docker_ts, line_hash, event_time, host, raw)
    VALUES ('2026-12-13T10:00:00.123456789Z', 'h1', '2026-12-13T10:00:00.000', 'a.example.com',
            '{"eventData": {"waapOverride": "Accept"}}'),
           ('2026-12-13T11:00:00.5Z', 'h2', '', 'a.example.com', '{}'),
           ('2026-12-13T12:00:00Z', 'h3', 'Sun Dec 13 12:00:00 2026', 'a.example.com', '{}');
"""


def _old_database(path):
    db = sqlite3.connect(path)
    db.executescript(OLD_SCHEMA)
    db.close()


def test_a_database_of_an_older_version_is_migrated_without_losing_data(tmp_path):
    path = str(tmp_path / "old.db")
    _old_database(path)
    store = Store(path)
    assert store._db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    events = store.get_events([1, 2, 3])
    assert events[1].override == "Accept"  # the column was added and filled from the stored line
    assert events[1].event_time == "2026-12-13T10:00:00.000"
    # times the agent did not write in its format take Docker's time, so the retention sees them
    assert events[2].event_time == "2026-12-13T11:00:00.500"
    assert events[3].event_time == "2026-12-13T12:00:00.000"
    assert store.admin_list() == [("192.0.2.0/24", "office"), ("198.51.100.7/32", "home")]
    indexes = {r[1] for r in store._db.execute("SELECT * FROM sqlite_master WHERE type = 'index'")}
    assert {"events_source", "agent_log_kind", "admin_allow_network", "events_site"} <= indexes
    store.close()
    store = Store(path)  # a second start changes nothing
    assert store.get_events([2])[2].event_time == "2026-12-13T11:00:00.500"
    store.close()


def test_a_new_database_gets_the_current_version(store):
    assert store._db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION


def test_a_database_of_a_newer_version_is_refused(tmp_path):
    from oas_waf_control.db import NewerDatabase

    path = str(tmp_path / "new.db")
    Store(path).close()
    db = sqlite3.connect(path)
    db.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    db.close()
    with pytest.raises(NewerDatabase, match="newer version"):
        Store(path)


def test_a_failed_step_leaves_the_version_and_the_data(tmp_path, monkeypatch):
    import oas_waf_control.db as db_module

    path = str(tmp_path / "old.db")
    _old_database(path)

    def broken(db):
        db.execute("DELETE FROM admin_allow")
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(db_module, "_MIGRATIONS", (db_module._baseline, broken, db_module._normalize_event_times))
    with pytest.raises(sqlite3.OperationalError):
        Store(path)
    db = sqlite3.connect(path)
    assert db.execute("PRAGMA user_version").fetchone()[0] == 1  # the first step stays done
    assert db.execute("SELECT count(*) FROM admin_allow").fetchone()[0] == 3
    db.close()


def test_the_admin_list_keeps_an_address_once(store):
    store.replace_admin_list([("192.0.2.0/24", "a"), ("198.51.100.7/32", "b"), ("192.0.2.0/24", "c")])
    assert store.admin_list() == [("192.0.2.0/24", "a"), ("198.51.100.7/32", "b")]


def test_purge_removes_in_batches(store, monkeypatch):
    import oas_waf_control.db as db_module

    monkeypatch.setattr(db_module, "PURGE_BATCH", 2)
    for i in range(5):
        insert_event(store, "t", f"h{i}", ev(t=f"2026-01-0{i + 1}T10:00:00.000"))
    insert_event(store, "t", "new", ev(t="2026-12-13T10:00:00.000"))
    for i in range(5):
        insert_agent_line(store, "t", f"a{i}", f"2026-01-0{i + 1}T10:00:00.000", "text", "", "", "x")
    store.add_traffic({(f"2026-01-0{i + 1}T10", "a.example.com", "192.0.2.1"): (1, 0, 0) for i in range(5)}, {})
    now = datetime(2026, 12, 14, tzinfo=UTC)
    assert store.purge_older_than(30, now=now) == 5
    assert store.purge_agent_log_older_than(30, now=now) == 5
    assert store.purge_traffic_older_than(30, now=now) == 5
    assert store.query_events(EventFilter(since=None, until=None))[1] == 1


def test_ingest_stores_a_chunk_in_one_transaction(store):
    store.ingest(
        [("t1", "a1", "2026-12-13T10:00:00.000", "text", "", "", "x")], [("t1", "e1", ev())], {"last_docker_ts": "t1"}
    )
    assert store.get_state("last_docker_ts") == "t1"
    assert store.query_agent_log()[1] == 1
    with pytest.raises(sqlite3.ProgrammingError):  # an unusable value fails the whole chunk
        store.ingest(
            [("t2", "a2", "2026-12-13T11:00:00.000", "text", "", "", "y")],
            [("t2", "e2", ev(host=object()))],
            {"last_docker_ts": "t2"},
        )
    assert not store._db.in_transaction
    assert store.get_state("last_docker_ts") == "t1"
    assert store.query_agent_log()[1] == 1


def test_health_check_and_snapshot(store, tmp_path):
    store.check_health()
    assert store.get_state("health_checked_at")
    insert_event(store, "t", "h", ev())
    target = tmp_path / "copy.db"
    store.snapshot(str(target))
    copy = Store(str(target))
    assert copy.query_events(EventFilter(since=None, until=None))[1] == 1
    copy.close()


def test_health_check_writes_at_most_every_few_seconds(store, monkeypatch):
    """/healthz needs no sign-in, so many requests must not become many writes."""
    import oas_waf_control.db as db

    clock = [1000.0]
    monkeypatch.setattr(db.time, "monotonic", lambda: clock[0])
    store.check_health()
    first = store.get_state("health_checked_at")
    store.set_state("health_checked_at", "marker")
    clock[0] += db.HEALTH_WRITE_SECONDS - 1
    store.check_health()
    assert store.get_state("health_checked_at") == "marker" and first
    clock[0] += 1
    store.check_health()
    assert store.get_state("health_checked_at") != "marker"


def test_similar_requests_are_looked_for_around_the_event(store):
    from dataclasses import replace

    base = replace(ev(t="2026-12-13T10:00:00.000"), path="/api/one", matched_parameter="id")
    insert_event(store, "t", "h1", base)
    assert not store.has_similar(base)
    insert_event(store, "t", "h2", replace(base, path="/api/old", event_time="2026-10-01T10:00:00.000"))
    assert not store.has_similar(base)  # more than 30 days before the event
    assert [p for p, _n in store.similar_paths(base.host, base.http_host, "id", "", event_time=base.event_time)] == [
        "/api/one"
    ]
    insert_event(store, "t", "h3", replace(base, path="/api/two", event_time="2026-12-01T10:00:00.000"))
    assert store.has_similar(base)
    other_param = replace(base, matched_parameter="name", path="/api/one", event_time="2026-12-12T10:00:00.000")
    lone = replace(base, path="/api/lone", host="b.example.com", http_host="b.example.com")
    insert_event(store, "t", "h4", lone)
    assert not store.has_similar(lone)
    insert_event(
        store, "t", "h5", replace(other_param, host="b.example.com", http_host="b.example.com", path="/api/lone")
    )
    assert store.has_similar(lone)  # another parameter on the same path


def test_events_for_matching_are_the_events_without_the_stored_line(store):
    fill(store, gev("2026-12-13T10:00:00.000"), gev("2026-12-13T11:00:00.000", path="/x"))
    full = store.get_events([1, 2])
    lean = store.events_for_matching([1, 2, 99])
    assert lean == {i: replace(e, raw="") for i, e in full.items()}


def _traffic(rng, n):
    return {
        (
            f"2026-12-{rng.randrange(1, 15):02d}T{rng.randrange(24):02d}",
            f"s{rng.randrange(4)}.example.com",
            f"192.0.2.{rng.randrange(30)}",
        ): (rng.randrange(1, 9), rng.randrange(3), rng.randrange(2))
        for _ in range(n)
    }


def _old_traffic_summary(store, since):
    """traffic_summary as it was until 0.15, from the table per address: the reference."""
    hour = (since.astimezone(UTC).strftime("%Y-%m-%dT%H"),)
    totals = store._q("SELECT coalesce(sum(requests), 0), count(DISTINCT ip) FROM traffic WHERE hour >= ?", hour)[0]
    by_hour = store._q("SELECT hour, sum(requests) FROM traffic WHERE hour >= ? GROUP BY hour", hour)
    by_site = store._q(
        "SELECT site, sum(requests), sum(c4xx), sum(c5xx) FROM traffic WHERE hour >= ? GROUP BY site", hour
    )
    return (tuple(totals), {r[0]: r[1] for r in by_hour}, {r[0]: (r[1], r[2], r[3]) for r in by_site})


def test_traffic_sums_per_site_and_hour_are_the_same_as_per_address(store):
    import random

    rng = random.Random(3)
    for _ in range(5):  # several reads add to the same hours, sites and addresses
        store.add_traffic(_traffic(rng, 200), {})
    for since in (datetime(2026, 12, 1, tzinfo=UTC), datetime(2026, 12, 9, 13, tzinfo=UTC)):
        assert store.traffic_summary(since) == _old_traffic_summary(store, since)
    store.purge_traffic_older_than(30, now=datetime(2027, 1, 7, 12, tzinfo=UTC))  # up to 2026-12-08T12
    assert store.traffic_summary(datetime(2026, 1, 1, tzinfo=UTC)) == _old_traffic_summary(
        store, datetime(2026, 1, 1, tzinfo=UTC)
    )
    assert store._q("SELECT count(*) FROM traffic_site_hour WHERE hour < '2026-12-08T12'")[0][0] == 0


def test_the_sums_per_site_and_hour_are_filled_from_an_older_database(tmp_path):
    """A database of 0.15 has only the table per address; the step that adds the sums fills them."""
    import random

    import oas_waf_control.db as db_module

    path = str(tmp_path / "v3.db")
    store = Store(path)
    store.add_traffic(_traffic(random.Random(5), 300), {})
    expected = store.traffic_summary(datetime(2026, 1, 1, tzinfo=UTC))
    store._db.execute("DROP TABLE traffic_site_hour")
    store._db.execute("PRAGMA user_version = 3")
    store.close()
    assert db_module.SCHEMA_VERSION >= 4
    store = Store(path)
    assert store._db.execute("PRAGMA user_version").fetchone()[0] == db_module.SCHEMA_VERSION
    assert store.traffic_summary(datetime(2026, 1, 1, tzinfo=UTC)) == expected
    store.close()


def test_variants_of_many_groups_do_not_hold_the_database_all_the_time(store, monkeypatch):
    """Others can read and write between the parts."""
    events = [gev("2026-12-13T10:00:00.000", path=f"/{n}", ip=f"192.0.2.{n % 2}") for n in range(1200)]
    fill(store, *events, gev("2026-12-13T11:00:00.000", path="/7", ip="192.0.2.99"))
    keys = [("a.example.com", f"/{n}", "SQL Injection", "id") for n in range(1200)]
    f = EventFilter(since=None, until=None)
    found = {}
    plans = _plans(store, monkeypatch, lambda: found.update(store.group_variants(f, limit=5, keys=keys)))
    assert len(plans) == 3
    assert set(found) == set(keys) and found[keys[7]][1] == 2 and all(found[k][1] == 1 for k in keys if k != keys[7])
