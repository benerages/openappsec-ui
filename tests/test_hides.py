"""Hides of event groups and source addresses: storage, and the end of a Bad actor hide."""

import asyncio
import itertools
import json
import sqlite3
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from openappsec_ui import open_groups
from openappsec_ui.db import SCHEMA_VERSION, EventFilter, Store
from openappsec_ui.open_groups import (
    HideIndex,
    count_unchecked,
    load_hides,
    open_groups_page,
    scan_groups,
    split_hidden,
    summarize,
)
from openappsec_ui.policy import PolicyException
from support import insert_event
from test_db import ev

KEY = ("app.example.com", "/x", "SQL Injection", "id")
_hashes = itertools.count()


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "db.sqlite"))
    yield s
    s.close()


def put(store, e) -> int:
    """Store an event; return its id."""
    insert_event(store, "2026-12-13T10:00:00.0Z", f"h{next(_hashes)}", e)
    return store._db.execute("SELECT max(id) FROM events").fetchone()[0]


def key_event(**kw):
    host, path, incident, param = KEY
    return replace(ev(host=host, incident=incident, **kw), path=path, matched_parameter=param)


def test_a_hide_is_stored_once_per_key(store):
    a = store.add_hide("group", KEY, "", "noise", "admin")
    b = store.add_hide("group", KEY, "", "bad_actor", "other")
    assert a == b and len(store.hides()) == 1
    h = store.hides()[0]
    assert (h.reason, h.created_by, h.kind, h.source_ip) == ("bad_actor", "other", "group", "")
    assert h.key == KEY and not h.expired
    assert store.get_hide(a) == h
    assert store.get_hide(a + 1) is None


def test_hides_are_listed_newest_first_and_removed(store):
    a = store.add_hide("source", None, "203.0.113.5", "noise", "admin")
    b = store.add_hide("group", KEY, "", "noise", "admin")
    store._db.execute("UPDATE hides SET created_at = '2026-12-01T00:00:00.000' WHERE id = ?", (a,))
    assert [h.id for h in store.hides()] == [b, a]
    store.remove_hide(b)
    assert [h.id for h in store.hides()] == [a]
    assert store.hides()[0].key == ("", "", "", "")


def test_upto_id_is_the_newest_event_when_hidden(store):
    assert store.get_hide(store.add_hide("group", KEY, "", "noise", "admin")).upto_id == 0
    put(store, ev())
    last = put(store, ev(ip="192.0.2.8"))
    assert store.get_hide(store.add_hide("group", KEY, "", "noise", "admin")).upto_id == last


def test_unknown_reason_or_kind_is_refused(store):
    with pytest.raises(ValueError):
        store.add_hide("group", KEY, "", "spam", "admin")
    with pytest.raises(ValueError):
        store.add_hide("path", KEY, "", "noise", "admin")
    assert store.hides() == []


def test_a_hide_needs_its_target(store):
    """A source hide without an address would hide the groups whose events were not loaded ("")."""
    with pytest.raises(ValueError):
        store.add_hide("source", None, "", "noise", "admin")
    with pytest.raises(ValueError):
        store.add_hide("group", None, "", "noise", "admin")
    assert store.hides() == []


def test_a_bad_actor_hide_expires_on_a_detected_event_after_it(store):
    store.add_hide("group", KEY, "", "bad_actor", "admin")
    assert store.expire_hides() == 0
    event_id = put(store, key_event(action="Detect"))
    assert store.expire_hides() == 1
    h = store.hides()[0]
    assert h.expired and h.expired_event_id == event_id
    assert store.expire_hides() == 0  # once, not again


def test_an_event_of_another_group_does_not_end_a_group_hide(store):
    store.add_hide("group", KEY, "", "bad_actor", "admin")
    put(store, replace(key_event(), path="/other"))
    assert store.expire_hides() == 0


def test_a_source_hide_expires_on_a_detected_event_from_that_address(store):
    store.add_hide("source", None, "203.0.113.5", "bad_actor", "admin")
    put(store, ev(ip="203.0.113.6"))
    assert store.expire_hides() == 0
    event_id = put(store, replace(ev(ip="203.0.113.5"), path="/anywhere"))
    assert store.expire_hides() == 1
    assert store.hides()[0].expired_event_id == event_id


OVERRIDDEN = replace(
    key_event(action="Detect"), raw=json.dumps({"eventData": {"waapOverride": "Accept"}}), override="Accept"
)
HARMLESS = replace(key_event(action="Detect", sev="Info"), incident_type="", matched_parameter="", override="Accept")
# "None": no exception changed it, so only the agent having found nothing keeps the hide
HARMLESS_NO_EXCEPTION = replace(HARMLESS, override="None")


@pytest.mark.parametrize(
    "event",
    [key_event(action="Prevent"), OVERRIDDEN, HARMLESS, HARMLESS_NO_EXCEPTION],
    ids=["blocked", "exception", "harmless", "harmless-without-exception"],
)
def test_these_events_do_not_end_a_bad_actor_hide(store, event):
    event = replace(event, source_ip="203.0.113.5")
    store.add_hide("source", None, "203.0.113.5", "bad_actor", "admin")
    put(store, event)
    assert store.expire_hides() == 0
    assert not store.hides()[0].expired


def test_an_event_the_agent_marked_none_as_override_ends_it(store):
    """waapOverride "None" means no exception changed the verdict."""
    store.add_hide("group", KEY, "", "bad_actor", "admin")
    put(store, replace(key_event(action="Detect"), override="None"))
    assert store.expire_hides() == 1


def test_events_up_to_upto_id_do_not_end_it(store):
    put(store, key_event(action="Detect"))
    store.add_hide("group", KEY, "", "bad_actor", "admin")
    assert store.expire_hides() == 0


def test_a_noise_hide_never_expires(store):
    store.add_hide("group", KEY, "", "noise", "admin")
    put(store, key_event(action="Detect"))
    assert store.expire_hides() == 0
    assert not store.hides()[0].expired


def test_an_expired_hide_stays_expired_when_its_event_is_purged(store):
    store.add_hide("group", KEY, "", "bad_actor", "admin")
    event_id = put(store, key_event(action="Detect", t="2020-01-01T00:00:00.000"))
    hide_id = store.hides()[0].id
    assert store.expire_hides() == 1
    assert store.purge_older_than(30, now=datetime(2026, 12, 19, tzinfo=UTC)) == 1
    assert store.expire_hides() == 0
    h = store.hides()[0]
    assert h.id == hide_id and h.expired and h.expired_event_id == event_id


def test_hiding_again_clears_the_expiry(store):
    store.add_hide("group", KEY, "", "bad_actor", "admin")
    put(store, key_event(action="Detect"))
    store.expire_hides()
    last = put(store, ev())
    store.add_hide("group", KEY, "", "bad_actor", "admin")
    h = store.hides()[0]
    assert not h.expired and h.expired_event_id == 0 and h.upto_id == last
    assert store.expire_hides() == 0


def test_the_end_of_hides_is_looked_up_by_address_and_by_group(store):
    """Without an index the check read every newer event per hide: seconds on every page."""
    store.add_hide("source", None, "203.0.113.5", "bad_actor", "admin")
    store.add_hide("group", KEY, "", "bad_actor", "admin")
    statements = []
    store._db.set_trace_callback(statements.append)
    store.expire_hides()
    store._db.set_trace_callback(None)
    [select] = [s for s in statements if s.lstrip().upper().startswith(("WITH", "SELECT"))]
    plan = " ".join(r[3] for r in store._db.execute("EXPLAIN QUERY PLAN " + select))
    assert "USING INDEX events_source (source_ip=?)" in plan, plan
    assert "USING INDEX events_group (host=? AND path=? AND incident_type=? AND matched_parameter=?)" in plan, plan


def test_count_by_source_counts_events_in_the_period(store):
    put(store, ev(ip="203.0.113.5", t="2026-12-13T10:00:00.000"))
    put(store, ev(ip="203.0.113.5", t="2026-12-13T11:00:00.000"))
    put(store, ev(ip="203.0.113.5", t="2026-12-01T11:00:00.000"))  # before the period
    put(store, ev(ip="203.0.113.9", t="2026-12-13T11:00:00.000"))  # not asked for
    f = EventFilter(since=datetime(2026, 12, 10, tzinfo=UTC), until=None)
    assert store.count_by_source(f, ["203.0.113.5", "198.51.100.1"]) == {"203.0.113.5": 2}
    assert store.count_by_source(f, []) == {}


def test_count_by_source_asks_for_many_addresses_in_parts(store):
    """SQLite builds before 3.32 take at most 999 bound values in one statement."""
    store._db.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 999)
    put(store, ev(ip="203.0.113.5", t="2026-12-13T10:00:00.000"))
    put(store, ev(ip="198.51.100.1", t="2026-12-13T10:00:00.000"))
    ips = [f"2001:db8::{i:x}" for i in range(1500)] + ["203.0.113.5", "198.51.100.1"]
    f = EventFilter(since=datetime(2026, 12, 10, tzinfo=UTC), until=None)
    assert store.count_by_source(f, ips) == {"203.0.113.5": 1, "198.51.100.1": 1}


def test_the_migration_adds_the_table_to_an_old_database(tmp_path):
    path = str(tmp_path / "old.db")
    store = Store(path)
    store._db.execute("DROP TABLE hides")
    store._db.execute(f"PRAGMA user_version = {SCHEMA_VERSION - 1}")
    store.close()
    store = Store(path)
    assert store._db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    assert store.hides() == []
    store.add_hide("group", KEY, "", "noise", "admin")
    store.close()
    assert sqlite3.connect(path).execute("SELECT count(*) FROM hides").fetchone()[0] == 1


# --- the split of the open groups ---

PERIOD = EventFilter(since=datetime(2026, 12, 10, tzinfo=UTC), until=None, flagged_only=True)
BAD, OTHER = "203.0.113.5", "198.51.100.9"


def scan_and_split(store, exceptions=()):
    scan = asyncio.run(scan_groups(store, PERIOD, list(exceptions)))
    return scan, split_hidden(scan, asyncio.run(load_hides(store)))


def test_a_group_hide_moves_the_group_from_open_to_hidden(store):
    put(store, key_event())
    put(store, replace(key_event(), path="/other"))
    hide_id = store.add_hide("group", KEY, "", "noise", "admin")
    scan, split = scan_and_split(store)
    assert [g.path for g in split.open] == ["/other"]
    assert [(g.path, h.id) for g, h in split.hidden] == [("/x", hide_id)]
    assert split.group_keys == [KEY]


def test_a_covered_group_is_not_listed_as_hidden(store):
    put(store, key_event())
    store.add_hide("group", KEY, "", "noise", "admin")
    skip = PolicyException("a", "skip", "", {"url": ["^/x$"]}, ["Any"])
    scan, split = scan_and_split(store, [skip])
    assert [g.path for g in scan.covered_groups] == ["/x"]
    assert split.open == [] and split.hidden == []


def test_a_source_hide_hides_a_group_whose_open_events_all_come_from_hidden_addresses(store):
    put(store, key_event(ip=BAD))
    put(store, key_event(ip="203.0.113.6"))
    first = store.add_hide("source", None, BAD, "noise", "admin")
    store.add_hide("source", None, "203.0.113.6", "bad_actor", "admin")
    scan, split = scan_and_split(store)
    assert split.open == []
    assert [(g.path, h.id) for g, h in split.hidden] == [("/x", first)]  # the first address in sorted order


def test_one_event_from_another_address_keeps_the_group_open(store):
    put(store, key_event(ip=BAD))
    put(store, key_event(ip=OTHER))
    store.add_hide("source", None, BAD, "noise", "admin")
    scan, split = scan_and_split(store)
    assert [g.path for g in split.open] == ["/x"] and split.hidden == []


def test_a_group_with_unchecked_variants_stays_open_despite_source_hides(store, monkeypatch):
    monkeypatch.setattr(open_groups, "VARIANT_LIMIT", 1)
    put(store, key_event(ip=BAD))
    put(store, key_event(ip="203.0.113.6"))
    store.add_hide("source", None, BAD, "noise", "admin")
    store.add_hide("source", None, "203.0.113.6", "noise", "admin")
    scan, split = scan_and_split(store)
    assert scan.checks[KEY].variants > len(scan.checks[KEY].ids)
    assert len(split.open) == 1 and split.hidden == []


def test_an_expired_hide_marks_the_group_as_come_back(store):
    put(store, key_event())
    hide_id = store.add_hide("group", KEY, "", "bad_actor", "admin")
    put(store, key_event(action="Detect"))
    scan, split = scan_and_split(store)
    assert split.hidden == [] and len(split.open) == 1
    assert split.came_back[split.open[0].latest_id].id == hide_id


def test_an_expired_source_hide_marks_the_group_it_hid_as_come_back(store):
    put(store, key_event(ip=BAD))
    hide_id = store.add_hide("source", None, BAD, "bad_actor", "admin")
    put(store, key_event(ip=BAD, action="Detect"))
    scan, split = scan_and_split(store)
    assert split.hidden == [] and len(split.open) == 1
    assert split.came_back[split.open[0].latest_id].id == hide_id


def test_a_group_the_source_hide_never_hid_did_not_come_back(store):
    """Events from another address kept it open all along; the end of the hide changes nothing."""
    put(store, key_event(ip=OTHER))
    put(store, key_event(ip=BAD))
    store.add_hide("source", None, BAD, "bad_actor", "admin")
    put(store, key_event(ip=BAD, action="Detect"))
    assert store.expire_hides() == 1
    scan, split = scan_and_split(store)
    assert len(split.open) == 1 and split.came_back == {}


def test_a_group_with_unchecked_variants_did_not_come_back_by_its_source(store, monkeypatch):
    monkeypatch.setattr(open_groups, "VARIANT_LIMIT", 1)
    put(store, key_event(ip="203.0.113.6"))
    store.add_hide("source", None, BAD, "bad_actor", "admin")
    put(store, key_event(ip=BAD, action="Detect"))  # the newest variant; the other one is not looked at
    scan, split = scan_and_split(store)
    assert scan.checks[KEY].variants > len(scan.checks[KEY].ids)
    assert len(split.open) == 1 and split.came_back == {}


def test_a_group_hide_also_takes_an_unchecked_group_out_of_the_count(store, monkeypatch):
    monkeypatch.setattr(open_groups, "OPEN_SCAN_LIMIT", 1)
    put(store, key_event(t="2026-12-13T10:00:00.000"))  # the older group is not checked
    put(store, replace(key_event(t="2026-12-13T11:00:00.000"), path="/new"))
    store.add_hide("group", KEY, "", "noise", "admin")
    scan, split = scan_and_split(store)
    assert scan.unchecked == 1
    assert asyncio.run(summarize(store, PERIOD, scan, split)).total == 1
    assert asyncio.run(count_unchecked(store, PERIOD, scan, split)) == (0, 1)
    groups, total, _totals, unchecked, _page = asyncio.run(open_groups_page(store, PERIOD, scan, split, 0, 1, 50))
    assert [g.path for g in groups] == ["/new"] and (total, unchecked) == (1, 0)


def test_count_existing_counts_the_groups_with_matching_events(store):
    put(store, key_event())
    put(store, replace(key_event(), path="/b"))
    put(store, replace(key_event(t="2026-12-01T10:00:00.000"), path="/old"))
    keys = [KEY, *(replace_key(path=p) for p in ("/b", "/old", "/none"))]
    assert store.count_existing(PERIOD, keys) == 2 and store.count_existing(PERIOD, []) == 0
    many = [replace_key(path=f"/n{i}") for i in range(3000)]
    assert store.count_existing(PERIOD, [*many, *keys]) == 2
    before_b = replace(PERIOD, upto_id=1)
    assert store.count_existing(before_b, keys) == 1


def replace_key(path):
    return (KEY[0], path, KEY[2], KEY[3])


def test_unchecked_groups_are_counted_from_the_check(store, monkeypatch):
    """The check knows how many groups it left out; grouping all events again would take longer."""
    monkeypatch.setattr(open_groups, "OPEN_SCAN_LIMIT", 1)
    put(store, key_event(t="2026-12-13T09:00:00.000"))
    put(store, replace(key_event(t="2026-12-13T10:00:00.000"), path="/b"))
    put(store, replace(key_event(t="2026-12-13T11:00:00.000"), path="/new"))
    store.add_hide("group", KEY, "", "noise", "admin")
    store.add_hide("group", replace_key("/new"), "", "noise", "admin")  # was checked
    store.add_hide("group", replace_key("/gone"), "", "noise", "admin")  # has no events
    scan, split = scan_and_split(store)
    statements = []
    store._db.set_trace_callback(statements.append)
    assert asyncio.run(count_unchecked(store, PERIOD, scan, split)) == (1, 2)
    summary = asyncio.run(summarize(store, PERIOD, scan, split))
    assert (summary.total, summary.unchecked) == (1, 1)
    assert not [sql for sql in statements if "GROUP BY" in sql]


def test_the_summary_counts_only_open_groups_and_their_sites(store):
    put(store, key_event())
    put(store, replace(key_event(), path="/other", host="b.example.com"))
    store.add_hide("group", KEY, "", "noise", "admin")
    scan, split = scan_and_split(store)
    summary = asyncio.run(summarize(store, PERIOD, scan, split))
    assert (summary.total, summary.events, summary.unchecked) == (1, 1, 0)
    assert (summary.covered_events, summary.hidden_events) == (0, 1)
    assert list(summary.sites) == [("app.example.com", "b.example.com")]


def test_the_index_finds_the_hide_of_a_group_or_an_event(store):
    g_id = store.add_hide("group", KEY, "", "noise", "admin")
    s_id = store.add_hide("source", None, BAD, "noise", "admin")
    index = HideIndex.of(store.hides())
    assert index.for_event(key_event(ip=OTHER)).id == g_id
    assert index.for_event(replace(key_event(ip=BAD), path="/y")).id == s_id
    assert index.for_event(replace(key_event(ip=OTHER), path="/y")) is None


def test_the_summary_leaves_hidden_groups_out_of_the_variant_note(store, monkeypatch):
    monkeypatch.setattr(open_groups, "VARIANT_LIMIT", 1)
    put(store, key_event(ip=BAD))
    put(store, key_event(ip=OTHER))  # more variants than are checked
    put(store, replace(key_event(), path="/other"))
    scan, split = scan_and_split(store)
    assert asyncio.run(summarize(store, PERIOD, scan, split)).variants_capped
    store.add_hide("group", KEY, "", "noise", "admin")
    scan, split = scan_and_split(store)
    assert not asyncio.run(summarize(store, PERIOD, scan, split)).variants_capped


def scanner(store, n=5, ip=BAD, **kw):
    """Another value with every request: more variants than are looked at."""
    for i in range(n):
        put(store, replace(key_event(ip=ip), matched_sample=f"payload {i}", **kw))


def test_a_source_hide_covers_a_scanner_with_many_values(store, monkeypatch):
    monkeypatch.setattr(open_groups, "VARIANT_LIMIT", 3)
    put(store, key_event(ip="203.0.113.6"))
    scanner(store)
    hide_id = store.add_hide("source", None, BAD, "noise", "admin")
    scan, split = scan_and_split(store)
    assert len(split.open) == 1  # the other address is not among the variants looked at, but known
    store.add_hide("source", None, "203.0.113.6", "noise", "admin")
    scan, split = scan_and_split(store)
    assert scan.checks[KEY].variants > len(scan.checks[KEY].ids)
    assert split.open == [] and [h.id for _g, h in split.hidden] == [hide_id]
    # new events of the group are checked with all of its addresses, too
    put(store, key_event(ip=OTHER))
    renewed = asyncio.run(scan_groups(store, PERIOD, [], scan))
    assert len(split_hidden(renewed, asyncio.run(load_hides(store))).open) == 1


def test_an_exception_on_the_path_and_parameter_covers_every_value(store, monkeypatch):
    monkeypatch.setattr(open_groups, "VARIANT_LIMIT", 3)
    scanner(store)
    whole = PolicyException("whole", "skip", "", {"url": ["^/x$"], "paramName": ["^id$"]}, ["Any"])
    one = PolicyException("one", "skip", "", {"url": ["^/x$"], "sourceIp": [BAD]}, ["Any"])
    assert KEY[3] == "id"
    assert [g.path for g in scan_and_split(store, [whole])[0].covered_groups] == ["/x"]
    assert scan_and_split(store, [one])[0].covered_groups == []  # another variant may come from elsewhere
    other = replace(whole, conditions={"url": ["^/y$"]})
    assert scan_and_split(store, [other])[0].covered_groups == []
