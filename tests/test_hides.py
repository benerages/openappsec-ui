"""Hides of event groups and source addresses: storage, and the end of a Bad actor hide."""

import itertools
import json
import sqlite3
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from openappsec_ui.db import SCHEMA_VERSION, EventFilter, Store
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
    store.insert_event("2026-12-13T10:00:00.0Z", f"h{next(_hashes)}", e)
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


@pytest.mark.parametrize(
    "event", [key_event(action="Prevent"), OVERRIDDEN, HARMLESS], ids=["blocked", "exception", "harmless"]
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


def test_count_by_source_counts_events_in_the_period(store):
    put(store, ev(ip="203.0.113.5", t="2026-12-13T10:00:00.000"))
    put(store, ev(ip="203.0.113.5", t="2026-12-13T11:00:00.000"))
    put(store, ev(ip="203.0.113.5", t="2026-12-01T11:00:00.000"))  # before the period
    put(store, ev(ip="203.0.113.9", t="2026-12-13T11:00:00.000"))  # not asked for
    f = EventFilter(since=datetime(2026, 12, 10, tzinfo=UTC), until=None)
    assert store.count_by_source(f, ["203.0.113.5", "198.51.100.1"]) == {"203.0.113.5": 2}
    assert store.count_by_source(f, []) == {}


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
