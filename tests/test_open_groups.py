"""The check of the open groups: kept and renewed only for what changed, with the same result as a
check of everything."""

import asyncio
import itertools
import random
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from oas_waf_control import exception_builder, open_groups
from oas_waf_control.db import EventFilter, Store
from oas_waf_control.exception_builder import MatchBudget
from oas_waf_control.open_groups import cached_scan, scan_groups
from oas_waf_control.policy import PolicyException
from support import insert_event
from test_db import ev

EXCEPTIONS = [
    PolicyException("a", "skip", "", {"url": ["^/a$"]}, ["Any"]),
    PolicyException("b", "accept", "", {"sourceIp": ["192.0.2.1"]}, ["Any"]),
]
FILTER = EventFilter(since=datetime(2026, 12, 10, tzinfo=UTC), until=None, flagged_only=True)
_hashes = itertools.count()


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "t.db"))
    yield s
    s.close()


def add(store, rng, n, paths=("/a", "/b", "/c")):
    """Random events with many ties in time and key, over a few days."""
    for _ in range(n):
        host = rng.choice(["a.example.com", "b.example.com", "Any"])
        e = replace(
            ev(host=host, t=f"2026-12-{rng.choice([9, 11, 12, 13]):02d}T{rng.randrange(8, 11):02d}:00:00.000"),
            http_host=rng.choice([host, "x.example.com"]),
            path=rng.choice(paths),
            matched_parameter=rng.choice(["id", ""]),
            source_ip=rng.choice(["192.0.2.1", "192.0.2.2", "192.0.2.3"]),
            matched_sample=rng.choice(["1", "2"]),
            incident_type=rng.choice(["SQLi", "XSS"]),
        )
        n = next(_hashes)
        insert_event(store, f"t{n}", f"h{n}", e)


def result(scan):
    """What the pages see of a check."""
    return (
        scan.open,
        scan.covered_groups,
        scan.unchecked,
        scan.keys,
        scan.covered,
        scan.incomplete,
        scan.variants_capped,
        scan.sites,
        scan.total,
    )


@pytest.mark.parametrize(("seed", "limit", "variants"), [(0, 2000, 50), (1, 3, 50), (2, 5, 2), (3, 1, 1), (4, 8, 3)])
def test_checking_only_the_changed_groups_gives_the_same_as_checking_all(store, monkeypatch, seed, limit, variants):
    monkeypatch.setattr(open_groups, "OPEN_SCAN_LIMIT", limit)
    monkeypatch.setattr(open_groups, "VARIANT_LIMIT", variants)
    rng = random.Random(seed)
    add(store, rng, 120)
    kept = asyncio.run(scan_groups(store, FILTER, EXCEPTIONS))
    assert kept.open and (kept.covered_groups or limit < 3)
    for round_ in range(4):
        # into old groups, at older and newer times, and new groups
        add(store, rng, rng.randrange(1, 15), paths=("/a", "/b", "/c", f"/new{round_}"))
        renewed = asyncio.run(scan_groups(store, FILTER, EXCEPTIONS, kept))
        everything = asyncio.run(scan_groups(store, FILTER, EXCEPTIONS))
        assert result(renewed) == result(everything)
        kept = renewed


def test_only_the_changed_groups_are_checked_again(store, monkeypatch):
    rng = random.Random(7)
    add(store, rng, 60)
    kept = asyncio.run(scan_groups(store, FILTER, EXCEPTIONS))
    checked = []
    real = store.group_variants

    def variants(f, limit, keys):
        checked.append(keys)
        return real(f, limit, keys)

    monkeypatch.setattr(store, "group_variants", variants)
    e = replace(ev(t="2026-12-13T12:00:00.000"), path="/z")
    insert_event(store, "tz", "hz", e)
    renewed = asyncio.run(scan_groups(store, FILTER, EXCEPTIONS, kept))
    assert checked == [[("a.example.com", "/z", "SQL Injection", "")]]
    assert renewed.total == kept.total + 1 and renewed.open[0].path == "/z"


def test_a_kept_check_follows_new_and_removed_events_and_the_policy(store):
    lock, cache = asyncio.Lock(), {}
    rng = random.Random(3)
    add(store, rng, 80)

    def cached(exceptions=EXCEPTIONS, sha="one"):
        return asyncio.run(cached_scan(lock, cache, store, FILTER, exceptions, sha))

    def fresh(exceptions=EXCEPTIONS):
        return result(asyncio.run(scan_groups(store, FILTER, exceptions)))

    first = cached()
    assert cached() is first and result(first) == fresh()
    add(store, rng, 10, paths=("/a", "/d"))
    assert result(cached()) == fresh()
    # the events of the 9th are older than the filter: removing them changes nothing that it sees,
    # the others are in groups that were checked
    removed = store.purge_older_than(5, now=datetime(2026, 12, 16, 12, tzinfo=UTC))
    assert removed > 0 and result(cached()) == fresh()
    store.purge_older_than(2, now=datetime(2026, 12, 15, tzinfo=UTC))  # the 12th and before
    assert result(cached()) == fresh() and all(g.last_seen >= "2026-12-13" for g in cached().open)
    assert result(cached(EXCEPTIONS[:1], "two")) == fresh(EXCEPTIONS[:1])


def test_the_stamp_reads_no_count_of_the_events(store):
    statements = []
    store._db.set_trace_callback(statements.append)
    assert store.events_stamp() == (0, 0)
    assert len(statements) == 1 and "count(" not in statements[0]
    add(store, random.Random(1), 3)
    newest, removals = store.events_stamp()
    assert newest == 3 and removals == 0
    assert store.purge_older_than(1, now=datetime(2026, 12, 1, tzinfo=UTC)) == 0
    assert store.events_stamp() == (3, 0)  # nothing removed: the kept checks stay
    store.purge_older_than(1, now=datetime(2027, 1, 1, tzinfo=UTC))
    assert store.events_stamp() == (0, 1)


def test_a_stamp_taken_during_a_purge_already_counts_the_removed_batch(store, monkeypatch):
    """The purge releases the lock between batches; a check in between must not take the half
    purged events for the ones it checked before."""
    import oas_waf_control.db as db_module

    monkeypatch.setattr(db_module, "PURGE_BATCH", 2)
    add(store, random.Random(1), 5)
    stamps = []
    lock = store._lock

    class Between:  # what events_stamp sees each time the purge lets go of the lock
        def __enter__(self):
            return lock.__enter__()

        def __exit__(self, *exc):
            result = lock.__exit__(*exc)
            stamps.append(store.events_stamp())
            return result

    monkeypatch.setattr(store, "_lock", Between())
    monkeypatch.setattr(
        store, "events_stamp", lambda: (store._db.execute("SELECT count(*) FROM events").fetchone()[0], store._removals)
    )
    store.purge_older_than(1, now=datetime(2027, 1, 1, tzinfo=UTC))
    monkeypatch.undo()  # before the fixture closes the store
    first_left, first_removals = stamps[0]
    assert first_left == 3 and first_removals == 1  # 2 of 5 gone, and counted already


def test_an_event_filter_up_to_an_id_still_finds_events_by_time(store):
    from oas_waf_control.db import _where

    clause, params = _where(replace(FILTER, upto_id=5))
    plan = store._q(f"EXPLAIN QUERY PLAN SELECT id FROM events {clause}", params)
    assert any("events_time" in r[3] for r in plan)
    add(store, random.Random(2), 10)
    assert store.query_events(replace(FILTER, upto_id=4), 1, 50)[1] == len(
        [e for e in store.query_events(FILTER, 1, 50)[0] if e.id <= 4]
    )


def test_when_the_time_runs_out_the_newest_groups_are_decided(store, monkeypatch):
    for n in range(20):
        insert_event(store, f"t{n}", f"n{n}", replace(ev(t=f"2026-12-12T08:{n:02d}:00.000"), path=f"/p{n}"))

    class FewMatches(MatchBudget):
        def __init__(self, seconds):
            super().__init__(60)
            self.left = 5

        @property
        def exhausted(self):
            self.left -= 1
            return self.left < 0

    monkeypatch.setattr(open_groups, "MatchBudget", FewMatches)
    everything = [PolicyException("all", "skip", "", {"url": ["^/p[0-9]+$"]}, ["Any"])]
    scan = asyncio.run(scan_groups(store, FILTER, everything))
    covered = [g.path for g in scan.covered_groups]
    assert scan.incomplete and covered and covered == [f"/p{19 - n}" for n in range(len(covered))]


def test_only_the_exceptions_of_the_rule_are_compared_and_only_once(store, monkeypatch):
    """Many events of a group differ in one value; what was found out about the others still holds."""
    for n in range(30):
        insert_event(
            store, f"t{n}", f"o{n}", replace(ev(t="2026-12-12T08:00:00.000"), path="/a", matched_sample=str(n))
        )
    calls = []
    original = exception_builder._value_matches
    monkeypatch.setattr(exception_builder, "_value_matches", lambda *args: calls.append(args[:3]) or original(*args))
    mine = [PolicyException("mine", "skip", "", {"url": ["^/a$"]}, [ev().host])]
    others = [PolicyException(f"o{n}", "skip", "", {"url": ["^/a$"]}, ["other.example.com"]) for n in range(50)]
    scan = asyncio.run(scan_groups(store, FILTER, [*others, *mine]))
    assert len(scan.covered_groups) == 1 and [x["name"] for x in next(iter(scan.covered.values()))] == ["mine"]
    assert calls == [("url", "^/a$", "/a")]


def test_two_exceptions_of_one_name_do_not_stand_in_for_each_other(store, monkeypatch):
    """A policy written by hand may name two the same: only one of these covers whole groups."""
    monkeypatch.setattr(open_groups, "VARIANT_LIMIT", 2)
    for i in range(4):
        insert_event(store, f"t{i}", f"h{i}", replace(ev(ip=f"192.0.2.{i}"), path="/x"))
    exceptions = [
        PolicyException("dup", "skip", "", {"url": ["^/other$"]}, ["Any"]),
        PolicyException("dup", "skip", "", {"url": ["^/x$"], "sourceIp": ["192.0.2.3"]}, ["Any"]),
    ]
    scan = asyncio.run(scan_groups(store, EventFilter(since=None, until=None), exceptions))
    assert len(scan.open) == 1 and scan.covered_groups == []
