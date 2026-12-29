"""Time budgets for the queries behind the busiest pages, with realistic amounts of data.

Not part of the normal run (pyproject: -m "not bench"); run with `pytest -m bench -s`. The budgets are
generous: they catch work that grows out of proportion, not small regressions."""

import asyncio
import itertools
import json
import random
import threading
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from oas_waf_control.db import EventFilter, Store
from oas_waf_control.events import Event
from oas_waf_control.open_groups import scan_groups
from oas_waf_control.policy import HostRule, PolicyException, PolicySnapshot
from oas_waf_control.protection import Protection
from oas_waf_control.timefmt import to_agent_ts
from oas_waf_control.workshop import look
from oas_waf_control.workshop.records import read

pytestmark = pytest.mark.bench

EVENTS = 200_000
TRAFFIC_ROWS = 20_000
NOW = datetime.now(UTC)


def _events(rng: random.Random):
    hosts = [f"site{i}.example.com" for i in range(40)]
    paths = [f"/api/v1/item/{i}" for i in range(300)] + [f"/page/{i}" for i in range(200)]
    kinds = ["SQL Injection", "Cross Site Scripting", "Path Traversal", "Unknown", ""]
    params = ["id", "q", "name", "file", ""]
    raw = json.dumps({"eventData": {"padding": "x" * 1500}})
    for n in range(EVENTS):
        host = rng.choice(hosts)
        when = NOW - timedelta(seconds=rng.randrange(30 * 86400))
        ip = f"198.51.{rng.randrange(256)}.{rng.randrange(256)}"  # many addresses, as in a distributed attack
        yield (
            f"d{n}",
            f"h{n}",
            Event(
                ref_id=f"r{n}",
                event_time=to_agent_ts(when),
                host=host,
                http_host=host,
                method="GET",
                path=rng.choice(paths),
                query="",
                source_ip=ip,
                incident_type=rng.choice(kinds),
                severity=rng.choice(["Critical", "High", "Medium"]),
                action=rng.choice(["Detect", "Prevent"]),
                confidence="High",
                matched_location="url",
                matched_parameter=rng.choice(params),
                matched_sample="1' or 1=1",
                raw=raw,
            ),
        )


@pytest.fixture(scope="module")
def store(tmp_path_factory):
    rng = random.Random(7)
    s = Store(str(tmp_path_factory.mktemp("bench") / "bench.db"))
    batch = []
    for item in _events(rng):
        batch.append(item)
        if len(batch) == 5000:
            s.ingest([], batch, {})
            batch = []
    counts = {}
    for _n in range(TRAFFIC_ROWS):
        hour = (NOW - timedelta(hours=rng.randrange(30 * 24))).strftime("%Y-%m-%dT%H")
        key = (hour, f"site{rng.randrange(40)}.example.com", f"203.0.{rng.randrange(256)}.{rng.randrange(256)}")
        counts[key] = (rng.randrange(1, 50), rng.randrange(3), rng.randrange(2))
    s.add_traffic(counts, {})
    yield s
    s.close()


EXCEPTIONS = [
    PolicyException("a", "skip", "", {"url": ["^/api/v1/item/1"]}, ["site1.example.com"]),
    PolicyException("b", "accept", "", {"sourceIp": ["198.51.7.7"]}, ["Any"]),
    PolicyException("c", "skip", "", {"paramName": ["q"]}, ["site2.example.com"]),
]


def _timed(label: str, budget: float, call):
    started = time.perf_counter()
    result = call()
    took = time.perf_counter() - started
    print(f"\n{label}: {took:.3f} s")
    assert took < budget, f"{label} took {took:.2f} s"
    return result


def test_query_groups(store):
    f = EventFilter(since=NOW - timedelta(days=7), until=None, flagged_only=True)
    _timed("query_groups 7 days", 5, lambda: store.query_groups(f, 1, 50))


def test_open_groups_scan(store):
    f = EventFilter(since=NOW - timedelta(days=7), until=None, flagged_only=True)
    _timed("open groups scan 7 days", 20, lambda: asyncio.run(scan_groups(store, f, EXCEPTIONS)))


def test_dashboard_events(store):
    _timed("dashboard_events 30 days", 5, lambda: store.dashboard_events(NOW - timedelta(days=30)))


def test_traffic_summary(store):
    _timed("traffic_summary 30 days", 5, lambda: store.traffic_summary(NOW - timedelta(days=30)))


def test_events_stamp(store):
    _timed("events_stamp", 0.5, store.events_stamp)


def test_open_groups_after_new_events(store):
    """What the menu number costs while events come in: only the groups they joined are checked."""
    f = EventFilter(since=NOW - timedelta(days=7), until=None, flagged_only=True)
    kept = asyncio.run(scan_groups(store, f, EXCEPTIONS))
    rng = random.Random(8)
    new = itertools.islice(_events(rng), 200)
    store.ingest([], [(f"n{d}", f"nh{d}", replace(e, event_time=to_agent_ts(NOW))) for d, _h, e in new], {})
    _timed("open groups after 200 new events", 5, lambda: asyncio.run(scan_groups(store, f, EXCEPTIONS, kept)))


def test_the_workshop(store):
    """The first look at 200,000 events, of which hardly two are the same. The page keeps the result."""
    hosts = [f"site{i}.example.com" for i in range(40)]
    rules = [HostRule(host, "detect-learn") for host in ["Any", *hosts]]
    protection = {rule.host: Protection(rule.host, confidence="high") for rule in rules}
    exceptions = [PolicyException(f"e{n}", "skip", "", {"url": [f"^/other/{n}$"]}, ["Any"]) for n in range(30)]
    policy = PolicySnapshot("", rules, exceptions)
    start = time.perf_counter()
    found = look(store, policy, protection, {host: host for host in hosts}, NOW)
    took = time.perf_counter() - start
    print(f"\nworkshop: {took:.2f} s, {len(found.suggestions)} suggestions")
    assert took < 6


def test_nobody_waits_for_the_workshop(store):
    """It reads on a connection of its own, so an event can be stored meanwhile."""
    waited = []

    def write():
        while not done.is_set():
            start = time.perf_counter()
            store.set_state("bench", "x")
            waited.append(time.perf_counter() - start)
            time.sleep(0.01)

    done = threading.Event()
    writer = threading.Thread(target=write)
    writer.start()
    try:
        read(store, NOW, NOW - timedelta(days=30))
    finally:
        done.set()
        writer.join()
    print(f"\nlongest wait: {max(waited) * 1000:.0f} ms of {len(waited)}")
    assert max(waited) < 0.5
