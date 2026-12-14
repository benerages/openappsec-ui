import asyncio
import hashlib
import json
import struct

import httpx
import pytest

from openappsec_ui.config import Settings
from openappsec_ui.db import EventFilter, Store
from openappsec_ui.ingest import LogFollower, decode_stream, split_ts

WEB = json.dumps({"eventAudience": "Security", "eventName": "Web Request", "eventTime": "2026-12-13T21:44:34.718",
                  "eventData": {"assetId": "app.example.com", "securityAction": "Prevent"}})
WEB2 = WEB.replace("21:44:34.718", "21:45:00.000")
LOADED = json.dumps({"eventAudience": "Security", "eventName": "Web AppSec Policy Loaded Successfully",
                     "eventTime": "2026-12-13T21:43:40.075"})


def frame(payload: bytes, stream: int = 1) -> bytes:
    return struct.pack(">BxxxL", stream, len(payload)) + payload


def log_body(*lines: str) -> bytes:
    return b"".join(frame((line + "\n").encode()) for line in lines)


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "t.db"))
    yield s
    s.close()


def settings():
    return Settings(base_url="https://appsec.example.com", docker_host="tcp://socket-proxy:2375")


class FakeDocker:
    def __init__(self, container_id="cid1", body=b"", tty=False, created="2026-12-13T21:40:00.123456789Z"):
        self.container_id, self.body, self.tty, self.created = container_id, body, tty, created
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path == "/containers/openappsec-agent/json":
            return httpx.Response(200, json={"Id": self.container_id, "Created": self.created, "Config": {"Tty": self.tty}})
        if request.url.path == f"/containers/{self.container_id}/logs":
            return httpx.Response(200, content=self.body)
        return httpx.Response(404, json={"message": "no such container"})


def test_decode_multiplex_across_chunks():
    data = frame(b"line one\nline two\n") + frame(b"tail", 2) + frame(b"ed\n")
    chunks = [data[:5], data[5:13], data[13:30], data[30:]]
    assert list(decode_stream(chunks, tty=False)) == ["line one", "line two", "tailed"]


def test_decode_tty_raw():
    assert list(decode_stream([b"a\nb", b"c\n"], tty=True)) == ["a", "bc"]


def test_split_ts():
    assert split_ts("2026-12-13T21:44:34.718000000Z {\"x\": 1}") == ("2026-12-13T21:44:34.718000000Z", '{"x": 1}')
    assert split_ts("no-space") == ("", "no-space")


def test_ingests_and_dedupes(store):
    body = log_body(
        f"2026-12-13T21:43:40.100000000Z {LOADED}",
        f"2026-12-13T21:44:34.800000000Z {WEB}",
        f"2026-12-13T21:45:00.100000001Z {WEB2}",
        "2026-12-13T21:45:01.000000000Z not json",
    )
    docker = FakeDocker(body=body)
    follower = LogFollower(settings(), store, transport=httpx.MockTransport(docker))
    asyncio.run(follower.run_once())
    rows, total = store.query_events(EventFilter(None, None))
    assert total == 2 and rows[0].action == "Prevent"
    assert store.get_state("policy_loaded_at") == "2026-12-13T21:43:40.075"
    assert store.get_state("agent_container_id") == "cid1"
    expected = hashlib.sha256(f"2026-12-13T21:44:34.800000000Z {WEB}".encode()).hexdigest()
    assert store.insert_event("x", expected, rows[1]) is False

    asyncio.run(follower.run_once())
    assert store.query_events(EventFilter(None, None))[1] == 2
    logs_requests = [r for r in docker.requests if r.url.path.endswith("/logs")]
    assert logs_requests[0].url.params["since"] == "0"
    # progress covers every line read, including the last non-event line
    assert logs_requests[1].url.params["since"] == str(1797198301) + ".000000000"
    assert logs_requests[1].url.params["follow"] == "1" and logs_requests[1].url.params["timestamps"] == "1"


def test_switches_to_new_container(store):
    store.set_state("agent_container_id", "old")
    store.set_state("last_seen_at", "2026-12-13T21:30:00.000")
    docker = FakeDocker(container_id="new", created="2026-12-13T21:40:00.123456789Z")
    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(docker)).run_once())
    from datetime import UTC, datetime
    assert store.gaps(datetime(2026, 12, 1, tzinfo=UTC)) == [("2026-12-13T21:30:00.000", "2026-12-13T21:40:00.123")]
    assert store.get_state("agent_container_id") == "new"


def test_no_gap_on_first_start(store):
    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(FakeDocker())).run_once())
    from datetime import UTC, datetime
    assert store.gaps(datetime(2026, 1, 1, tzinfo=UTC)) == []


def test_follow_retries_when_proxy_down(store):
    def boom(request):
        raise httpx.ConnectError("connection refused", request=request)

    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(boom)).run_once())
    assert store.get_state("ingest_status").startswith("disconnected")


def test_missing_container_sets_status(store):
    docker = FakeDocker()
    follower = LogFollower(Settings(base_url="https://a.example.com", agent_container="nope"), store,
                           transport=httpx.MockTransport(docker))
    asyncio.run(follower.run_once())
    assert store.get_state("ingest_status").startswith("disconnected")


def test_docker_host_tcp_to_http():
    from openappsec_ui.ingest import docker_base_url

    assert docker_base_url("tcp://socket-proxy:2375") == "http://socket-proxy:2375"
    assert docker_base_url("http://h:1") == "http://h:1"


def test_unexpected_error_marks_disconnected(store, monkeypatch):
    import sqlite3

    def broken(*args, **kwargs):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(store, "insert_event", broken)
    docker = FakeDocker(body=log_body(f"2026-12-13T21:44:34.800000000Z {WEB}"))
    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(docker)).run_once())
    status = store.get_state("ingest_status")
    assert status.startswith("disconnected") and "disk is full" in status


def test_unexpected_inspect_body_marks_disconnected(store):
    def handler(request):
        return httpx.Response(200, json=["not", "a", "dict"])

    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(handler)).run_once())
    assert store.get_state("ingest_status").startswith("disconnected")


@pytest.fixture(autouse=True)
def fixed_clock(monkeypatch):
    """Event times in these tests are from December 2026; keep them inside the retention period."""
    from datetime import UTC, datetime

    from openappsec_ui import ingest

    monkeypatch.setattr(ingest, "_utcnow", lambda: datetime(2026, 12, 14, tzinfo=UTC))


def test_inspect_has_read_timeout_but_log_stream_not(store):
    timeouts = {}
    docker = FakeDocker(body=log_body(f"2026-12-13T21:44:34.800000000Z {WEB}"))

    def handler(request):
        timeouts[request.url.path] = request.extensions["timeout"]["read"]
        return docker(request)

    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(handler)).run_once())
    assert timeouts["/containers/openappsec-agent/json"] is not None
    assert timeouts["/containers/cid1/logs"] is None


def test_replay_resumes_after_retention_emptied_the_table(store):
    docker = FakeDocker(body=log_body(f"2026-12-13T21:44:34.800000000Z {WEB}"))
    follower = LogFollower(settings(), store, transport=httpx.MockTransport(docker))
    asyncio.run(follower.run_once())
    from datetime import UTC, datetime

    store.purge_older_than(0, now=datetime(2027, 6, 1, tzinfo=UTC))
    assert store.query_events(EventFilter(None, None))[1] == 0
    asyncio.run(follower.run_once())
    logs_requests = [r for r in docker.requests if r.url.path.endswith("/logs")]
    assert logs_requests[1].url.params["since"] == "1797198274.800000000"


def test_expired_events_are_not_ingested(store, monkeypatch):
    from datetime import UTC, datetime

    from openappsec_ui import ingest

    monkeypatch.setattr(ingest, "_utcnow", lambda: datetime(2027, 6, 1, tzinfo=UTC))
    docker = FakeDocker(body=log_body(f"2026-12-13T21:44:34.800000000Z {WEB}"))
    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(docker)).run_once())
    assert store.query_events(EventFilter(None, None))[1] == 0


def test_store_writes_run_off_the_event_loop(store, monkeypatch):
    import threading

    threads = set()
    original = store.insert_event

    def recording(*args, **kwargs):
        threads.add(threading.get_ident())
        return original(*args, **kwargs)

    monkeypatch.setattr(store, "insert_event", recording)
    docker = FakeDocker(body=log_body(f"2026-12-13T21:44:34.800000000Z {WEB}"))
    loop_thread = threading.get_ident()
    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(docker)).run_once())
    assert threads and loop_thread not in threads


def test_ingest_stores_every_line(store):
    body = log_body(
        f"2026-12-13T21:43:40.100000000Z {LOADED}",
        f"2026-12-13T21:44:34.800000000Z {WEB}",
        "2026-12-13T21:45:01.000000000Z Check Point Nano Agent started",
        "2026-12-13T21:45:02.000000000Z    ",
    )
    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(FakeDocker(body=body))).run_once())
    lines, total = store.query_agent_log()
    assert total == 3
    assert [(line.kind, line.log_time) for line in lines] == [
        ("text", "2026-12-13T21:45:01.000"), ("security", "2026-12-13T21:44:34.800"),
        ("system", "2026-12-13T21:43:40.100")]
    assert lines[0].raw == "Check Point Nano Agent started"
    assert store.query_events(EventFilter(None, None))[1] == 1


def test_agent_log_skips_lines_past_retention(store):
    body = log_body("2026-11-01T10:00:00.000000000Z old text line",
                    "2026-12-13T10:00:00.000000000Z new text line")
    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(FakeDocker(body=body))).run_once())
    lines, total = store.query_agent_log()
    assert total == 1 and lines[0].raw == "new text line"


def test_first_run_backfills_30_days(store):
    from datetime import UTC, datetime, timedelta

    store.set_state("last_docker_ts", "2026-12-13T21:45:01.000000000Z")
    docker = FakeDocker()
    follower = LogFollower(settings(), store, transport=httpx.MockTransport(docker))
    asyncio.run(follower.run_once())
    expected = int((datetime(2026, 12, 14, tzinfo=UTC) - timedelta(days=30)).timestamp())
    logs = [r for r in docker.requests if r.url.path.endswith("/logs")]
    assert logs[0].url.params["since"] == f"{expected}.000000000"
    assert store.get_state("agent_log_backfilled") is None  # a stream without lines proves nothing
    docker.body = log_body("2026-12-13T21:45:01.000000000Z the line read before the upgrade")
    asyncio.run(follower.run_once())
    assert store.get_state("agent_log_backfilled") == "1"
    asyncio.run(follower.run_once())
    logs = [r for r in docker.requests if r.url.path.endswith("/logs")]
    assert logs[2].url.params["since"] == "1797198301.000000000"


def test_no_backfill_mark_when_logs_fail(store):
    store.set_state("last_docker_ts", "2026-12-13T21:45:01.000000000Z")

    def handler(request):
        if request.url.path.endswith("/logs"):
            return httpx.Response(500)
        return FakeDocker()(request)

    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(handler)).run_once())
    assert store.get_state("agent_log_backfilled") is None


class BreakingStream(httpx.AsyncByteStream):
    """Delivers some bytes after HTTP 200, then the connection fails."""

    def __init__(self, body: bytes) -> None:
        self.body = body

    async def __aiter__(self):
        yield self.body
        raise httpx.ReadError("connection reset")


def test_interrupted_backfill_resumes_the_unread_history(store):
    from datetime import UTC, datetime

    store.set_state("last_docker_ts", "2026-12-13T21:45:01.000000000Z")
    docker = FakeDocker()
    history = log_body("2026-11-20T10:00:00.000000000Z old text line")

    def handler(request):
        if request.url.path.endswith("/logs") and len([r for r in docker.requests if r.url.path.endswith("/logs")]) == 0:
            docker.requests.append(request)
            return httpx.Response(200, stream=BreakingStream(history))
        return docker(request)

    follower = LogFollower(settings(), store, transport=httpx.MockTransport(handler))
    asyncio.run(follower.run_once())
    assert store.get_state("agent_log_backfilled") is None
    assert store.get_state("last_docker_ts") == "2026-12-13T21:45:01.000000000Z"

    docker.body = log_body("2026-11-25T10:00:00.000000000Z later text line",
                           "2026-12-13T21:45:01.000000000Z the line read before the upgrade")
    asyncio.run(follower.run_once())
    logs = [r for r in docker.requests if r.url.path.endswith("/logs")]
    expected = int(datetime(2026, 11, 20, 10, tzinfo=UTC).timestamp())
    assert logs[1].url.params["since"] == f"{expected}.000000000"  # not the December cursor
    assert store.get_state("agent_log_backfilled") == "1"
    assert store.query_agent_log()[1] == 3


def test_backfill_done_when_replay_reaches_the_old_cursor(store):
    store.set_state("last_docker_ts", "2026-12-13T21:45:01.000000000Z")
    body = log_body("2026-12-01T10:00:00.000000000Z old", "2026-12-13T21:45:01.000000000Z cursor line")

    def handler(request):
        if request.url.path.endswith("/logs"):
            return httpx.Response(200, stream=BreakingStream(body))
        return FakeDocker()(request)

    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(handler)).run_once())
    assert store.get_state("agent_log_backfilled") == "1"


def test_replay_keeps_the_latest_policy_load(store):
    store.set_state("last_docker_ts", "2026-12-13T21:45:01.000000000Z")
    store.set_state("policy_loaded_at", "2026-12-13T21:43:40.075")
    older = LOADED.replace("2026-12-13T21:43:40.075", "2026-11-20T10:00:00.000")
    docker = FakeDocker(body=log_body(f"2026-11-20T10:00:00.100000000Z {older}"))
    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(docker)).run_once())
    assert store.get_state("policy_loaded_at") == "2026-12-13T21:43:40.075"
    assert store.query_agent_log()[1] == 1  # the old line is still kept


def test_clean_end_before_the_old_cursor_keeps_backfilling(store):
    store.set_state("last_docker_ts", "2026-12-13T21:45:01.000000000Z")
    docker = FakeDocker(body=log_body("2026-11-20T10:00:00.000000000Z old text line"))
    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(docker)).run_once())
    assert store.get_state("agent_log_backfilled") is None
    assert store.get_state("agent_backfill_ts") == "2026-11-20T10:00:00.000000000Z"


def test_no_event_table_scan_after_backfill(store, monkeypatch):
    store.set_state("agent_log_backfilled", "1")
    calls = []
    monkeypatch.setattr(store, "last_docker_ts", lambda: calls.append(1))
    follower = LogFollower(settings(), store)
    follower._handle_lines([f"2026-12-13T21:44:34.800000000Z {WEB}"])
    assert calls == []


def test_agent_log_error_does_not_stop_events(store, monkeypatch):
    import sqlite3

    def broken(*args):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(store, "insert_agent_line", broken)
    LogFollower(settings(), store)._handle_lines([f"2026-12-13T21:44:34.800000000Z {WEB}",
                                                 f"2026-12-13T21:44:35.000000000Z {LOADED}"])
    assert store.query_events(EventFilter(None, None))[1] == 1
    assert store.get_state("policy_loaded_at") == "2026-12-13T21:43:40.075"
