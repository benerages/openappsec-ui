import asyncio
import hashlib
import json
import struct
from datetime import UTC, datetime

import httpx
import pytest

from openappsec_ui.agents import agent_states, register
from openappsec_ui.config import Settings
from openappsec_ui.db import EventFilter, Store
from openappsec_ui.ingest import LogFollower, StreamDecoder, since_param, split_ts
from support import insert_event

WEB = json.dumps(
    {
        "eventAudience": "Security",
        "eventName": "Web Request",
        "eventTime": "2026-12-13T21:44:34.718",
        "eventData": {"assetId": "app.example.com", "securityAction": "Prevent"},
    }
)
WEB2 = WEB.replace("21:44:34.718", "21:45:00.000")
LOADED = json.dumps(
    {
        "eventAudience": "Security",
        "eventName": "Web AppSec Policy Loaded Successfully",
        "eventTime": "2026-12-13T21:43:40.075",
    }
)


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
            return httpx.Response(
                200, json={"Id": self.container_id, "Created": self.created, "Config": {"Tty": self.tty}}
            )
        if request.url.path == f"/containers/{self.container_id}/logs":
            return httpx.Response(200, content=self.body)
        return httpx.Response(404, json={"message": "no such container"})


def decode(chunks, tty):
    decoder = StreamDecoder(tty)
    return [line for chunk in chunks for line in decoder.feed(chunk)]


def test_decode_multiplex_across_chunks():
    data = frame(b"line one\nline two\n") + frame(b"tail") + frame(b"ed\n")
    chunks = [data[:5], data[5:13], data[13:30], data[30:]]
    assert decode(chunks, tty=False) == ["line one", "line two", "tailed"]
    assert decode([data[i : i + 1] for i in range(len(data))], tty=False) == ["line one", "line two", "tailed"]
    assert decode([data + frame(b"no newline yet")], tty=False) == ["line one", "line two", "tailed"]


def test_decode_joins_the_parts_docker_cuts_a_long_line_into():
    """Docker cuts lines over 16 KB and puts a timestamp before every part."""
    stamp = b"2026-12-13T21:44:34.%dZ "
    data = (
        frame(stamp % 1 + b"first ")
        + frame(b"2026-12-13T21:44:34.5Z an error\n", 2)  # another stream in between
        + frame(stamp % 2 + b"second ")
        + frame(stamp % 3 + b"2026-12-13T21:44:34.9Z third\n")
        + frame(stamp % 4 + b"next\n")
    )
    expected = [
        "2026-12-13T21:44:34.5Z an error",
        "2026-12-13T21:44:34.1Z first second 2026-12-13T21:44:34.9Z third",
        "2026-12-13T21:44:34.4Z next",
    ]
    assert decode([data], tty=False) == expected
    assert decode([data[i : i + 1] for i in range(len(data))], tty=False) == expected


def test_decode_tty_raw():
    assert decode([b"a\nb", b"c\n"], tty=True) == ["a", "bc"]


def test_split_ts():
    assert split_ts('2026-12-13T21:44:34.718000000Z {"x": 1}') == ("2026-12-13T21:44:34.718000000Z", '{"x": 1}')
    assert split_ts("no-space") == ("", "no-space")
    assert split_ts("Error grabbing logs: EOF") == ("", "Error grabbing logs: EOF")
    assert split_ts("2026-12-13 cannot read the log") == ("", "2026-12-13 cannot read the log")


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
    assert insert_event(store, "x", expected, rows[1]) is False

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
    follower = LogFollower(
        Settings(base_url="https://a.example.com", agent_container="nope"), store, transport=httpx.MockTransport(docker)
    )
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

    monkeypatch.setattr(store, "ingest", broken)
    docker = FakeDocker(body=log_body(f"2026-12-13T21:44:34.800000000Z {WEB}"))
    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(docker)).run_once())
    status = store.get_state("ingest_status")
    assert status.startswith("disconnected") and "disk is full" in status


def test_a_failed_stream_also_ends_the_container_check(store, monkeypatch):
    """The check uses the HTTP client of the stream: it must not outlive it."""
    import sqlite3

    ended = []

    async def watch(self, client, container_id):
        try:
            await asyncio.sleep(3600)
        finally:
            ended.append(client.is_closed)

    def broken(*args, **kwargs):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(LogFollower, "_watch", watch)
    monkeypatch.setattr(store, "ingest", broken)
    docker = FakeDocker(body=log_body(f"2026-12-13T21:44:34.800000000Z {WEB}"))
    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(docker)).run_once())
    assert ended == [False]  # cancelled while the client was still open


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
    original = store.ingest

    def recording(*args, **kwargs):
        threads.add(threading.get_ident())
        return original(*args, **kwargs)

    monkeypatch.setattr(store, "ingest", recording)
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
        ("text", "2026-12-13T21:45:01.000"),
        ("security", "2026-12-13T21:44:34.800"),
        ("system", "2026-12-13T21:43:40.100"),
    ]
    assert lines[0].raw == "Check Point Nano Agent started"
    assert store.query_events(EventFilter(None, None))[1] == 1


def test_agent_log_skips_lines_past_retention(store):
    body = log_body("2026-11-01T10:00:00.000000000Z old text line", "2026-12-13T10:00:00.000000000Z new text line")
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
        if (
            request.url.path.endswith("/logs")
            and len([r for r in docker.requests if r.url.path.endswith("/logs")]) == 0
        ):
            docker.requests.append(request)
            return httpx.Response(200, stream=BreakingStream(history))
        return docker(request)

    follower = LogFollower(settings(), store, transport=httpx.MockTransport(handler))
    asyncio.run(follower.run_once())
    assert store.get_state("agent_log_backfilled") is None
    assert store.get_state("last_docker_ts") == "2026-12-13T21:45:01.000000000Z"

    docker.body = log_body(
        "2026-11-25T10:00:00.000000000Z later text line",
        "2026-12-13T21:45:01.000000000Z the line read before the upgrade",
    )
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


def test_a_storage_error_keeps_the_lines_for_the_next_connection(store, monkeypatch):
    """Nothing of a chunk is stored when storing fails, and the read position stays, so the next
    connection reads the same lines again instead of losing them."""
    import sqlite3

    original = store.ingest
    calls = []

    def failing_once(*args):
        calls.append(1)
        if len(calls) == 1:
            raise sqlite3.OperationalError("disk I/O error")
        return original(*args)

    monkeypatch.setattr(store, "ingest", failing_once)
    docker = FakeDocker(
        body=log_body(f"2026-12-13T21:44:34.800000000Z {WEB}", f"2026-12-13T21:44:35.000000000Z {LOADED}")
    )
    follower = LogFollower(settings(), store, transport=httpx.MockTransport(docker))
    asyncio.run(follower.run_once())
    assert "disk I/O error" in store.get_state("ingest_status")
    assert store.get_state("last_docker_ts") is None
    assert store.query_agent_log()[1] == 0 and store.query_events(EventFilter(None, None))[1] == 0
    asyncio.run(follower.run_once())
    logs_requests = [r for r in docker.requests if r.url.path.endswith("/logs")]
    assert logs_requests[1].url.params["since"] == "0"
    assert store.query_agent_log()[1] == 2 and store.query_events(EventFilter(None, None))[1] == 1
    assert store.get_state("policy_loaded_at") == "2026-12-13T21:43:40.075"


def test_event_times_are_stored_in_the_agent_format(store):
    odd = json.loads(WEB)
    odd["eventTime"] = "2026-12-13T21:44:34.718123Z"
    none = json.loads(WEB2)
    del none["eventTime"]
    follower = LogFollower(settings(), store)
    follower._handle_lines(
        [f"2026-12-13T21:44:34.800000000Z {json.dumps(odd)}", f"2026-12-13T21:45:00.250000000Z {json.dumps(none)}"]
    )
    times = sorted(e.event_time for e in store.query_events(EventFilter(None, None))[0])
    assert times == ["2026-12-13T21:44:34.718", "2026-12-13T21:45:00.250"]


class EndlessStream(httpx.AsyncByteStream):
    """Delivers some bytes, then nothing, as a connection that died without being closed."""

    def __init__(self, body: bytes) -> None:
        self.body = body

    async def __aiter__(self):
        yield self.body
        await asyncio.Event().wait()


def _quiet_docker(ids):
    """The agent's logs stay open without new lines; each inspect answers the next id."""
    ids = iter(ids)
    requests = []

    def handler(request):
        requests.append(request)
        if request.url.path.endswith("/logs"):
            return httpx.Response(200, stream=EndlessStream(log_body(f"2026-12-13T21:44:34.800000000Z {WEB}")))
        current = next(ids)
        if current is None:
            raise httpx.ConnectError("connection refused", request=request)
        return httpx.Response(200, json={"Id": current, "Created": "2026-12-13T21:40:00Z", "Config": {}})

    return handler, requests


def test_a_replaced_agent_ends_a_quiet_stream(store, monkeypatch):
    from openappsec_ui import ingest

    monkeypatch.setattr(ingest, "HEARTBEAT_SECONDS", 0.01)
    handler, _ = _quiet_docker(["cid1", "cid1", "cid2"])
    asyncio.run(asyncio.wait_for(LogFollower(settings(), store, transport=httpx.MockTransport(handler)).run_once(), 5))
    assert store.get_state("ingest_status") == "disconnected: the agent container was replaced"
    assert store.query_events(EventFilter(None, None))[1] == 1


def test_a_failed_check_ends_a_quiet_stream(store, monkeypatch):
    from openappsec_ui import ingest

    monkeypatch.setattr(ingest, "HEARTBEAT_SECONDS", 0.01)
    handler, _ = _quiet_docker(["cid1", None])
    asyncio.run(asyncio.wait_for(LogFollower(settings(), store, transport=httpx.MockTransport(handler)).run_once(), 5))
    status = store.get_state("ingest_status")
    assert status.startswith("disconnected: checking the agent failed") and "refused" in status


def test_the_agent_counts_as_seen_only_after_a_check(store, monkeypatch):
    """last_seen_at moves on with each successful check; a database error in between does not end
    the checks."""
    import sqlite3

    from openappsec_ui import ingest

    monkeypatch.setattr(ingest, "HEARTBEAT_SECONDS", 0.01)
    handler, requests = _quiet_docker(["cid1"] * 6 + ["cid2"])
    seen = []
    original = store.set_state

    def recording(key, value):
        if key == "last_seen_at":
            seen.append(value)
            if len(seen) == 2:
                raise sqlite3.OperationalError("database is locked")
        return original(key, value)

    monkeypatch.setattr(store, "set_state", recording)
    asyncio.run(asyncio.wait_for(LogFollower(settings(), store, transport=httpx.MockTransport(handler)).run_once(), 5))
    inspects = [r for r in requests if r.url.path.endswith("/json")]
    assert len(inspects) == 7
    assert len(seen) == 1 + 5  # on connecting, then after each of the checks that found the same container


def test_the_docker_connection_sends_keepalives():
    import socket

    from openappsec_ui.ingest import keepalive_transport

    transport = keepalive_transport()
    options = transport._pool._socket_options
    assert (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1) in options


@pytest.mark.parametrize(
    "line",
    [
        WEB.replace("app.example.com", "\\ud800"),  # half of a surrogate pair, which SQLite cannot store
        WEB.replace('"Prevent"', "[" * 200_000 + "]" * 200_000),
        WEB.replace("2026-12-13T21:44:34.718", "0001-01-01T00:00:00+10:00"),
    ],
    ids=["surrogate", "deep", "time"],
)
def test_an_odd_line_does_not_stop_the_lines_after_it(store, line):
    docker = FakeDocker(
        body=log_body(f"2026-12-13T21:44:34.800000000Z {line}", f"2026-12-13T21:45:00.100000000Z {WEB2}")
    )
    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(docker)).run_once())
    assert store.get_state("ingest_status") == "disconnected: log stream ended"
    assert store.get_state("last_docker_ts") == "2026-12-13T21:45:00.100000000Z"
    assert "2026-12-13T21:45:00.000" in [e.event_time for e in store.query_events(EventFilter(None, None))[0]]
    assert store.query_agent_log()[1] == 2


def test_an_error_of_docker_is_not_a_read_position(store):
    store.set_state("last_docker_ts", "Error")  # as versions before 0.19.1 stored it
    docker = FakeDocker(body=log_body(f"2026-12-13T21:44:34.800000000Z {WEB}", "Error grabbing logs: unexpected EOF"))
    asyncio.run(LogFollower(settings(), store, transport=httpx.MockTransport(docker)).run_once())
    assert store.get_state("last_docker_ts") == "2026-12-13T21:44:34.800000000Z"
    assert "Error grabbing logs: unexpected EOF" in [line.raw for line in store.query_agent_log()[0]]


def test_a_read_position_in_the_future_does_not_hide_new_lines(store):
    """The clock was ahead while the agent logged, and was put right since: Docker would leave out
    every line before the position."""
    ahead = "2026-12-14T01:00:00.000000000Z"  # now is midnight
    store.set_state("agent_log_backfilled", "1")
    store.set_state("last_docker_ts", ahead)
    docker = FakeDocker(body=log_body(f"{ahead} logged with the wrong clock"))
    follower = LogFollower(settings(), store, transport=httpx.MockTransport(docker))
    asyncio.run(follower.run_once())
    since = [r.url.params["since"] for r in docker.requests if r.url.path.endswith("/logs")]
    assert float(since[0]) == 1797206400 - 86400  # far enough back; lines read twice are ignored
    docker.body = log_body(f"{ahead} logged with the wrong clock", f"2026-12-13T23:59:59.000000000Z {WEB}")
    asyncio.run(follower.run_once())
    assert store.get_state("last_docker_ts") == "2026-12-13T23:59:59.000000000Z"
    assert store.query_agent_log()[1] == 2 and store.query_events(EventFilter(None, None))[1] == 1


BOTH = ("openappsec-agent", "oas-agent")


def both(*names):
    names = names or BOTH
    return Settings(base_url="https://appsec.example.com", agent_containers=names)


class TwoDockers:
    """A Docker with several containers: name -> (id, log lines or None if the log cannot be read)."""

    def __init__(self, **logs):
        self.logs = {name.replace("_", "-"): lines for name, lines in logs.items()}
        self.since: list[tuple[str, str]] = []

    def __call__(self, request):
        _, _, name, what = request.url.path.split("/")
        name = name.removeprefix("id-")
        if what == "json":
            return httpx.Response(200, json={"Id": f"id-{name}", "Created": "2026-12-13T21:40:00Z", "Config": {}})
        self.since.append((name, request.url.params["since"]))
        lines = self.logs[name]
        return httpx.Response(500) if lines is None else httpx.Response(200, content=log_body(*lines))

    def read(self, store, names):
        """What the UI does after a start with these names in AGENT_CONTAINER."""
        self.since = []
        register(store, both(*names))
        for name in names:
            follower = LogFollower(both(*names), store, httpx.MockTransport(self), container=name)
            asyncio.run(follower.run_once())
        return dict(self.since)


def test_two_containers_have_their_own_position(store):
    first, second = f"2026-12-13T21:44:34.800000000Z {WEB}", f"2026-12-13T21:45:00.100000000Z {WEB2}"
    docker = TwoDockers(openappsec_agent=[first, second], oas_agent=[first])
    cpp, oas = BOTH

    def total():
        return store.query_events(EventFilter(None, None))[1], store.query_agent_log()[1]

    docker.read(store, BOTH)
    assert total() == (3, 3)  # the equal lines of both are kept
    states = {state.name: state for state in agent_states(store, both())}
    assert states[cpp].get("last_docker_ts") == second.split()[0] == store.get_state("last_docker_ts")
    assert states[oas].get("last_docker_ts") == first.split()[0]

    docker.logs[oas] = None  # one breaks off
    docker.read(store, BOTH)
    assert states[cpp].get("ingest_status") == "disconnected: log stream ended"
    assert states[oas].get("ingest_status") == "disconnected: logs returned HTTP 500"
    docker.logs[oas] = [first, second]  # and goes on where it was
    docker.read(store, BOTH)
    assert total() == (4, 4)

    # after a start with other names each one still has its own position, and no line comes twice
    positions = {cpp: since_param(second.split()[0]), oas: since_param(second.split()[0])}
    docker.logs["third"] = [first]
    for names in ((oas, cpp), (oas,), (cpp, oas), (cpp,)):
        assert docker.read(store, names) == {name: positions[name] for name in names}
    assert total() == (4, 4)
    assert docker.read(store, (oas, "third"))["third"] == "0"
    assert total() == (5, 5)


def test_an_agent_that_is_added_after_a_change_keeps_its_lines(store):
    """The C++ agent, then only the new one, then both: the lines of the first are not stored again."""
    line = f"2026-12-13T21:44:34.800000000Z {WEB}"
    docker = TwoDockers(openappsec_agent=[line], oas_agent=["2026-12-13T21:50:00.000000000Z other"])
    for names in (("openappsec-agent",), ("oas-agent",), ("oas-agent", "openappsec-agent")):
        docker.read(store, names)
    assert store.query_agent_log()[1] == 2 and store.query_events(EventFilter(None, None))[1] == 1


def test_one_name_is_as_before(store):
    """A database of the version before: its keys and its position are used, and new keys hold nothing it had."""
    before = {
        "last_docker_ts": "2026-12-13T21:44:34.800000000Z",
        "agent_log_backfilled": "1",
        "agent_container_id": "old",
        "last_seen_at": "2026-12-13T21:30:00.000",
        "policy_loaded_at": "2026-12-13T21:00:00.000",
    }
    for key, value in before.items():
        store.set_state(key, value)
    line = f"2026-12-13T21:44:34.800000000Z {WEB}"
    store.ingest(
        [("x", hashlib.sha256(line.encode()).hexdigest(), "2026-12-13T21:44:34.800", "text", "", "", "")], [], {}
    )
    docker = TwoDockers(openappsec_agent=[line, f"2026-12-13T21:45:00.000000000Z {LOADED}"], renamed=[])
    since = docker.read(store, ("openappsec-agent",))
    assert since == {"openappsec-agent": since_param(before["last_docker_ts"])}
    assert store.query_agent_log()[1] == 2  # the line that was there is known by its hash
    assert store.get_state("policy_loaded_at") == "2026-12-13T21:43:40.075"
    assert store.get_state("last_docker_ts") == "2026-12-13T21:45:00.000000000Z"
    assert store.get_state("agent_container_id") == "id-openappsec-agent"
    assert store.gaps(datetime(2026, 12, 1, tzinfo=UTC)) == [("2026-12-13T21:30:00.000", "2026-12-13T21:40:00.000")]
    # a container with another name goes on there, as before
    assert docker.read(store, ("renamed",)) == {"renamed": since_param("2026-12-13T21:45:00.000000000Z")}


def test_numbers_are_not_kept(store):
    lines = [f'2026-12-13T21:{n // 60:02}:{n % 60:02}.000000000Z {{"kind":"stats","n":{n}}}' for n in range(100)]
    docker = TwoDockers(openappsec_agent=[], oas_agent=lines)
    docker.read(store, BOTH)
    assert store.query_agent_log()[1] == 0
    cpp, oas = agent_states(store, both())
    assert cpp.stats() is None
    assert oas.stats() == ("2026-12-13T21:01:39.000", '{"kind":"stats","n":99}')


def test_an_agent_that_starts_again_is_noticed_soon(store, monkeypatch):
    """While it counts as stopped, a change is loaded without it. So Docker is asked often, however long it was away."""

    def waits(names):
        register(store, both(*names))
        found = []

        async def sleep(seconds):
            found.append(seconds)
            if len(found) == 8:
                raise asyncio.CancelledError

        monkeypatch.setattr("openappsec_ui.ingest.asyncio.sleep", sleep)
        gone = httpx.MockTransport(lambda _r: httpx.Response(404))
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(LogFollower(both(*names), store, gone, container=names[-1]).run())
        return found

    assert waits(("openappsec-agent",)) == [1, 2, 4, 8, 16, 32, 60, 60]  # the only one, as before
    assert waits(BOTH) == [1, 2, 4, 8, 10, 10, 10, 10]
