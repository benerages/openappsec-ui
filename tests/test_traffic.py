from datetime import UTC, datetime

from oas_waf_control.traffic import parse_access_line, site_of

LINE = (
    '203.0.113.9 - - [14/Dec/2026:09:12:07 +0100] "GET /index.html?a=1 HTTP/2.0" 200 512 '
    '"https://ref.example/" "Mozilla/5.0 (X11)"'
)


def test_parse_combined_line():
    assert parse_access_line(LINE) == ("203.0.113.9", datetime(2026, 12, 14, 8, 12, 7, tzinfo=UTC), 200)


def test_parse_ipv6_and_dash_bytes():
    line = '2001:db8::5 - user [01/Jan/2027:00:00:01 +0000] "POST /x HTTP/1.1" 499 - "-" "-"'
    assert parse_access_line(line) == ("2001:db8::5", datetime(2027, 1, 1, 0, 0, 1, tzinfo=UTC), 499)


def test_parse_user_with_a_bracket():
    line = '192.0.2.1 - user[one [14/Dec/2026:09:12:07 +0100] "GET / HTTP/1.1" 200 512 "-" "-"'
    assert parse_access_line(line) == ("192.0.2.1", datetime(2026, 12, 14, 8, 12, 7, tzinfo=UTC), 200)


def test_parse_request_with_quote_escapes():
    line = '198.51.100.1 - - [14/Dec/2026:10:00:00 +0000] "GET /a\\"b HTTP/1.1" 404 10 "-" "x"'
    assert parse_access_line(line)[2] == 404


def test_parse_garbage():
    for line in (
        "",
        "nonsense",
        '203.0.113.9 - - [bad date] "GET / HTTP/1.1" 200 1 "-" "-"',
        '203.0.113.9 - - [14/Dec/2026:09:12:07 +0100] "GET / HTTP/1.1" abc 1 "-" "-"',
    ):
        assert parse_access_line(line) is None


def test_site_of():
    assert site_of("git.example.org.access.log") == "git.example.org"
    assert site_of("access.log") is None
    assert site_of("git.example.org.error.log") is None
    assert site_of("git.example.org.access.log.1") is None
    assert site_of(".access.log") is None


# --- follower ------------------------------------------------------------------------------------
import os  # noqa: E402

import pytest  # noqa: E402

from oas_waf_control.config import Settings  # noqa: E402
from oas_waf_control.db import Store  # noqa: E402
from oas_waf_control.traffic import AccessLogFollower  # noqa: E402

NOW = datetime(2026, 12, 15, 12, tzinfo=UTC)
SINCE = datetime(2026, 1, 1, tzinfo=UTC)


def line(ip="203.0.113.9", when="14/Dec/2026:09:12:07 +0100", status=200):
    return f'{ip} - - [{when}] "GET / HTTP/1.1" {status} 1 "-" "-"\n'


@pytest.fixture
def logs(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    return d


@pytest.fixture
def follower(tmp_path, logs):
    store = Store(str(tmp_path / "t.db"))
    settings = Settings(base_url="https://ui.example.com", nginx_log_dir=str(logs), retention_days=90)
    f = AccessLogFollower(settings, store, now=lambda: NOW)
    yield f
    store.close()


def test_counts_lines_per_site_hour_and_address(follower, logs):
    (logs / "a.example.com.access.log").write_text(line() + line(status=404) + line(ip="198.51.100.1", status=502))
    (logs / "b.example.com.access.log").write_text(line(when="14/Dec/2026:10:00:00 +0000"))
    (logs / "access.log").write_text(line())
    (logs / "a.example.com.error.log").write_text("error\n")
    follower.poll_once()
    assert follower.store.traffic_summary(SINCE)[2] == {"a.example.com": (3, 1, 1), "b.example.com": (1, 0, 0)}
    assert follower.store.traffic_summary(SINCE)[1] == {"2026-12-14T08": 3, "2026-12-14T10": 1}
    assert follower.store.traffic_summary(SINCE)[0] == (4, 2)


def test_second_poll_reads_only_new_lines(follower, logs):
    log = logs / "a.example.com.access.log"
    log.write_text(line())
    follower.poll_once()
    follower.poll_once()
    with log.open("a") as fh:
        fh.write(line())
    follower.poll_once()
    assert follower.store.traffic_summary(SINCE)[0][0] == 2


def test_partial_line_waits_for_its_end(follower, logs):
    log = logs / "a.example.com.access.log"
    full = line()
    log.write_text(line() + full[:20])
    follower.poll_once()
    assert follower.store.traffic_summary(SINCE)[0][0] == 1
    with log.open("a") as fh:
        fh.write(full[20:])
    follower.poll_once()
    assert follower.store.traffic_summary(SINCE)[0][0] == 2


def test_truncated_or_replaced_file_starts_again(follower, logs):
    log = logs / "a.example.com.access.log"
    log.write_text(line() + line() + line())
    follower.poll_once()
    log.write_text(line())  # truncated: shorter than the read position
    follower.poll_once()
    assert follower.store.traffic_summary(SINCE)[0][0] == 4
    os.rename(log, logs / "old")
    log.write_text(line() + line() + line() + line())  # rotated: a new file, longer than before
    follower.poll_once()
    assert follower.store.traffic_summary(SINCE)[0][0] == 8


def test_lines_older_than_retention_and_garbage_are_skipped(follower, logs):
    (logs / "a.example.com.access.log").write_text(line(when="01/Jan/2026:00:00:00 +0000") + "garbage\n" + line())
    follower.poll_once()
    assert follower.store.traffic_summary(SINCE)[0][0] == 1


def test_restart_does_not_count_twice(follower, logs, tmp_path):
    (logs / "a.example.com.access.log").write_text(line() + line())
    follower.poll_once()
    again = AccessLogFollower(follower.settings, follower.store, now=lambda: NOW)
    again.poll_once()
    assert follower.store.traffic_summary(SINCE)[0][0] == 2


def test_large_file_is_read_in_chunks(follower, logs, monkeypatch):
    from oas_waf_control import traffic

    monkeypatch.setattr(traffic, "CHUNK_BYTES", 100)
    (logs / "a.example.com.access.log").write_text(line() * 5)
    assert follower.poll_once() is True  # more to read
    while follower.poll_once():
        pass
    assert follower.store.traffic_summary(SINCE)[0][0] == 5


def test_missing_directory_is_reported(tmp_path):
    store = Store(str(tmp_path / "t.db"))
    settings = Settings(base_url="https://ui.example.com", nginx_log_dir=str(tmp_path / "nope"))
    assert AccessLogFollower(settings, store, now=lambda: NOW).poll_once() is False
    assert "not readable" in store.get_state("traffic_status")
    store.close()


def test_unreadable_file_is_reported(follower, logs):
    log = logs / "a.example.com.access.log"
    log.write_text(line())
    log.chmod(0)
    if os.access(log, os.R_OK):
        pytest.skip("running as root")
    follower.poll_once()
    assert "a.example.com.access.log" in follower.store.get_state("traffic_status")
    log.chmod(0o644)
    follower.poll_once()
    assert follower.store.get_state("traffic_status") == "reading"


def test_no_access_logs_is_reported(follower, logs):
    (logs / "access.log").write_text(line())
    follower.poll_once()
    assert "no <site>.access.log" in follower.store.get_state("traffic_status")


def test_truncated_file_that_grew_again_starts_over(follower, logs):
    log = logs / "a.example.com.access.log"
    log.write_text(line(ip="192.0.2.1") + line(ip="192.0.2.1"))
    follower.poll_once()
    with log.open("r+") as fh:  # copytruncate, then more lines than before before the next poll
        fh.truncate(0)
        fh.write(line(ip="192.0.2.2") * 3)
    follower.poll_once()
    assert follower.store.traffic_summary(SINCE)[0] == (5, 2)


def test_copytruncate_during_a_read_is_noticed(follower, logs, monkeypatch):
    """The fingerprint must describe the file the counted bytes came from: a copytruncate between
    reading the lines and taking the fingerprint must not make the next poll trust the old position."""
    from oas_waf_control import traffic

    log = logs / "a.example.com.access.log"
    log.write_text(line(ip="192.0.2.1") * 2)
    real_open = open

    class Racing:
        def __init__(self, fh):
            self.fh = fh

        def __getattr__(self, name):
            return getattr(self.fh, name)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.fh.close()

        def read(self, size=-1):
            data = self.fh.read(size)
            if size == traffic.CHUNK_BYTES:  # the lines were read: now nginx gets a fresh file
                with real_open(log, "r+") as w:
                    w.truncate(0)
                    w.write(line(ip="192.0.2.2") * 3)
            return data

    monkeypatch.setattr(traffic, "open", lambda *a, **k: Racing(real_open(*a, **k)), raising=False)
    follower.poll_once()
    monkeypatch.undo()
    follower.poll_once()
    assert follower.store.traffic_summary(SINCE)[0] == (5, 2)  # the new file is read from its start


def test_failed_database_write_is_reported(follower, logs, monkeypatch):
    import sqlite3

    (logs / "a.example.com.access.log").write_text(line())
    (logs / "b.example.com.access.log").write_text(line())
    real_add = follower.store.add_traffic
    calls = []

    def add_traffic(counts, state, *_more):
        calls.append(state)
        if len(calls) == 1:
            raise sqlite3.OperationalError("database or disk is full")
        return real_add(counts, state)

    monkeypatch.setattr(follower.store, "add_traffic", add_traffic)
    follower.poll_once()
    assert len(calls) == 2  # the other site is still counted
    status = follower.store.get_state("traffic_status")
    assert "cannot count a.example.com.access.log" in status and "database or disk is full" in status


def test_copytruncate_between_start_and_lines_is_not_counted_twice(follower, logs, monkeypatch):
    """A copytruncate after the start of the file was checked but before the lines are read must
    not count lines of the new file at the old position: the new file is read from its start."""
    from oas_waf_control import traffic

    log = logs / "a.example.com.access.log"
    log.write_text(line(ip="192.0.2.1") * 2)
    follower.poll_once()
    with log.open("a") as fh:
        fh.write(line(ip="192.0.2.1"))  # lost with the old file, as with any copytruncate
    real_open = open

    class Racing:
        def __init__(self, fh):
            self.fh = fh

        def __getattr__(self, name):
            return getattr(self.fh, name)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.fh.close()

        def read(self, size=-1):
            data = self.fh.read(size)
            if 0 < size < traffic.CHUNK_BYTES:  # the start was read: now nginx gets a fresh file
                with real_open(log, "r+") as w:
                    w.truncate(0)
                    w.write(line(ip="192.0.2.2") * 4)
            return data

    monkeypatch.setattr(traffic, "open", lambda *a, **k: Racing(real_open(*a, **k)), raising=False)
    follower.poll_once()
    monkeypatch.undo()
    while follower.poll_once():
        pass
    assert follower.store.traffic_summary(SINCE)[0] == (6, 2)  # 2 old lines, the 4 new ones once


def test_counting_error_is_kept_when_the_status_cannot_be_stored(follower, logs, monkeypatch):
    import sqlite3

    log = logs / "a.example.com.access.log"
    log.write_text(line())

    def full(*_args):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(follower.store, "add_traffic", full)
    monkeypatch.setattr(follower.store, "set_state", full)
    follower.poll_once()  # does not raise
    assert "cannot count a.example.com.access.log: database or disk is full" in follower.status
    monkeypatch.undo()
    follower.poll_once()
    assert follower.status == "reading"
