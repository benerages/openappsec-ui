import os
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from openappsec_ui import backup
from openappsec_ui.db import EventFilter, Store
from openappsec_ui.events import Event


def ev():
    return Event(
        ref_id="r",
        event_time="2026-12-13T10:00:00.000",
        host="a.example.com",
        http_host="",
        method="GET",
        path="/",
        query="",
        source_ip="192.0.2.7",
        incident_type="SQL Injection",
        severity="Critical",
        action="Detect",
        confidence="High",
        matched_location="",
        matched_parameter="",
        matched_sample="",
        raw="{}",
    )


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "openappsec-ui.db"))
    yield s
    s.close()


def test_backup_copies_database_and_users_and_keeps_the_newest(store, tmp_path):
    store.insert_event("t", "h", ev())
    users = tmp_path / "htpasswd"
    users.write_text("admin:$2b$04$x\n")
    directory = str(tmp_path / "backups")
    start = datetime(2026, 12, 14, 3, tzinfo=UTC)
    paths = [backup.make_backup(store, str(users), directory, keep=3, now=start + timedelta(days=i)) for i in range(5)]
    assert backup.backups(directory) == [os.path.basename(p) for p in paths[2:]]
    newest = paths[-1]
    assert sorted(os.listdir(newest)) == ["htpasswd", "openappsec-ui.db"]
    assert open(os.path.join(newest, "htpasswd")).read() == "admin:$2b$04$x\n"
    assert os.stat(os.path.join(newest, "openappsec-ui.db")).st_mode & 0o777 == 0o600
    copy = Store(os.path.join(newest, "openappsec-ui.db"))
    assert copy.query_events(EventFilter(None, None))[1] == 1
    copy.close()


def test_backup_without_own_users(store, tmp_path):
    path = backup.make_backup(store, None, str(tmp_path / "backups"), keep=3)
    assert os.listdir(path) == ["openappsec-ui.db"]


def test_due(tmp_path, store):
    directory = str(tmp_path / "backups")
    now = datetime(2026, 12, 14, 3, tzinfo=UTC)
    assert backup.due(directory, now)
    backup.make_backup(store, None, directory, keep=3, now=now)
    assert not backup.due(directory, now + timedelta(hours=12))
    assert backup.due(directory, now + timedelta(days=1))


def test_a_failed_backup_leaves_no_copy(store, tmp_path, monkeypatch):
    def broken(target):
        open(target, "w").close()
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(store, "snapshot", broken)
    directory = tmp_path / "backups"
    with pytest.raises(sqlite3.OperationalError):
        backup.make_backup(store, None, str(directory), keep=3)
    assert os.listdir(directory) == []
