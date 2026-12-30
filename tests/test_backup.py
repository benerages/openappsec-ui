import asyncio
import os
import sqlite3
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from oas_waf_control import backup
from oas_waf_control.db import EventFilter, Store
from oas_waf_control.events import Event
from oas_waf_control.web.app import run_backup
from support import insert_event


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
    s = Store(str(tmp_path / "oas-waf-control.db"))
    yield s
    s.close()


def test_backup_copies_database_and_users_and_keeps_the_newest(store, tmp_path):
    insert_event(store, "t", "h", ev())
    users = tmp_path / "htpasswd"
    users.write_text("admin:$2b$04$x\n")
    directory = str(tmp_path / "backups")
    start = datetime(2026, 12, 14, 3, tzinfo=UTC)
    paths = [backup.make_backup(store, str(users), directory, keep=3, now=start + timedelta(days=i)) for i in range(5)]
    assert backup.backups(directory) == [os.path.basename(p) for p in paths[2:]]
    newest = paths[-1]
    assert sorted(os.listdir(newest)) == ["htpasswd", "oas-waf-control.db"]
    assert open(os.path.join(newest, "htpasswd")).read() == "admin:$2b$04$x\n"
    assert os.stat(os.path.join(newest, "oas-waf-control.db")).st_mode & 0o777 == 0o600
    copy = Store(os.path.join(newest, "oas-waf-control.db"))
    assert copy.query_events(EventFilter(None, None))[1] == 1
    copy.close()


def test_backup_without_own_users(store, tmp_path):
    path = backup.make_backup(store, None, str(tmp_path / "backups"), keep=3)
    assert os.listdir(path) == ["oas-waf-control.db"]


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


def test_what_an_interrupted_backup_left_is_removed(store, tmp_path):
    directory = tmp_path / "backups"
    left = directory / ".2026-12-01T000000Z.partial"
    left.mkdir(parents=True)
    (left / "oas-waf-control.db").write_text("half")
    (directory / "mine.partial").mkdir()
    (directory / ".2026-12-02T000000Z").mkdir()
    backup.make_backup(store, None, str(directory), keep=3, now=datetime(2026, 12, 14, 3, tzinfo=UTC))
    assert sorted(os.listdir(directory)) == [".2026-12-02T000000Z", "2026-12-14T030000Z", "mine.partial"]


def test_old_copies_make_room_for_a_new_one(store, tmp_path, monkeypatch):
    """Without room for one copy more than are kept, every further backup would fail."""
    directory = str(tmp_path / "backups")
    start = datetime(2026, 12, 14, 3, tzinfo=UTC)
    size = store.size()
    first = backup.make_backup(store, None, directory, keep=3, now=start - timedelta(days=1))
    assert os.path.getsize(os.path.join(first, "oas-waf-control.db")) <= size

    def free(path):
        return SimpleNamespace(free=size * (3 - len(backup.backups(directory))) + size // 2)

    monkeypatch.setattr(backup.shutil, "disk_usage", free)
    for day in range(5):
        backup.make_backup(store, None, directory, keep=3, now=start + timedelta(days=day))
    assert backup.backups(directory) == ["2026-12-16T030000Z", "2026-12-17T030000Z", "2026-12-18T030000Z"]

    # nothing is removed if that would not be enough, and the newest copy always stays
    monkeypatch.setattr(store, "size", lambda: size * 10)
    monkeypatch.setattr(backup.shutil, "disk_usage", lambda path: SimpleNamespace(free=size * 7))
    with pytest.raises(OSError, match="not enough space"):
        backup.make_backup(store, None, directory, keep=3, now=start + timedelta(days=5))
    assert len(backup.backups(directory)) == 3


def test_the_users_file_needs_room_too(store, tmp_path, monkeypatch):
    directory, users = str(tmp_path / "backups"), tmp_path / "htpasswd"
    users.write_text("x" * 5000)
    monkeypatch.setattr(backup.shutil, "disk_usage", lambda path: SimpleNamespace(free=store.size() + 4000))
    with pytest.raises(OSError, match="not enough space"):
        backup.make_backup(store, str(users), directory, keep=3)
    backup.make_backup(store, None, directory, keep=3)


def test_the_settings_page_says_that_backups_fail(client, monkeypatch):
    app = client.app
    monkeypatch.setattr(backup.shutil, "disk_usage", lambda path: SimpleNamespace(free=0))
    asyncio.run(run_backup(app))
    html = client.get("/settings/backups").text
    assert "The last daily copy of the database failed" in html and "not enough space" in html
    monkeypatch.undo()
    asyncio.run(run_backup(app))
    assert "daily copy of the database failed" not in client.get("/settings/backups").text
