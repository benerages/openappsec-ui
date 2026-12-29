"""Daily copies of the database and of the built-in users file, in OAS_UI_DATA_DIR/backups.

Each copy is a directory named after its time (UTC) with a consistent snapshot of the database
(VACUUM INTO) and, when the UI keeps its own users, a copy of OAS_UI_DATA_DIR/htpasswd. It is written under
a temporary name and renamed when complete, so a directory with a time as its name is always whole.
The newest `keep` copies stay. They lie on the same volume as the data: copy them elsewhere too."""

from __future__ import annotations

import contextlib
import errno
import logging
import os
import re
import shutil
from datetime import UTC, datetime, timedelta

from .db import Store

log = logging.getLogger(__name__)

DIRECTORY = "backups"
DATABASE = "oas-waf-ui.db"
_DATABASE_BEFORE_1_0 = "openappsec-ui.db"
USERS = "htpasswd"
EVERY = timedelta(days=1)
_FORMAT = "%Y-%m-%dT%H%M%SZ"
_NAME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{6}Z")
_PARTIAL = re.compile(rf"\.{_NAME.pattern}\.partial")


def backups(directory: str) -> list[str]:
    """The complete copies, oldest first."""
    try:
        names = os.listdir(directory)
    except FileNotFoundError:
        return []
    return sorted(name for name in names if _NAME.fullmatch(name) and os.path.isdir(os.path.join(directory, name)))


def take_over_database(directory: str) -> None:
    """Give the database of a version before 1.0.0 its new name, before it is opened. What SQLite keeps beside
    it goes first: if this is interrupted, the next start does the rest."""
    old, new = os.path.join(directory, _DATABASE_BEFORE_1_0), os.path.join(directory, DATABASE)
    if os.path.lexists(new) or not os.path.exists(old):
        return
    for end in ("-wal", "-shm", ""):
        with contextlib.suppress(FileNotFoundError):
            os.rename(old + end, new + end)
    log.info("the database %s is now %s", old, new)


def due(directory: str, now: datetime | None = None) -> bool:
    """Whether the newest copy is a day old or there is none."""
    found = backups(directory)
    if not found:
        return True
    newest = datetime.strptime(found[-1], _FORMAT).replace(tzinfo=UTC)
    return (now or datetime.now(UTC)) - newest >= EVERY - timedelta(minutes=30)


def _sync(path: str) -> None:
    """Some file systems cannot sync a directory; the copy is still written, only less safely."""
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    except OSError as exc:
        if not os.path.isdir(path):
            raise
        log.debug("cannot sync the directory %s: %s", path, exc)
    finally:
        os.close(fd)


def _size(directory: str) -> int:
    return sum(entry.stat().st_size for entry in os.scandir(directory) if entry.is_file())


def _make_room(directory: str, needed: int) -> None:
    """Remove old copies if the new one needs their space, but never the newest one, and none if that
    would not be enough."""
    missing = needed - shutil.disk_usage(directory).free
    old = []
    for name in backups(directory)[:-1]:
        if missing <= 0:
            break
        old.append(name)
        missing -= _size(os.path.join(directory, name))
    if missing > 0:
        raise OSError(errno.ENOSPC, f"not enough space for a copy of {needed / 1e6:.0f} MB", directory)
    for name in old:
        log.warning("removing the backup %s early to make room for a new one", name)
        shutil.rmtree(os.path.join(directory, name))


def make_backup(store: Store, users_file: str | None, directory: str, keep: int, now: datetime | None = None) -> str:
    """Write a copy and remove all but the newest `keep`; returns the new copy's path."""
    os.makedirs(directory, mode=0o700, exist_ok=True)
    name = (now or datetime.now(UTC)).strftime(_FORMAT)
    final = os.path.join(directory, name)
    partial = os.path.join(directory, f".{name}.partial")
    for left in os.listdir(directory):  # by copies that were interrupted; only one is made at a time
        if _PARTIAL.fullmatch(left):
            shutil.rmtree(os.path.join(directory, left), ignore_errors=True)
    users_size = os.path.getsize(users_file) if users_file and os.path.isfile(users_file) else 0
    _make_room(directory, store.size() + users_size)
    os.mkdir(partial, 0o700)
    try:
        database = os.path.join(partial, DATABASE)
        store.snapshot(database)
        os.chmod(database, 0o600)
        _sync(database)
        if users_file and os.path.isfile(users_file):
            users = os.path.join(partial, USERS)
            shutil.copyfile(users_file, users)
            os.chmod(users, 0o600)
            _sync(users)
        _sync(partial)
        os.rename(partial, final)
        _sync(directory)
    except BaseException:
        shutil.rmtree(partial, ignore_errors=True)
        raise
    for old in backups(directory)[:-keep]:
        shutil.rmtree(os.path.join(directory, old), ignore_errors=True)
    return final
