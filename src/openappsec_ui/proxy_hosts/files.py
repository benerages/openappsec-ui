"""The files the UI writes in nginx's directories, and the record that undoes an unfinished change."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import secrets
import stat
from collections.abc import Sequence
from dataclasses import dataclass

from ..config import Settings
from ..errors import ChangeRefused
from .model import (
    HOST_RE,
    INVALID_PENDING_PREFIX,
    MANUAL_NAME_RE,
    MAP_FILE,
    MAP_TEXT,
    MAP_VARIABLE,
    PENDING_FILE,
    ManualConfig,
    access_choices,
    file_version,
)
from .site import ProxyHost, parse_host_file
from .text import parse_manual_config

log = logging.getLogger(__name__)


class ProxyHostChanged(ChangeRefused):
    """The host to edit or delete is gone, or no longer what the request was based on."""


# host files are read and written byte for byte: no newline translation, and files written by hand
# may hold other encodings
_EXACT = {"encoding": "utf-8", "errors": "surrogateescape", "newline": ""}


@dataclass(frozen=True)
class FileChange:
    """One file of a change: `old` is replaced by `new`, None stands for no file."""

    dir: str
    filename: str
    old: str | None
    new: str | None
    mode: int = 0o644
    # what the watcher makes sure of: "loaded", nginx does load this file; "unused", it does not; "any"
    need: str = "loaded"


class ProxyHostFiles:
    """The UI's own files in PROXY_CONF_DIR, and the optional directories of existing configs
    (PROXY_EXTRA_CONF_DIR) and access lists (PROXY_ACCESS_DIR)."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.dir = settings.proxy_conf_dir
        self.extra_dir = settings.proxy_extra_conf_dir
        self.access_dir = settings.proxy_access_dir
        self.pending = os.path.join(settings.data_dir, PENDING_FILE)
        self.lock = asyncio.Lock()
        self.applying = False  # a change is in place and waits for its first answer

    def _allowed_dirs(self) -> tuple[str, ...]:
        return tuple(d for d in (self.dir, self.extra_dir, self.access_dir) if d)

    def nginx_path(self, directory: str, filename: str) -> str:
        """How the watcher knows a file: by its name in the UI's own directory, else by the path
        nginx sees."""
        if os.path.realpath(directory) == os.path.realpath(self.dir):
            return filename
        root = self.settings.proxy_extra_conf_path if directory == self.extra_dir else self.settings.proxy_access_path
        return f"{root}/{filename}"

    def path(self, host: str) -> str:
        if not HOST_RE.fullmatch(host):
            raise ChangeRefused(f"not a host name: {host!r}")
        return os.path.join(self.dir, f"{host}.conf")

    def manual_path(self, filename: str) -> str:
        if not self.extra_dir:
            raise ChangeRefused("PROXY_EXTRA_CONF_DIR is not configured")
        if not MANUAL_NAME_RE.fullmatch(filename) or filename == MAP_FILE:
            raise ChangeRefused(f"not a valid configuration file name: {filename!r}")
        return os.path.join(self.extra_dir, filename)

    def entries(self) -> list[tuple[ProxyHost, str]]:
        """The UI's hosts, each with the version of its file."""
        names = (
            name[: -len(".conf")]
            for name in sorted(os.listdir(self.dir))
            if name.endswith(".conf") and name != MAP_FILE
        )
        return [entry for entry in map(self.entry, names) if entry is not None]

    def entry(self, host: str) -> tuple[ProxyHost, str] | None:
        text = self.read_raw(host) if HOST_RE.fullmatch(host) else None
        h = parse_host_file(text, host) if text is not None else None
        return (h, file_version(text)) if h is not None else None

    def get(self, host: str) -> ProxyHost | None:
        entry = self.entry(host)
        return entry[0] if entry is not None else None

    def read_regular(self, path: str) -> str | None:
        try:
            st = os.lstat(path)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None
        try:
            with open(path, **_EXACT) as fh:
                return fh.read()
        except (FileNotFoundError, IsADirectoryError, PermissionError):
            return None

    def _read_for_restore(self, path: str) -> str | None:
        """Read a rollback target, returning None only when absent or replaced by a non-regular entry.
        PermissionError and other inspection errors propagate so recovery retries instead of dropping."""
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None
        try:
            with open(path, **_EXACT) as fh:
                return fh.read()
        except FileNotFoundError:
            return None

    @staticmethod
    def is_writable(directory: str, path: str) -> bool:
        return os.access(directory, os.W_OK | os.X_OK) and os.access(path, os.W_OK)

    def is_managed_in_extra(self, filename: str, text: str) -> bool:
        if not self.extra_dir or os.path.realpath(self.extra_dir) != os.path.realpath(self.dir):
            return False
        stem = filename[: -len(".conf")]
        return bool(HOST_RE.fullmatch(stem) and parse_host_file(text, stem) is not None)

    def manual_entries(self) -> list[ManualConfig]:
        """Hand-written .conf files in PROXY_EXTRA_CONF_DIR (explicit opt-in)."""
        if not self.extra_dir or not os.path.isdir(self.extra_dir):
            return []
        try:
            filenames = sorted(os.listdir(self.extra_dir))
        except OSError:
            return []
        snippet_labels = {a.lines: a.label for a in access_choices(self.settings) if a.lines.startswith("include ")}
        items: list[ManualConfig] = []
        for filename in filenames:
            if not MANUAL_NAME_RE.fullmatch(filename) or filename == MAP_FILE:
                continue
            path = os.path.join(self.extra_dir, filename)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                items.append(
                    ManualConfig(
                        filename=filename,
                        server_names=[],
                        upstreams=[],
                        cert="",
                        access="",
                        max_body="",
                        version="",
                        writable=False,
                        editable_encoding=False,
                        is_symlink=True,
                    )
                )
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            text = self.read_regular(path)
            if text is None or self.is_managed_in_extra(filename, text):
                continue
            items.append(
                parse_manual_config(
                    text,
                    filename,
                    self.is_writable(self.extra_dir, path),
                    self.settings,
                    snippet_labels=snippet_labels,
                )
            )
        return items

    def manual_entry(self, filename: str) -> tuple[ManualConfig, str] | None:
        try:
            path = self.manual_path(filename)
        except ValueError:
            return None
        text = self.read_regular(path)
        if text is None or self.is_managed_in_extra(filename, text):
            return None
        return parse_manual_config(text, filename, self.is_writable(self.extra_dir, path), self.settings), text

    def check_free(self, host: str) -> None:
        """For a new host: no file of that name, or one the UI wrote."""
        text = self.read_raw(host)
        if text is not None and parse_host_file(text) is None:
            raise ChangeRefused(f"{host}.conf exists in the proxy host directory and was not written by openappsec-ui")

    def read_raw(self, host: str) -> str | None:
        try:
            with open(self.path(host), **_EXACT) as fh:
                return fh.read()
        except FileNotFoundError:
            return None

    def write(self, path: str, text: str, mode: int = 0o644) -> None:
        if os.path.islink(path):
            raise OSError(f"refusing to overwrite symlink: {path}")
        tmp = f"{path}.tmp-{secrets.token_hex(4)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        try:
            with os.fdopen(fd, "w", **_EXACT) as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())  # a crash of the host must not leave an empty or cut file
            os.chmod(tmp, mode)
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        sync_dir(path)

    def unchanged(self, change: FileChange) -> bool:
        """Whether the file is still what the change is based on."""
        path = os.path.join(change.dir, change.filename)
        if change.old is None:
            return not os.path.lexists(path)
        return self._read_for_restore(path) == change.old

    def put(self, change: FileChange) -> None:
        """Make the change. Checked right before, because an editor knows no lock of ours; the moment
        in between is as short as it is for any two programs that save the same file."""
        path = os.path.join(change.dir, change.filename)
        if not self.unchanged(change):
            raise ProxyHostChanged(f"{change.filename} was changed by someone else meanwhile")
        if change.new is not None:
            self.write(path, change.new, change.mode)
        else:
            with contextlib.suppress(FileNotFoundError):
                os.remove(path)

    def put_all(self, label: str, changes: Sequence[FileChange]) -> None:
        """Make the recorded changes. If someone else was faster with one, the record is cut down to
        those made so far: what others did is not ours to undo."""
        for number, change in enumerate(changes):
            try:
                self.put(change)
            except ProxyHostChanged:
                self.begin(label, changes[:number])
                raise

    def map_change(self) -> list[FileChange]:
        """The shared websocket map, if it is missing."""
        if os.path.exists(os.path.join(self.dir, MAP_FILE)):
            return []
        return [FileChange(self.dir, MAP_FILE, None, MAP_TEXT)]

    # A change is recorded before it is made, and the record stays until nginx has confirmed the
    # change, or the files from before it. While there is a record, nginx may be running something
    # else than the files say (see settle).
    def begin(self, label: str, changes: Sequence[FileChange]) -> None:
        record = {
            "host": label,
            "files": [
                {
                    "dir": c.dir,
                    "filename": c.filename,
                    "old": c.old,
                    "mode": c.mode,
                    "written": file_version(c.new) if c.new is not None else None,
                }
                for c in changes
            ],
        }
        # Always keep the rollback record owner-only so credentials in manual configs are never widened.
        self.write(self.pending, json.dumps(record), mode=0o600)

    def finish(self) -> None:
        with contextlib.suppress(FileNotFoundError):
            os.remove(self.pending)

    def _record(self) -> dict | None:
        """The recorded change, None without one. A record that cannot be read (cut short by a crash of
        the host, or changed by hand) is moved aside like one that points to a lost directory: it cannot
        be undone, and it must not block every later change."""
        try:
            with open(self.pending, encoding="utf-8") as fh:
                record = json.load(fh)
        except FileNotFoundError:
            return None
        except ValueError as exc:  # also a JSONDecodeError or bytes that are not UTF-8
            self._quarantine(f"it cannot be read: {exc}")
            return None
        try:
            if "files" not in record:  # written by a version before 0.11: one file, and maybe the map
                files = [
                    {
                        "dir": record.get("dir") or self.dir,
                        "old": record["old"],
                        "written": record["written"],
                        "filename": record.get("filename") or f"{record['host']}.conf",
                        "mode": record.get("mode", 0o644),
                    }
                ]
                if record["map_written"]:
                    files.append(
                        {
                            "dir": self.dir,
                            "filename": MAP_FILE,
                            "old": None,
                            "mode": 0o644,
                            "written": file_version(MAP_TEXT),
                        }
                    )
                record["files"] = files
            if (
                not isinstance(record["host"], str)
                or not isinstance(record["files"], list)
                or not all(
                    isinstance(item, dict)
                    and isinstance(item["dir"], str)
                    and isinstance(item["filename"], str)
                    and isinstance(item["old"], str | None)
                    and isinstance(item["written"], str | None)
                    for item in record["files"]
                )
            ):
                raise TypeError("unexpected structure")
        except (KeyError, TypeError, AttributeError) as exc:
            self._quarantine(f"it is not a record of a change ({type(exc).__name__}: {exc})")
            return None
        return record

    def _quarantine(self, reason: str) -> None:
        """Move the record aside under a name of its own; the nginx page says so (has_invalid_pending).
        A failure to move it propagates: a record that stays must not count as settled."""
        quarantine = os.path.join(
            os.path.dirname(self.pending) or ".", f"{INVALID_PENDING_PREFIX}-{secrets.token_hex(6)}.json"
        )
        log.error(
            "the rollback record of an unfinished nginx change cannot be used, %s; moving it to %s", reason, quarantine
        )
        try:
            os.replace(self.pending, quarantine)
        except FileNotFoundError:
            pass  # another caller (a page, the settle loop) moved it aside at the same time

    def unsettled(self) -> str | None:
        """The host or file of a change that is recorded and not confirmed."""
        record = self._record()
        return record["host"] if record is not None else None

    def has_invalid_pending(self) -> bool:
        """Whether any older pending record was quarantined because its target dir became unavailable."""
        parent = os.path.dirname(self.pending) or "."
        try:
            return any(
                name.startswith(INVALID_PENDING_PREFIX) and name.endswith(".json") for name in os.listdir(parent)
            )
        except FileNotFoundError:
            return False
        except OSError:  # unknown, so do not say that all is well
            return True

    def _pending_path(self, item: dict) -> str:
        directory, filename = item["dir"], item["filename"]
        if directory not in self._allowed_dirs() or not MANUAL_NAME_RE.fullmatch(filename):
            raise ValueError(f"invalid pending target: {directory}/{filename}")
        return os.path.join(directory, filename)

    def restore(self) -> str | None:
        """Put back the files from before the recorded change, if they are still as the change wrote
        them (anything else was put there by someone else). Its host, or None without a record."""
        record = self._record()
        if record is None:
            return None
        try:
            items = [(self._pending_path(item), item) for item in record["files"]]
        except (ValueError, KeyError) as exc:
            self._quarantine(f"it targets an unavailable path ({exc})")
            return None
        for path, item in reversed(items):
            old, current = item["old"], self._read_for_restore(path)
            if current == old:
                continue
            if current is None and os.path.lexists(path):
                log.warning("%s is a link or a directory now; left as it is", path)
                continue
            if (file_version(current) if current is not None else None) != item["written"]:
                log.warning("%s was changed by someone else during an unfinished change; left as it is", path)
            elif old is not None:
                self.write(path, old, mode=item["mode"] if isinstance(item["mode"], int) else 0o644)
            elif not self._is_map(item):
                with contextlib.suppress(FileNotFoundError):
                    os.remove(path)
        # the map goes last, and only if no host that is left needs it
        for path, item in items:
            if self._is_map(item) and item["old"] is None and read_text(path) == MAP_TEXT and not self._map_used():
                with contextlib.suppress(FileNotFoundError):
                    os.remove(path)
        return record["host"]

    def _is_map(self, item: dict) -> bool:
        return item["filename"] == MAP_FILE and item["dir"] == self.dir

    def _map_used(self) -> bool:
        return any(
            MAP_VARIABLE in read_text(os.path.join(self.dir, name))
            for name in os.listdir(self.dir)
            if name.endswith(".conf") and name != MAP_FILE
        )


# A change asked for by a page waits for the watcher up to four times (settle, test, reload, settle).
# All of it must end within the time the proxy in front of the UI waits for an answer (nginx: 60 s by
# default; deploy/ sets proxy_read_timeout higher), or the user would see a gateway error and not know
# what became of the change. What is left over when the time is up is done by the settle loop.


def sync_dir(path: str) -> None:
    """Make a rename in the file's directory survive a crash of the host. Some file systems cannot
    sync a directory; the file itself is synced already."""
    try:
        fd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError as exc:
        log.debug("cannot sync the directory of %s: %s", path, exc)
    finally:
        os.close(fd)


def write_text(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def read_text(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="") as fh:
            return fh.read()
    except (FileNotFoundError, IsADirectoryError):
        return ""
