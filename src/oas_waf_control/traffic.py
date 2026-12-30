"""Traffic counts from nginx access logs (one `<site>.access.log` per site, combined format)."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import sqlite3
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from .config import Settings
from .db import Store, slot_of
from .site_asker import is_question, known_mark
from .site_health import PREFIX, Answers, read_answers
from .threads import in_thread

log = logging.getLogger(__name__)

CHUNK_BYTES = 4 * 1024 * 1024  # per file and poll, so a large first read does not block for long
POLL_SECONDS = 15
TAIL_BYTES = 64 * 1024  # what tells how a site is whose lines were counted before
HEAD_BYTES = 256  # the start of a file, to notice one that was truncated and grew again

LOG_SUFFIX = ".access.log"

# combined: addr - user [time] "request" status bytes "referer" "agent"; only the first four matter
# the user may contain "[", so the time is matched by its shape
_LINE = re.compile(r'^(\S+) \S+ .*?\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\] "(?:[^"\\]|\\.)*" (\d{3}) ')


def site_of(filename: str) -> str | None:
    """The site an access log belongs to, None for any other file."""
    if not filename.endswith(LOG_SUFFIX):
        return None
    site = filename[: -len(LOG_SUFFIX)]
    return site or None


def parse_access_line(line: str) -> tuple[str, datetime, int] | None:
    """(client address, time in UTC, status) of a combined-format line, None if it is not one."""
    m = _LINE.match(line)
    if not m:
        return None
    try:
        when = datetime.strptime(m.group(2), "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC)
    except ValueError:
        return None
    return m.group(1), when, int(m.group(3))


# what the follower says about itself when nothing is wrong
READING = "reading"
NO_LOGS = "no <site>.access.log files in the log directory"


class AccessLogFollower:
    """Counts the lines of every `<site>.access.log` in OAS_CONTROL_NGINX_LOG_DIR into the traffic table.
    Per file the inode and the read position are kept in the state table; a new inode or a file
    shorter than the position (rotation, truncation) is read again from the start, and so is a file
    whose first bytes changed (truncated and grown past the old position between two polls)."""

    def __init__(self, settings: Settings, store: Store, now: Callable[[], datetime] | None = None) -> None:
        self.settings = settings
        self.store = store
        # the last status, also when it could not be stored (the dashboard prefers this one)
        self.status: str | None = None
        self._now = now or (lambda: datetime.now(UTC))
        self._own = ""  # what is in the lines of the questions that Control asks itself

    def poll_once(self) -> bool:
        """Read what is new; True when a file has more to read right away."""
        directory = self.settings.nginx_log_dir
        try:
            names = sorted(os.listdir(directory))
        except OSError as exc:
            self._set_status(f"log directory not readable: {exc.strerror or exc}")
            return False
        cutoff = self._now() - timedelta(days=self.settings.retention_days)
        more = False
        self._own = known_mark(self.store)
        problems, found = [], 0
        for name in names:
            site = site_of(name)
            if site is None:
                continue
            found += 1
            try:
                more = self._read(os.path.join(directory, name), site, cutoff) or more
            except FileNotFoundError:
                continue  # removed since the listing; a new one is read at the next poll
            except OSError as exc:
                log.warning("cannot read %s: %s", name, exc)
                problems.append(f"cannot read {name}: {exc.strerror or exc}")
            except sqlite3.Error as exc:  # the next poll reads the same lines again
                log.warning("cannot count %s: %s", name, exc, exc_info=True)
                problems.append(f"cannot count {name}: {exc}")
        if problems:
            status = "; ".join(problems)
        elif not found:
            status = NO_LOGS
        else:
            status = READING
        self._set_status(status)
        return more

    def _set_status(self, status: str) -> None:
        self.status = status
        try:
            self.store.set_state("traffic_status", status)
        except sqlite3.Error as exc:  # e.g. a full disk: the dashboard reads self.status
            log.warning("cannot store the traffic status: %s", exc)

    def _read(self, path: str, site: str, cutoff: datetime) -> bool:
        key = f"accesslog:{os.path.basename(path)}"
        with open(path, "rb") as fh:
            st = os.fstat(fh.fileno())
            inode, offset, head = _position(self.store.get_state(key))
            # the start of the file is read before the lines and compared again after them, so the
            # lines counted and the fingerprint stored with the new position come from the same file
            prefix = _start(fh, offset)
            if inode != st.st_ino or st.st_size < offset or (offset and head and _fingerprint(prefix) != head):
                offset, prefix = 0, b""
            noted = self.store.get_state(PREFIX + site)
            if offset and not noted:  # counted by a version that did not note the answers
                self.store.set_state(PREFIX + site, self._from_the_end(fh, offset).dump())
            if st.st_size == offset:
                return False
            fh.seek(offset)
            data = fh.read(CHUNK_BYTES)
            end = data.rfind(b"\n") + 1
            if end == 0:
                if len(data) < CHUNK_BYTES:
                    return False  # a line still being written
                end = len(data)  # one line longer than a chunk: read on; its start is counted if it parses
            if offset and _start(fh, offset) != prefix:
                return True  # replaced while reading: count nothing, the next poll starts it over
            new_head = _fingerprint((prefix + data[:end])[:HEAD_BYTES])  # what the next poll compares
        counts: dict[tuple[str, str, str], tuple[int, int, int]] = {}
        answers: list[tuple[datetime, int]] = []
        slots: Counter[str] = Counter()
        hours: dict[str, list[int]] = {}
        for text in data[:end].decode("utf-8", "replace").splitlines():
            parsed = parse_access_line(text)
            if parsed is None or parsed[1] < cutoff or is_question(text, self._own):
                continue
            ip, when, status = parsed
            answers.append((when, status))
            slots[slot_of(when)] += 1
            bucket = (when.strftime("%Y-%m-%dT%H"), site, ip)
            n, n4, n5 = counts.get(bucket, (0, 0, 0))
            counts[bucket] = (n + 1, n4 + (400 <= status < 500), n5 + (status >= 500))
        with self.store.answers_lock:
            known = Answers.load(self.store.get_state(PREFIX + site))
            kept = read_answers(answers, known, self._now(), hours).dump()
            # with the position in one step, so that no line is noted twice
            self.store.add_traffic(
                counts,
                {key: f"{st.st_ino}:{offset + end}:{new_head}", PREFIX + site: kept},
                slots,
                {(hour, site): row for hour, row in hours.items()},
            )
        return offset + end < st.st_size

    def _from_the_end(self, fh, offset: int) -> Answers:
        """What the last lines before the read position say."""
        fh.seek(max(0, offset - TAIL_BYTES))
        lines = fh.read(min(offset, TAIL_BYTES)).decode("utf-8", "replace").splitlines()
        parsed = [
            found
            for text in lines
            if not is_question(text, self._own) and (found := parse_access_line(text)) is not None
        ]
        return read_answers([(when, status) for _ip, when, status in parsed], Answers(), self._now())

    async def run(self) -> None:
        while True:
            try:
                more = await in_thread(self.poll_once)
            except Exception as exc:  # keep the loop alive
                log.exception("reading access logs failed")
                self.status = f"reading access logs failed: {exc}"
                more = False
            await asyncio.sleep(0 if more else POLL_SECONDS)


def _start(fh, limit: int) -> bytes:
    """The first bytes of the file, at most HEAD_BYTES and at most up to `limit`."""
    fh.seek(0)
    return fh.read(min(HEAD_BYTES, limit))


def _fingerprint(start: bytes) -> str:
    return hashlib.sha256(start).hexdigest()[:16]


def _position(value: str | None) -> tuple[int, int, str]:
    """inode, read position and fingerprint of the file start from the state value."""
    parts = (value or "").split(":")
    try:
        return int(parts[0]), int(parts[1]), parts[2] if len(parts) > 2 else ""
    except (ValueError, IndexError):
        return -1, 0, ""
