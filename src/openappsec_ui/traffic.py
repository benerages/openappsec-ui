"""Traffic counts from nginx access logs (one `<site>.access.log` per site, combined format)."""

from __future__ import annotations

import asyncio
import logging
import os
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from .config import Settings
from .db import Store

log = logging.getLogger(__name__)

CHUNK_BYTES = 4 * 1024 * 1024  # per file and poll, so a large first read does not block for long
POLL_SECONDS = 15

LOG_SUFFIX = ".access.log"

# combined: addr - user [time] "request" status bytes "referer" "agent"; only the first four matter
_LINE = re.compile(r'^(\S+) \S+ .*?\[([^\]]+)\] "(?:[^"\\]|\\.)*" (\d{3}) ')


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


class AccessLogFollower:
    """Counts the lines of every `<site>.access.log` in NGINX_LOG_DIR into the traffic table.
    Per file the inode and the read position are kept in the state table; a new inode or a file
    shorter than the position (rotation, truncation) is read again from the start."""

    def __init__(self, settings: Settings, store: Store, now: Callable[[], datetime] | None = None) -> None:
        self.settings = settings
        self.store = store
        self._now = now or (lambda: datetime.now(UTC))

    def poll_once(self) -> bool:
        """Read what is new; True when a file has more to read right away."""
        directory = self.settings.nginx_log_dir
        try:
            names = sorted(os.listdir(directory))
        except OSError as exc:
            self.store.set_state("traffic_status", f"log directory not readable: {exc.strerror or exc}")
            return False
        cutoff = self._now() - timedelta(days=self.settings.retention_days)
        more = False
        for name in names:
            site = site_of(name)
            if site is None:
                continue
            try:
                more = self._read(os.path.join(directory, name), site, cutoff) or more
            except OSError as exc:
                log.warning("cannot read %s: %s", name, exc)
        self.store.set_state("traffic_status", "reading")
        return more

    def _read(self, path: str, site: str, cutoff: datetime) -> bool:
        key = f"accesslog:{os.path.basename(path)}"
        with open(path, "rb") as fh:
            st = os.fstat(fh.fileno())
            inode, offset = _position(self.store.get_state(key))
            if inode != st.st_ino or st.st_size < offset:
                offset = 0
            if st.st_size == offset:
                return False
            fh.seek(offset)
            data = fh.read(CHUNK_BYTES)
        end = data.rfind(b"\n") + 1
        if end == 0:
            if len(data) < CHUNK_BYTES:
                return False  # a line still being written
            end = len(data)  # one line longer than a chunk: skip it
        counts: dict[tuple[str, str, str], tuple[int, int, int]] = {}
        for text in data[:end].decode("utf-8", "replace").splitlines():
            parsed = parse_access_line(text)
            if parsed is None or parsed[1] < cutoff:
                continue
            ip, when, status = parsed
            bucket = (when.strftime("%Y-%m-%dT%H"), site, ip)
            n, n4, n5 = counts.get(bucket, (0, 0, 0))
            counts[bucket] = (n + 1, n4 + (400 <= status < 500), n5 + (status >= 500))
        self.store.add_traffic(counts, {key: f"{st.st_ino}:{offset + end}"})
        return offset + end < st.st_size

    async def run(self) -> None:
        while True:
            try:
                more = await asyncio.to_thread(self.poll_once)
            except Exception:  # noqa: BLE001 - keep the loop alive
                log.exception("reading access logs failed")
                more = False
            await asyncio.sleep(0 if more else POLL_SECONDS)


def _position(value: str | None) -> tuple[int, int]:
    try:
        inode, offset = (value or "").split(":")
        return int(inode), int(offset)
    except ValueError:
        return -1, 0
