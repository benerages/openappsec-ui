"""The country of a source address, from a MaxMind DB file (GEOIP_DB).

The agent's events carry no country, so the UI looks it up itself, in a local file only: no
address leaves the host. Any MaxMind DB file with a "country" or "registered_country" record
works, such as GeoLite2 Country or City (also the copy CrowdSec keeps) or DB-IP's IP to Country
Lite. The file is read into memory: an update that rewrites it in place cannot break a lookup,
and a new file is picked up within CHECK_SECONDS."""

from __future__ import annotations

import ipaddress
import os
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime

import maxminddb

CHECK_SECONDS = 60.0  # how often the file is checked for a new version
CACHE_SIZE = 4096  # answers kept; the cache starts over when full

# credit some databases ask for wherever their data is shown, by the start of their type
CREDITS = (
    ("GeoLite2", "This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com."),
    ("GeoIP2", "Country data from MaxMind GeoIP2 (https://www.maxmind.com)."),
    ("DBIP", "IP Geolocation by DB-IP (https://db-ip.com), licensed under CC BY 4.0."),
)


def _now() -> float:
    return time.monotonic()


@dataclass(frozen=True)
class Country:
    code: str  # ISO 3166-1 alpha-2, such as CH
    name: str  # English name; the code if the file has none


def _country(record: object) -> Country | None:
    if not isinstance(record, dict):
        return None
    for key in ("country", "registered_country"):
        entry = record.get(key)
        if not isinstance(entry, dict):
            continue
        code = entry.get("iso_code")
        if not isinstance(code, str) or not code:
            continue
        names = entry.get("names")
        name = names.get("en") if isinstance(names, dict) else None
        return Country(code, name if isinstance(name, str) and name else code)
    return None


class GeoIP:
    """Country lookups in the file at `path`; without a path every lookup gives None. Safe to
    use from several threads."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._reader: maxminddb.Reader | None = None
        self._stamp: tuple[int, int, int] | None = None  # mtime, size and inode of the file read
        self._checked: float | None = None
        self._error = ""
        self._cache: dict[str, Country | None] = {}

    @property
    def enabled(self) -> bool:
        return bool(self.path)

    def _refresh(self) -> None:
        """Read the file again if it changed; at most every CHECK_SECONDS. A file that cannot be
        read keeps the last good one in use and is tried again at the next check."""
        now = _now()
        if self._checked is not None and now - self._checked < CHECK_SECONDS:
            return
        self._checked = now
        try:
            st = os.stat(self.path)
        except OSError as exc:
            self._error = f"{self.path} cannot be read: {exc.strerror or exc}"
            return
        stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
        if stamp == self._stamp:
            return
        try:
            reader = maxminddb.open_database(self.path, maxminddb.MODE_MEMORY)
        except (OSError, ValueError, RuntimeError) as exc:  # InvalidDatabaseError is a RuntimeError
            self._error = f"{self.path} is not a readable MaxMind DB file: {exc}"
            return
        old, self._reader, self._stamp, self._error = self._reader, reader, stamp, ""
        self._cache.clear()
        if old is not None:
            old.close()

    def _lookup(self, ip: str) -> Country | None:
        if self._reader is None:
            return None
        try:
            address = ipaddress.ip_address(ip)
            record = self._reader.get(address)
        except ValueError:  # not an address, or IPv6 in a file with IPv4 only
            return None
        return _country(record)

    def country(self, ip: str) -> Country | None:
        if not self.path or not ip:
            return None
        with self._lock:
            self._refresh()
            if ip in self._cache:
                return self._cache[ip]
            found = self._lookup(ip)
            if len(self._cache) >= CACHE_SIZE:
                self._cache.clear()
            self._cache[ip] = found
            return found

    def status(self) -> dict:
        """What the settings page says: the file, its type and build day, the credit it asks for,
        and why it cannot be read."""
        if not self.path:
            return {"enabled": False}
        with self._lock:
            self._refresh()
            meta = self._reader.metadata() if self._reader is not None else None
            kind = str(meta.database_type) if meta else ""
            built = datetime.fromtimestamp(meta.build_epoch, UTC).date().isoformat() if meta else ""
            return {
                "enabled": True,
                "path": self.path,
                "error": self._error,
                "type": kind,
                "built": built,
                "credit": next((text for start, text in CREDITS if kind.startswith(start)), ""),
            }
