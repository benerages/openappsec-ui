"""Whether nginx.org offers a newer nginx than the one that runs.

The watcher in the nginx container writes the running version into the UI's directory. nginx.org's
download page names the newest release of every branch; it is read twice a day, and nothing about
this installation is sent."""

from __future__ import annotations

import json
import logging
import os
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass

import httpx

from .access_lists import read_file
from .config import Settings
from .db import Store
from .threads import in_thread

log = logging.getLogger(__name__)

VERSION_FILE = ".nginx-version"
DOWNLOAD_PAGE = "https://nginx.org/en/download.html"
STATE = "nginx_releases"
CHECK_SECONDS = 12 * 3600
RETRY_SECONDS = 3600
TIMEOUT_SECONDS = 10.0
MAX_PAGE = 1024 * 1024
# a build of a distribution ("nginx/1.24.0 (Ubuntu)") gets its fixes under the same number, and
# other servers (openresty) count differently: no comparison for those
_RUNNING = re.compile(r"nginx/(\d{1,4})\.(\d{1,4})\.(\d{1,4})", re.ASCII)
_RELEASE = re.compile(r"nginx-(\d{1,4})\.(\d{1,4})\.(\d{1,4})\.tar\.gz", re.ASCII)

Version = tuple[int, int, int]


def dotted(version: Version) -> str:
    return ".".join(map(str, version))


def running(directory: str) -> tuple[str, Version | None]:
    """What the watcher says nginx calls itself ("" if it says nothing), and the version to compare."""
    text = (read_file(os.path.join(directory, VERSION_FILE)) or "").strip()[:80]
    m = _RUNNING.fullmatch(text)
    return text, (int(m[1]), int(m[2]), int(m[3])) if m else None


def releases(page: str) -> list[Version]:
    return sorted({(int(a), int(b), int(c)) for a, b, c in _RELEASE.findall(page)})


@dataclass(frozen=True)
class Update:
    version: str
    branch: bool  # another branch than the one that runs
    changes: str  # where nginx.org lists what changed


def updates(current: Version, available: Iterable[Version]) -> list[Update]:
    """The newest release of the running branch, and the newest branch of its kind: stable ones have
    an even second number, mainline ones an odd one."""
    kind = [v for v in available if v[0] == current[0] and v[1] % 2 == current[1] % 2 and v > current]
    same = [v for v in kind if v[1] == current[1]]
    newer = [v for v in kind if v[1] > current[1]]
    found = []
    for versions, branch in ((same, False), (newer, True)):
        if versions:
            v = max(versions)
            suffix = f"-{v[0]}.{v[1]}" if v[1] % 2 == 0 else ""
            found.append(Update(dotted(v), branch, f"https://nginx.org/en/CHANGES{suffix}"))
    return found


class UpdateCheck:
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._dir = settings.proxy_conf_dir if settings.nginx_update_check else ""
        self._transport = transport
        self._tried: float | None = None
        self.error = ""  # why the last attempt failed, "" if it worked

    @property
    def failed(self) -> bool:
        return bool(self.error)

    @property
    def enabled(self) -> bool:
        return bool(self._dir)

    @staticmethod
    def _stored(store: Store) -> tuple[float, list[Version]]:
        """When the page was last read, and the releases it named."""
        try:
            data = json.loads(store.get_state(STATE) or "")
            found = [(int(a), int(b), int(c)) for a, b, c in data["releases"]]
            return float(data["checked"]), found
        except (ValueError, TypeError, KeyError):
            return 0.0, []

    def due(self, store: Store) -> bool:
        if not self.enabled or running(self._dir)[1] is None:
            return False
        if self._tried is not None and time.monotonic() - self._tried < RETRY_SECONDS:
            return False
        return not 0 <= time.time() - self._stored(store)[0] < CHECK_SECONDS

    async def fetch(self, store: Store) -> None:
        """Read the download page and keep what it names. Without an answer, the last one stays."""
        self._tried = time.monotonic()
        error = await self._read(store)
        self.error = error
        if error:
            log.warning("checking nginx.org for new releases: %s", error)

    async def _read(self, store: Store) -> str:
        body = b""
        try:
            async with (
                httpx.AsyncClient(transport=self._transport, timeout=TIMEOUT_SECONDS) as client,
                client.stream("GET", DOWNLOAD_PAGE, headers={"User-Agent": "openappsec-ui"}) as response,
            ):
                if response.status_code != 200:
                    return f"HTTP {response.status_code}"
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_PAGE:
                        return "the page is larger than expected"
        except httpx.HTTPError as exc:
            return f"{exc.__class__.__name__}: {exc}" if str(exc) else exc.__class__.__name__
        found = releases(body.decode("utf-8", "replace"))
        if not found:
            return "the page names no releases"
        await in_thread(store.set_state, STATE, json.dumps({"checked": time.time(), "releases": found}))
        return ""

    def status(self, store: Store) -> dict | None:
        """For the page: None if the watcher does not say what runs."""
        name, current = running(self._dir) if self.enabled else ("", None)
        if not name:
            return None
        checked, available = self._stored(store)
        return {
            "running": dotted(current) if current else name,
            "name": name.replace("/", " ", 1),
            "comparable": current is not None,
            "checked": checked,
            "failed": self.failed,
            "error": self.error,
            "updates": updates(current, available) if current else [],
        }
