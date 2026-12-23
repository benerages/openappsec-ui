"""Whether nginx.org offers a newer nginx than the one that runs.

The watcher in the nginx container writes the running version into the UI's directory. nginx.org's
download page names the newest release of every branch; it is read twice a day, and nothing about
this installation is sent."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from dataclasses import dataclass

import httpx

from .config import Settings
from .db import Store
from .releases import ReleaseCheck, Version, dotted
from .textfiles import read_file

VERSION_FILE = ".nginx-version"
DOWNLOAD_PAGE = "https://nginx.org/en/download.html"
STATE = "nginx_releases"
# a build of a distribution ("nginx/1.24.0 (Ubuntu)") gets its fixes under the same number, and
# other servers (openresty) count differently: no comparison for those
_RUNNING = re.compile(r"nginx/(\d{1,4})\.(\d{1,4})\.(\d{1,4})", re.ASCII)
_RELEASE = re.compile(r"nginx-(\d{1,4})\.(\d{1,4})\.(\d{1,4})\.tar\.gz", re.ASCII)


def running(directory: str) -> tuple[str, Version | None]:
    """What the watcher says nginx calls itself ("" if it says nothing), and the version to compare."""
    text = (read_file(os.path.join(directory, VERSION_FILE), max_size=256) or "").strip()[:80]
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


def newest_stable(available: Iterable[Version]) -> Version | None:
    return max((v for v in available if v[1] % 2 == 0), default=None)


class UpdateCheck(ReleaseCheck):
    url, site, state = DOWNLOAD_PAGE, "nginx.org", STATE

    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._dir = settings.proxy_conf_dir if settings.nginx_update_check else ""
        super().__init__(bool(self._dir), transport)

    def parse(self, page: str) -> list[Version]:
        return releases(page)

    def wanted(self) -> bool:
        return self.enabled and running(self._dir)[1] is not None

    def status(self, store: Store) -> dict | None:
        """For the page: None if the watcher does not say what runs."""
        name, current = running(self._dir) if self.enabled else ("", None)
        if not name:
            return None
        checked, available = self.stored(store) if current else (0.0, [])
        stable = newest_stable(available)
        return {
            "running": dotted(current) if current else name,
            "name": name.replace("/", " ", 1),
            "comparable": current is not None,
            "checked": checked,
            "failed": current is not None and self.failed,
            "error": self.error,
            "updates": updates(current, available) if current else [],
            "stable": dotted(stable) if stable else "",
            # also right after an update, when the last answer does not name this version yet
            "is_stable": bool(current and stable and current[1] % 2 == 0 and current >= stable),
        }
