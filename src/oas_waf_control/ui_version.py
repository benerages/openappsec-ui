"""The version of this UI, and whether there is a newer release of OAS WAF. All of its images have one version."""

from __future__ import annotations

import json
import re
from typing import Any

import httpx

import oas_waf_control

from .config import Settings
from .db import Store
from .releases import ReleaseCheck, Version

REPOSITORY = "oas-waf/oas-waf"
RELEASES = f"https://api.github.com/repos/{REPOSITORY}/releases?per_page=30"
RELEASE_PAGE = f"https://github.com/{REPOSITORY}/releases/tag/v"
STATE = "oas_releases"
_VERSION = re.compile(r"(\d{1,4})\.(\d{1,4})\.(\d{1,4})(?:-rc\.(\d{1,4}))?", re.ASCII)
_FINAL = 10_000  # in the place of the number of a release candidate, behind all of them


def _version(text: str) -> Version | None:
    m = _VERSION.fullmatch(text)
    return (int(m[1]), int(m[2]), int(m[3]), int(m[4]) if m[4] else _FINAL) if m else None


def _written(version: Version) -> str:
    *numbers, candidate = version
    return ".".join(map(str, numbers)) + ("" if candidate == _FINAL else f"-rc.{candidate}")


class UiUpdateCheck(ReleaseCheck):
    url, site, state = RELEASES, "github.com", STATE

    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__(settings.update_check, transport)

    def parse(self, page: str) -> list[Version]:
        try:
            tags = [release["tag_name"] for release in json.loads(page) if not release.get("draft")]
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            return []
        found = (_version(tag.removeprefix("v")) for tag in tags if isinstance(tag, str))
        return [version for version in found if version]

    def status(self, store: Store) -> dict[str, Any]:
        """For the menu and the settings page. The addresses are put together here, never taken from the
        answer. A release candidate is announced only to those who run one."""
        name = oas_waf_control.__version__
        current = _version(name)
        checked, available = self.stored(store) if self.enabled else (0.0, [])
        if current and current[-1] == _FINAL:
            available = [version for version in available if version[-1] == _FINAL]
        newest = _written(max(available)) if current and available and max(available) > current else ""
        return {
            "running": name,
            "notes": RELEASE_PAGE + name,
            "newest": newest,
            "newest_notes": RELEASE_PAGE + newest if newest else "",
            "enabled": self.enabled,
            "checked": checked,
            "error": self.error,
        }
