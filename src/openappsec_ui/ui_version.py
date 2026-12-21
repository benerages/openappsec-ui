"""The version of this UI, and whether GitHub has a newer release of it."""

from __future__ import annotations

import json
import re
from typing import Any

import httpx

import openappsec_ui

from .config import Settings
from .db import Store
from .releases import ReleaseCheck, Version, dotted

LATEST = "https://api.github.com/repos/benerages/openappsec-ui/releases/latest"
RELEASE_PAGE = "https://github.com/benerages/openappsec-ui/releases/tag/v"
STATE = "ui_releases"
_VERSION = re.compile(r"(\d{1,4})\.(\d{1,4})\.(\d{1,4})", re.ASCII)


def _version(text: str) -> Version | None:
    m = _VERSION.fullmatch(text)
    return (int(m[1]), int(m[2]), int(m[3])) if m else None


class UiUpdateCheck(ReleaseCheck):
    url, site, state = LATEST, "github.com", STATE

    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__(settings.update_check, transport)

    def parse(self, page: str) -> list[Version]:
        try:
            tag = json.loads(page)["tag_name"]
        except (ValueError, TypeError, KeyError, RecursionError):
            return []
        version = _version(tag.removeprefix("v")) if isinstance(tag, str) else None
        return [version] if version else []

    def status(self, store: Store) -> dict[str, Any]:
        """For the menu and the settings page. The addresses are put together here, never taken from the
        answer."""
        name = openappsec_ui.__version__
        current = _version(name)
        checked, available = self.stored(store) if self.enabled else (0.0, [])
        newest = dotted(max(available)) if current and available and max(available) > current else ""
        return {
            "running": name,
            "notes": RELEASE_PAGE + name,
            "newest": newest,
            "newest_notes": RELEASE_PAGE + newest if newest else "",
            "enabled": self.enabled,
            "checked": checked,
            "error": self.error,
        }
