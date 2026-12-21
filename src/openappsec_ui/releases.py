"""Asking a public web page twice a day which releases of a program there are."""

from __future__ import annotations

import json
import logging
import time

import httpx

from .db import Store
from .threads import in_thread

log = logging.getLogger(__name__)

CHECK_SECONDS = 12 * 3600
RETRY_SECONDS = 3600
TIMEOUT_SECONDS = 10.0
MAX_PAGE = 1024 * 1024

Version = tuple[int, int, int]


def dotted(version: Version) -> str:
    return ".".join(map(str, version))


class ReleaseCheck:
    """Reads the page when it is time and keeps the releases it names. Nothing about this installation
    is sent."""

    url: str
    site: str  # for the log
    state: str  # where the database keeps the last answer

    def __init__(self, enabled: bool, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.enabled = enabled
        self._transport = transport
        self._tried: float | None = None
        self.error = ""  # why the last attempt failed, "" if it worked

    def parse(self, page: str) -> list[Version]:
        raise NotImplementedError

    def wanted(self) -> bool:
        """Whether there is something to compare the releases with."""
        return self.enabled

    @property
    def failed(self) -> bool:
        return bool(self.error)

    def stored(self, store: Store) -> tuple[float, list[Version]]:
        """When the page was last read, and the releases it named."""
        try:
            data = json.loads(store.get_state(self.state) or "")
            found = [(int(a), int(b), int(c)) for a, b, c in data["releases"]]
            return float(data["checked"]), found
        except (ValueError, TypeError, KeyError):
            return 0.0, []

    def due(self, store: Store) -> bool:
        if not self.wanted():
            return False
        if self._tried is not None and time.monotonic() - self._tried < RETRY_SECONDS:
            return False
        return not 0 <= time.time() - self.stored(store)[0] < CHECK_SECONDS

    async def fetch(self, store: Store) -> None:
        """Read the page and keep what it names. Without an answer, the last one stays."""
        self._tried = time.monotonic()
        before, self.error = self.error, await self._read(store)
        if self.error and self.error != before:  # an installation without internet access says so once
            log.warning("checking %s for new releases: %s", self.site, self.error)

    async def _read(self, store: Store) -> str:
        body = b""
        try:
            async with (
                httpx.AsyncClient(transport=self._transport, timeout=TIMEOUT_SECONDS) as client,
                client.stream("GET", self.url, headers={"User-Agent": "openappsec-ui"}) as response,
            ):
                if response.status_code != 200:
                    return f"HTTP {response.status_code}"
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_PAGE:
                        return "the page is larger than expected"
        except httpx.HTTPError as exc:
            return f"{exc.__class__.__name__}: {exc}" if str(exc) else exc.__class__.__name__
        found = self.parse(body.decode("utf-8", "replace"))
        if not found:
            return "the page names no releases"
        await in_thread(store.set_state, self.state, json.dumps({"checked": time.time(), "releases": found}))
        return ""
