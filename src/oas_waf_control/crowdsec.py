"""Optional ban status of a source address from the CrowdSec local API."""

from __future__ import annotations

import asyncio
import logging
import time

import httpx

from .config import Settings

log = logging.getLogger(__name__)

CACHE_SECONDS = 60
CACHE_SIZE = 4096  # addresses remembered at most
PARALLEL = 8  # requests to the local API at a time
TIMEOUT_SECONDS = 2.0  # it is close by, and a page waits for the answer
PAUSE_SECONDS = 30  # without questions after one that got no answer: a page has many addresses


class CrowdSecClient:
    """One HTTP client for all requests, so connections are reused; aclose() ends it. last_error says
    why the last request failed ("" after an answer); failures are logged once per CACHE_SECONDS."""

    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._url = settings.crowdsec_lapi_url.rstrip("/")
        self._key = settings.crowdsec_bouncer_key
        self._transport = transport
        self._cache: dict[str, tuple[float, bool]] = {}
        self._client: httpx.AsyncClient | None = None
        self._limit: asyncio.Semaphore | None = None
        self._logged = float("-inf")
        self._paused_until = float("-inf")
        self.last_error = ""

    @property
    def configured(self) -> bool:
        return bool(self._url and self._key)

    def _http(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(transport=self._transport, timeout=TIMEOUT_SECONDS)
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _failed(self, reason: str) -> None:
        self.last_error = reason
        now = time.monotonic()
        if now - self._logged >= CACHE_SECONDS:
            self._logged = now
            log.warning("CrowdSec local API: %s", reason)

    def _remember(self, ip: str, until: float, banned: bool, now: float) -> None:
        if len(self._cache) >= CACHE_SIZE:
            for key in [key for key, (expires, _b) in self._cache.items() if expires <= now]:
                del self._cache[key]
            while len(self._cache) >= CACHE_SIZE:  # all still valid: drop the oldest
                del self._cache[next(iter(self._cache))]
        self._cache.pop(ip, None)
        self._cache[ip] = (until, banned)

    async def is_banned(self, ip: str) -> bool | None:
        """True/False from the LAPI; None when not configured or on any error."""
        if not self.configured or not ip:
            return None
        now = time.monotonic()
        hit = self._cache.get(ip)
        if hit and hit[0] > now:
            return hit[1]
        if self._limit is None:
            self._limit = asyncio.Semaphore(PARALLEL)
        try:
            async with self._limit:
                if time.monotonic() < self._paused_until:
                    return None
                response = await self._http().get(
                    f"{self._url}/v1/decisions", params={"ip": ip}, headers={"X-Api-Key": self._key}
                )
            if response.status_code in (401, 403):
                self._failed(
                    f"the bouncer key was refused (HTTP {response.status_code}); check OAS_CONTROL_CROWDSEC_BOUNCER_KEY"
                )
                return None
            if response.status_code != 200:
                self._failed(f"HTTP {response.status_code}")
                return None
            decisions = response.json()
        except httpx.HTTPError as exc:
            self._paused_until = time.monotonic() + PAUSE_SECONDS
            self._failed(f"{exc.__class__.__name__}: {exc}" if str(exc) else exc.__class__.__name__)
            return None
        except ValueError:
            self._failed("the answer is not JSON")
            return None
        if decisions is not None and not isinstance(decisions, list):
            self._failed("unexpected answer")
            return None
        banned = any(isinstance(d, dict) and str(d.get("type", "")).lower() == "ban" for d in decisions or [])
        self.last_error = ""
        self._remember(ip, now + CACHE_SECONDS, banned, now)
        return banned
