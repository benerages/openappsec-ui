"""Optional ban status of a source address from the CrowdSec local API."""

from __future__ import annotations

import time

import httpx

from .config import Settings

CACHE_SECONDS = 60
TIMEOUT_SECONDS = 5.0


class CrowdSecClient:
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._url = settings.crowdsec_lapi_url.rstrip("/")
        self._key = settings.crowdsec_bouncer_key
        self._transport = transport
        self._cache: dict[str, tuple[float, bool]] = {}

    @property
    def configured(self) -> bool:
        return bool(self._url and self._key)

    async def is_banned(self, ip: str) -> bool | None:
        """True/False from the LAPI; None when not configured or on any error."""
        if not self.configured or not ip:
            return None
        now = time.monotonic()
        hit = self._cache.get(ip)
        if hit and hit[0] > now:
            return hit[1]
        try:
            async with httpx.AsyncClient(transport=self._transport, timeout=TIMEOUT_SECONDS) as client:
                response = await client.get(f"{self._url}/v1/decisions", params={"ip": ip},
                                            headers={"X-Api-Key": self._key})
            if response.status_code != 200:
                return None
            decisions = response.json()
        except (httpx.HTTPError, ValueError):
            return None
        if decisions is not None and not isinstance(decisions, list):
            return None
        banned = any(isinstance(d, dict) and str(d.get("type", "")).lower() == "ban" for d in decisions or [])
        self._cache[ip] = (now + CACHE_SECONDS, banned)
        return banned
