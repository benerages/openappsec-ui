"""Client for open-appsec's local tuning service (smartsync-tuning)."""

from __future__ import annotations

import csv
import io
import uuid
from typing import Any
from urllib.parse import quote

import httpx

from .config import Settings

DECISIONS = ("benign", "malicious", "dismiss")
TIMEOUT_SECONDS = 10.0


class TuningUnavailable(Exception):
    """The tuning service could not be reached or gave an unusable answer."""


class TuningClient:
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._base = settings.tuning_url.rstrip("/")
        self._tenant = settings.tuning_tenant
        self._transport = transport

    def _url(self, asset: str, suffix: str) -> str:
        return f"{self._base}/api/v2/assets/{quote(asset, safe='')}/{suffix}"

    def _headers(self) -> dict[str, str]:
        headers = {"X-Correlation-Id": str(uuid.uuid4())}
        if self._tenant:
            headers["X-Tenant-Id"] = self._tenant
        return headers

    async def _request(self, method: str, url: str, **kwargs: Any) -> httpx.Response | None:
        """Send a request; None for 404, TuningUnavailable for anything unusable."""
        try:
            async with httpx.AsyncClient(transport=self._transport, timeout=TIMEOUT_SECONDS) as client:
                response = await client.request(method, url, headers=self._headers(), **kwargs)
        except httpx.TimeoutException as exc:
            raise TuningUnavailable("no answer within 10 s") from exc
        except httpx.HTTPError as exc:
            raise TuningUnavailable(str(exc) or exc.__class__.__name__) from exc
        if response.status_code == 404:
            return None
        if not response.is_success:
            text = response.text.strip()[:200]
            raise TuningUnavailable(f"HTTP {response.status_code}{': ' + text if text else ''}")
        return response

    async def _json(self, asset: str, suffix: str) -> Any:
        response = await self._request("GET", self._url(asset, suffix))
        if response is None:
            return None
        try:
            return response.json()
        except ValueError as exc:
            raise TuningUnavailable("answer is not JSON") from exc

    async def stats(self, asset: str) -> dict | None:
        body = await self._json(asset, "statistics")
        if body is None:
            return None
        if not isinstance(body, dict) or not isinstance(body.get("statistics"), dict):
            raise TuningUnavailable("unexpected statistics format")
        return body["statistics"]

    async def _list(self, asset: str, suffix: str) -> list[dict]:
        """The service wraps both lists in {"tuningEvents": [...]}; the list can be null."""
        body = await self._json(asset, suffix)
        if body is None:
            return []
        if not isinstance(body, dict) or "tuningEvents" not in body:
            raise TuningUnavailable("unexpected list format")
        items = body["tuningEvents"]
        if items is None:
            return []
        if not isinstance(items, list):
            raise TuningUnavailable("unexpected list format")
        return [item for item in items if isinstance(item, dict)]

    async def suggestions(self, asset: str) -> list[dict]:
        return [s for s in await self._list(asset, "tuning") if s.get("decision") == "undecided"]

    async def reviewed(self, asset: str) -> list[dict]:
        return await self._list(asset, "tuning/review")

    async def logs(self, asset: str, tuning_id: str) -> list[dict[str, str]]:
        response = await self._request("GET", self._url(asset, "logs"), params={"id": tuning_id})
        if response is None:
            return []
        try:
            return list(csv.DictReader(io.StringIO(response.text)))
        except csv.Error as exc:
            raise TuningUnavailable(f"logs are not readable CSV: {exc}") from exc

    async def decide(self, asset: str, event: dict, decision: str) -> None:
        if decision not in DECISIONS:
            raise ValueError(f"decision must be one of {', '.join(DECISIONS)}")
        response = await self._request("POST", self._url(asset, "tuning"), json=[{**event, "decision": decision}])
        if response is None:
            raise TuningUnavailable("suggestion not found (HTTP 404)")
