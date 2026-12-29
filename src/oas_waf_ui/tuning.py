"""Client for the suggestions of the learning service, the role "tuning" of oas-learnd."""

from __future__ import annotations

import asyncio
import csv
import io
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from .config import Settings

DECISIONS = ("benign", "malicious", "dismiss")
REOPEN = "undecided"  # undoes a decision: the suggestion is open again
TIMEOUT_SECONDS = 10.0
MAX_LOG_ROWS = 500  # requests behind a suggestion shown at most
MAX_LOG_BYTES = 4 * 1024 * 1024


class TuningUnavailable(Exception):
    """The learning service could not be reached or gave an unusable answer."""


@dataclass
class TuningLogs:
    rows: list[dict[str, str]]
    cut: bool  # the service had more than MAX_LOG_ROWS rows or MAX_LOG_BYTES


@contextmanager
def _unavailable() -> Iterator[None]:
    """Turn a failed request into TuningUnavailable."""
    try:
        yield
    except httpx.TimeoutException as exc:
        raise TuningUnavailable(f"no answer within {TIMEOUT_SECONDS:g} s") from exc
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        raise TuningUnavailable(str(exc) or exc.__class__.__name__) from exc


class TuningClient:
    """One HTTP client for all requests, so connections are reused; aclose() ends it."""

    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._base = settings.tuning_url.rstrip("/")
        self._tenant = settings.tuning_tenant
        self._transport = transport
        self._client: httpx.AsyncClient | None = None

    @property
    def configured(self) -> bool:
        """The service is optional: the agent also learns alone, then there are no suggestions."""
        return bool(self._base)

    def _http(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(transport=self._transport, timeout=TIMEOUT_SECONDS)
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _url(self, asset: str, suffix: str) -> str:
        return f"{self._base}/api/v2/assets/{quote(asset, safe='')}/{suffix}"

    def _headers(self) -> dict[str, str]:
        headers = {"X-Correlation-Id": str(uuid.uuid4())}
        if self._tenant:
            headers["X-Tenant-Id"] = self._tenant
        return headers

    async def _request(self, method: str, url: str, **kwargs: Any) -> httpx.Response | None:
        """Send a request; None for 404, TuningUnavailable for anything unusable."""
        with _unavailable():
            response = await self._http().request(method, url, headers=self._headers(), **kwargs)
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

    async def ping(self, asset: str = "Any", timeout: float = 2.5) -> tuple[bool, str]:
        """Check whether the learning service responds. Both 2xx and 404 (asset not learned yet)
        mean the service itself is up and answering."""
        try:
            response = await self._http().get(
                self._url(asset, "statistics"),
                headers=self._headers(),
                timeout=timeout,
            )
        except httpx.TimeoutException:
            return False, f"no answer within {timeout:g} s"
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            return False, str(exc) or exc.__class__.__name__
        if response.is_success or response.status_code == 404:
            return True, ""
        text = response.text.strip()[:160]
        return False, f"HTTP {response.status_code}{': ' + text if text else ''}"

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

    async def logs(self, asset: str, tuning_id: str) -> TuningLogs:
        """The requests behind a suggestion (CSV), at most MAX_LOG_ROWS of them, read as a stream of
        at most MAX_LOG_BYTES."""
        body, cut, encoding = bytearray(), False, "utf-8"
        with _unavailable():
            async with self._http().stream(
                "GET", self._url(asset, "logs"), headers=self._headers(), params={"id": tuning_id}
            ) as response:
                if response.status_code == 404:
                    return TuningLogs([], False)
                if not response.is_success:
                    text = (await response.aread())[:200].decode("utf-8", "replace").strip()
                    raise TuningUnavailable(f"HTTP {response.status_code}{': ' + text if text else ''}")
                encoding = response.encoding or encoding
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_LOG_BYTES:
                        cut = True
                        del body[MAX_LOG_BYTES:]
                        del body[body.rfind(b"\n") + 1 :]  # no half line
                        break
        rows: list[dict[str, str]] = []
        try:
            for row in csv.DictReader(io.StringIO(body.decode(encoding, "replace"))):
                if len(rows) == MAX_LOG_ROWS:
                    cut = True
                    break
                rows.append(row)
        except csv.Error as exc:
            raise TuningUnavailable(f"logs are not readable CSV: {exc}") from exc
        return TuningLogs(rows, cut)

    async def decide(self, asset: str, event: dict, decision: str) -> None:
        """Decide on `event`. The service matches it to an open suggestion or an earlier decision by
        id, or by eventType and eventTitle; an earlier decision is replaced, REOPEN undoes it."""
        if decision not in (*DECISIONS, REOPEN):
            raise ValueError(f"decision must be one of {', '.join((*DECISIONS, REOPEN))}")
        response = await self._request("POST", self._url(asset, "tuning"), json=[{**event, "decision": decision}])
        if response is None:
            raise TuningUnavailable("suggestion not found (HTTP 404)")


STATS_PARALLEL = 4  # statistics requests at a time, so a long rule list does not flood the learning service


async def stats_by_rule(
    tuning: TuningClient, rules: list[str], seconds: float
) -> dict[str, dict | None | BaseException]:
    """Learning statistics per rule; an exception for a rule without an answer in time. None of them
    without a learning service."""
    if not tuning.configured:
        return {}
    limit = asyncio.Semaphore(STATS_PARALLEL)

    async def limited(rule: str):
        async with limit:
            return await tuning.stats(rule)

    async def ask(rule: str):
        return await asyncio.wait_for(limited(rule), seconds)  # the wait for a turn counts too

    results = await asyncio.gather(*(ask(r) for r in rules), return_exceptions=True)
    return dict(zip(rules, results, strict=True))
