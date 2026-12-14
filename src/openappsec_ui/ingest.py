"""Follow the agent container's logs through the (read-only) Docker API."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import sqlite3
import struct
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta

import httpx

from .config import Settings
from .db import Store
from .events import Event, PolicyLoaded, classify_line, parse_line
from .timefmt import normalize_ts, to_agent_ts

log = logging.getLogger(__name__)

HEARTBEAT_SECONDS = 30
MAX_BACKOFF_SECONDS = 60
INSPECT_TIMEOUT = httpx.Timeout(10.0)
STREAM_TIMEOUT = httpx.Timeout(10.0, read=None)  # the log stream may be idle for hours


def _utcnow() -> datetime:
    return datetime.now(UTC)


def docker_base_url(docker_host: str) -> str:
    if docker_host.startswith("tcp://"):
        return "http://" + docker_host[len("tcp://"):]
    return docker_host


class StreamDecoder:
    """Incrementally decode Docker log streams into text lines."""

    def __init__(self, tty: bool) -> None:
        self.tty = tty
        self._raw = b""
        self._text = b""

    def feed(self, chunk: bytes) -> list[str]:
        if self.tty:
            self._text += chunk
        else:
            self._raw += chunk
            while len(self._raw) >= 8:
                (length,) = struct.unpack(">L", self._raw[4:8])
                if len(self._raw) < 8 + length:
                    break
                self._text += self._raw[8 : 8 + length]
                self._raw = self._raw[8 + length :]
        *lines, self._text = self._text.split(b"\n")
        return [line.decode("utf-8", "replace").rstrip("\r") for line in lines]


def decode_stream(chunks: Iterable[bytes], tty: bool) -> Iterator[str]:
    decoder = StreamDecoder(tty)
    for chunk in chunks:
        yield from decoder.feed(chunk)


def split_ts(line: str) -> tuple[str, str]:
    ts, sep, rest = line.partition(" ")
    if not sep:
        return "", line
    return ts, rest


def since_param(docker_ts: str | None) -> str:
    """Docker 'since' value (unix seconds with nanoseconds) for an RFC 3339 timestamp."""
    if not docker_ts:
        return "0"
    head, _, frac = docker_ts.rstrip("Z").partition(".")
    try:
        seconds = int(datetime.fromisoformat(head).replace(tzinfo=UTC).timestamp())
    except ValueError:
        return "0"
    nanos = "".join(ch for ch in frac if ch.isdigit())[:9].ljust(9, "0")
    return f"{seconds}.{nanos}"


class LogFollower:
    """Follows the agent's logs. Every database call runs in a worker thread, so a slow
    disk or a held store lock never stops the event loop."""

    def __init__(self, settings: Settings, store: Store, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.settings = settings
        self.store = store
        self.transport = transport

    def _now(self) -> str:
        return to_agent_ts(_utcnow())

    async def _db(self, func, *args):
        return await asyncio.to_thread(func, *args)

    async def _status(self, value: str) -> None:
        await self._db(self.store.set_state, "ingest_status", value)

    def _handle_lines(self, lines: list[str]) -> None:
        now = _utcnow()
        backfilling = self.store.get_state("agent_log_backfilled") is None
        resume = self._resume_from() if backfilling else None  # before this batch moves it
        cutoff = to_agent_ts(now - timedelta(days=self.settings.retention_days))
        agent_cutoff = to_agent_ts(now - timedelta(days=self.settings.agent_log_retention_days))
        progress = ""
        for line in lines:
            docker_ts, rest = split_ts(line)
            progress = max(progress, docker_ts)
            line_hash = hashlib.sha256(line.encode()).hexdigest()
            log_time = normalize_ts(docker_ts) or to_agent_ts(now)
            if rest.strip() and log_time >= agent_cutoff:
                try:
                    self.store.insert_agent_line(docker_ts, line_hash, log_time, *classify_line(rest), rest)
                except sqlite3.Error as exc:  # the agent log is secondary: never hold up events for it
                    log.warning("could not store an agent log line: %s", exc)
            parsed = parse_line(rest)
            if isinstance(parsed, Event):
                if parsed.event_time and parsed.event_time < cutoff:
                    continue  # already past retention; replaying old logs must not bring it back
                self.store.insert_event(docker_ts, line_hash, parsed)
            elif isinstance(parsed, PolicyLoaded):
                # replaying older logs must not move the last policy load back in time
                if parsed.event_time > (self.store.get_state("policy_loaded_at") or ""):
                    self.store.set_state("policy_loaded_at", parsed.event_time)
        if progress and backfilling:
            # the replay of older lines has caught up once it reaches where reading had got to
            if resume is None or progress >= resume:
                self.store.set_state("agent_log_backfilled", "1")
            elif progress > (self.store.get_state("agent_backfill_ts") or ""):
                self.store.set_state("agent_backfill_ts", progress)
        if progress and progress > (self.store.get_state("last_docker_ts") or ""):
            self.store.set_state("last_docker_ts", progress)

    def _resume_from(self) -> str | None:
        """Docker timestamp to resume from; kept apart from the events, which retention deletes."""
        candidates = [ts for ts in (self.store.get_state("last_docker_ts"), self.store.last_docker_ts()) if ts]
        return max(candidates) if candidates else None

    def _since(self) -> str | None:
        """Where to start reading. Until the agent log was filled once, go back as far as it
        keeps lines, continuing where an interrupted fill stopped; lines read twice are ignored
        by their hash."""
        resume = self._resume_from()
        if self.store.get_state("agent_log_backfilled") is None and resume is not None:
            floor = (_utcnow() - timedelta(days=self.settings.agent_log_retention_days)).strftime(
                "%Y-%m-%dT%H:%M:%S.%fZ")
            start = max(floor, self.store.get_state("agent_backfill_ts") or "")
            return min(resume, start)
        return resume

    def _note_container(self, info: dict, container_id: str) -> None:
        known_id = self.store.get_state("agent_container_id")
        last_seen = self.store.get_state("last_seen_at")
        if known_id and known_id != container_id and last_seen:
            self.store.add_gap(last_seen, normalize_ts(info.get("Created", "")) or self._now())
        self.store.set_state("agent_container_id", container_id)

    async def run_once(self) -> None:
        """Connect once and follow the logs until the stream ends or fails. Never raises."""
        try:
            async with httpx.AsyncClient(
                base_url=docker_base_url(self.settings.docker_host), transport=self.transport, timeout=STREAM_TIMEOUT
            ) as client:
                inspect = await client.get(f"/containers/{self.settings.agent_container}/json",
                                           timeout=INSPECT_TIMEOUT)
                if inspect.status_code != 200:
                    await self._status(f"disconnected: container {self.settings.agent_container} not found "
                                       f"(HTTP {inspect.status_code})")
                    return
                info = inspect.json()
                container_id = info["Id"]
                tty = bool((info.get("Config") or {}).get("Tty"))
                await self._db(self._note_container, info, container_id)

                params = {"stdout": "1", "stderr": "1", "follow": "1", "timestamps": "1",
                          "since": since_param(await self._db(self._since))}
                async with client.stream("GET", f"/containers/{container_id}/logs", params=params) as resp:
                    if resp.status_code != 200:
                        await self._status(f"disconnected: logs returned HTTP {resp.status_code}")
                        return
                    await self._status("connected")
                    await self._db(self.store.set_state, "last_seen_at", self._now())
                    decoder = StreamDecoder(tty)
                    async for chunk in resp.aiter_bytes():
                        lines = decoder.feed(chunk)
                        if lines:
                            await self._db(self._handle_lines, lines)
                await self._status("disconnected: log stream ended")
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            log.warning("log follower: %s", exc)
            await self._safe_status(f"disconnected: {exc.__class__.__name__}: {exc}")
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - the follower must never die silently
            log.exception("log follower failed")
            await self._safe_status(f"disconnected: {exc.__class__.__name__}: {exc}")

    async def _safe_status(self, value: str) -> None:
        try:
            await self._status(value)
        except Exception:  # noqa: BLE001 - e.g. the database itself is broken
            log.exception("could not record the ingest status")

    async def _heartbeat(self) -> None:
        while True:
            await asyncio.sleep(HEARTBEAT_SECONDS)
            if (await self._db(self.store.get_state, "ingest_status") or "") == "connected":
                await self._db(self.store.set_state, "last_seen_at", self._now())

    async def run(self) -> None:
        heartbeat = asyncio.create_task(self._heartbeat())
        backoff = 1
        try:
            while True:
                started = asyncio.get_running_loop().time()
                await self.run_once()
                if asyncio.get_running_loop().time() - started > MAX_BACKOFF_SECONDS:
                    backoff = 1
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, MAX_BACKOFF_SECONDS)
        finally:
            heartbeat.cancel()
