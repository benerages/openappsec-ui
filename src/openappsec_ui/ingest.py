"""Follow the agent container's logs through the (read-only) Docker API."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import struct
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime

import httpx

from .config import Settings
from .db import Store
from .events import Event, PolicyLoaded, parse_line
from .timefmt import normalize_ts, to_agent_ts

log = logging.getLogger(__name__)

HEARTBEAT_SECONDS = 30
MAX_BACKOFF_SECONDS = 60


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
    def __init__(self, settings: Settings, store: Store, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.settings = settings
        self.store = store
        self.transport = transport

    def _now(self) -> str:
        return to_agent_ts(datetime.now(UTC))

    def _status(self, value: str) -> None:
        self.store.set_state("ingest_status", value)

    def _handle_line(self, line: str) -> None:
        docker_ts, rest = split_ts(line)
        parsed = parse_line(rest)
        if isinstance(parsed, Event):
            line_hash = hashlib.sha256(line.encode()).hexdigest()
            self.store.insert_event(docker_ts, line_hash, parsed)
        elif isinstance(parsed, PolicyLoaded):
            self.store.set_state("policy_loaded_at", parsed.event_time)

    async def run_once(self) -> None:
        """Connect once and follow the logs until the stream ends or fails. Never raises."""
        timeout = httpx.Timeout(10.0, read=None)
        try:
            async with httpx.AsyncClient(
                base_url=docker_base_url(self.settings.docker_host), transport=self.transport, timeout=timeout
            ) as client:
                inspect = await client.get(f"/containers/{self.settings.agent_container}/json")
                if inspect.status_code != 200:
                    self._status(f"disconnected: container {self.settings.agent_container} not found "
                                 f"(HTTP {inspect.status_code})")
                    return
                info = inspect.json()
                container_id = info["Id"]
                tty = bool((info.get("Config") or {}).get("Tty"))
                known_id = self.store.get_state("agent_container_id")
                last_seen = self.store.get_state("last_seen_at")
                if known_id and known_id != container_id and last_seen:
                    self.store.add_gap(last_seen, normalize_ts(info.get("Created", "")) or self._now())
                self.store.set_state("agent_container_id", container_id)

                params = {"stdout": "1", "stderr": "1", "follow": "1", "timestamps": "1",
                          "since": since_param(self.store.last_docker_ts())}
                async with client.stream("GET", f"/containers/{container_id}/logs", params=params) as resp:
                    if resp.status_code != 200:
                        self._status(f"disconnected: logs returned HTTP {resp.status_code}")
                        return
                    self._status("connected")
                    self.store.set_state("last_seen_at", self._now())
                    decoder = StreamDecoder(tty)
                    async for chunk in resp.aiter_bytes():
                        for line in decoder.feed(chunk):
                            self._handle_line(line)
                self._status("disconnected: log stream ended")
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            log.warning("log follower: %s", exc)
            self._status(f"disconnected: {exc.__class__.__name__}: {exc}")
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - the follower must never die silently
            log.exception("log follower failed")
            try:
                self._status(f"disconnected: {exc.__class__.__name__}: {exc}")
            except Exception:  # noqa: BLE001 - e.g. the database itself is broken
                log.exception("could not record the ingest status")

    async def _heartbeat(self) -> None:
        while True:
            await asyncio.sleep(HEARTBEAT_SECONDS)
            if (self.store.get_state("ingest_status") or "") == "connected":
                self.store.set_state("last_seen_at", self._now())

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
