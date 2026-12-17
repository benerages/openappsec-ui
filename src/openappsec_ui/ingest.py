"""Follow the agent container's logs through the (read-only) Docker API."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import socket
import struct
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import httpx

from .config import Settings
from .db import Store
from .events import Event, PolicyLoaded, read_line
from .timefmt import normalize_ts, to_agent_ts

log = logging.getLogger(__name__)

HEARTBEAT_SECONDS = 30  # how often the agent container is checked while its logs are followed
MAX_BACKOFF_SECONDS = 60
INSPECT_TIMEOUT = httpx.Timeout(10.0)
# The log stream may be idle for hours, so reading it has no time limit. A connection that died
# without being closed is found by TCP keepalive and by the check every HEARTBEAT_SECONDS.
STREAM_TIMEOUT = httpx.Timeout(10.0, read=None)
KEEPALIVE = (("TCP_KEEPIDLE", 60), ("TCP_KEEPINTVL", 15), ("TCP_KEEPCNT", 4))


def _utcnow() -> datetime:
    return datetime.now(UTC)


def docker_base_url(docker_host: str) -> str:
    if docker_host.startswith("tcp://"):
        return "http://" + docker_host[len("tcp://") :]
    return docker_host


def keepalive_transport() -> httpx.AsyncHTTPTransport:
    """A transport whose connections send TCP keepalives, where the platform offers them."""
    options = [(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)]
    options += [
        (socket.IPPROTO_TCP, getattr(socket, name), value) for name, value in KEEPALIVE if hasattr(socket, name)
    ]
    return httpx.AsyncHTTPTransport(socket_options=options)


class StreamDecoder:
    """Incrementally decode Docker log streams into text lines. Each chunk is copied once: frames
    are read at an offset, and what is left is kept for the next chunk."""

    def __init__(self, tty: bool) -> None:
        self.tty = tty
        self._raw = bytearray()
        self._text = bytearray()

    def feed(self, chunk: bytes) -> list[str]:
        if self.tty:
            self._text += chunk
        else:
            self._raw += chunk
            pos = 0
            while len(self._raw) - pos >= 8:
                (length,) = struct.unpack_from(">L", self._raw, pos + 4)
                end = pos + 8 + length
                if len(self._raw) < end:
                    break
                self._text += self._raw[pos + 8 : end]
                pos = end
            del self._raw[:pos]
        cut = self._text.rfind(b"\n")
        if cut < 0:
            return []
        lines = bytes(self._text[:cut]).split(b"\n")
        del self._text[: cut + 1]
        return [line.decode("utf-8", "replace").rstrip("\r") for line in lines]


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
        """Store the lines and the read position in one transaction. If that fails, nothing of
        them is stored and the position stays, so the next connection reads them again."""
        now = _utcnow()
        get = self.store.get_state
        backfilling = get("agent_log_backfilled") is None
        resume = self._resume_from() if backfilling else None  # before this batch moves it
        cutoff = to_agent_ts(now - timedelta(days=self.settings.retention_days))
        agent_cutoff = to_agent_ts(now - timedelta(days=self.settings.agent_log_retention_days))
        progress = ""
        policy_loaded = get("policy_loaded_at") or ""
        agent_lines: list[tuple[str, str, str, str, str, str, str]] = []
        events: list[tuple[str, str, Event]] = []
        for line in lines:
            docker_ts, rest = split_ts(line)
            progress = max(progress, docker_ts)
            line_hash = hashlib.sha256(line.encode()).hexdigest()
            log_time = normalize_ts(docker_ts) or to_agent_ts(now)
            (kind, name, severity), parsed = read_line(rest)
            if rest.strip() and log_time >= agent_cutoff:
                agent_lines.append((docker_ts, line_hash, log_time, kind, name, severity, rest))
            if isinstance(parsed, Event):
                # the retention compares times in the agent's format: take Docker's time if the agent's is unusable
                parsed = replace(parsed, event_time=normalize_ts(parsed.event_time) or log_time)
                if parsed.event_time < cutoff:
                    continue  # already past retention; replaying old logs must not bring it back
                events.append((docker_ts, line_hash, parsed))
            elif isinstance(parsed, PolicyLoaded):
                # replaying older logs must not move the last policy load back in time
                policy_loaded = max(policy_loaded, parsed.event_time)
        state: dict[str, str] = {}
        if policy_loaded and policy_loaded != get("policy_loaded_at"):
            state["policy_loaded_at"] = policy_loaded
        if progress and backfilling:
            # the replay of older lines has caught up once it reaches where reading had got to
            if resume is None or progress >= resume:
                state["agent_log_backfilled"] = "1"
            elif progress > (get("agent_backfill_ts") or ""):
                state["agent_backfill_ts"] = progress
        if progress and progress > (get("last_docker_ts") or ""):
            state["last_docker_ts"] = progress
        self.store.ingest(agent_lines, events, state)

    def _take(self, decoder: StreamDecoder, chunk: bytes) -> None:
        """Decode a chunk and store its complete lines; runs in a worker thread."""
        lines = decoder.feed(chunk)
        if lines:
            self._handle_lines(lines)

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
                "%Y-%m-%dT%H:%M:%S.%fZ"
            )
            start = max(floor, self.store.get_state("agent_backfill_ts") or "")
            return min(resume, start)
        return resume

    def _note_container(self, info: dict, container_id: str) -> None:
        known_id = self.store.get_state("agent_container_id")
        last_seen = self.store.get_state("last_seen_at")
        if known_id and known_id != container_id and last_seen:
            self.store.add_gap(last_seen, normalize_ts(info.get("Created", "")) or self._now())
        self.store.set_state("agent_container_id", container_id)

    async def _read(self, response: httpx.Response, decoder: StreamDecoder) -> None:
        async for chunk in response.aiter_bytes():
            await self._db(self._take, decoder, chunk)

    async def _watch(self, client: httpx.AsyncClient, container_id: str) -> str:
        """Check the agent container every HEARTBEAT_SECONDS while its logs are read, and note that it
        was seen. Returns why the stream should be given up: a connection that died without being
        closed sends nothing, which looks the same as an agent with nothing to log."""
        while True:
            await asyncio.sleep(HEARTBEAT_SECONDS)
            try:
                response = await client.get(
                    f"/containers/{self.settings.agent_container}/json", timeout=INSPECT_TIMEOUT
                )
                if response.status_code != 200:
                    return f"container {self.settings.agent_container} not found (HTTP {response.status_code})"
                current = response.json()["Id"]
            except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
                return f"checking the agent failed: {exc.__class__.__name__}: {exc}"
            if current != container_id:
                return "the agent container was replaced"
            try:
                await self._db(self.store.set_state, "last_seen_at", self._now())
            except Exception:
                log.exception("could not record that the agent was seen")

    async def run_once(self) -> None:
        """Connect once and follow the logs until the stream ends or fails. Never raises."""
        try:
            async with httpx.AsyncClient(
                base_url=docker_base_url(self.settings.docker_host),
                transport=self.transport or keepalive_transport(),
                timeout=STREAM_TIMEOUT,
            ) as client:
                inspect = await client.get(f"/containers/{self.settings.agent_container}/json", timeout=INSPECT_TIMEOUT)
                if inspect.status_code != 200:
                    await self._status(
                        f"disconnected: container {self.settings.agent_container} not found "
                        f"(HTTP {inspect.status_code})"
                    )
                    return
                info = inspect.json()
                container_id = info["Id"]
                tty = bool((info.get("Config") or {}).get("Tty"))
                await self._db(self._note_container, info, container_id)

                params = {
                    "stdout": "1",
                    "stderr": "1",
                    "follow": "1",
                    "timestamps": "1",
                    "since": since_param(await self._db(self._since)),
                }
                async with client.stream("GET", f"/containers/{container_id}/logs", params=params) as resp:
                    if resp.status_code != 200:
                        await self._status(f"disconnected: logs returned HTTP {resp.status_code}")
                        return
                    await self._status("connected")
                    await self._db(self.store.set_state, "last_seen_at", self._now())
                    reader = asyncio.create_task(self._read(resp, StreamDecoder(tty)))
                    watch = asyncio.create_task(self._watch(client, container_id))
                    try:
                        await asyncio.wait((reader, watch), return_when=asyncio.FIRST_COMPLETED)
                    finally:
                        # cancel both before waiting for either: awaiting a reader that failed raises,
                        # and the watch must not outlive the client it uses
                        for task in (reader, watch):
                            task.cancel()
                        await asyncio.gather(reader, watch, return_exceptions=True)
                    if not reader.cancelled():
                        reader.result()  # raises what ended the stream
                    else:
                        await self._status(f"disconnected: {watch.result()}")
                        return
                await self._status("disconnected: log stream ended")
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            log.warning("log follower: %s", exc)
            await self._safe_status(f"disconnected: {exc.__class__.__name__}: {exc}")
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # the follower must never die silently
            log.exception("log follower failed")
            await self._safe_status(f"disconnected: {exc.__class__.__name__}: {exc}")

    async def _safe_status(self, value: str) -> None:
        try:
            await self._status(value)
        except Exception:  # e.g. the database itself is broken
            log.exception("could not record the ingest status")

    async def run(self) -> None:
        backoff = 1
        while True:
            started = asyncio.get_running_loop().time()
            await self.run_once()
            if asyncio.get_running_loop().time() - started > MAX_BACKOFF_SECONDS:
                backoff = 1
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, MAX_BACKOFF_SECONDS)
