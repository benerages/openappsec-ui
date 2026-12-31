"""Follow the agent container's logs through the (read-only) Docker API."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import socket
import struct
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import httpx

from .agents import MISSING, RUNNING, STATS, STOPPED, AgentState
from .config import Settings
from .db import Store
from .events import Event, PolicyLoaded, PolicyRefused, Report, Stats, read_line
from .learned import CLOCK_TOLERANCE, Learned, LearnedLine
from .log_secrets import line_for_storage
from .protection_state import STALE, is_gap, not_examined, read_numbers
from .site_asker import asked_from, asked_paths, is_own_question
from .threads import in_thread
from .timefmt import normalize_ts, parse_agent_time, to_agent_ts

log = logging.getLogger(__name__)

HEARTBEAT_SECONDS = 30  # how often the agent container is checked while its logs are followed
MAX_BACKOFF_SECONDS = 60
INSPECT_TIMEOUT = httpx.Timeout(10.0)
# The log stream may be idle for hours, so reading it has no time limit. A connection that died
# without being closed is found by TCP keepalive and by the check every HEARTBEAT_SECONDS.
STREAM_TIMEOUT = httpx.Timeout(10.0, read=None)
# a read position further ahead than this comes from a clock that was wrong

FUTURE_REPLAY = timedelta(days=1)  # how far back to read again then
_PART_TS = re.compile(rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d) ")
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
    are read at an offset, and what is left is kept for the next chunk.

    Docker cuts a line over 16 KB into several frames, each with a timestamp of its own. Only the
    first belongs to the line. Lines of stdout and stderr can be cut at the same time."""

    def __init__(self, tty: bool) -> None:
        self.tty = tty
        self._raw = bytearray()
        self._text: dict[int, bytearray] = {}  # the unfinished line of each stream

    def _add(self, stream: int, payload: bytes | bytearray, lines: list[str]) -> None:
        text = self._text.setdefault(stream, bytearray())
        if text and not self.tty and (stamp := _PART_TS.match(payload)):
            payload = payload[stamp.end() :]
        start = len(text)
        text += payload
        cut = text.rfind(b"\n", start)
        if cut < 0:
            return
        lines += [line.decode("utf-8", "replace").rstrip("\r") for line in bytes(text[:cut]).split(b"\n")]
        del text[: cut + 1]

    def feed(self, chunk: bytes) -> list[str]:
        lines: list[str] = []
        if self.tty:
            self._add(0, chunk, lines)
        else:
            self._raw += chunk
            pos = 0
            while len(self._raw) - pos >= 8:
                (length,) = struct.unpack_from(">L", self._raw, pos + 4)
                end = pos + 8 + length
                if len(self._raw) < end:
                    break
                self._add(self._raw[pos], self._raw[pos + 8 : end], lines)
                pos = end
            del self._raw[:pos]
        return lines


def split_ts(line: str) -> tuple[str, str]:
    """Docker's timestamp and the line itself. Docker's own messages have none ("Error grabbing logs")."""
    ts, sep, rest = line.partition(" ")
    if not sep or "T" not in ts or not normalize_ts(ts):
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


def _report_json(report: Report) -> str:
    return json.dumps(report._asdict()) if report != Report() else ""


class LogFollower:
    """Follows the log of the agent. Every database call runs in a worker thread, so a slow disk or a held
    store lock never stops the event loop."""

    def __init__(
        self,
        settings: Settings,
        store: Store,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self.transport = transport
        self.container = settings.agent_container
        self.state = AgentState(store)

    def _now(self) -> str:
        return to_agent_ts(_utcnow())

    async def _status(self, value: str) -> None:
        await in_thread(self.state.set, "ingest_status", value)

    def _handle_lines(self, lines: list[str]) -> None:
        """Store the lines and the read position in one transaction. If that fails, nothing of
        them is stored and the position stays, so the next connection reads them again."""
        now = _utcnow()
        get = self.state.get
        backfilling = get("agent_log_backfilled") is None
        resume = self._resume_from() if backfilling else None  # before this batch moves it
        cutoff = to_agent_ts(now - timedelta(days=self.settings.retention_days))
        agent_cutoff = to_agent_ts(now - timedelta(days=self.settings.agent_log_retention_days))
        horizon = to_agent_ts(now + CLOCK_TOLERANCE)
        progress = ""
        policy_loaded = get("policy_loaded_at") or ""
        policy_refused = get("policy_refused_at") or ""
        reports: dict[str, str] = {}
        numbers, unexamined = get(STATS) or "", get("unexamined_at") or ""
        line_hash_of = self.state.line_hasher()
        before = numbers.partition(" ")[0]
        started, created = get("agent_started_at") or "", get("agent_created_at") or ""
        gaps: list[tuple[datetime, datetime, bool]] = []
        own, paths = asked_from(self.store), asked_paths(self.store)
        agent_lines: list[tuple[str, str, str, str, str, str, str]] = []
        events: list[tuple[str, str, Event]] = []
        learned: list[Learned] = []
        for line in lines:
            docker_ts, rest = split_ts(line)
            line_hash = line_hash_of(line)
            log_time = normalize_ts(docker_ts) or to_agent_ts(now)
            if log_time <= horizon:
                progress = max(progress, docker_ts)
            rest = line_for_storage(rest)  # after the hash, which must stay the same for a line read again
            (kind, name, severity), parsed = read_line(rest)
            if isinstance(parsed, Stats):
                numbers = max(numbers, f"{log_time} {rest}")
                said = read_numbers(log_time, rest)
                if said is not None and is_gap(said):
                    unexamined = max(unexamined, log_time)
                if said is not None:
                    gaps += not_examined(before if before < log_time else "", said, started, created)
                    before = max(before, log_time)
                continue
            if isinstance(parsed, LearnedLine):
                if parsed.said is not None:
                    learned.append(parsed.said)
                continue
            if isinstance(parsed, Event) and is_own_question(parsed, own, paths):
                continue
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
                if parsed.event_time >= policy_loaded:
                    policy_loaded = parsed.event_time
                    reports["policy_loaded_report"] = _report_json(parsed.report)
            elif isinstance(parsed, PolicyRefused):
                refused_at = normalize_ts(parsed.event_time) or log_time
                if refused_at >= policy_refused:
                    policy_refused = refused_at
                    reports["policy_refused_report"] = _report_json(parsed.report)
        state: dict[str, str] = {}
        found = {"policy_loaded_at": policy_loaded, "policy_refused_at": policy_refused, STATS: numbers, **reports}
        found["unexamined_at"] = unexamined
        state |= {key: value for key, value in found.items() if value != (get(key) or "")}
        if progress and backfilling:
            # the replay of older lines has caught up once it reaches where reading had got to
            if resume is None or progress >= resume:
                state["agent_log_backfilled"] = "1"
            elif progress > (get("agent_backfill_ts") or ""):
                state["agent_backfill_ts"] = progress
        position = normalize_ts(get("last_docker_ts") or "")
        if progress and (normalize_ts(progress) >= position or position > horizon):
            state["last_docker_ts"] = progress
        self.store.ingest(agent_lines, events, state, learned, horizon)
        for start, end, part in gaps:  # noting one again changes nothing
            self.store.add_unexamined(start, end, part)

    def _take(self, decoder: StreamDecoder, chunk: bytes) -> None:
        """Decode a chunk and store its complete lines; runs in a worker thread."""
        lines = decoder.feed(chunk)
        if lines:
            self._handle_lines(lines)

    def _resume_from(self) -> str | None:
        """Docker timestamp to resume from; kept apart from the events, which retention deletes. Docker
        leaves out everything before it, so one in the future would hide the lines until then."""
        ts = self.state.get("last_docker_ts") or ""
        if not normalize_ts(ts):
            ts = self.store.last_docker_ts() or ""  # a database from before the position was kept
        if not normalize_ts(ts):
            return None
        now = _utcnow()
        if normalize_ts(ts) > to_agent_ts(now + CLOCK_TOLERANCE):
            return (now - FUTURE_REPLAY).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        return ts

    def _since(self) -> str | None:
        """Where to start reading. Until the agent log was filled once, go back as far as it
        keeps lines, continuing where an interrupted fill stopped; lines read twice are ignored
        by their hash."""
        resume = self._resume_from()
        if self.state.get("agent_log_backfilled") is None and resume is not None:
            floor = (_utcnow() - timedelta(days=self.settings.agent_log_retention_days)).strftime(
                "%Y-%m-%dT%H:%M:%S.%fZ"
            )
            start = max(floor, self.state.get("agent_backfill_ts") or "")
            return min(resume, start)
        return resume

    def _note_container(self, info: dict, container_id: str) -> None:
        known_id = self.state.get("agent_container_id")
        last_seen = self.state.get("last_seen_at")
        if known_id and known_id != container_id and last_seen:
            self.store.add_gap(last_seen, normalize_ts(info.get("Created", "")) or self._now())
        self.state.set("agent_container_id", container_id)

    async def _inspect(self, client: httpx.AsyncClient) -> httpx.Response:
        """Ask Docker about the container, and note whether it runs."""
        response = await client.get(f"/containers/{self.container}/json", timeout=INSPECT_TIMEOUT)
        await in_thread(self._note_running, response)
        return response

    def _note_running(self, response: httpx.Response) -> None:
        """And what its health check says. Without an answer about it, the last known state stays."""
        try:
            running = MISSING if response.status_code == 404 else ""
            state = info = None
            if response.status_code == 200:
                info = response.json()
                state = info.get("State") if isinstance(info, dict) else None
                is_running = state.get("Running") if isinstance(state, dict) else None
                running = "" if is_running is None else RUNNING if is_running else STOPPED
            before = self.state.get("agent_running")
            now = _utcnow()
            if running in (STOPPED, MISSING):
                away = parse_agent_time(self.state.get("agent_away_since") or "")
                if away is None:
                    ended = str(state.get("FinishedAt") or "") if isinstance(state, dict) else ""
                    seen = parse_agent_time(normalize_ts(self.state.get("last_seen_at") or ""))
                    # Control may have been away itself: then nobody knows how long the agent was
                    lately = seen if seen is not None and now - seen <= STALE else now
                    away = parse_agent_time(normalize_ts(ended)) if ended > "0002" else lately
                    away = away or now
                    self.state.set("agent_away_since", to_agent_ts(away))
                self.store.add_unexamined(away, now)
            if running and running != before:
                if running == RUNNING and before:  # it was away until now
                    self.state.set("unexamined_at", self._now())
                self.state.set("agent_running", running)
            if running == RUNNING:
                started = normalize_ts(str(state.get("StartedAt") or "")) if isinstance(state, dict) else ""
                away = parse_agent_time(self.state.get("agent_away_since") or "")
                if away is not None:
                    self.store.add_unexamined(away, parse_agent_time(started) or now)
                    self.state.set("agent_away_since", "")
                created = normalize_ts(str(info.get("Created") or "")) if isinstance(info, dict) else ""
                if created != (self.state.get("agent_created_at") or ""):
                    self.state.set("agent_created_at", created)
                if started and started != self.state.get("agent_started_at"):
                    self.state.set("agent_started_at", started)
                health = state.get("Health") if isinstance(state, dict) else None
                said = str(health.get("Status") or "") if isinstance(health, dict) else ""
                if said != (self.state.get("agent_health") or ""):
                    self.state.set("agent_health", said)
        except ValueError:  # no JSON; whoever asked says so
            pass
        except Exception:
            log.exception("could not note whether %s is running", self.container)

    async def _read(self, response: httpx.Response, decoder: StreamDecoder) -> None:
        async for chunk in response.aiter_bytes():
            await in_thread(self._take, decoder, chunk)

    async def _watch(self, client: httpx.AsyncClient, container_id: str) -> str:
        """Check the agent container every HEARTBEAT_SECONDS while its logs are read, and note that it
        was seen. Returns why the stream should be given up: a connection that died without being
        closed sends nothing, which looks the same as an agent with nothing to log."""
        while True:
            await asyncio.sleep(HEARTBEAT_SECONDS)
            try:
                response = await self._inspect(client)
                if response.status_code != 200:
                    return f"container {self.container} not found (HTTP {response.status_code})"
                current = response.json()["Id"]
            except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
                return f"asking Docker about OAS WAF failed: {exc.__class__.__name__}: {exc}"
            if current != container_id:
                return "the container of OAS WAF was replaced"
            try:
                await in_thread(self.state.set, "last_seen_at", self._now())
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
                inspect = await self._inspect(client)
                if inspect.status_code != 200:
                    await self._status(
                        f"disconnected: container {self.container} not found (HTTP {inspect.status_code})"
                    )
                    return
                info = inspect.json()
                container_id = info["Id"]
                tty = bool((info.get("Config") or {}).get("Tty"))
                await in_thread(self._note_container, info, container_id)

                params = {
                    "stdout": "1",
                    "stderr": "1",
                    "follow": "1",
                    "timestamps": "1",
                    "since": since_param(await in_thread(self._since)),
                }
                async with client.stream("GET", f"/containers/{container_id}/logs", params=params) as resp:
                    if resp.status_code != 200:
                        await self._status(f"disconnected: logs returned HTTP {resp.status_code}")
                        return
                    await self._status("connected")
                    await in_thread(self.state.set, "last_seen_at", self._now())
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
