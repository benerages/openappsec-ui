"""Live status, resource metrics and health assessment of oas-agent and the containers beside it.

Reads only read-only Docker API endpoints already permitted by socket-proxy (CONTAINERS=1):
  - GET /containers/{name}/json
  - GET /containers/{name}/stats?stream=false&one-shot=true
  - GET /containers/json?all=1&filters=... (sibling containers in the same Compose project)

All live checks degrade cleanly when Docker or the learning service cannot be reached."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

import httpx

from .agents import AgentState
from .config import Settings
from .db import AgentLogSummary, Store
from .ingest import docker_base_url
from .policy import DEFAULT_HOST, MODES, PolicyFile, PolicyInvalid
from .protection_state import EXAMINED, NOT_EXAMINED, Inspection
from .threads import in_thread
from .timefmt import normalize_ts, parse_agent_time
from .tuning import TuningClient

log = logging.getLogger(__name__)

INSPECT_TIMEOUT = 2.0
STATS_TIMEOUT = 2.5
SIBLINGS_TIMEOUT = 2.0
TUNING_TIMEOUT = 2.5
LIVE_TIMEOUT = 4.5
CACHE_SECONDS = 8.0
CPU_SAMPLE_DELAY = 0.25
RECENT_WINDOW = timedelta(hours=24)

# Thresholds for human-readable warnings on the Agent page
MEM_WARN_PCT = 80.0
MEM_BAD_PCT = 92.0
CPU_WARN_PCT = 85.0  # percentage of total available cores (cpu_pct / online_cpus)


@dataclass
class ContainerStats:
    cpu_pct: float | None = None
    online_cpus: int = 1
    mem_used: int = 0
    mem_limit: int = 0
    mem_pct: float | None = None
    pids: int | None = None

    @property
    def cpu_share_pct(self) -> float | None:
        """CPU usage normalized to 0..100% of all available cores."""
        if self.cpu_pct is None:
            return None
        return round(min(100.0, max(0.0, self.cpu_pct / max(self.online_cpus, 1))), 1)


@dataclass
class ContainerInfo:
    id: str = ""
    short_id: str = ""
    name: str = ""
    image: str = ""
    status: str = ""  # running, restarting, exited, paused, dead, created
    running: bool = False
    restarting: bool = False
    oom_killed: bool = False
    exit_code: int = 0
    restart_count: int = 0
    started_at: str = ""
    health: str = ""  # healthy, unhealthy, starting, or "" (no healthcheck)
    health_streak: int = 0
    health_output: str = ""
    compose_project: str = ""
    compose_service: str = ""
    version: str = ""  # as its image says
    stats: ContainerStats | None = None
    stats_error: str = ""
    not_found: bool = False
    error: str = ""


@dataclass
class SiblingContainer:
    name: str
    service: str
    image: str
    state: str  # running, exited, restarting, ...
    status_text: str  # Docker human status e.g. "Up 3 days (healthy)"
    health: str  # healthy, unhealthy, starting, or ""
    level: str  # ok, warn, bad


@dataclass
class TuningHealth:
    ok: bool
    latency_ms: int = 0
    detail: str = ""


@dataclass
class PolicySummary:
    readable: bool
    default_mode: str = ""
    default_mode_label: str = ""
    total_rules: int = 0
    prevent_rules: int = 0
    detect_rules: int = 0
    inactive_rules: int = 0
    exceptions: int = 0
    error: str = ""


@dataclass
class LiveStatus:
    info: ContainerInfo
    siblings: list[SiblingContainer]
    siblings_error: str
    tuning: TuningHealth | None  # None without OAS_CONTROL_TUNING_URL
    policy: PolicySummary


@dataclass
class HealthCheck:
    name: str
    level: str  # ok, warn, bad
    summary: str
    detail: str = ""


@dataclass
class HealthVerdict:
    level: str  # ok, warn, bad
    headline: str
    summary: str
    issues: list[tuple[str, str]] = field(default_factory=list)  # (level, plain-English message)


def short_image(image: str) -> str:
    """Shorten 'ghcr.io/oas-waf/oas-agent:1.0.0' to 'oas-agent:1.0.0' while keeping digest tags clean."""
    if not image:
        return ""
    if image.startswith("sha256:"):  # its name went to a newer one
        return image[7:19]
    name = image.split("@", 1)[0]
    return name.rsplit("/", 1)[-1] or image


def format_bytes(size: int) -> str:
    """Format a byte count in binary units for human reading."""
    if size < 1024:
        return f"{size} B"
    value = float(size)
    for unit in ("KiB", "MiB", "GiB", "TiB"):
        value /= 1024.0
        if value < 1024.0 or unit == "TiB":
            return f"{value:.1f} {unit}" if value < 10 else f"{value:.0f} {unit}"
    return f"{size} B"


def format_duration(seconds: float) -> str:
    """Compact human duration such as '4d 6h', '3h 15m', '12m' or '< 1m'."""
    total = max(0, int(seconds))
    if total < 60:
        return "< 1m"
    minutes, _ = divmod(total, 60)
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    if days:
        return f"{days}d {hours}h" if hours else f"{days}d"
    if hours:
        return f"{hours}h {minutes}m" if minutes else f"{hours}h"
    return f"{minutes}m"


def _parse_docker_time(value: str) -> datetime | None:
    if not value or value.startswith("0001-01-01"):
        return None
    norm = normalize_ts(value)
    return parse_agent_time(norm) if norm else None


def format_uptime(started_at: str, now: datetime | None = None) -> str:
    """Uptime from Docker's RFC 3339 StartedAt timestamp, '' if invalid or epoch zero."""
    dt = _parse_docker_time(started_at)
    if dt is None:
        return ""
    delta = ((now or datetime.now(UTC)) - dt).total_seconds()
    return format_duration(delta) if delta >= 0 else ""


def started_recently(started_at: str, now: datetime | None = None) -> bool:
    """Whether the container started within RECENT_WINDOW (24h)."""
    dt = _parse_docker_time(started_at)
    if dt is None:
        return False
    delta = (now or datetime.now(UTC)) - dt
    return timedelta(0) <= delta <= RECENT_WINDOW


def format_ago(ts: str, now: datetime | None = None) -> str:
    """Human relative time such as 'just now', '3 minutes ago', '2 hours ago'."""
    if not ts:
        return ""
    norm = normalize_ts(ts) or ts
    dt = parse_agent_time(norm)
    if dt is None:
        return ""
    seconds = int(((now or datetime.now(UTC)) - dt).total_seconds())
    if seconds < 60:
        return "just now"
    minutes = seconds // 60
    if minutes < 60:
        return "1 minute ago" if minutes == 1 else f"{minutes} minutes ago"
    hours = minutes // 60
    if hours < 24:
        return "1 hour ago" if hours == 1 else f"{hours} hours ago"
    days = hours // 24
    return "1 day ago" if days == 1 else f"{days} days ago"


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def parse_container_inspect(data: dict[str, Any]) -> ContainerInfo:
    """Extract readable status fields from Docker's /containers/<id>/json payload."""
    state = _as_dict(data.get("State"))
    config = _as_dict(data.get("Config"))
    labels = _as_dict(config.get("Labels"))
    health_obj = _as_dict(state.get("Health"))
    health_log = _as_list(health_obj.get("Log"))
    last_out = ""
    if health_log and isinstance(health_log[-1], dict):
        last_out = " ".join(str(health_log[-1].get("Output") or "").split())[:220]
    cid = str(data.get("Id") or "")
    raw_name = str(data.get("Name") or "").lstrip("/")
    return ContainerInfo(
        id=cid,
        short_id=cid[:12],
        name=raw_name,
        image=str(config.get("Image") or ""),
        status=str(state.get("Status") or ""),
        running=bool(state.get("Running")),
        restarting=bool(state.get("Restarting")),
        oom_killed=bool(state.get("OOMKilled")),
        exit_code=int(state.get("ExitCode") or 0),
        restart_count=int(data.get("RestartCount") or 0),
        started_at=str(state.get("StartedAt") or ""),
        health=str(health_obj.get("Status") or ""),
        health_streak=int(health_obj.get("FailingStreak") or 0),
        health_output=last_out,
        compose_project=str(labels.get("com.docker.compose.project") or ""),
        compose_service=str(labels.get("com.docker.compose.service") or ""),
        version=str(labels.get("org.opencontainers.image.version") or ""),
    )


def _cpu_sample_from_stats(data: dict[str, Any]) -> tuple[float, float] | None:
    cpu = _as_dict(data.get("cpu_stats"))
    cpu_usage = _as_dict(cpu.get("cpu_usage"))
    total = cpu_usage.get("total_usage")
    system = cpu.get("system_cpu_usage")
    if isinstance(total, (int, float)) and isinstance(system, (int, float)) and system > 0:
        return float(total), float(system)
    return None


def parse_container_stats(
    data: Any,
    prev_cpu: tuple[float, float] | None = None,
) -> ContainerStats | None:
    """Compute CPU %, memory usage/limit and PIDs from Docker's /stats payload.

    Uses Docker's precpu_stats when populated, falling back to `prev_cpu` (for one-shot=true
    responses whose precpu_stats is zeroed). Memory subtracts cgroup v1 `total_inactive_file`,
    then cgroup v2 `inactive_file`, then `cache` to match `docker stats`."""
    if not isinstance(data, dict):
        return None
    cpu_pct: float | None = None
    cpu = _as_dict(data.get("cpu_stats"))
    pre = _as_dict(data.get("precpu_stats"))
    cpu_usage = _as_dict(cpu.get("cpu_usage"))
    pre_usage = _as_dict(pre.get("cpu_usage"))
    percpu = _as_list(cpu_usage.get("percpu_usage"))
    online = max(1, int(cpu.get("online_cpus") or len(percpu) or 1))

    cur_sample = _cpu_sample_from_stats(data)
    pre_sys = float(pre.get("system_cpu_usage") or 0)
    pre_total = pre_usage.get("total_usage")
    if cur_sample is not None:
        base_total: float | None = None
        base_sys: float = 0.0
        if isinstance(pre_total, (int, float)) and pre_sys > 0:
            base_total, base_sys = float(pre_total), pre_sys
        elif prev_cpu is not None and prev_cpu[1] > 0:
            base_total, base_sys = prev_cpu
        if base_total is not None:
            cpu_delta = cur_sample[0] - base_total
            sys_delta = cur_sample[1] - base_sys
            if sys_delta > 0 and cpu_delta >= 0:
                cpu_pct = round((cpu_delta / sys_delta) * online * 100.0, 1)
            elif sys_delta > 0:
                cpu_pct = 0.0

    mem = _as_dict(data.get("memory_stats"))
    raw_usage = int(mem.get("usage") or 0)
    mstats = _as_dict(mem.get("stats"))
    # cgroup v1 hierarchical inactive file, else cgroup v2 inactive_file, else legacy cache
    cache = int(mstats.get("total_inactive_file", mstats.get("inactive_file", mstats.get("cache", 0))) or 0)
    mem_used = max(0, raw_usage - cache)
    mem_limit = int(mem.get("limit") or 0)
    mem_pct = round((mem_used / mem_limit) * 100.0, 1) if mem_limit > 0 else None

    pids_obj = _as_dict(data.get("pids_stats"))
    raw_pids = pids_obj.get("current")
    pids = int(raw_pids) if isinstance(raw_pids, int) else None
    if cpu_pct is None and mem_used == 0 and mem_limit == 0 and pids is None:
        return None
    return ContainerStats(
        cpu_pct=cpu_pct,
        online_cpus=online,
        mem_used=mem_used,
        mem_limit=mem_limit,
        mem_pct=mem_pct,
        pids=pids,
    )


def _sibling_health(state: str, status_text: str) -> tuple[str, str]:
    lower = status_text.lower()
    if "(unhealthy)" in lower:
        return "unhealthy", "bad"
    if "(health: starting)" in lower or "(starting)" in lower:
        return "starting", "warn"
    if "(healthy)" in lower:
        return "healthy", "ok" if state == "running" else "bad"
    if state == "running":
        return "", "ok"
    if state == "exited" and lower.startswith("exited (0)"):
        return "", "ok"  # clean one-shot / init container exit
    if state in ("restarting", "paused", "created"):
        return "", "warn"
    return "", "bad"


def parse_siblings(items: Sequence[Any], agent_id: str) -> list[SiblingContainer]:
    """Parse sibling containers in the same Compose project, excluding the agent and one-off runs."""
    found: list[SiblingContainer] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if agent_id and str(item.get("Id") or "") == agent_id:
            continue
        labels = _as_dict(item.get("Labels"))
        if str(labels.get("com.docker.compose.oneoff") or "").lower() == "true":
            continue
        names = _as_list(item.get("Names"))
        name = str(names[0]).lstrip("/") if names else str(item.get("Id") or "")[:12]
        service = str(labels.get("com.docker.compose.service") or name)
        state = str(item.get("State") or "")
        status_text = str(item.get("Status") or state)
        health, level = _sibling_health(state, status_text)
        found.append(
            SiblingContainer(
                name=name,
                service=service,
                image=str(item.get("Image") or ""),
                state=state,
                status_text=status_text,
                health=health,
                level=level,
            )
        )
    order = {"bad": 0, "warn": 1, "ok": 2}
    found.sort(key=lambda c: (order.get(c.level, 3), c.service.lower(), c.name.lower()))
    return found


def read_policy_summary(policy_path: str) -> PolicySummary:
    """Summarize the local policy file without raising if it is missing or broken."""
    try:
        snap = PolicyFile(policy_path, "").read()
    except (OSError, PolicyInvalid) as exc:
        return PolicySummary(readable=False, error=str(exc))
    except Exception as exc:  # noqa: BLE001 - YAML/encoding issues keep the status page usable
        return PolicySummary(readable=False, error=str(exc))
    default_mode = ""
    prevent = detect = inactive = 0
    for rule in snap.rules:
        if rule.own:
            continue
        if rule.host == DEFAULT_HOST:
            default_mode = rule.mode
        else:
            if rule.mode.startswith("prevent"):
                prevent += 1
            elif rule.mode.startswith("detect"):
                detect += 1
            else:
                inactive += 1
    return PolicySummary(
        readable=True,
        default_mode=default_mode,
        default_mode_label=MODES.get(default_mode, default_mode or "unknown"),
        total_rules=prevent + detect + inactive,
        prevent_rules=prevent,
        detect_rules=detect,
        inactive_rules=inactive,
        exceptions=len(snap.exceptions),
    )


def container_badge(info: ContainerInfo, now: datetime | None = None) -> tuple[str, str]:
    """Single source of truth for the container's (level, short label) across verdict and card."""
    if info.not_found:
        return "bad", "Not found"
    if info.error:
        return "warn", "Unavailable"
    if info.restarting or info.status == "restarting":
        return "bad", "Restarting"
    if info.status == "paused":
        return "bad", "Paused"
    if info.status == "dead":
        return "bad", "Dead"
    if not info.running:
        return "bad", "OOM killed" if info.oom_killed else (info.status or "stopped").capitalize()
    if info.health == "unhealthy":
        return "bad", "Unhealthy"
    if info.oom_killed:
        return "bad", "OOM event"
    if info.health == "starting":
        return "warn", "Starting"
    if info.restart_count > 0 and started_recently(info.started_at, now):
        return "warn", "Running"
    return "ok", "Running"


class AgentMonitor:
    """Read-only Docker API client for live agent container inspection, stats and sibling status.

    Caches live results briefly behind an asyncio.Lock so pagination and log filtering stay fast,
    and uses Docker's one-shot=true stats mode with cached CPU samples to avoid the 1–2 s blocking
    wait of default stream=false stats."""

    def __init__(
        self,
        settings: Settings,
        transport: httpx.AsyncBaseTransport | None = None,
        *,
        cache_seconds: float = CACHE_SECONDS,
        sample_delay: float = CPU_SAMPLE_DELAY,
    ) -> None:
        self._settings = settings
        self._base = docker_base_url(settings.docker_host)
        self._container = settings.agent_container
        self._transport = transport
        self._cache_seconds = cache_seconds
        self._sample_delay = sample_delay
        self._client: httpx.AsyncClient | None = None
        self._lock = asyncio.Lock()
        self._cache: tuple[float, LiveStatus] | None = None
        self._cpu_samples: dict[str, tuple[float, float]] = {}  # by container

    def _http(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                base_url=self._base,
                transport=self._transport,
                timeout=STATS_TIMEOUT,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def inspect_agent(self) -> ContainerInfo:
        name = self._container
        path = f"/containers/{quote(name, safe='')}/json"
        try:
            resp = await self._http().get(path, timeout=INSPECT_TIMEOUT)
        except httpx.TimeoutException:
            return ContainerInfo(error=f"Docker API did not answer within {INSPECT_TIMEOUT:g} s")
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            return ContainerInfo(error=str(exc) or exc.__class__.__name__)
        if resp.status_code == 404:
            return ContainerInfo(not_found=True, error=f"Container {name!r} was not found")
        if resp.status_code != 200:
            return ContainerInfo(error=f"Docker API returned HTTP {resp.status_code}")
        try:
            data = resp.json()
        except ValueError:
            return ContainerInfo(error="Docker API returned invalid JSON")
        if not isinstance(data, dict):
            return ContainerInfo(error="Docker API returned an unexpected container payload")
        return parse_container_inspect(data)

    async def _fetch_stats_once(self, ref: str) -> tuple[dict[str, Any] | None, str]:
        path = f"/containers/{quote(ref, safe='')}/stats"
        try:
            resp = await self._http().get(
                path,
                params={"stream": "false", "one-shot": "true"},
                timeout=STATS_TIMEOUT,
            )
        except httpx.TimeoutException:
            return None, f"Docker stats did not answer within {STATS_TIMEOUT:g} s"
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            return None, str(exc) or exc.__class__.__name__
        if resp.status_code != 200:
            return None, f"Docker stats returned HTTP {resp.status_code}"
        try:
            data = resp.json()
        except ValueError:
            return None, "Docker stats returned invalid JSON"
        if not isinstance(data, dict):
            return None, "Docker stats returned an unexpected payload"
        return data, ""

    async def agent_stats(self, container_id: str) -> tuple[ContainerStats | None, str]:
        ref = container_id or self._container
        data, err = await self._fetch_stats_once(ref)
        if err or data is None:
            return None, err

        prev = self._cpu_samples.get(ref)
        stats = parse_container_stats(data, prev_cpu=prev)
        sample = _cpu_sample_from_stats(data)
        if sample is not None:
            self._cpu_samples[ref] = sample

        # First-ever one-shot sample may have zeroed precpu_stats; take one quick second sample so CPU % works immediately
        if (
            stats is not None
            and stats.cpu_pct is None
            and sample is not None
            and prev is None
            and self._sample_delay > 0
        ):
            await asyncio.sleep(self._sample_delay)
            data2, err2 = await self._fetch_stats_once(ref)
            if not err2 and data2 is not None:
                stats2 = parse_container_stats(data2, prev_cpu=sample)
                sample2 = _cpu_sample_from_stats(data2)
                if sample2 is not None:
                    self._cpu_samples[ref] = sample2
                if stats2 is not None:
                    stats = stats2
        if stats is None:
            return None, "Docker returned empty stats"
        return stats, ""

    async def sibling_containers(self, project: str, agent_id: str) -> tuple[list[SiblingContainer], str]:
        if not project:
            return [], ""
        filters = json.dumps({"label": [f"com.docker.compose.project={project}"]})
        try:
            resp = await self._http().get(
                "/containers/json", params={"all": "1", "filters": filters}, timeout=SIBLINGS_TIMEOUT
            )
        except httpx.TimeoutException:
            return [], f"Docker container list did not answer within {SIBLINGS_TIMEOUT:g} s"
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            return [], str(exc) or exc.__class__.__name__
        if resp.status_code != 200:
            return [], f"Docker container list returned HTTP {resp.status_code}"
        try:
            data = resp.json()
        except ValueError:
            return [], "Docker container list returned invalid JSON"
        if not isinstance(data, list):
            return [], "Docker container list returned an unexpected payload"
        return parse_siblings(data, agent_id), ""

    async def collect(
        self,
        tuning: TuningClient,
        store: Store,
        policy_path: str,
        *,
        bypass_cache: bool = False,
    ) -> LiveStatus:
        """Fetch live container inspect, stats, sibling containers, tuning ping and policy summary."""
        async with self._lock:
            now_mono = time.monotonic()
            if not bypass_cache and self._cache is not None and now_mono - self._cache[0] < self._cache_seconds:
                return self._cache[1]
            result = await self._collect_uncached(tuning, store, policy_path)
            self._cache = (time.monotonic(), result)
            return result

    async def _collect_uncached(
        self,
        tuning: TuningClient,
        store: Store,
        policy_path: str,
    ) -> LiveStatus:
        async def _ping_tuning() -> TuningHealth:
            start = time.monotonic()
            ok, detail = await tuning.ping(timeout=TUNING_TIMEOUT)
            ms = int(round((time.monotonic() - start) * 1000))
            return TuningHealth(ok=ok, latency_ms=ms, detail=detail)

        info = ContainerInfo()
        siblings: list[SiblingContainer] = []
        siblings_error = ""
        tuning_health: TuningHealth | None = TuningHealth(ok=False, detail=f"did not finish within {LIVE_TIMEOUT:g} s")
        policy_summary = PolicySummary(readable=False, error=f"did not finish within {LIVE_TIMEOUT:g} s")

        async def _docker_chain() -> None:
            nonlocal info, siblings, siblings_error

            async def _stats() -> None:
                if info.running and not info.restarting and info.status not in ("restarting", "paused", "dead"):
                    info.stats, info.stats_error = await self.agent_stats(info.id)

            info = await self.inspect_agent()
            async with asyncio.TaskGroup() as sub_tg:
                sub_tg.create_task(_stats())
                sib_t = sub_tg.create_task(self.sibling_containers(info.compose_project, info.id))
            siblings, siblings_error = sib_t.result()

        try:
            async with asyncio.timeout(LIVE_TIMEOUT):
                async with asyncio.TaskGroup() as tg:
                    tg.create_task(_docker_chain())
                    tuning_t = tg.create_task(_ping_tuning()) if tuning.configured else None
                    policy_t = tg.create_task(in_thread(read_policy_summary, policy_path))
                tuning_health = tuning_t.result() if tuning_t else None
                policy_summary = policy_t.result()
        except TimeoutError:
            if not info.id and not info.error:
                info.error = f"Docker API did not answer within {LIVE_TIMEOUT:g} s"

        # Fall back to the stored container ID if Docker API was temporarily unreachable
        if not info.short_id:
            info.short_id = (await in_thread(AgentState(store).get, "agent_container_id") or "")[:12]

        return LiveStatus(
            info=info,
            siblings=siblings,
            siblings_error=siblings_error,
            tuning=tuning_health,
            policy=policy_summary,
        )


# What oas-agent says about itself in its health check: "degraded (policy, geo): ..."
_OWN_STATE = re.compile(r"(ready|degraded|not_ready|failed)(?: \(([a-z_, ]*)\))?(?::|$)")
_WHY = {
    "policy": "OAS WAF refused the protection settings or did not find them; the last good ones are in force.",
    "geo": "The protection settings need countries, and the database for them is missing, refused or older than 45 days.",
    "rules": "A rule pack was refused, or the version that the protection settings ask for is missing.",
    "services": "A learning service did not answer three times in a row. OAS WAF goes on with what it has.",
    "state": "OAS WAF could not save what it has learned, for example because the disk is full.",
    "connections": "Within the last minute, one or more workers of nginx had no connection to OAS WAF, so their "
    "requests were not checked. The log of OAS WAF and the one of nginx say why.",
    "no_nginx": "No worker of nginx is connected to OAS WAF, so no request is checked.",
    "module": "nginx decided about a request without OAS WAF within the last minute.",
    "late": "A request was not checked to its end within the last minute.",
    "sender_work": "A request was not checked within the last minute, because its sender took too much work while "
    "others waited. The event “Too many requests” has the address.",
    "one_sender": "Requests wait, and nearly all of them come from one address. Behind another proxy, nginx has to be "
    "told the address of the client.",
    "loading": "OAS WAF has been loading a file for more than a minute. What was in force before stays.",
    "sandbox": "The kernel has no Landlock, one part of the sandbox of OAS WAF.",
}


def own_state(output: str) -> tuple[str, list[str]]:
    """The state in the agent's health check, "" if there is none, and the words that say why."""
    found = _OWN_STATE.match(output)
    if not found:
        return "", []
    return found[1], [word for word in (found[2] or "").split(", ") if word]


def _assess_own_state(output: str, checks: list[HealthCheck], issues: list[tuple[str, str]]) -> None:
    state, why = own_state(output)
    if state == "ready":
        checks.append(HealthCheck("What OAS WAF says", "ok", "Ready", output))
    elif state == "degraded":
        checks.append(HealthCheck("What OAS WAF says", "warn", "Requests are decided, something needs you", output))
        issues.extend(("warn", _WHY.get(word, f"OAS WAF says: {word}.")) for word in why)


def _assess_requests(found: Inspection, away: bool, checks: list[HealthCheck], issues: list[tuple[str, str]]) -> None:
    if away:  # the container says so itself, and maybe earlier
        checks.append(HealthCheck("Requests", "bad", "Not checked", "OAS WAF does not run"))
        return
    if found.state != EXAMINED or found.numbers is None:
        summary = "Not checked" if found.state == NOT_EXAMINED else "Not known whether they are checked"
        checks.append(HealthCheck("Requests", found.level, summary, found.why))
        issues.extend((a.level, f"{a.title}. {a.text}") for a in found.alarms[:1] if a.level != "info")
        return
    n = found.numbers
    details = [f"{n.connections} connection{'' if n.connections == 1 else 's'} of nginx"]
    details += [f"{n.not_judged} not to their end"] if n.not_judged else []
    details += [f"{n.events_lost} events lost"] if n.events_lost else []
    checks.append(
        HealthCheck("Requests", "ok", f"{n.requests} checked since the start, {n.blocked} blocked", " · ".join(details))
    )


def _assess_container(
    info: ContainerInfo, now: datetime, checks: list[HealthCheck], issues: list[tuple[str, str]]
) -> None:
    title = "Container"
    # order matches container_badge
    uptime = format_uptime(info.started_at, now)
    recent_restart = info.restart_count > 0 and started_recently(info.started_at, now)
    if info.not_found:
        checks.append(HealthCheck(title, "bad", "Container not found", info.error))
        issues.append(("bad", f"{info.error}."))
    elif info.error:
        checks.append(HealthCheck(title, "warn", "Docker status unavailable", info.error))
        issues.append(("warn", f"Could not ask Docker about the container of OAS WAF: {info.error}."))
    elif info.restarting or info.status == "restarting":
        detail = f"{info.restart_count} restart{'s' if info.restart_count != 1 else ''}" if info.restart_count else ""
        checks.append(HealthCheck(title, "bad", "Crash-looping (restarting)", detail))
        issues.append(("bad", "The container of OAS WAF is stuck in a restart loop."))
    elif info.status == "paused":
        checks.append(HealthCheck(title, "bad", "Paused", "No request is checked while it is paused"))
        issues.append(("bad", "The container of OAS WAF is paused, so no request is checked."))
    elif info.status == "dead" or not info.running:
        state_word = info.status or "stopped"
        if info.oom_killed:
            detail = f"Out of memory (exit code {info.exit_code})" if info.exit_code else "Out of memory (OOM)"
            checks.append(HealthCheck(title, "bad", f"Stopped after out-of-memory ({state_word})", detail))
            issues.append(
                ("bad", f"The container of OAS WAF stopped because it ran out of memory (OOM, status: {state_word}).")
            )
        else:
            detail = f"Exit code {info.exit_code}" if info.exit_code else ""
            checks.append(HealthCheck(title, "bad", f"Not running ({state_word})", detail))
            issues.append(("bad", f"The container of OAS WAF is not running (status: {state_word})."))
    elif info.health == "unhealthy":
        detail = info.health_output or f"{info.health_streak} failed checks"
        checks.append(HealthCheck(title, "bad", "Running, but health check failed", detail))
        msg = "The container of OAS WAF is marked unhealthy"
        if info.health_output:
            msg += f" (last check: {info.health_output})"
        issues.append(("bad", msg + "."))
    elif info.oom_killed:
        checks.append(HealthCheck(title, "bad", "Process ran out of memory (OOM)", f"Up {uptime}" if uptime else ""))
        issues.append(
            ("bad", "A process inside the container of OAS WAF was killed because it ran out of memory (OOM).")
        )
    elif info.health == "starting":
        checks.append(HealthCheck(title, "warn", "Starting up", f"Up {uptime}" if uptime else ""))
        issues.append(("warn", "The container of OAS WAF is still starting up."))
    else:
        summary = "Running & healthy" if info.health == "healthy" else "Running"
        parts = [p for p in (f"Up {uptime}" if uptime else "", short_image(info.image)) if p]
        if info.restart_count > 0:
            parts.append(f"{info.restart_count} restart{'s' if info.restart_count != 1 else ''}")
        level = "warn" if recent_restart else "ok"
        if recent_restart:
            issues.append(
                (
                    "warn",
                    f"The container of OAS WAF restarted recently ({info.restart_count} "
                    f"restart{'s' if info.restart_count != 1 else ''} total, up {uptime or '< 1m'}).",
                )
            )
        checks.append(HealthCheck(title, level, summary, " · ".join(parts)))

    # Sustained resource pressure checks (memory only; single CPU sample is shown on the card without flipping verdict)
    if info.stats is not None:
        if info.stats.mem_pct is not None and info.stats.mem_pct >= MEM_BAD_PCT:
            issues.append(
                (
                    "bad",
                    f"OAS WAF uses nearly all its memory: {format_bytes(info.stats.mem_used)} "
                    f"of {format_bytes(info.stats.mem_limit)} ({info.stats.mem_pct:.0f}%).",
                )
            )
        elif info.stats.mem_pct is not None and info.stats.mem_pct >= MEM_WARN_PCT:
            issues.append(
                (
                    "warn",
                    f"OAS WAF uses much memory: {format_bytes(info.stats.mem_used)} "
                    f"of {format_bytes(info.stats.mem_limit)} ({info.stats.mem_pct:.0f}%).",
                )
            )


def _assess_log(ingest_status: str, last_line: str, checks: list[HealthCheck], issues: list[tuple[str, str]]) -> None:
    title = "Log collection"
    if ingest_status == "connected":
        checks.append(HealthCheck(title, "ok", "Connected", last_line))
    elif ingest_status == "not started":
        checks.append(HealthCheck(title, "warn", "Not connected yet", "Waiting for the log follower to start"))
        issues.append(("warn", "Log collection has not connected to OAS WAF yet."))
    else:
        checks.append(HealthCheck(title, "bad", "Disconnected", ingest_status))
        issues.append(("bad", f"Log collection is disconnected ({ingest_status}): new events are not being recorded."))


def _container_summary(info: ContainerInfo, now: datetime) -> str:
    if info.error and not info.not_found:
        return "Docker API unreachable"
    if info.not_found:
        return "Container not found"
    if info.restarting or info.status == "restarting":
        return "Container restarting"
    if info.status in ("paused", "dead") or not info.running:
        return f"Container {info.status or 'stopped'}"
    uptime = format_uptime(info.started_at, now)
    return " · ".join([f"Up {uptime}" if uptime else "Running", *([info.health] if info.health else [])])


def assess_health(
    info: ContainerInfo,
    siblings: Sequence[SiblingContainer],
    tuning: TuningHealth | None,
    policy_summary: PolicySummary,
    policy_state: dict[str, Any],
    ingest_status: str,
    log_summary: AgentLogSummary,
    recent_gaps_count: int,
    siblings_error: str = "",
    now: datetime | None = None,
    requests: Inspection | None = None,
) -> tuple[HealthVerdict, list[HealthCheck]]:
    """Produce a plain-English overall verdict and structured component checks. `tuning` is None if no
    learning service is set up. `requests`: whether they are examined, as every page says it."""
    now = now or datetime.now(UTC)
    issues: list[tuple[str, str]] = []
    checks: list[HealthCheck] = []

    # 1. Whether requests are examined, the container, what the agent says about itself, and the reading of its log
    away = info.not_found or (not info.running and not info.error)
    if requests is not None:
        _assess_requests(requests, away, checks, issues)
    _assess_container(info, now, checks, issues)
    if info.running and info.health == "healthy":
        _assess_own_state(info.health_output, checks, issues)
    last_ago = format_ago(log_summary.last_line_time, now)
    _assess_log(ingest_status, f"Last line {last_ago}" if last_ago else "No log lines recorded yet", checks, issues)

    # 2. Policy check
    pstate = policy_state.get("state", "unknown")
    if not policy_summary.readable:
        checks.append(HealthCheck("Protection settings", "bad", "Cannot be read", policy_summary.error))
        issues.append(("bad", f"The protection settings could not be read: {policy_summary.error}."))
    elif pstate == "refused":
        first = policy_state["refused"]
        detail = f"{first['at']}: {first['text']}" if first["at"] else first["text"]
        checks.append(HealthCheck("Protection settings", "bad", "Refused by OAS WAF", detail))
        with contextlib.suppress(ValueError):  # the agent says the same in its health check
            issues.remove(("warn", _WHY["policy"]))
        issues.append(("bad", "OAS WAF refused the new protection settings, so the ones before stay in force."))
    elif pstate == "unconfirmed":
        checks.append(HealthCheck("Protection settings", "warn", "Not confirmed yet", "Written, waiting for OAS WAF"))
        issues.append(("warn", "OAS WAF has not confirmed the last change of the protection settings yet."))
    elif pstate == "waiting":
        checks.append(HealthCheck("Protection settings", "warn", "Reloading…", "Usually confirmed within 10 seconds"))
    elif away:
        loaded_ago = format_ago(policy_state.get("loaded_at", ""), now)
        checks.append(
            HealthCheck(
                "Protection settings",
                "warn",
                "Not in force: OAS WAF does not run",
                f"loaded {loaded_ago}" if loaded_ago else "",
            )
        )
    else:
        loaded_ago = format_ago(policy_state.get("loaded_at", ""), now)
        detail_parts = [f"Default: {policy_summary.default_mode_label}"]
        if policy_summary.total_rules:
            detail_parts.append(
                f"{policy_summary.total_rules} site{'s' if policy_summary.total_rules != 1 else ''} with settings of {'their' if policy_summary.total_rules != 1 else 'its'} own"
            )
        if loaded_ago:
            detail_parts.append(f"loaded {loaded_ago}")
        summary = "Loaded & active" if pstate == "loaded" else "Readable (no load logged yet)"
        checks.append(HealthCheck("Protection settings", "ok", summary, " · ".join(detail_parts)))

    # 3. Learning service, if there is one
    if tuning is not None and tuning.ok:
        checks.append(HealthCheck("Learning service", "ok", "Reachable", f"Responded in {tuning.latency_ms} ms"))
    elif tuning is not None:
        checks.append(HealthCheck("Learning service", "warn", "Unreachable", tuning.detail))
        issues.append(
            (
                "warn",
                f"The learning service could not be reached ({tuning.detail}): its questions are missing.",
            )
        )

    # 4. Log issues & recent gaps (24h window so an old upgrade does not warn for 30 days)
    if log_summary.errors_24h > 0:
        n = log_summary.errors_24h
        issues.append(
            ("warn", f"{n} error line{'s' if n != 1 else ''} appeared in the log of OAS WAF in the last 24 hours.")
        )
    if recent_gaps_count > 0:
        issues.append(
            (
                "warn",
                f"{recent_gaps_count} gap{'s' if recent_gaps_count != 1 else ''} in log collection in the last 24 hours; "
                "some events may be missing.",
            )
        )

    # 5. Companion stack containers
    if siblings_error:
        issues.append(("warn", f"Could not list the other containers: {siblings_error}."))
    unhealthy_siblings = [s for s in siblings if s.level != "ok"]
    if unhealthy_siblings:
        names = ", ".join(f"{s.service} ({s.health or s.state})" for s in unhealthy_siblings[:4])
        sev = "bad" if any(s.level == "bad" for s in unhealthy_siblings) else "warn"
        issues.append(
            (
                sev,
                f"{len(unhealthy_siblings)} other container{'s' if len(unhealthy_siblings) != 1 else ''} "
                f"{'need' if len(unhealthy_siblings) != 1 else 'needs'} attention: {names}.",
            )
        )

    # Overall verdict
    has_bad = any(lvl == "bad" for lvl, _ in issues)
    has_warn = any(lvl == "warn" for lvl, _ in issues)
    if has_bad:
        level = "bad"
        headline = "OAS WAF needs attention"
    elif info.error:
        level = "warn"
        headline = "The status of OAS WAF is unknown"
    elif has_warn:
        level = "warn"
        headline = "OAS WAF is running, with something to look at"
    else:
        level = "ok"
        headline = "OAS WAF is running normally"

    summary_parts = [_container_summary(info, now)]
    loaded_ago = format_ago(policy_state.get("loaded_at", ""), now)
    if loaded_ago:
        summary_parts.append(f"protection settings loaded {loaded_ago}")
    if log_summary.errors_24h == 0:
        summary_parts.append("no errors in the last 24h")
    else:
        n = log_summary.errors_24h
        summary_parts.append(f"{n} error{'s' if n != 1 else ''} in the last 24h")
    summary_text = (
        " · ".join(summary_parts)
        if summary_parts
        else "Live status from Docker, protection settings, learning and logs."
    )

    return HealthVerdict(level=level, headline=headline, summary=summary_text, issues=issues), checks
