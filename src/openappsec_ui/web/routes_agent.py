"""Agent tab: live health, resource metrics, stack status and the agent's log."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Request
from fastapi.responses import Response

from ..agent_status import (
    CPU_WARN_PCT,
    MEM_BAD_PCT,
    MEM_WARN_PCT,
    AgentView,
    ContainerInfo,
    assess_health,
    container_badge,
    format_ago,
    format_bytes,
    format_uptime,
    short_image,
)
from ..agents import Gap, agent_states, log_gaps
from ..app_state import state
from ..config import Settings
from ..db import AgentLine, AgentLogSummary, Store
from ..events import Report
from ..threads import in_thread
from ..timefmt import to_agent_ts
from .common import policy_status, render_async
from .display import compact, pretty_json

router = APIRouter()

PER_PAGE = 100
MAX_PAGE = 100_000
KINDS = {
    "security": "Security event",
    "system": "System event",
    "text": "Text",
    "issues": "Errors & warnings",
}
SHORT_KINDS = {
    "security": "Security",
    "system": "System",
    "text": "Text",
    "issues": "Issues",
}


@dataclass
class _AgentSnapshot:
    """What the database has about one agent."""

    ingest_status: str
    loaded_at: str
    refused_at: str  # "" if it has loaded a policy since
    report: Report  # about the policy it loaded or refused last
    stats: tuple[str, str] | None


@dataclass
class _DbSnapshot:
    lines: list[AgentLine]
    total: int
    page: int
    pages: int
    log_summary: AgentLogSummary
    events_24h: dict[str, int]
    traffic_24h: int | None
    ingest_status: str
    policy_state: dict[str, Any]
    gaps: list[Gap]
    recent_gaps_count: int
    agents: dict[str, _AgentSnapshot]


def _summary(raw: str) -> dict[str, str]:
    """What a line about a request says at a glance: the request and what the agent did with it."""
    try:
        data = json.loads(raw)["eventData"]
        parts = {
            key: data.get(name)
            for key, name in (
                ("site", "httpHostName"),
                ("path", "httpUriPath"),
                ("action", "securityAction"),
                ("type", "waapIncidentType"),
            )
        }
    except (ValueError, TypeError, KeyError, AttributeError):
        return {}
    return {key: value for key, value in parts.items() if isinstance(value, str) and value}


def _agent_snapshots(store: Store, settings: Settings) -> dict[str, _AgentSnapshot]:
    found = {}
    for agent in agent_states(store, settings):
        loaded_at, refused_at = agent.get("policy_loaded_at") or "", agent.get("policy_refused_at") or ""
        refused = bool(refused_at) and refused_at >= loaded_at
        found[agent.name] = _AgentSnapshot(
            ingest_status=agent.get("ingest_status") or "not started",
            loaded_at=loaded_at,
            refused_at=refused_at if refused else "",
            report=agent.report("refused" if refused else "loaded"),
            stats=agent.stats(),
        )
    return found


def _db_snapshot(store: Store, settings: Settings, kind: str, page: int, now: datetime) -> _DbSnapshot:
    lines, total = store.query_agent_log(kind, page, PER_PAGE)
    pages = max(1, -(-total // PER_PAGE))
    if page > pages:  # a page behind the last one: show the last one
        page = pages
        lines, total = store.query_agent_log(kind, page, PER_PAGE)
    since_24h = now - timedelta(hours=24)
    cutoff_24h = to_agent_ts(since_24h)
    log_summary = store.agent_log_summary(since_24h, recent_limit=5)
    events_24h = store.dashboard_events(since_24h).totals
    traffic_24h = store.traffic_requests_since(since_24h) if settings.nginx_log_dir else None
    agents = _agent_snapshots(store, settings)
    p_status = policy_status(store, settings, now)
    gaps = log_gaps(store, settings, now - timedelta(days=settings.agent_log_retention_days))
    recent_gaps_count = sum(1 for gap in gaps if gap.end >= cutoff_24h)
    return _DbSnapshot(
        lines=lines,
        total=total,
        page=page,
        pages=pages,
        log_summary=log_summary,
        events_24h=events_24h,
        traffic_24h=traffic_24h,
        ingest_status=agents[settings.agent_container].ingest_status,
        policy_state=p_status,
        gaps=gaps,
        recent_gaps_count=recent_gaps_count,
        agents=agents,
    )


def _resources(info: ContainerInfo) -> dict[str, Any]:
    stats = info.stats
    cpu_pct = stats.cpu_pct if stats is not None else None
    cpu_share = stats.cpu_share_pct if stats is not None else None
    mem_pct = stats.mem_pct if stats is not None else None
    cpu_level = "warn" if (cpu_share is not None and cpu_share >= CPU_WARN_PCT) else "ok"
    mem_level = (
        "bad"
        if (mem_pct is not None and mem_pct >= MEM_BAD_PCT)
        else "warn"
        if (mem_pct is not None and mem_pct >= MEM_WARN_PCT)
        else "ok"
    )
    return {
        "available": stats is not None,
        "error": info.stats_error,
        "cpu_pct": cpu_pct,
        "online_cpus": stats.online_cpus if stats is not None else 1,
        "cpu_bar": cpu_share if cpu_share is not None else 0.0,
        "cpu_level": cpu_level,
        "mem_used": format_bytes(stats.mem_used) if stats is not None else "",
        "mem_limit": format_bytes(stats.mem_limit) if (stats is not None and stats.mem_limit) else "",
        "mem_pct": mem_pct,
        "mem_bar": min(100.0, max(0.0, mem_pct)) if mem_pct is not None else 0.0,
        "mem_level": mem_level,
        "pids": stats.pids if stats is not None else None,
    }


def _agent_card(name: str, info: ContainerInfo, db: _AgentSnapshot, several: bool, now: datetime) -> dict[str, Any]:
    """What the page shows about one agent; `name` only if there are several."""
    level, label = container_badge(info, now)
    return {
        "name": name if several else "",
        "info": info,
        "db": db,
        "details": several or info.is_oas,  # the version and the like; the page was made for one C++ agent
        "container_state": {"level": level, "label": label},
        "uptime": format_uptime(info.started_at, now),
        "image_short": short_image(info.image),
        "resources": _resources(info),
        "stats": (db.stats[0], pretty_json(db.stats[1])) if db.stats else None,
    }


@router.get("/agent")
async def agent_page(request: Request, kind: str = "", page: int = 1, refresh: int = 0) -> Response:
    kind = kind if kind in KINDS else ""
    page = min(max(page, 1), MAX_PAGE)
    app_st = state(request)
    store = app_st.store
    settings = app_st.settings
    now = datetime.now(UTC)

    async with asyncio.TaskGroup() as tg:
        live_t = tg.create_task(
            app_st.agent_monitor.collect(
                app_st.tuning,
                store,
                settings.policy_path,
                bypass_cache=bool(refresh),
            )
        )
        db_t = tg.create_task(
            in_thread(
                _db_snapshot,
                store,
                settings,
                kind,
                page,
                now,
            )
        )
    live = live_t.result()
    db = db_t.result()

    verdict, checks = assess_health(
        info=live.info,
        siblings=live.siblings,
        tuning=live.tuning,
        policy_summary=live.policy,
        policy_state=db.policy_state,
        ingest_status=db.ingest_status,
        log_summary=db.log_summary,
        recent_gaps_count=db.recent_gaps_count,
        siblings_error=live.siblings_error,
        now=now,
        agents=[AgentView(name, info, db.agents[name].ingest_status) for name, info in live.agents],
    )

    status = {
        "ingest": db.ingest_status,
        "last_line": db.log_summary.last_line_time,
        "last_line_ago": format_ago(db.log_summary.last_line_time, now),
        "policy_loaded_at": db.policy_state["loaded_at"],
        "policy_loaded_ago": format_ago(db.policy_state["loaded_at"], now),
        "policy_state": db.policy_state["state"],
        "last_24h": db.log_summary.lines_24h,
    }

    def page_url(n: int, *, force_refresh: bool = False) -> str:
        params: dict[str, str] = {}
        if kind:
            params["kind"] = kind
        if n > 1 or not force_refresh:
            params["page"] = str(n)
        if force_refresh:
            params["refresh"] = "1"
        return "/agent?" + urlencode(params) if params else "/agent"

    return await render_async(
        request,
        "agent.html",
        {
            "verdict": verdict,
            "checks": checks,
            "info": live.info,
            "agents": [
                _agent_card(name, info, db.agents[name], len(live.agents) > 1, now) for name, info in live.agents
            ],
            "siblings": live.siblings,
            "siblings_error": live.siblings_error,
            "short_image": short_image,
            "policy_summary": live.policy,
            "log_summary": db.log_summary,
            "events_24h": db.events_24h,
            "traffic_24h": db.traffic_24h,
            "compact": compact,
            "refresh_url": page_url(db.page, force_refresh=True),
            "recent_issues": [
                (line, pretty_json(line.raw), _summary(line.raw)) for line in db.log_summary.recent_issues
            ],
            "lines": [(line, pretty_json(line.raw), _summary(line.raw)) for line in db.lines],
            "total": db.total,
            "page": db.page,
            "pages": db.pages,
            "prev_url": page_url(db.page - 1) if db.page > 1 else "",
            "next_url": page_url(db.page + 1) if db.page * PER_PAGE < db.total else "",
            "kind": kind,
            "kinds": KINDS,
            "short_kinds": SHORT_KINDS,
            "status": status,
            "gaps": db.gaps,
        },
    )
