"""Agent tab: live health, resource metrics, stack status and the agent's log."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Request
from fastapi.responses import Response

from ..agent_status import (
    CPU_WARN_PCT,
    MEM_BAD_PCT,
    MEM_WARN_PCT,
    ContainerInfo,
    assess_health,
    container_badge,
    format_ago,
    format_bytes,
    format_uptime,
    short_image,
)
from ..agents import AgentState
from ..app_state import state
from ..config import Settings
from ..db import AgentLine, AgentLogSummary, Store
from ..events import Report
from ..protection_state import Inspection, inspection
from ..threads import in_thread
from ..timefmt import to_agent_ts
from .common import policy_status, render_async
from .display import compact, pretty_json
from .listing import Column, Facet, Listing, Query, remember
from .overview_texts import length

router = APIRouter()

UNEXAMINED_FOR = timedelta(days=30)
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
class _DbSnapshot:
    lines: list[AgentLine]
    total: int
    page: int
    pages: int
    log_summary: AgentLogSummary
    events_24h: dict[str, int]
    since_24h: str  # since when they are counted
    traffic_24h: int | None
    ingest_status: str
    policy_state: dict[str, Any]
    gaps: list[tuple[str, str]]
    recent_gaps_count: int
    refused_at: str  # "" if the agent has loaded a policy since
    report: Report  # about the policy it loaded or refused last
    stats: tuple[str, str] | None
    requests: Inspection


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


SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
COLUMNS = [
    Column[AgentLine]("time", "Time", lambda line: line.log_time, falling=True),
    Column[AgentLine]("kind", "Kind", lambda line: line.kind),
    Column[AgentLine]("severity", "Severity", lambda line: line.severity, falling=True),
]
FACETS = [Facet[AgentLine]("severity", "Severity", {s: s for s in SEVERITIES}, lambda line: [line.severity])]


def _db_snapshot(store: Store, settings: Settings, kind: str, page: int, now: datetime, query: Query) -> _DbSnapshot:
    find = partial(
        store.query_agent_log,
        severity=query.chosen.get("severity", ""),
        text=query.text,
        order=query.sort or "time",
        falling=query.falling if query.sort else True,
    )
    lines, total = find(kind, page, PER_PAGE)
    pages = max(1, -(-total // PER_PAGE))
    if page > pages:  # a page behind the last one: show the last one
        page = pages
        lines, total = find(kind, page, PER_PAGE)
    since_24h = now - timedelta(hours=24)
    cutoff_24h = to_agent_ts(since_24h)
    log_summary = store.agent_log_summary(since_24h, recent_limit=5)
    events_24h = store.dashboard_events(since_24h).totals
    traffic_24h = store.traffic_requests_since(since_24h) if settings.nginx_log_dir else None
    agent, p_status = AgentState(store), policy_status(store, now)
    loaded_at, refused_at = agent.get("policy_loaded_at") or "", agent.get("policy_refused_at") or ""
    refused = bool(refused_at) and refused_at >= loaded_at
    gaps = store.gaps(now - timedelta(days=settings.agent_log_retention_days))
    recent_gaps_count = sum(1 for _start, end in gaps if end >= cutoff_24h)
    return _DbSnapshot(
        lines=lines,
        total=total,
        page=page,
        pages=pages,
        log_summary=log_summary,
        events_24h=events_24h,
        since_24h=cutoff_24h,
        traffic_24h=traffic_24h,
        ingest_status=agent.get("ingest_status") or "not started",
        policy_state=p_status,
        gaps=gaps,
        recent_gaps_count=recent_gaps_count,
        refused_at=refused_at if refused else "",
        report=agent.report("refused" if refused else "loaded"),
        stats=agent.stats(),
        requests=inspection(store, now),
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


@router.get("/agent")
async def agent_page(request: Request, kind: str = "", page: int = 1, refresh: int = 0) -> Response:
    kind = kind if kind in KINDS else ""
    page = min(max(page, 1), MAX_PAGE)
    app_st = state(request)
    store = app_st.store
    settings = app_st.settings
    now = datetime.now(UTC)

    query = await in_thread(remember, request, "/agent", COLUMNS, FACETS)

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
                query,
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
        requests=db.requests,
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
        params = dict([("kind", kind)] if kind else []) | dict(query.pairs())
        if n > 1 or not force_refresh:
            params["page"] = str(n)
        if force_refresh:
            params["refresh"] = "1"
        return "/agent?" + urlencode(params) if params else "/agent"

    listed = Listing(
        "/agent",
        db.lines,
        COLUMNS,
        FACETS,
        query,
        tie=lambda line: 0,
        keep=[("kind", kind)] if kind else [],
        anchor="#log",
        total=db.total,
    )
    unexamined = await in_thread(state(request).store.unexamined, now - UNEXAMINED_FOR)
    unexamined.reverse()
    return await render_async(
        request,
        "agent.html",
        {
            "listed": listed,
            "kind_urls": {
                key: "/agent?" + urlencode([("kind", key), *query.pairs()] if key else [("page", "1"), *query.pairs()])
                for key in ("", *SHORT_KINDS)
            },
            "verdict": verdict,
            "checks": checks,
            "info": live.info,
            "container_state": dict(zip(("level", "label"), container_badge(live.info, now), strict=True)),
            "uptime": format_uptime(live.info.started_at, now),
            "resources": _resources(live.info),
            "refused_at": db.refused_at,
            "report": db.report,
            "stats": (db.stats[0], pretty_json(db.stats[1])) if db.stats else None,
            "siblings": live.siblings,
            "siblings_error": live.siblings_error,
            "short_image": short_image,
            "policy_summary": live.policy,
            "log_summary": db.log_summary,
            "events_24h": db.events_24h,
            "events_url": "/events?" + urlencode([("view", "list"), ("start", db.since_24h)]),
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
            "log_open": bool(
                {"kind", "page", "sort", "q", "severity"} & set(request.query_params)
            ),  # else closed: it is long
            "kinds": KINDS,
            "short_kinds": SHORT_KINDS,
            "status": status,
            "gaps": db.gaps,
            "unexamined": unexamined[:20],
            "length": length,
        },
    )
