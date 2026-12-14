"""Agent tab: everything the agent writes to its log, and whether it is alive."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

from fastapi import APIRouter, Request
from fastapi.responses import Response

from .common import in_thread, render_async

router = APIRouter()

PER_PAGE = 100
KINDS = {"security": "Security event", "system": "System event", "text": "Text"}


def _pretty(raw: str) -> str:
    try:
        return json.dumps(json.loads(raw), indent=2, ensure_ascii=False)
    except (ValueError, TypeError):
        return raw


def _status(store) -> dict:
    last = store.last_agent_line()
    return {
        "ingest": store.get_state("ingest_status") or "not started",
        "last_line": last.log_time if last else "",
        "policy_loaded_at": store.get_state("policy_loaded_at") or "",
        "container": (store.get_state("agent_container_id") or "")[:12],
        "last_24h": store.count_agent_lines_since(datetime.now(UTC) - timedelta(hours=24)),
    }


@router.get("/agent")
async def agent_page(request: Request, kind: str = "", page: int = 1) -> Response:
    kind = kind if kind in KINDS else ""
    page = max(page, 1)
    store = request.app.state.store
    lines, total = await in_thread(store.query_agent_log, kind, page, PER_PAGE)
    status = await in_thread(_status, store)

    def page_url(n: int) -> str:
        params = {"kind": kind} if kind else {}
        params["page"] = str(n)
        return "/agent?" + urlencode(params)

    return await render_async(request, "agent.html", {
        "lines": [(line, _pretty(line.raw)) for line in lines],
        "total": total,
        "page": page,
        "pages": max(1, -(-total // PER_PAGE)),
        "prev_url": page_url(page - 1) if page > 1 else "",
        "next_url": page_url(page + 1) if page * PER_PAGE < total else "",
        "kind": kind,
        "kinds": KINDS,
        "status": status,
    })
