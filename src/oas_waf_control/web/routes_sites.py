"""Sites page routes: the list (see sites_view.py), and the open-event count."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse, Response

from ..threads import in_thread
from .common import render
from .open_events import default_since, open_summary
from .sites_view import DONE, filters_again, now_so, sites_page

router = APIRouter()


@router.get("/sites")
async def sites(request: Request) -> Response:
    q = request.query_params
    if back := await in_thread(filters_again, request):
        return RedirectResponse(back, status_code=303)
    if "now" in q:
        return await sites_page(request, done=now_so(q["now"], q.get("host", "")))
    return await sites_page(request, done=DONE.get(q.get("done", ""), ""), done_host=q.get("host", ""))


@router.get("/hosts")
@router.get("/nginx")
def old_pages(request: Request) -> Response:
    """Until 0.12 the rules and the nginx hosts had a page each."""
    return RedirectResponse("/sites" + (f"?{request.url.query}" if request.url.query else ""), status_code=308)


@router.get("/_status/open-count")
async def open_count(request: Request) -> Response:
    """The number in the menu. Loaded after the page, so that no page waits for it."""
    summary = await open_summary(request, default_since(request))
    return await in_thread(render, request, "_open_count.html", {"count": summary.total, "error": summary.error})
