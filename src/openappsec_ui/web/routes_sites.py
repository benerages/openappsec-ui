"""Sites page routes: the list (see sites_view.py), the mode of a rule and the open-event count."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response

from ..csrf import verify_csrf
from ..policy import PolicyConflict, PolicyInvalid, PolicyWriteError
from ..threads import in_thread
from .common import policy_file, render
from .open_events import default_since, open_summary
from .policy_writes import CONFLICT, mark_written, write_error
from .sites_view import DONE, sites_page

log = logging.getLogger(__name__)

router = APIRouter()


@router.get("/sites")
async def sites(request: Request) -> Response:
    q = request.query_params
    return await sites_page(request, done=DONE.get(q.get("done", ""), ""), done_host=q.get("host", ""))


@router.post("/rules/mode")
@router.post("/hosts/mode")  # the old address, for pages loaded before an update
async def set_mode(
    request: Request, host: str = Form(""), mode: str = Form(""), sha256: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    verify_csrf(request, csrf)
    try:
        new_sha256 = await in_thread(policy_file(request).set_mode, host, mode, sha256)
    except PolicyConflict:
        return await sites_page(request, 409, message=CONFLICT)
    except PolicyInvalid as exc:
        return await sites_page(request, 400, message=f"Not saved: {exc}")
    except PolicyWriteError as exc:
        return await sites_page(request, 500, message=write_error(exc))
    if new_sha256 != sha256:
        await in_thread(mark_written, request)
    return RedirectResponse("/sites", status_code=303)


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
