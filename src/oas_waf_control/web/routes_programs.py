"""Another program behind a site: the answer to the question, and what to look at afterwards."""

from __future__ import annotations

from fastapi import APIRouter, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse, Response

from .. import programs
from ..app_state import state
from ..csrf import verify_csrf
from ..learning_orders import OrdersNotWritten, OrdersUnreadable
from ..threads import in_thread
from . import begin_again
from . import learning_texts as t
from .common import policy_file, render
from .learning_view import clock
from .programs_view import PAGE, assets_of, belongings, left_behind, look, page_url, with_own_rules
from .sites_view import sites_page

router = APIRouter()

ANOTHER, SAME = "another program", "same program"  # as in the audit log


def _begin(request: Request, names: list[str]) -> str:
    """Why it could not begin again, or ""."""
    try:
        snapshot = policy_file(request).read()
    except Exception as exc:  # noqa: BLE001 - whatever is wrong with the file
        return f"The protection settings could not be read: {exc}"
    try:
        app = state(request)
        names = with_own_rules(app, snapshot, names)
        begin_again.give(request, [*assets_of(snapshot, names), *left_behind(app, snapshot, names)])
    except (OrdersUnreadable, OrdersNotWritten) as exc:
        return begin_again.failed(request, exc)
    return ""


@router.post(PAGE)
async def answer(
    request: Request,
    host: list[str] = Form([]),
    mark: str = Form(""),
    said: str = Form("", alias="answer"),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    if said not in (ANOTHER, SAME):
        return await sites_page(request, 400, message=t.NO_ANSWER)
    store = state(request).store
    await in_thread(look, state(request))  # the address may have changed again since
    if not await in_thread(programs.is_asked, store, host, mark):
        return await sites_page(request, 409, message=t.NOT_ASKED)
    can = await in_thread(begin_again.cannot, request) in ("", t.CANNOT_TELL)
    if said == ANOTHER and can and (reason := await in_thread(_begin, request, host)):
        return await sites_page(request, 500, message=reason)
    await in_thread(programs.settle, store, host)
    if said == SAME:
        return RedirectResponse("/sites?done=same-program", status_code=303)
    return RedirectResponse(page_url(host), status_code=303)


@router.get(PAGE)
def afterwards(request: Request, host: list[str] = Query([]), deleted: str = "", watched: str = "") -> Response:
    if not host or not set(host) <= programs.names(state(request).store):
        raise HTTPException(404, t.NOT_THERE)
    try:
        found, error = belongings(request, host), ""
    except Exception as exc:  # noqa: BLE001 - whatever is wrong with the file
        found, error = None, f"The protection settings could not be read: {exc}"
    reason = begin_again.cannot(request)
    return render(
        request,
        "learning_program.html",
        {
            "t": t,
            "names": [t.ANY_NAME if name == "_" else name for name in host],
            "hosts": host,
            "found": found,
            "error": error,
            "cannot": "" if reason == t.CANNOT_TELL else reason,
            "orders": begin_again.orders(request, found.assets if found else [], clock(request)),
            "done": t.EXCEPTION_GONE if deleted == "1" else t.MODE_SET if watched == "1" else "",
        },
    )
