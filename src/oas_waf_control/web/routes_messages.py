"""Close a message at the top of a page, and show it again."""

from __future__ import annotations

from urllib.parse import urlsplit

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from ..app_state import state
from ..closed_messages import ALARM, MARK, MESSAGES, close, reopen
from ..csrf import verify_csrf
from .common import render

router = APIRouter()


def _local(back: str, referer: str) -> str:
    """An address of this interface, else the overview. `back` is the path of the page that has the message; what it
    was asked for, such as the filters of a list, is in the address that the browser says it comes from."""
    if not back.startswith("/") or back.startswith("//") or "\\" in back or not back.isprintable():
        return "/dashboard"
    came = urlsplit(referer)
    return f"{back}?{came.query}" if came.query and came.path == back else back


def _checked(key: str) -> str:
    if key not in MESSAGES:
        raise HTTPException(status_code=400, detail="There is no such message.")
    return key


def _answer(request: Request, key: str, back: str) -> Response:
    if request.headers.get("hx-request") != "true":
        return RedirectResponse(_local(back, request.headers.get("referer", "")), status_code=303)
    if key.startswith(ALARM):
        return render(request, "_protection_bar.html", {"alone": True})
    return Response("", media_type="text/html")  # it goes from its place


@router.post("/settings/messages/close")
def close_message(
    request: Request,
    key: str = Form(""),
    mark: str = Form(""),
    back: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    """`mark` stands for the reason that the user saw. If there is another one by now, the message stays."""
    verify_csrf(request, csrf)
    if not MARK.fullmatch(mark):
        raise HTTPException(status_code=400, detail="There is no such message.")
    close(state(request).store, getattr(request.state, "user", ""), _checked(key), mark)
    return _answer(request, key, back)


@router.post("/settings/messages/show")
def show_message(
    request: Request, key: str = Form(""), back: str = Form("/settings#closed"), csrf: str | None = Form(None)
) -> Response:
    verify_csrf(request, csrf)
    reopen(state(request).store, getattr(request.state, "user", ""), _checked(key))
    return _answer(request, key, back)
