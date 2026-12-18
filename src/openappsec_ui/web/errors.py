"""Error pages: a refused or failed request gets a page in the layout of the UI, with what went
wrong and a way back, instead of bare JSON or text. A part of a page (htmx) gets a short text,
which app.js shows."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from http import HTTPStatus

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, Response

from ..access import login_url
from ..app_state import state
from ..threads import in_thread
from .common import render
from .security import add_security_headers

log = logging.getLogger(__name__)

TITLES = {
    400: "The request was not valid",
    401: "Your session has ended",
    403: "Not allowed",
    404: "Not found",
    405: "Not possible here",
    409: "Changed meanwhile",
    500: "Something went wrong",
}
INCOMPLETE = "The form was not complete. Reload the page and try again."
FAILED = "The request failed on the server. The container log has the details."


def _back(request: Request) -> str:
    """The page the request came from, if it is one of this UI; else the overview."""
    referer = request.headers.get("referer", "")
    base = state(request).settings.base_url
    path = referer[len(base) :]
    if referer.startswith(base + "/") and not path.startswith(("//", "/\\")) and path != request.url.path:
        return path
    return "/"


def _text(status: int, message: str) -> Response:
    return PlainTextResponse(message, status_code=status)


async def error_page(request: Request, status: int, message: str, headers: Mapping[str, str] | None = None) -> Response:
    if "hx-request" in request.headers:
        response = _text(status, message)
    else:
        title = TITLES.get(status) or HTTPStatus(status).phrase
        context = {
            "status": status,
            "title": title,
            "message": message,
            "back": _back(request),
            "login": login_url(request, _back(request)),
            "signed_in": bool(getattr(request.state, "user", "")),
        }
        try:
            response = await in_thread(render, request, "error.html", context, status)
        except Exception:
            log.exception("the error page could not be shown")
            response = HTMLResponse(f"<!DOCTYPE html><title>{title}</title><h1>{title}</h1>", status_code=status)
    if headers:
        response.headers.update(headers)
    add_security_headers(response)
    return response


async def _http_error(request: Request, exc: HTTPException) -> Response:
    message = exc.detail if isinstance(exc.detail, str) and exc.detail else HTTPStatus(exc.status_code).phrase
    return await error_page(request, exc.status_code, message, exc.headers)


async def _validation_error(request: Request, exc: RequestValidationError) -> Response:
    return await error_page(request, 400, INCOMPLETE)


async def _server_error(request: Request, exc: Exception) -> Response:
    # Starlette raises the exception again after this answer: the server logs it with its traceback
    return await error_page(request, 500, FAILED)


def install_error_pages(app: FastAPI) -> None:
    # Starlette types every handler as taking Exception, not the class it is registered for
    app.add_exception_handler(HTTPException, _http_error)  # type: ignore[arg-type]
    app.add_exception_handler(RequestValidationError, _validation_error)  # type: ignore[arg-type]
    app.add_exception_handler(Exception, _server_error)
