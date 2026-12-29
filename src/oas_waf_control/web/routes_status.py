"""State of the last policy change, polled by the header and the events page."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response

from ..app_state import state
from ..events import exception_id
from .common import asset, header_context, render
from .countries import NAMES, place

router = APIRouter()


@router.get("/_status")
def status_fragment(request: Request) -> Response:
    return render(request, "_policy_status.html")


@router.get("/_status/protection")
def protection_fragment(request: Request, known: str = "") -> Response:
    """The bar that says that requests are not examined, for a page that is open. Nothing if it has not changed."""
    if known and known == header_context(request)["inspection_key"]:
        return Response(status_code=204)
    return render(request, "_protection_bar.html", {"alone": True})


@router.get("/_status/open-note")
def open_note_fragment(request: Request) -> Response:
    """The events page's note while the agent has not loaded the policy; polled like the header."""
    return render(request, "_open_policy_note.html")


@router.get("/_status/countries")
def countries() -> list[dict[str, str]]:
    """For the fields that take countries: what app.js offers there."""
    known = sorted(map(place, NAMES), key=lambda c: c.name.casefold())
    return [{"code": c.code, "name": c.name, "flag": asset(c.flag)} for c in known]


@router.get("/_status/exception")
def exception_fragment(request: Request, name: str = "") -> Response:
    """On the page of an event, after an exception was made from it: whether it is in force, and whether it works."""
    met = state(request).store.count_by_exception(exception_id(name))
    return render(request, "_exception_status.html", {"exception": name, "met": met})
