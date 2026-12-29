"""State of the last policy change, polled by the header and the events page."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import Response

from .common import header_context, render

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
