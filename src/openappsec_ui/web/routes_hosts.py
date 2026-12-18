"""State of the last policy change, and what pages say when a change fails."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Request
from fastapi.responses import Response

from ..app_state import state
from ..policy import PolicyWriteError
from ..timefmt import to_agent_ts
from .common import render

router = APIRouter()

CONFLICT = "The policy was changed in the meantime. Reload the page."


def write_error(exc: PolicyWriteError) -> str:
    return f"Could not write the policy: {exc}. Check that UID 10001 can create files in the policy directory."


def mark_written(request: Request) -> None:
    state(request).store.set_state("policy_written_at", to_agent_ts(datetime.now(UTC)))


@router.get("/_status")
def status_fragment(request: Request) -> Response:
    return render(request, "_policy_status.html")


@router.get("/_status/open-note")
def open_note_fragment(request: Request) -> Response:
    """The events page's note while the agent has not loaded the policy; polled like the header."""
    return render(request, "_open_policy_note.html")
