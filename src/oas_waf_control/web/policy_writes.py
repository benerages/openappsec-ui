"""What pages say when a policy change fails, and the note that one was written."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta

from starlette.requests import Request

from ..app_state import AppState, state
from ..policy import PolicyWriteError
from ..timefmt import to_agent_ts

WRITE_TAKES = timedelta(seconds=5)  # at most, from the file to the note of it
CONFLICT = "The protection settings were changed in the meantime. Reload the page."


def write_error(exc: PolicyWriteError) -> str:
    return f"Could not write the protection settings: {exc}. Check that UID 10001 can create files in their directory."


def mark_written(request: Request) -> None:
    note_written(state(request))


def note_written(app: AppState) -> None:
    """Note when the policy was written: the time of the file, which is before any agent could load it."""
    now = datetime.now(UTC)
    try:
        written = datetime.fromtimestamp(os.stat(app.settings.policy_path).st_mtime, UTC)
    except OSError:
        written = now
    if not timedelta(0) <= now - written <= WRITE_TAKES:  # another clock, for example of a file server
        written = now
    app.store.set_state("policy_written_at", to_agent_ts(written))
