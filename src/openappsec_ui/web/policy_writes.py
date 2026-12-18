"""What pages say when a policy change fails, and the note that one was written."""

from __future__ import annotations

from datetime import UTC, datetime

from starlette.requests import Request

from ..app_state import state
from ..policy import PolicyWriteError
from ..timefmt import to_agent_ts

CONFLICT = "The policy was changed in the meantime. Reload the page."


def write_error(exc: PolicyWriteError) -> str:
    return f"Could not write the policy: {exc}. Check that UID 10001 can create files in the policy directory."


def mark_written(request: Request) -> None:
    state(request).store.set_state("policy_written_at", to_agent_ts(datetime.now(UTC)))
