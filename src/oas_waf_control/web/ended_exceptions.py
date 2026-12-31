"""Deletes temporary exceptions soon after their end, and keeps what they were for the events that name them."""

from __future__ import annotations

import json
import logging
from collections.abc import Collection
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI
from ruamel.yaml import YAMLError

from ..app_state import AppState, app_state
from ..audit import DONE, clean
from ..db import ENDED_EXCEPTION, Store
from ..events import exception_id
from ..exception_limits import END, end_text, is_over
from ..exception_width import plain, width
from ..policy import UNREADABLE, PolicyConflict, PolicyException, PolicyWriteError, comes_back
from ..policy_changes import exception_title
from ..threads import in_thread
from ..timefmt import to_agent_ts
from .common import policy_of
from .policy_writes import note_written, write_error

log = logging.getLogger(__name__)

BY = "OAS WAF Control"  # stands for the user in the audit log
WORDS = "Temporary exception deleted at its end"


def _without_end(exc: PolicyException) -> PolicyException:
    return replace(exc, conditions={key: values for key, values in exc.conditions.items() if key != END})


def remember(app: AppState, exc: PolicyException) -> None:
    """Keep what a temporary exception was, now that it goes. Events name only its id."""
    end = "" if not is_over(exc, grace=False) else exc.conditions[END][0]
    about = json.dumps({"title": exception_title(_without_end(exc)), "end": end})
    app.store.set_state(ENDED_EXCEPTION + exception_id(exc.name), f"{to_agent_ts(datetime.now(UTC))} {about}")


def remembered(store: Store, ids: Collection[str]) -> list[dict[str, Any]]:
    """The deleted temporary exceptions with these ids: title, end ("" if somebody ended it earlier), and when they
    were deleted."""
    found = []
    for one in ids:
        deleted, _, about = (store.get_state(ENDED_EXCEPTION + one) or "").partition(" ")
        if about:
            found.append({**json.loads(about), "deleted": deleted})
    return found


def _said(exc: PolicyException, again: list[str], tz: str) -> list[str]:
    """The lines of the audit log about one of them."""
    meaning = width(_without_end(exc))
    lines = [plain(meaning.passes), f"{plain(meaning.who)} Ended {end_text(exc, tz)}.", f"Name: {exc.name}"]
    return [clean(line) for line in [*lines, *([f"Comment: {exc.comment}"] if exc.comment else []), *again]]


def _note(app: AppState, exc: PolicyException, again: list[str]) -> None:
    lines = _said(exc, again, app.settings.tz)
    log.info("audit: %s: %s: %s", BY, WORDS, "; ".join(lines))
    app.store.add_audit(BY, "", WORDS, "\n".join(lines), DONE)
    remember(app, exc)


def _where_the_default_counts(exceptions: list[PolicyException], names: list[str], tz: str) -> dict[str, list[str]]:
    """Name of one that goes -> what to say about its sites that have no exceptions of their own then."""
    titles = {exc.name: exception_title(exc, tz) for exc in exceptions}
    said: dict[str, list[str]] = {}
    for rule, others in comes_back(exceptions, names).items():
        last = next(exc.name for exc in reversed(exceptions) if exc.name in names and rule in exc.hosts)
        words = "; ".join(titles[name] for name in others)
        said.setdefault(last, []).append(
            f"{rule} has no exceptions of its own any more, so those of the default count there: {words}"
        )
    return said


def _delete(app: AppState, now: datetime) -> None:
    policy = policy_of(app.settings)
    snapshot = policy.read()
    every = [exc.name for exc in snapshot.exceptions]
    # of two with one name, the wrong one could go; OAS WAF Control writes no such file anyway
    ended = [exc for exc in snapshot.exceptions if is_over(exc, now) and every.count(exc.name) == 1]
    if not ended:
        return
    names = [exc.name for exc in ended]
    policy.change_exceptions((), names, snapshot.sha256)
    # it is done: whatever fails from here on must not look as if it was not
    again = _where_the_default_counts(snapshot.exceptions, names, app.settings.tz)
    try:
        note_written(app)
    except Exception:
        log.exception("could not note that the policy was written")
    for exc in ended:
        try:
            _note(app, exc, again.get(exc.name, []))
        except Exception:
            log.exception("could not keep what the ended exception %s was", exc.name)


def _reason(exc: Exception) -> str:
    """Why it did not work, "" if other pages say it or it needs no word."""
    if isinstance(exc, FileNotFoundError):
        return ""
    if isinstance(exc, PolicyWriteError):
        return write_error(exc)
    if isinstance(exc, (YAMLError, UnicodeDecodeError, OSError)):
        return f"{UNREADABLE}: {exc}"
    return f"{str(exc) or type(exc).__name__}."


def delete_ended(app: AppState, now: datetime | None = None) -> None:
    """Never raises: the next look tries again, and the Exceptions page says why it could not."""
    try:
        _delete(app, now or datetime.now(UTC))
    except PolicyConflict:  # somebody else has just written the file; the next look follows soon
        return
    except Exception as exc:  # noqa: BLE001 - a file by hand can hold anything
        reason = _reason(exc)
        if reason and not app.ended_error:  # once, not with every look; a reason can name another file each time
            log.warning("could not delete the ended exceptions, trying again every minute: %s", reason)
        app.ended_error = reason
        return
    app.ended_error = ""


async def keep_none_ended(app: FastAPI) -> None:
    await in_thread(delete_ended, app_state(app))
