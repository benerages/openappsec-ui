"""What the pages of the nginx tab share: running a change and saying how it went."""

from __future__ import annotations

import logging
from collections.abc import Awaitable
from dataclasses import dataclass, field

from fastapi import HTTPException, Request

from ..access_changes import LockoutRisk
from ..app_state import state
from ..errors import ChangeRefused
from ..proxy_hosts import ProxyHostChanged, ProxyHostFiles, Watcher, time_limit
from ..threads import in_thread

log = logging.getLogger(__name__)

CHANGED = "{}. Nothing was changed: open it again from the list to work on its current version."
TESTED = "nginx accepts this configuration. Nothing was changed yet."


@dataclass
class Outcome:
    status: int = 200
    errors: list[str] = field(default_factory=list)
    output: str = ""  # what nginx said
    risk: str = ""  # the change needs a confirmation, and why

    @property
    def ok(self) -> bool:
        return not self.errors and not self.risk

    @property
    def warnings(self) -> str:
        return "\n".join(line for line in self.output.splitlines() if "[warn]" in line)


def proxy_files(request: Request) -> ProxyHostFiles | None:
    return getattr(request.app.state, "proxy_files", None)


def required_files(request: Request) -> ProxyHostFiles:
    files = proxy_files(request)
    if files is None:
        raise HTTPException(404, "nginx hosts are not set up.")
    return files


def required_reloader(request: Request) -> Watcher:
    """The watcher of the nginx container; there is one whenever there are proxy files."""
    reloader = state(request).reloader
    if reloader is None:
        raise HTTPException(404, "nginx hosts are not set up.")
    return reloader


async def not_applied(files: ProxyHostFiles) -> str:
    """What to say about a change that failed: whether nginx is known to run the previous files."""
    if await in_thread(files.unsettled) is None:
        if await in_thread(files.has_invalid_pending):
            return (
                "The change was not applied. An earlier change could not be undone, see the note on the nginx "
                "page, so it is not known whether nginx runs what the files say."
            )
        return "The change was not applied; nginx runs the previous configuration."
    return (
        "The change was not applied, but nginx has not confirmed yet that it loaded the previous configuration, "
        "so it may still run the changed one. The UI keeps trying; the nginx page shows when it is done."
    )


async def attempt(
    files: ProxyHostFiles,
    change: Awaitable[tuple[bool, str]],
    *,
    test: bool = False,
    refused: str = "Not saved",
    failed: str = "",
) -> Outcome:
    """Run a change and put every way it can end into words. Only refusals the user can act on
    (ChangeRefused) are shown as such; any other error is logged and reported as one. `failed`: what
    to say when nginx did not take it, instead of whether the change was undone (for a plain reload)."""
    try:
        with time_limit():  # an answer before the proxy in front gives up
            ok, output = await change
    except LockoutRisk as exc:
        return Outcome(400, risk=str(exc))
    except ProxyHostChanged as exc:
        return Outcome(409, [CHANGED.format(exc)])
    except PermissionError as exc:
        return Outcome(403, [f"{exc}. {failed or await not_applied(files)}"])
    except ChangeRefused as exc:
        return Outcome(400, [f"{refused}: {exc}."])
    except OSError as exc:
        return Outcome(500, [f"{exc}. {failed or await not_applied(files)}"])
    except Exception:
        log.exception("an nginx change failed")
        return Outcome(
            500, [f"An unexpected error occurred, see the log of the UI. {failed or await not_applied(files)}"]
        )
    if ok:
        return Outcome(output=output)
    if failed:
        return Outcome(502, [failed], output)
    if test:
        return Outcome(502, ["The test failed. Nothing was changed."], output)
    return Outcome(502, [await not_applied(files)], output)
