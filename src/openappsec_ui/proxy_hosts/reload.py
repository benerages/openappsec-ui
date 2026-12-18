"""Talking to contrib/nginx-reload-watcher.sh: it tests a change in a copy of the configuration,
reloads nginx and answers in a file."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import secrets
import time
from collections.abc import Iterator, Sequence
from contextvars import ContextVar
from typing import Protocol

from ..nginx_version import VERSION_FILE
from ..textfiles import read_lenient
from ..threads import in_thread
from .files import FileChange, ProxyHostFiles, write_text

log = logging.getLogger(__name__)


REQUEST_FILE = ".reload-request"
CHECK_FILE = ".check-request"  # a file of its own: an older watcher must not take a test for a reload
RESULT_FILE = ".reload-result"
CANDIDATE_FILE = ".reload-candidate"  # with .1, .2, ...: new contents for the watcher to test


# A change asked for by a page waits for the watcher up to four times (settle, test, reload, settle).
# All of it must end within the time the proxy in front of the UI waits for an answer (nginx: 60 s by
# default; deploy/ sets proxy_read_timeout higher), or the user would see a gateway error and not know
# what became of the change. What is left over when the time is up is done by the settle loop.
CHANGE_SECONDS = 50.0
MIN_SECONDS_TO_APPLY = 10.0  # a change is not written with less time than this left to confirm it
_change_deadline: ContextVar[float | None] = ContextVar("nginx_change_deadline", default=None)


@contextlib.contextmanager
def time_limit(seconds: float = CHANGE_SECONDS) -> Iterator[None]:
    """Every wait for the watcher inside ends `seconds` from now at the latest."""
    token = _change_deadline.set(time.monotonic() + seconds)
    try:
        yield
    finally:
        _change_deadline.reset(token)


def time_left() -> float | None:
    deadline = _change_deadline.get()
    return None if deadline is None else deadline - time.monotonic()


class Watcher(Protocol):
    """What a change needs from the reload watcher: Reloader, and the stand-ins of the tests."""

    async def request(self, names: Sequence[str] = ()) -> str: ...

    async def reload(self, names: Sequence[str] = ()) -> tuple[bool | None, str]: ...

    async def check(
        self, files: ProxyHostFiles, changes: Sequence[FileChange], names: Sequence[str] = ()
    ) -> tuple[bool | None, str]: ...


class Reloader:
    """Asks the watcher in the nginx container to test and reload, and waits for its answer."""

    def __init__(self, directory: str, timeout: float = 45.0, interval: float = 0.25) -> None:
        self.dir, self.timeout, self.interval = directory, timeout, interval

    async def _ask(self, lines: Sequence[str], file: str = REQUEST_FILE) -> str:
        token = secrets.token_hex(16)
        request = os.path.join(self.dir, file)
        tmp = f"{request}.tmp"
        await in_thread(write_text, tmp, "\n".join([token, *lines]) + "\n")
        await in_thread(os.replace, tmp, request)
        return token

    async def _answer(self, token: str, file: str = REQUEST_FILE) -> tuple[str, str] | None:
        """(status, output), or None when the watcher does not answer in time."""
        request, result = os.path.join(self.dir, file), os.path.join(self.dir, RESULT_FILE)
        waited, left = 0.0, time_left()
        limit = self.timeout if left is None else min(self.timeout, left)
        # When the page's time runs out first, a reload request stays: the watcher then still loads
        # the files as they are, which after an undo are the ones from before the change.
        keep = file == REQUEST_FILE and limit < self.timeout
        while waited < limit:
            await asyncio.sleep(self.interval)
            waited += self.interval
            answer = await in_thread(read_lenient, result)
            if answer:
                head, _sep, output = answer.partition("\n")
                got, _sep, status = head.partition(" ")
                if got == token:
                    return status.strip(), output.strip()
        if not keep:
            with contextlib.suppress(FileNotFoundError):
                await in_thread(os.remove, request)
        return None

    def _silent(self) -> str:
        left = time_left()
        if left is not None and left <= self.interval:
            return (
                f"nginx has not confirmed this within the {CHANGE_SECONDS:g} seconds a page waits. What is "
                "not confirmed is undone in the background, and the nginx page shows when that is done."
            )
        return (
            f"No answer from the reload watcher in the nginx container within {self.timeout:g} seconds. "
            "Check that contrib/nginx-reload-watcher.sh runs there and watches this directory."
        )

    async def request(self, names: Sequence[str] = ()) -> str:
        """Ask for a test and a reload without waiting; the token of the answer. The watcher
        refuses, before loading, if another server block uses one of `names` too."""
        return await self._ask([" ".join(names)])

    async def reload(self, names: Sequence[str] = ()) -> tuple[bool | None, str]:
        """(True, output) tested and loaded, (False, output) refused or not loaded, (None, message) no answer."""
        answer = await self._answer(await self.request(names))
        return (None, self._silent()) if answer is None else (answer[0] == "ok", answer[1])

    async def check(
        self, files: ProxyHostFiles, changes: Sequence[FileChange], names: Sequence[str] = ()
    ) -> tuple[bool | None, str]:
        """Have the watcher test the changes in a copy of nginx's configuration. No file nginx reads
        is touched. Answers like reload()."""
        if not await in_thread(os.path.isfile, os.path.join(self.dir, VERSION_FILE)):
            return None, (
                "The reload watcher in the nginx container is not running, or it is older than this UI and "
                "cannot test a change. Nothing was changed. Update contrib/nginx-reload-watcher.sh there "
                "and restart the nginx container."
            )
        lines, candidates = [" ".join(names)], []
        try:
            for number, c in enumerate(changes, start=1):
                lines.append(f"{'remove' if c.new is None else 'write'} {c.need} {files.nginx_path(c.dir, c.filename)}")
                if c.new is not None:
                    path = os.path.join(self.dir, f"{CANDIDATE_FILE}.{number}")
                    candidates.append(path)
                    with contextlib.suppress(FileNotFoundError):
                        await in_thread(os.remove, path)  # left over, or not ours
                    await in_thread(files.write, path, c.new, c.mode)
            answer = await self._answer(await self._ask(lines, CHECK_FILE), CHECK_FILE)
        finally:
            for path in candidates:
                with contextlib.suppress(FileNotFoundError):
                    await in_thread(os.remove, path)
        if answer is None:
            return None, self._silent()
        return answer[0] == "checked", answer[1]
