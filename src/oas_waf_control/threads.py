"""Blocking work (files, the database) off the event loop, in one way for the whole UI."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
from collections.abc import Callable
from functools import partial
from typing import Any


async def in_thread[T](func: Callable[..., T], /, *args: Any, **kwargs: Any) -> T:
    """Like asyncio.to_thread (the thread sees the caller's context variables), but a cancelled caller
    goes on only after the thread has finished: a write still under way must not land after a change
    was undone or a lock released."""
    context = contextvars.copy_context()
    future = asyncio.get_running_loop().run_in_executor(None, partial(context.run, func, *args, **kwargs))
    try:
        return await asyncio.shield(future)
    except asyncio.CancelledError:
        while not future.done():
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.wait([future])
        if not future.cancelled():
            future.exception()  # seen; the cancellation counts
        raise
