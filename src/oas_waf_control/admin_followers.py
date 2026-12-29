"""The nginx access lists that follow the admin list of the settings page."""

from __future__ import annotations

import logging

from fastapi import FastAPI

from .access import effective_allow, normalize_network
from .access_changes import follow_admins
from .app_state import app_state

log = logging.getLogger(__name__)


def admin_entries(app: FastAPI) -> list[tuple[str, str]]:
    """The stored admin list, each network with its label: what the nginx access lists follow.
    Never OAS_CONTROL_ADMIN_ALLOW_OVERRIDE: that switch gives back access to this UI and must not open the
    sites that are protected with these lists."""
    state = app_state(app)
    effective_allow(state.settings, state.store)  # seeds the stored list on first start
    entries = [(normalize_network(network), label) for network, label in state.store.admin_list()]
    return list(dict(entries).items())


def override_active(app: FastAPI) -> bool:
    return bool(app_state(app).settings.admin_allow_override)


async def sync_followers(app: FastAPI) -> None:
    """Bring the lists that follow the admin list up to date and remember what went wrong."""
    state = app_state(app)
    files, reloader = state.proxy_files, state.reloader
    if files is None or reloader is None or not files.access_dir:
        return
    async with state.follow_lock:  # one after the other, so the last one sees the newest admin list
        try:
            failed = await follow_admins(files, reloader, lambda: admin_entries(app))
        except Exception:  # a background job; it is tried again
            log.exception("updating the access lists that follow the admin list failed")
            return
        if failed != state.follow_failed:
            for name, output in failed.items():
                log.warning("the access list %s could not follow the admin list: %s", name, output)
        state.follow_failed = failed
