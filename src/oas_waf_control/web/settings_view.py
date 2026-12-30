"""The frame of the settings: a tile for each topic, and what a page says about what was saved."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import Request
from fastapi.responses import RedirectResponse, Response

from ..access import effective_allow
from ..access_changes import behind
from ..admin_devices import devices
from ..admin_followers import admin_entries
from ..app_state import state
from ..notify.prefs import CHANNELS, LIFE
from ..site_asker import door, is_on
from ..timefmt import parse_agent_time
from . import notifications
from . import settings_texts as t
from .common import open_to_everybody, policy_file, render

SAVED_SECONDS = 3600  # so long an opened address says when it was saved


@dataclass(frozen=True)
class Tile:
    key: str
    label: str
    number: str
    small: str
    foot: str
    warn: bool = False

    @property
    def href(self) -> str:
        return f"/settings/{self.key}"


def when(at: datetime, tz: str) -> str:
    """The time if it was today, else the day."""
    here, now = at.astimezone(ZoneInfo(tz)), datetime.now(ZoneInfo(tz))
    return f"{here:%H:%M}" if here.date() == now.date() else f"{here:%d.%m.%Y}"


def day(iso: str) -> str:
    try:
        return f"{date.fromisoformat(iso):%d.%m.%Y}"
    except ValueError:
        return iso


def _devices(request: Request) -> Tile:
    app = state(request)
    allowed, override = effective_allow(app.settings, app.store)
    foot, warn = t.SET_BY_OPERATOR if override else t.THIS_INCLUDED, False
    if open_to_everybody(app):
        foot, warn = t.OPEN_TO_EVERYBODY, True
    n = len(allowed) if override else len(devices(app.store.admin_list()))
    return Tile("devices", t.DEVICES, str(n), t.addresses(n) if override else t.devices(n), foot, warn)


def _notifications(request: Request) -> Tile:
    """Of the channels only what this user may see: the own ones."""
    notifier, account, tz = state(request).notifier, request.state.session.account, state(request).settings.tz
    common = notifier.common()
    rows = [row for row in notifications.channel_rows(notifier, account, notifier.people.of(account)) if row["ready"]]
    sent = max((row["state"].sent for row in rows), default=0)
    if not notifications.way_out():
        problem = t.CANNOT_SEND
    elif any(row["state"].error for row in rows):
        problem = t.LAST_FAILED
    elif notifier.secrets.get(LIFE) and notifier.life.error:
        problem = t.LIFE_FAILED
    elif not notifier.somebody_hears():
        problem = t.NOBODY_TOLD
    else:
        problem = ""
    foot = t.last(when(datetime.fromtimestamp(sent, UTC), tz)) if sent else t.NOTHING_SENT
    n = sum(common.offers(channel) for channel in CHANNELS)
    return Tile("notifications", t.NOTIFICATIONS, str(n), t.ways(n), problem or foot, bool(problem))


def _outages(request: Request) -> Tile:
    app = state(request)
    on = is_on(app.store)
    if not on:
        foot = t.STAY_UNKNOWN
    elif door(app.settings, app.store) is None:
        foot = t.NGINX_NOT_FOUND
    else:
        foot = t.NGINX_SILENT if app.site_asker.trouble else t.EVERY_FIVE
    return Tile("outages", t.OUTAGES, t.ON if on else t.OFF, "", foot)


def _countries(request: Request) -> Tile:
    status = state(request).geoip.status()
    if not status["enabled"]:
        foot = t.NO_FILE
    elif status["error"] or not status["loaded"]:
        foot = t.FILE_UNREAD
    else:
        foot = t.as_of(day(status["built"])) if status["built"] else status["type"]
    return Tile("countries", t.COUNTRIES, t.ON if status.get("loaded") else t.OFF, "", foot)


def _users(request: Request) -> Tile:
    app = state(request)
    names = app.users.snapshot()[0] if app.users else app.auth.names()
    return Tile("users", t.USERS, str(len(names)), "", t.signed_in(request.state.user))


def _version(request: Request) -> Tile:
    ui = state(request).ui_updates.status(state(request).store)
    number, _, candidate = ui["running"].partition("-")
    if ui["newest"]:
        foot = t.available(ui["newest"])
    elif not ui["enabled"]:
        foot = t.NOT_LOOKED
    else:
        foot = t.UP_TO_DATE if ui["checked"] else t.NOT_LOOKED_YET
    return Tile("version", t.VERSION, number, candidate, foot, bool(ui["newest"]))


def _backups(request: Request) -> Tile:
    failed = bool(state(request).backup_error)
    copies, tz = policy_file(request), state(request).settings.tz
    try:
        names = copies.backups()
    except OSError:  # the other topics are still there
        return Tile("backups", t.BACKUPS, "–", "", t.COPY_FAILED if failed else t.NOT_KNOWN, failed)
    newest = copies.backup_time(names[0]) if names else None
    foot = t.last(when(newest, tz)) if newest else t.NO_COPY
    return Tile("backups", t.BACKUPS, str(len(names)), "", t.COPY_FAILED if failed else foot, failed)


def _audit(request: Request) -> Tile:
    store, tz = state(request).store, state(request).settings.tz
    newest = store.audit(1)
    at = parse_agent_time(newest[0].at) if newest else None
    n = store.audit_since(datetime.now(UTC) - timedelta(hours=24))
    return Tile("audit", t.AUDIT, f"{n:,}", t.IN_24_HOURS, t.last(when(at, tz)) if at else t.NO_COPY)


def _learning(request: Request) -> Tile:
    on = state(request).tuning.configured
    return Tile("learning", t.LEARNING, t.ON if on else t.OFF, "", t.UNDER_SITES if on else t.SERVICE_MISSING)


_TILES: tuple[Callable[[Request], Tile], ...] = (
    _devices,
    _notifications,
    _outages,
    _countries,
    _users,
    _version,
    _backups,
    _audit,
    _learning,
)


def lists_behind(request: Request) -> list[str]:
    """The linked access lists that do not have the newest addresses."""
    return [a.name for a, _t in behind(state(request).settings.proxy_access_dir, admin_entries(request.app))]


def _clock(request: Request) -> str:
    """When this was saved, from the address that a change leads to."""
    text = request.query_params.get("at", "")
    at = int(text) if text.isascii() and text.isdigit() and len(text) < 12 else 0
    if not 0 <= time.time() - at <= SAVED_SECONDS:
        return ""
    return f"{datetime.fromtimestamp(at, ZoneInfo(state(request).settings.tz)):%H:%M}"


def saved(page: str, part: str, anchor: str = "", **more: str) -> RedirectResponse:
    """To the page after a change: the row `part` says when it was saved."""
    query = urlencode({"saved": part, "at": str(int(time.time())), **more})
    return RedirectResponse(f"{page}?{query}{anchor and '#'}{anchor}", status_code=303)


def settings_page(
    request: Request,
    template: str,
    topic: str = "",
    context: dict[str, Any] | None = None,
    status_code: int = 200,
    *,
    refused: str = "",
    message: str = "",
    opened: str = "",
) -> Response:
    """`refused`: the row whose change was not saved, and `message` says why; without a row it stands on top.
    `opened`: a row to show folded out."""
    clock = _clock(request) if request.method == "GET" else ""
    return render(
        request,
        template,
        {
            "t": t,
            "tiles": [tile(request) for tile in _TILES],
            "topic": topic,
            "refused": refused,
            "message": message,
            "opened": refused or opened,
            "saved_part": request.query_params.get("saved", "") if clock else "",
            "saved_clock": clock,
            **(context or {}),
        },
        status_code=status_code,
    )
