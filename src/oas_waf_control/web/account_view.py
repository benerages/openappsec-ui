"""The account page, for the routes of the account and those of the notifications."""

from __future__ import annotations

from typing import Any

from fastapi import Request
from fastapi.responses import Response

from ..app_state import state
from ..notify.prefs import LANGUAGES, Prefs
from ..users import UserFile
from . import notifications
from .common import render

DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
DONE = {
    "password": "Password changed.",
    "name": "User name changed.",
    "added": "User added.",
    "removed": "User removed.",
    "notify": "Notifications saved.",
    "test": "The test message is on its way. The channel says below whether it went out.",
}


def notify_context(request: Request, chosen: Prefs | None = None, message: str = "") -> dict[str, Any]:
    """For the part of the account page. `chosen`: what was entered, if it was not stored."""
    notifier, account = state(request).notifier, request.state.session.account
    stored = notifier.people.of(account)
    prefs = chosen or stored
    known = notifications.site_names(state(request))
    return {
        "n": prefs,
        "n_message": message,
        "n_channels": notifications.channel_rows(notifier, account, stored),
        "n_about": notifications.ABOUT,
        "n_languages": LANGUAGES,
        "n_days": DAYS,
        "n_sites": sorted({*known, *prefs.sites}),
        "way_out": notifications.way_out(),
    }


def account_page_view(
    request: Request,
    message: str = "",
    status_code: int = 200,
    done: str = "",
    unsynced: bool = False,
    notify: dict[str, Any] | None = None,
) -> Response:
    users: UserFile | None = state(request).users
    notify = notify or notify_context(request)
    names, version = users.snapshot() if users else ([], "")
    return render(
        request,
        "account.html",
        {
            "external": users is None,
            "sso": state(request).settings.oidc_label if request.state.session.sso else "",
            "passwords": state(request).auth.passwords,
            "names": names,
            "version": version,  # of the same read as the names offered for removal
            "message": message,
            "n_gap": notifications.summary_gap(notify["n"]) if done == "notify" else "",
            "done": DONE.get(done, ""),
            "unsynced": unsynced,
            **notify,
        },
        status_code=status_code,
    )
