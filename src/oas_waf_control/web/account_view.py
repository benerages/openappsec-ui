"""The page of the users, for what changes them."""

from __future__ import annotations

from fastapi import Request
from fastapi.responses import Response

from ..app_state import state
from ..users import UserFile
from .settings_view import settings_page

DONE = {"password", "name", "added", "removed"}


def users_page(
    request: Request,
    message: str = "",
    status_code: int = 200,
    *,
    refused: str = "",
    name: str = "",
    unsynced: bool = False,
) -> Response:
    """`refused`: the row whose change was not saved, `name`: what was entered there."""
    users: UserFile | None = state(request).users
    names, version = users.snapshot() if users else ([], "")
    if refused.startswith("remove-") and refused.removeprefix("remove-") not in {*names} - {request.state.user}:
        refused = ""  # there is no such row: the message stands on top
    return settings_page(
        request,
        "settings_users.html",
        "users",
        {
            "external": users is None,
            "sso": state(request).settings.oidc_label if request.state.session.sso else "",
            "passwords": state(request).auth.passwords,
            "names": names,
            "version": version,  # of the same read as the names that can be removed
            "entered": name,
            "unsynced": unsynced,
        },
        status_code,
        refused=refused,
        message=message,
    )
