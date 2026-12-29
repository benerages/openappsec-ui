"""Account page: change your password and user name, add and remove users."""

from __future__ import annotations

import threading

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from ..app_state import state
from ..auth import SESSION_COOKIE
from ..csrf import verify_csrf
from ..users import UserError, UserFile, UsersChanged
from .common import LOCKED, render, serialized, set_session_cookie

router = APIRouter()

# Changes form one step with the password check before them; the routes run in a thread pool.
_LOCK = threading.Lock()

EXTERNAL = "Users are managed in the file set by OAS_CONTROL_AUTH_FILE; change them there."
WRONG_CURRENT = "Current password is wrong."
MISMATCH = "The new passwords do not match."
SELF = "You cannot remove yourself."
SIGN_IN_AGAIN = "Your account changed meanwhile. Sign in again."
SSO = "You are signed in through the provider. Sign in with a password of this UI to change its users."
OTHER_ACCOUNT = "This page was opened for another account. Reload it and try again."
DONE = {
    "password": "Password changed.",
    "name": "User name changed.",
    "added": "User added.",
    "removed": "User removed.",
}


def _page(
    request: Request, message: str = "", status_code: int = 200, done: str = "", unsynced: bool = False
) -> Response:
    users: UserFile | None = state(request).users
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
            "done": DONE.get(done, ""),
            "unsynced": unsynced,
        },
        status_code=status_code,
    )


def _authorize(request: Request, csrf: str | None, current: str, as_user: str) -> UserFile | Response:
    """The user file if the change may go ahead, else the page to answer with."""
    verify_csrf(request, csrf)
    users: UserFile | None = state(request).users
    if users is None:
        return _page(request, EXTERNAL, 409)
    if request.state.session.sso:
        return _page(request, SSO, 409)
    auth = state(request).auth
    # checked again under the lock: the account may have been replaced since the sign-in check
    if auth.session(request.cookies.get(SESSION_COOKIE, "")) != request.state.session:
        raise HTTPException(401, SIGN_IN_AGAIN)
    if as_user != request.state.user:  # a form left open from before another sign-in
        return _page(request, OTHER_ACCOUNT, 409)
    ip, user = str(request.state.client_ip), request.state.user
    if not auth.limiter.begin(ip, user):
        return _page(request, LOCKED, 429)
    if auth.check_password(user, current) is None:
        auth.limiter.fail(ip, user)
        return _page(request, WRONG_CURRENT, 400)
    auth.limiter.success(ip, user)
    return users


def _done(request: Request, what: str, durable: bool, user: str | None = None, password: str | None = None) -> Response:
    """Redirect after a change; a new session cookie when your own password or name changed."""
    response = RedirectResponse(f"/account?done={what}" + ("" if durable else "&unsynced=1"), status_code=303)
    if user is not None and password is not None:
        auth = state(request).auth
        fingerprint = auth.check_password(user, password)
        if fingerprint is not None:
            set_session_cookie(response, auth.issue(user, fingerprint))
    return response


@router.get("/account")
def account_page(request: Request, done: str = "", unsynced: str = "") -> Response:
    return _page(request, done=done, unsynced=bool(unsynced and done in DONE))


@router.post("/account/password")
@serialized(lambda: _LOCK)
def change_password(
    request: Request,
    current: str = Form(""),
    as_user: str = Form(""),
    new: str = Form(""),
    confirm: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    users = _authorize(request, csrf, current, as_user)
    if isinstance(users, Response):
        return users
    if new != confirm:
        return _page(request, MISMATCH, 400)
    user = request.state.user
    try:
        durable = users.set_password(user, new)
    except UserError as exc:
        return _page(request, str(exc), 400)
    return _done(request, "password", durable, user, new)


@router.post("/account/name")
@serialized(lambda: _LOCK)
def change_name(
    request: Request,
    current: str = Form(""),
    as_user: str = Form(""),
    name: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    users = _authorize(request, csrf, current, as_user)
    if isinstance(users, Response):
        return users
    name = name.strip()
    try:
        durable = users.rename(request.state.user, name, current)
    except UserError as exc:
        return _page(request, str(exc), 400)
    return _done(request, "name", durable, name, current)


@router.post("/account/users/add")
@serialized(lambda: _LOCK)
def add_user(
    request: Request,
    current: str = Form(""),
    as_user: str = Form(""),
    name: str = Form(""),
    new: str = Form(""),
    confirm: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    users = _authorize(request, csrf, current, as_user)
    if isinstance(users, Response):
        return users
    if new != confirm:
        return _page(request, MISMATCH, 400)
    try:
        durable = users.add(name.strip(), new)
    except UserError as exc:
        return _page(request, str(exc), 400)
    return _done(request, "added", durable)


@router.post("/account/users/remove")
@serialized(lambda: _LOCK)
def remove_user(
    request: Request,
    current: str = Form(""),
    as_user: str = Form(""),
    name: str = Form(""),
    version: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    users = _authorize(request, csrf, current, as_user)
    if isinstance(users, Response):
        return users
    if name == request.state.user:
        return _page(request, SELF, 400)
    try:
        durable = users.remove(name, version)
    except UsersChanged as exc:
        return _page(request, str(exc), 409)
    except UserError as exc:
        return _page(request, str(exc), 400)
    return _done(request, "removed", durable)
