"""The users: change your password and user name, add and remove others."""

from __future__ import annotations

import threading

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from ..app_state import state
from ..auth import SESSION_COOKIE
from ..csrf import verify_csrf
from ..users import UserError, UserFile, UsersChanged
from . import settings_texts as t
from .account_view import DONE, users_page
from .common import LOCKED, serialized, set_session_cookie
from .settings_view import saved

router = APIRouter()

# Changes form one step with the password check before them; the routes run in a thread pool.
_LOCK = threading.Lock()
PAGE = "/settings/users"


def _authorize(
    request: Request, csrf: str | None, current: str, as_user: str, row: str, name: str = ""
) -> UserFile | Response:
    """The user file if the change may go ahead, else the page to answer with. `row`: where the form is, `name`: what
    was entered there."""
    verify_csrf(request, csrf)
    users: UserFile | None = state(request).users
    if users is None:
        return users_page(request, t.EXTERNAL, 409)
    if request.state.session.sso:
        return users_page(request, t.SSO, 409)
    auth = state(request).auth
    # checked again under the lock: the account may have been replaced since the sign-in check
    if auth.session(request.cookies.get(SESSION_COOKIE, "")) != request.state.session:
        raise HTTPException(401, t.SIGN_IN_AGAIN)
    if as_user != request.state.user:  # a form left open from before another sign-in
        return users_page(request, t.OTHER_ACCOUNT, 409)
    ip, user = str(request.state.client_ip), request.state.user
    if not auth.limiter.begin(ip, user):
        return users_page(request, LOCKED, 429, refused=row, name=name)
    if auth.check_password(user, current) is None:
        auth.limiter.fail(ip, user)
        return users_page(request, t.WRONG_CURRENT, 400, refused=row, name=name)
    auth.limiter.success(ip, user)
    return users


def _done(request: Request, what: str, durable: bool, user: str | None = None, password: str | None = None) -> Response:
    """Redirect after a change; a new session cookie when your own password or name changed."""
    response = saved(PAGE, what, **({} if durable else {"unsynced": "1"}))
    if user is not None and password is not None:
        auth = state(request).auth
        fingerprint = auth.check_password(user, password)
        if fingerprint is not None:
            set_session_cookie(response, auth.issue(user, fingerprint))
    return response


@router.get(PAGE)
def page_of_the_users(request: Request, saved: str = "", unsynced: str = "") -> Response:
    return users_page(request, unsynced=bool(unsynced and saved in DONE))


@router.get("/account")
def old_page(request: Request, done: str = "") -> Response:
    """The page of before. What stands after the # stays: app.js leads from there to the notifications."""
    to = "/settings/notifications" if done in ("notify", "test") else PAGE
    return RedirectResponse(to, status_code=303)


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
    users = _authorize(request, csrf, current, as_user, "password")
    if isinstance(users, Response):
        return users
    if new != confirm:
        return users_page(request, t.MISMATCH, 400, refused="password")
    user = request.state.user
    try:
        durable = users.set_password(user, new)
    except UserError as exc:
        return users_page(request, str(exc), 400, refused="password")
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
    users = _authorize(request, csrf, current, as_user, "name", name)
    if isinstance(users, Response):
        return users
    name = name.strip()
    try:
        durable = users.rename(request.state.user, name, current)
    except UserError as exc:
        return users_page(request, str(exc), 400, refused="name", name=name)
    state(request).notifier.rename(request.state.user, name)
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
    users = _authorize(request, csrf, current, as_user, "add", name)
    if isinstance(users, Response):
        return users
    if new != confirm:
        return users_page(request, t.MISMATCH, 400, refused="add", name=name)
    try:
        durable = users.add(name.strip(), new)
    except UserError as exc:
        return users_page(request, str(exc), 400, refused="add", name=name)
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
    users = _authorize(request, csrf, current, as_user, f"remove-{name}")
    if isinstance(users, Response):
        return users
    if name == request.state.user:
        return users_page(request, t.SELF, 400, refused=f"remove-{name}")
    try:
        durable = users.remove(name, version)
    except UsersChanged as exc:
        return users_page(request, str(exc), 409, refused=f"remove-{name}")
    except UserError as exc:
        return users_page(request, str(exc), 400, refused=f"remove-{name}")
    state(request).notifier.forget(name)
    return _done(request, "removed", durable)
