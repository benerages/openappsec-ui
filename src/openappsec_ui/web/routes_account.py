"""Account page: change your password and user name, add and remove users."""

from __future__ import annotations

import threading
from collections.abc import Callable
from functools import wraps

from fastapi import APIRouter, Form, Request
from fastapi.responses import PlainTextResponse, RedirectResponse, Response

from ..auth import SESSION_COOKIE, SESSION_SECONDS
from ..csrf import verify_csrf
from ..users import UserError, UserFile, UsersChanged
from .common import render
from .routes_auth import LOCKED

router = APIRouter()

# Changes form one step with the password check before them; the routes run in a thread pool.
_LOCK = threading.Lock()

EXTERNAL = "Users are managed in the file set by AUTH_FILE; change them there."
WRONG_CURRENT = "Current password is wrong."
MISMATCH = "The new passwords do not match."
SELF = "You cannot remove yourself."
SIGN_IN_AGAIN = "Your account changed meanwhile. Sign in again."
OTHER_ACCOUNT = "This page was opened for another account. Reload it and try again."
DONE = {
    "password": "Password changed.",
    "name": "User name changed.",
    "added": "User added.",
    "removed": "User removed.",
}


def _page(request: Request, message: str = "", status_code: int = 200, done: str = "") -> Response:
    users: UserFile | None = request.app.state.users
    names, version = users.snapshot() if users else ([], "")
    return render(request, "account.html", {
        "external": users is None,
        "names": names,
        "version": version,  # of the same read as the names offered for removal
        "message": message,
        "done": DONE.get(done, ""),
    }, status_code=status_code)


def _serialized(route: Callable[..., Response]) -> Callable[..., Response]:
    @wraps(route)
    def wrapper(*args, **kwargs):
        with _LOCK:
            return route(*args, **kwargs)
    return wrapper


def _authorize(request: Request, csrf: str | None, current: str,
               as_user: str) -> tuple[UserFile | None, Response | None]:
    """The user file if the change may go ahead, else the page to answer with."""
    verify_csrf(request, csrf)
    users: UserFile | None = request.app.state.users
    if users is None:
        return None, _page(request, EXTERNAL, 409)
    auth = request.app.state.auth
    # checked again under the lock: the account may have been replaced since the sign-in check
    if auth.verify(request.cookies.get(SESSION_COOKIE, "")) != request.state.user:
        return None, PlainTextResponse(SIGN_IN_AGAIN, status_code=401)
    if as_user != request.state.user:  # a form left open from before another sign-in
        return None, _page(request, OTHER_ACCOUNT, 409)
    ip = str(request.state.client_ip)
    if auth.limiter.locked(ip):
        return None, _page(request, LOCKED, 429)
    if auth.check_password(request.state.user, current) is None:
        auth.limiter.fail(ip)
        return None, _page(request, WRONG_CURRENT, 400)
    auth.limiter.success(ip)
    return users, None


def _done(request: Request, what: str, user: str | None = None, password: str | None = None) -> Response:
    """Redirect after a change; a new session cookie when your own password or name changed."""
    response = RedirectResponse(f"/account?done={what}", status_code=303)
    if user is not None and password is not None:
        auth = request.app.state.auth
        fingerprint = auth.check_password(user, password)
        if fingerprint is not None:
            response.set_cookie(SESSION_COOKIE, auth.issue(user, fingerprint), max_age=SESSION_SECONDS,
                                httponly=True, secure=True, samesite="strict", path="/")
    return response


@router.get("/account")
def account_page(request: Request, done: str = "") -> Response:
    return _page(request, done=done)


@router.post("/account/password")
@_serialized
def change_password(request: Request, current: str = Form(""), as_user: str = Form(""), new: str = Form(""), confirm: str = Form(""),
                    csrf: str | None = Form(None)) -> Response:
    users, refused = _authorize(request, csrf, current, as_user)
    if refused:
        return refused
    if new != confirm:
        return _page(request, MISMATCH, 400)
    user = request.state.user
    try:
        users.set_password(user, new)
    except UserError as exc:
        return _page(request, str(exc), 400)
    return _done(request, "password", user, new)


@router.post("/account/name")
@_serialized
def change_name(request: Request, current: str = Form(""), as_user: str = Form(""), name: str = Form(""),
                csrf: str | None = Form(None)) -> Response:
    users, refused = _authorize(request, csrf, current, as_user)
    if refused:
        return refused
    name = name.strip()
    try:
        users.rename(request.state.user, name, current)
    except UserError as exc:
        return _page(request, str(exc), 400)
    return _done(request, "name", name, current)


@router.post("/account/users/add")
@_serialized
def add_user(request: Request, current: str = Form(""), as_user: str = Form(""), name: str = Form(""), new: str = Form(""),
             confirm: str = Form(""), csrf: str | None = Form(None)) -> Response:
    users, refused = _authorize(request, csrf, current, as_user)
    if refused:
        return refused
    if new != confirm:
        return _page(request, MISMATCH, 400)
    try:
        users.add(name.strip(), new)
    except UserError as exc:
        return _page(request, str(exc), 400)
    return _done(request, "added")


@router.post("/account/users/remove")
@_serialized
def remove_user(request: Request, current: str = Form(""), as_user: str = Form(""), name: str = Form(""), version: str = Form(""),
                csrf: str | None = Form(None)) -> Response:
    users, refused = _authorize(request, csrf, current, as_user)
    if refused:
        return refused
    if name == request.state.user:
        return _page(request, SELF, 400)
    try:
        users.remove(name, version)
    except UsersChanged as exc:
        return _page(request, str(exc), 409)
    except UserError as exc:
        return _page(request, str(exc), 400)
    return _done(request, "removed")
