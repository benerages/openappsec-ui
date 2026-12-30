"""Login page, sign-in through the OpenID Connect provider, and sign out."""

from __future__ import annotations

import json
import logging
from dataclasses import astuple
from secrets import compare_digest
from urllib.parse import urlencode

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from ..access import LOGIN_PATH, reopen
from ..app_state import state
from ..audit import DONE, FAILED, REFUSED, came_out
from ..auth import SESSION_COOKIE, SSO_PREFIX, Authenticator
from ..csrf import verify_csrf
from ..oidc import CALLBACK_PATH, FLOW_SECONDS, START_PATH, Flow, NotAllowed, OidcClient, OidcError
from ..threads import in_thread
from .common import LOCKED, clear_session_cookie, render, set_session_cookie

router = APIRouter()
log = logging.getLogger(__name__)

WRONG = "Wrong user name or password."
NO_PASSWORDS = "Signing in with a password is turned off here (OAS_CONTROL_PASSWORD_LOGIN)."
FLOW_COOKIE = "__Host-oidc"
MAX_COOKIE = 3800  # browsers drop a cookie above 4096 bytes, name and attributes included
_FLOW = "oidc flow"
# what the login page says after a sign-in through the provider that did not work
PROBLEMS = {
    "denied": "This account may not use this UI. OAS_CONTROL_OIDC_USERS and OAS_CONTROL_OIDC_GROUPS decide who may; the container log says "
    "what the provider sent.",
    "refused": "The sign-in was cancelled or refused by the provider.",
    "expired": "The sign-in took too long, or another one was started meanwhile. Try again.",
    "failed": "The sign-in through the provider did not work. The container log says why.",
}


def safe_next(value: str) -> str:
    """A local path to continue to after signing in; anything else becomes '/'."""
    # browsers drop tabs and line breaks from an address, so "/\t/example.com" would lead away
    if value.startswith("/") and value[1:2] not in ("/", "\\") and min(value) >= " ":
        return value
    return "/"


def _auth(request: Request) -> Authenticator:
    return state(request).auth


def _form(request: Request, next_url: str, username: str = "", message: str = "", status_code: int = 200) -> Response:
    return render(
        request,
        "login.html",
        {
            "next": next_url,
            "username": username,
            "message": message,
            "sso": state(request).settings.oidc_label if state(request).oidc else "",
            "sso_path": START_PATH,
            "passwords": _auth(request).passwords,
            "first_start": (users := state(request).users) is not None and users.has_first_password(),
        },
        status_code=status_code,
    )


@router.get("/login")
def login_page(request: Request, next: str = "/", problem: str = "") -> Response:  # noqa: A002 - query parameter name
    auth = _auth(request)
    if auth.verify(request.cookies.get(SESSION_COOKIE, "")) is not None:
        return RedirectResponse(safe_next(next), status_code=303)
    return _form(request, safe_next(next), message=PROBLEMS.get(problem, ""))


@router.post("/login")
def login(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    next: str = Form("/"),  # noqa: A002
    csrf: str | None = Form(None),
) -> Response:
    auth = _auth(request)
    verify_csrf(request, csrf)
    target = safe_next(next)
    if not auth.passwords:
        return _form(request, target, message=NO_PASSWORDS, status_code=403)
    ip = str(request.state.client_ip)
    if not auth.limiter.begin(ip, username):
        return _form(request, target, username, LOCKED, status_code=429)
    fingerprint = auth.check_password(username, password)
    if fingerprint is None:
        auth.limiter.fail(ip, username)
        return _form(request, target, username, WRONG, status_code=401)
    auth.limiter.success(ip, username)
    response = RedirectResponse(target, status_code=303)
    set_session_cookie(response, auth.issue(username, fingerprint))
    came_out(request, DONE, username)
    return response


def _oidc(request: Request) -> OidcClient:
    client = state(request).oidc
    if client is None:
        raise HTTPException(status_code=404, detail="No OpenID Connect provider is set up")
    return client


def _failed(problem: str, target: str = "/") -> Response:
    return reopen(f"{LOGIN_PATH}?{urlencode({'problem': problem, 'next': target})}")


@router.get(START_PATH)
async def oidc_start(request: Request, next: str = "/") -> Response:  # noqa: A002 - query parameter name
    client, flow, target = _oidc(request), Flow.new(), safe_next(next)
    if request.headers.get("sec-fetch-site") == "cross-site":  # another site must not start a sign-in
        return reopen(f"{LOGIN_PATH}?{urlencode({'next': target})}")
    try:
        address = await client.begin(flow)
    except OidcError as exc:
        log.warning("OpenID Connect: %s", exc)
        return _failed("failed", target)
    response = RedirectResponse(address, status_code=303)
    auth = _auth(request)
    sealed = auth.seal(_FLOW, json.dumps([*astuple(flow), target]), FLOW_SECONDS)
    if len(sealed) > MAX_COOKIE:
        sealed = auth.seal(_FLOW, json.dumps([*astuple(flow), "/"]), FLOW_SECONDS)
    # Lax: the way back from the provider comes from another site, and Strict cookies stay out then
    response.set_cookie(FLOW_COOKIE, sealed, max_age=FLOW_SECONDS, httponly=True, secure=True, samesite="lax", path="/")
    return response


@router.get(CALLBACK_PATH)
async def oidc_callback(
    request: Request,
    code: str = "",
    state: str = "",
    error: str = "",
    iss: str = "",
) -> Response:
    client, auth = _oidc(request), _auth(request)
    sealed = auth.unseal(_FLOW, request.cookies.get(FLOW_COOKIE, ""))
    *parts, target = json.loads(sealed) if sealed else ("", "", "", "/")
    flow = Flow(*parts)
    if not flow.state or not compare_digest(flow.state.encode(), state.encode("utf-8", "replace")):
        response = _failed("expired")  # the cookie stays: another tab may still need it
        return response
    if error or not code:
        log.warning("OpenID Connect: the provider answered with %r", error[:200])
        response = _failed("refused" if error == "access_denied" else "failed", target)
        came_out(request, REFUSED if error == "access_denied" else FAILED)
    else:
        try:
            user = await client.finish(flow, code, iss)
        except NotAllowed as exc:
            log.warning("OpenID Connect: refused a sign-in from %s: %s", request.state.client_ip, exc)
            response = _failed("denied", target)
            came_out(request, REFUSED)
        except OidcError as exc:
            log.warning("OpenID Connect: %s", exc)
            response = _failed("failed", target)
            came_out(request, FAILED)
        else:
            response = reopen(target)
            set_session_cookie(response, await in_thread(auth.issue_sso, user))
            came_out(request, DONE, SSO_PREFIX + user)
    response.delete_cookie(FLOW_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    return response


@router.post("/logout")
def logout(request: Request, csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    # ends the session on the server too: a copy of the cookie is of no use afterwards
    _auth(request).sign_out(request.state.session)
    response = RedirectResponse("/login", status_code=303)
    clear_session_cookie(response)
    return response
