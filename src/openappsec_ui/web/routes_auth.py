"""Login page and sign out (only active when AUTH_FILE is set)."""

from __future__ import annotations

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from ..auth import SESSION_COOKIE, SESSION_SECONDS, Authenticator
from ..csrf import verify_csrf
from .common import render

router = APIRouter()

LOCKED = "Too many failed sign-ins. Try again in a few minutes."
WRONG = "Wrong user name or password."


def safe_next(value: str) -> str:
    """A local path to continue to after signing in; anything else becomes '/'."""
    if value.startswith("/") and not value.startswith(("//", "/\\")):
        return value
    return "/"


def _auth(request: Request) -> Authenticator:
    auth = request.app.state.auth
    if auth is None:
        raise HTTPException(status_code=404, detail="Login is not enabled")
    return auth


def _form(request: Request, next_url: str, username: str = "", message: str = "",
          status_code: int = 200) -> Response:
    return render(request, "login.html", {"next": next_url, "username": username, "message": message},
                  status_code=status_code)


@router.get("/login")
def login_page(request: Request, next: str = "/") -> Response:  # noqa: A002 - query parameter name
    auth = _auth(request)
    if auth.verify(request.cookies.get(SESSION_COOKIE, "")) is not None:
        return RedirectResponse(safe_next(next), status_code=303)
    return _form(request, safe_next(next))


@router.post("/login")
def login(request: Request, username: str = Form(""), password: str = Form(""), next: str = Form("/"),  # noqa: A002
          csrf: str | None = Form(None)) -> Response:
    auth = _auth(request)
    verify_csrf(request, csrf)
    target = safe_next(next)
    ip = str(request.state.client_ip)
    if auth.limiter.locked(ip):
        return _form(request, target, username, LOCKED, status_code=429)
    fingerprint = auth.check_password(username, password)
    if fingerprint is None:
        auth.limiter.fail(ip)
        return _form(request, target, username, WRONG, status_code=401)
    auth.limiter.success(ip)
    response = RedirectResponse(target, status_code=303)
    response.set_cookie(SESSION_COOKIE, auth.issue(username, fingerprint), max_age=SESSION_SECONDS, httponly=True,
                        secure=True, samesite="strict", path="/")
    return response


@router.post("/logout")
def logout(request: Request, csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return response
