"""CSRF protection: double-submit token in a cookie plus an Origin/Referer check."""

from __future__ import annotations

import hmac
import secrets
from urllib.parse import urlsplit

from fastapi import HTTPException
from starlette.requests import Request
from starlette.responses import Response

from .app_state import state

COOKIE = "__Host-csrf"  # see auth.SESSION_COOKIE for the prefix
HEADER = "x-csrf-token"


_DEFAULT_PORTS = {"https": 443, "http": 80}


def _origin(url: str) -> str:
    """scheme://host[:port] as browsers serialize it: the scheme's default port is left out."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if not scheme or not parts.hostname:
        return ""
    try:
        port = parts.port
    except ValueError:
        return ""
    suffix = f":{port}" if port and port != _DEFAULT_PORTS.get(scheme) else ""
    return f"{scheme}://{parts.hostname}{suffix}".lower()


def csrf_token(request: Request) -> str:
    """The request's CSRF token; a new one is issued when the cookie is missing."""
    token = getattr(request.state, "csrf_token", None)
    if token:
        return token
    token = request.cookies.get(COOKIE, "")
    if len(token) < 43:
        token = secrets.token_urlsafe(32)
        request.state.csrf_issue = True
    request.state.csrf_token = token
    return token


def set_csrf_cookie(request: Request, response: Response) -> None:
    if getattr(request.state, "csrf_issue", False):
        response.set_cookie(COOKIE, request.state.csrf_token, httponly=True, secure=True, samesite="strict", path="/")


def verify_csrf(request: Request, form_token: str | None) -> None:
    """Raise 403 unless the token matches the cookie and the request comes from OAS_CONTROL_BASE_URL."""
    cookie = request.cookies.get(COOKIE, "")
    token = form_token or request.headers.get(HEADER, "")
    if not cookie or not token or not hmac.compare_digest(cookie, token):
        raise HTTPException(status_code=403, detail="CSRF token missing or wrong")
    expected = _origin(state(request).settings.base_url)
    source = request.headers.get("origin") or request.headers.get("referer") or ""
    if not expected or _origin(source) != expected:
        raise HTTPException(status_code=403, detail="Request from a foreign origin")
