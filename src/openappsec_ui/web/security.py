"""Security headers on every answer of the UI.

The pages load scripts and styles only from /static: no inline script, no style attribute, no
eval (htmx is configured for that in base.html). The policy keeps a mistake in escaping
attacker-written event data from running script, and no other site may frame the UI to trick an
administrator into a click. Pages are not cached: they show visitors' addresses and requests.
"""

from __future__ import annotations

from starlette.datastructures import MutableHeaders
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

CONTENT_SECURITY_POLICY = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                           "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
}


def _apply(headers: MutableHeaders) -> None:
    for name, value in HEADERS.items():
        headers.setdefault(name, value)
    if headers.get("content-type", "").startswith("text/html"):
        headers["Cache-Control"] = "no-store"


def add_security_headers(response: Response) -> None:
    """For answers made outside the middleware (the page for an unexpected error)."""
    _apply(response.headers)


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                _apply(MutableHeaders(scope=message))
            await send(message)

        await self.app(scope, receive, send_with_headers)
