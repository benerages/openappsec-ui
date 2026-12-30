"""Client address, admin allow list and the access middleware."""

from __future__ import annotations

import ipaddress
import logging
import time
from collections.abc import Mapping, Sequence
from html import escape
from urllib.parse import quote

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from . import audit
from .app_state import state
from .auth import SESSION_COOKIE, Session
from .config import Settings
from .csrf import COOKIE as CSRF_COOKIE
from .db import Store
from .oidc import CALLBACK_PATH, START_PATH
from .policy import WRITES
from .site_asker import note_peer
from .threads import in_thread

log = logging.getLogger(__name__)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

OPEN_PATHS = ("/healthz",)
OPEN_PREFIXES = ("/static/",)
LOGIN_PATH = "/login"
SIGN_IN_PATHS = (LOGIN_PATH, START_PATH, CALLBACK_PATH)  # open without a session, not without the allow list
SEED_LABEL = "from OAS_CONTROL_ADMIN_ALLOW"
# see reopen(); the link is for a browser that is told not to follow such a refresh
_REOPEN = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="0{refresh}"><title>OAS WAF</title></head>
<body><p><a href="{link}">Open the page</a></p></body></html>
"""
LOG_SECONDS = 60  # a wrong proxy setup is logged once in this time, not for every request


def reopen(url: str = "") -> HTMLResponse:
    """A page that opens `url`, a path of this UI, or itself. Unlike a redirect, this is a request from
    our own site even if another one led here, so it brings the SameSite=Strict cookies."""
    link = escape(url, quote=True)
    return HTMLResponse(_REOPEN.format(refresh=f"; url={link}" if url else "", link=link))


def _parse_ip(value: str) -> IPAddress:
    ip = ipaddress.ip_address(value.strip())
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _parse_network(value: str) -> IPNetwork:
    """An address or CIDR network; IPv4 addresses written as IPv6 (::ffff:192.0.2.1) are IPv4 ones,
    as in _parse_ip."""
    net = ipaddress.ip_network(value.strip(), strict=False)
    mapped = net.network_address.ipv4_mapped if isinstance(net, ipaddress.IPv6Network) else None
    if mapped is not None and net.prefixlen >= 96:
        return ipaddress.ip_network(f"{mapped}/{net.prefixlen - 96}")
    return net


def _networks(entries: Sequence[str]) -> list[IPNetwork]:
    """The networks of a list that was checked before: at start (Settings.from_env) or when it was
    stored (normalize_network). An entry that is not valid raises ValueError."""
    return [_parse_network(entry) for entry in entries]


def client_ip(peer: str, headers: Mapping[str, str], trusted: Sequence[str]) -> IPAddress:
    """The client's address: X-Real-IP when the peer is a trusted proxy, else the peer.

    Raises ValueError when the peer is not an IP address, and when a trusted proxy sends no
    valid X-Real-IP: the proxy's own address must never stand in for the client.
    """
    peer_ip = _parse_ip(peer)
    if not is_allowed(peer_ip, trusted):
        return peer_ip
    forwarded = headers.get("x-real-ip", "")
    if not forwarded:
        raise ValueError("trusted proxy sent no X-Real-IP")
    return _parse_ip(forwarded)


def is_allowed(ip: IPAddress, networks: Sequence[str]) -> bool:
    return any(ip.version == net.version and ip in net for net in _networks(networks))


def normalize_network(text: str) -> str:
    """Canonical form of an address or CIDR network; ValueError if invalid."""
    value = text.strip()
    if not value:
        raise ValueError("empty")
    net = _parse_network(value)
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


def admits_everybody(networks: Sequence[str]) -> bool:
    """Whether every address of IPv4 or of IPv6 is in the list."""
    found = _networks(networks)
    four = ipaddress.collapse_addresses(n for n in found if isinstance(n, ipaddress.IPv4Network))
    six = ipaddress.collapse_addresses(n for n in found if isinstance(n, ipaddress.IPv6Network))
    return 0 in [n.prefixlen for n in four] + [n.prefixlen for n in six]


def effective_allow(settings: Settings, store: Store) -> tuple[list[str], bool]:
    """The allow list in force and whether OAS_CONTROL_ADMIN_ALLOW_OVERRIDE replaces it.

    An empty stored list is seeded from OAS_CONTROL_ADMIN_ALLOW. That is a first start, or the first one with
    OAS_CONTROL_ADMIN_ALLOW: an empty list admits nobody, so the settings page cannot have left it.
    """
    stored = store.admin_list()
    if not stored and settings.admin_allow:
        # checked by Settings.from_env: an invalid entry stops the start instead of being left out
        # another request may have done it by now, and the list may even have been changed since
        seed = [(normalize_network(entry), SEED_LABEL) for entry in settings.admin_allow]
        store.replace_admin_list(seed, only_if_empty=True)
        stored = store.admin_list()
    if settings.admin_allow_override:
        return list(settings.admin_allow_override), True
    return [network for network, _label in stored], False


def _admitted(request: Request) -> tuple[IPAddress | None, bool, Session | None]:
    """(client address, whether it is on the allow list, the session). Reads the database
    and the user file, so it runs in a worker thread."""
    app = state(request)
    settings = app.settings
    peer = request.client.host if request.client else ""
    try:
        ip = client_ip(peer, request.headers, settings.trusted_proxies)
    except ValueError:
        return None, False, None
    if not settings.nginx_address and str(ip) != peer:
        note_peer(settings, app.store, peer)
    allowed, _override = effective_allow(settings, app.store)
    if not is_allowed(ip, allowed):
        return ip, False, None
    if request.url.path in SIGN_IN_PATHS:
        return ip, True, None
    return ip, True, app.auth.session(request.cookies.get(SESSION_COOKIE, ""))


def _proxy_problem(request: Request, ip: IPAddress | None) -> str:
    """What about the proxy in front keeps a client out: "untrusted" if it is not in OAS_CONTROL_TRUSTED_PROXIES,
    "no address" if it is and does not name the client; "" if it is about the client itself."""
    if ip is None:
        return "no address"
    trusted = is_allowed(ip, state(request).settings.trusted_proxies)
    named = any(header in request.headers for header in ("x-real-ip", "x-forwarded-for"))
    return "untrusted" if named and not trusted and str(ip) == _peer(request) else ""


def _peer(request: Request) -> str:
    peer = request.client.host if request.client else ""
    try:
        return str(_parse_ip(peer))
    except ValueError:
        return peer


def login_url(request: Request, target: str = "") -> str:
    """The login page, coming back to `target` (default: this page)."""
    if not target:
        target = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    return f"{LOGIN_PATH}?next={quote(target, safe='')}"


def _without_cookies(request: Request) -> bool:
    """Whether a link on another site opened this page. The browser leaves our SameSite=Strict cookies
    out then, so somebody who is signed in would see the login page, and its new CSRF cookie would
    break the forms in other tabs. The page asks for itself again: that request comes from our own
    site and brings the cookies, if there are any."""
    return (
        request.method == "GET"
        and request.headers.get("sec-fetch-site") == "cross-site"
        and request.headers.get("sec-fetch-mode") == "navigate"
        and SESSION_COOKIE not in request.cookies
        and CSRF_COOKIE not in request.cookies
    )


class AccessMiddleware(BaseHTTPMiddleware):
    """Reject every request from outside the admin allow list with 403. Requests without a
    valid session go to the login page (GET of a page) or get 401."""

    _logged = float("-inf")

    def _log(self, peer: str, problem: str) -> None:
        now = time.monotonic()
        if now - self._logged < LOG_SECONDS:
            return
        self._logged = now
        if problem == "untrusted":
            log.warning(
                "refused a request from %s, which names a client but is not in OAS_CONTROL_TRUSTED_PROXIES", peer
            )
        else:
            log.warning("refused a request from %s, a trusted proxy that sent no valid X-Real-IP", peer)

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        path = request.url.path
        if path in OPEN_PATHS or path.startswith(OPEN_PREFIXES):
            return await call_next(request)
        # the checks read the database and the user file: never on the event loop, which a long
        # database statement in another thread would otherwise stop for every request
        ip, allowed, session = await in_thread(_admitted, request)
        if not allowed:
            peer, problem = _peer(request) or "unknown", _proxy_problem(request, ip)
            if problem:
                self._log(peer, problem)
            return state(request).templates.TemplateResponse(
                request, "forbidden.html", {"ip": str(ip) if ip else peer, "problem": problem}, status_code=403
            )
        if path not in (START_PATH, CALLBACK_PATH) and _without_cookies(request):
            return reopen()
        request.state.client_ip = ip
        request.state.user, request.state.session = "", None
        if path not in SIGN_IN_PATHS:
            if session is None:
                # a part of a page gets no redirect: htmx would put the whole login page into it
                if request.method in ("GET", "HEAD") and "hx-request" not in request.headers:
                    return RedirectResponse(login_url(request), status_code=303)
                return session_expired(request)
            request.state.user, request.state.session = session.user, session
            state(request).notifier.saw(str(ip))
        if not audit.concerns(request):
            return await call_next(request)
        status = 500  # an error on the way: something may have been changed before it
        writes: list[tuple[str | None, str]] = []
        token = WRITES.set(writes)
        try:
            response = await call_next(request)
            status = response.status_code
            return response
        finally:
            WRITES.reset(token)
            await in_thread(_noted, request, status, writes)


def _noted(request: Request, status: int, writes: list[tuple[str | None, str]]) -> None:
    try:
        audit.note(request, status, writes)
    except Exception:  # the change is made, and its answer has to arrive
        log.exception("could not write the line for the audit log")


def session_expired(request: Request) -> Response:
    """401 for a request without a valid session: a short text for a part of a page (htmx shows
    it, see app.js), else a page with the way to sign in again."""
    if "hx-request" in request.headers:
        return Response("Your session has ended. Sign in again.", status_code=401, media_type="text/plain")
    referer = request.headers.get("referer", "")
    base = state(request).settings.base_url
    target = referer[len(base) :] if referer.startswith(base + "/") else ""
    return state(request).templates.TemplateResponse(
        request, "session_expired.html", {"login": login_url(request, target or "/")}, status_code=401
    )
