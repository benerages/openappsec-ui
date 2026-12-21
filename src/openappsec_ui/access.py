"""Client address, admin allow list and the access middleware."""

from __future__ import annotations

import ipaddress
import logging
import time
from collections.abc import Mapping, Sequence
from urllib.parse import quote

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response

from .app_state import state
from .auth import SESSION_COOKIE
from .config import Settings
from .db import Store
from .threads import in_thread

log = logging.getLogger(__name__)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

OPEN_PATHS = ("/healthz",)
OPEN_PREFIXES = ("/static/",)
LOGIN_PATH = "/login"
SEED_LABEL = "from ADMIN_ALLOW"
LOG_SECONDS = 60  # a wrong proxy setup is logged once in this time, not for every request


def _parse_ip(value: str) -> IPAddress:
    ip = ipaddress.ip_address(value.strip())
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _networks(entries: Sequence[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """The networks of a list that was checked before: at start (Settings.from_env) or when it was
    stored (normalize_network). An entry that is not valid raises ValueError."""
    return [ipaddress.ip_network(entry.strip(), strict=False) for entry in entries]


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
    net = ipaddress.ip_network(value, strict=False)
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


def effective_allow(settings: Settings, store: Store) -> tuple[list[str], bool]:
    """The allow list in force and whether ADMIN_ALLOW_OVERRIDE replaces it.

    On first start the stored list is seeded once from ADMIN_ALLOW.
    """
    if store.get_state("admin_seeded") is None:
        if not store.admin_list() and settings.admin_allow:
            # checked by Settings.from_env: an invalid entry stops the start instead of being left out
            store.replace_admin_list([(normalize_network(entry), SEED_LABEL) for entry in settings.admin_allow])
        store.set_state("admin_seeded", "1")
    if settings.admin_allow_override:
        return list(settings.admin_allow_override), True
    return [network for network, _label in store.admin_list()], False


def _admitted(request: Request) -> tuple[IPAddress | None, bool, str | None]:
    """(client address, whether it is on the allow list, the signed-in user). Reads the database
    and the user file, so it runs in a worker thread."""
    app = state(request)
    settings = app.settings
    peer = request.client.host if request.client else ""
    try:
        ip = client_ip(peer, request.headers, settings.trusted_proxies)
    except ValueError:
        return None, False, None
    allowed, _override = effective_allow(settings, app.store)
    if not is_allowed(ip, allowed):
        return ip, False, None
    if request.url.path == LOGIN_PATH:
        return ip, True, None
    return ip, True, app.auth.verify(request.cookies.get(SESSION_COOKIE, ""))


def _proxy_problem(request: Request, ip: IPAddress | None) -> str:
    """What about the proxy in front keeps a client out: "untrusted" if it is not in TRUSTED_PROXIES,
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
            log.warning("refused a request from %s, which names a client but is not in TRUSTED_PROXIES", peer)
        else:
            log.warning("refused a request from %s, a trusted proxy that sent no valid X-Real-IP", peer)

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        path = request.url.path
        if path in OPEN_PATHS or path.startswith(OPEN_PREFIXES):
            return await call_next(request)
        # the checks read the database and the user file: never on the event loop, which a long
        # database statement in another thread would otherwise stop for every request
        ip, allowed, user = await in_thread(_admitted, request)
        if not allowed:
            peer, problem = _peer(request) or "unknown", _proxy_problem(request, ip)
            if problem:
                self._log(peer, problem)
            return state(request).templates.TemplateResponse(
                request, "forbidden.html", {"ip": str(ip) if ip else peer, "problem": problem}, status_code=403
            )
        request.state.client_ip = ip
        request.state.user = ""
        if path != LOGIN_PATH:
            if user is None:
                # a part of a page gets no redirect: htmx would put the whole login page into it
                if request.method in ("GET", "HEAD") and "hx-request" not in request.headers:
                    return RedirectResponse(login_url(request), status_code=303)
                return session_expired(request)
            request.state.user = user
        return await call_next(request)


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
