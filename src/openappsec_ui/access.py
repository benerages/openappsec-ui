"""Client address, admin allow list and the access middleware."""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping, Sequence
from urllib.parse import quote

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import PlainTextResponse, RedirectResponse, Response

from .auth import SESSION_COOKIE

from .config import Settings
from .db import Store

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

OPEN_PATHS = ("/healthz",)
OPEN_PREFIXES = ("/static/",)
LOGIN_PATH = "/login"
SEED_LABEL = "from ADMIN_ALLOW"


def _parse_ip(value: str) -> IPAddress:
    ip = ipaddress.ip_address(value.strip())
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _networks(entries: Sequence[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for entry in entries:
        try:
            nets.append(ipaddress.ip_network(entry.strip(), strict=False))
        except ValueError:
            continue
    return nets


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
            seeded = []
            for entry in settings.admin_allow:
                try:
                    seeded.append((normalize_network(entry), SEED_LABEL))
                except ValueError:
                    continue
            store.replace_admin_list(seeded)
        store.set_state("admin_seeded", "1")
    if settings.admin_allow_override:
        return list(settings.admin_allow_override), True
    return [network for network, _label in store.admin_list()], False


class AccessMiddleware(BaseHTTPMiddleware):
    """Reject every request from outside the admin allow list with 403. Requests without a
    valid session go to the login page (GET of a page) or get 401."""

    async def dispatch(self, request: Request, call_next) -> Response:
        path = request.url.path
        if path in OPEN_PATHS or path.startswith(OPEN_PREFIXES):
            return await call_next(request)
        app = request.app
        settings: Settings = app.state.settings
        peer = request.client.host if request.client else ""
        try:
            ip = client_ip(peer, request.headers, settings.trusted_proxies)
        except ValueError:
            ip = None
        allowed, _override = effective_allow(settings, app.state.store)
        if ip is None or not is_allowed(ip, allowed):
            return app.state.templates.TemplateResponse(
                request, "forbidden.html", {"ip": str(ip) if ip else peer or "unknown"}, status_code=403
            )
        request.state.client_ip = ip
        request.state.user = ""
        if path != LOGIN_PATH:
            auth = app.state.auth
            user = auth.verify(request.cookies.get(SESSION_COOKIE, ""))
            if user is None:
                # a part of a page gets no redirect: htmx would put the whole login page into it
                if request.method in ("GET", "HEAD") and "hx-request" not in request.headers:
                    target = path + (f"?{request.url.query}" if request.url.query else "")
                    return RedirectResponse(f"{LOGIN_PATH}?next={quote(target, safe='')}", status_code=303)
                return PlainTextResponse("Sign in first.", status_code=401)
            request.state.user = user
        return await call_next(request)
