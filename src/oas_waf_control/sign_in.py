"""Sign-in in front of a site: nginx asks a service such as Authelia about every request
(auth_request) and sends people who are not signed in to its page.

The directives go into the server block, so they also hold for further locations somebody adds.
What nginx tells the service about the request is written from the site's own name, never from what
the client sent: the service decides by host name, and nginx may serve a site under other names.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterator
from dataclasses import dataclass

log = logging.getLogger(__name__)

ADDRESS_RE = re.compile(
    r"https?://(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])"
    r"(?::[0-9]{1,5})?"
)
AUTH_LOCATION = "/.oas-waf-control/auth"


@dataclass(frozen=True)
class Service:
    """How a kind of service is asked and what it answers with."""

    check: str  # path that answers 2xx for somebody who may pass, else 401 or 403
    headers: tuple[tuple[str, str], ...]  # header for the application, header of the answer
    pages: str = ""  # path of the service's own pages, served under the site's name
    start: str = ""  # page that starts the sign-in; "" if the answer names it in `location`
    location: str = ""


_REMOTE = tuple((f"Remote-{name}",) * 2 for name in ("User", "Groups", "Name", "Email"))
SERVICES = {
    "authelia": Service("/api/authz/auth-request", _REMOTE, location="Location"),
    "tinyauth": Service("/api/auth/nginx", (*_REMOTE, ("Remote-Sub", "Remote-Sub")), location="X-Tinyauth-Location"),
    "authentik": Service(
        "/outpost.goauthentik.io/auth/nginx",
        tuple((f"X-authentik-{name}",) * 2 for name in ("username", "groups", "entitlements", "email", "name", "uid")),
        pages="/outpost.goauthentik.io/",
        start="/outpost.goauthentik.io/start",
    ),
    "oauth2-proxy": Service(
        "/oauth2/auth",
        tuple(
            (f"X-Forwarded-{name}", f"X-Auth-Request-{name}")
            for name in ("User", "Email", "Groups", "Preferred-Username")
        ),
        pages="/oauth2/",
        start="/oauth2/sign_in",
    ),
}


@dataclass(frozen=True)
class SignIn:
    key: str
    label: str
    kind: str  # a key of SERVICES
    address: str


def slug(label: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")


def labelled(text: str) -> Iterator[tuple[str, str, str]]:
    """(item, label, value) of a setting like "Label=value; Other=value"."""
    for item in text.split(";"):
        if item.strip():
            label, _sep, value = item.partition("=")
            yield item, label.strip(), value.strip()


def sign_in_choices(text: str) -> list[SignIn]:
    """OAS_CONTROL_PROXY_SIGN_IN: "Label=kind address; ..."."""
    found: dict[str, SignIn] = {}
    for item, label, value in labelled(text):
        kind, _sep, address = value.partition(" ")
        kind, address, key = kind.lower(), address.strip().rstrip("/"), slug(label)
        if not key or key in found or kind not in SERVICES or not ADDRESS_RE.fullmatch(address):
            log.warning(
                "OAS_CONTROL_PROXY_SIGN_IN: ignored %r (Label=kind http://address:port, unique labels, kind one of %s)",
                item,
                ", ".join(SERVICES),
            )
            continue
        found[key] = SignIn(key, label, kind, address)
    return list(found.values())


def _block(head: str, lines: list[str]) -> list[str]:
    return [f"{head} {{", *(f"    {line}" for line in lines), "}"]


def _variable(header: str) -> str:
    return "$upstream_http_" + header.lower().replace("-", "_")


@dataclass
class Directives:
    """For the server block: ask, remember, blocks, headers. nginx does not inherit `error_page`,
    `remember`, `headers` and `about_user` into a location with such lines of its own."""

    ask: list[str]
    error_page: str
    remember: list[str]  # auth_request_set: what the service has answered
    blocks: list[str]
    headers: list[str]  # add_header
    about_user: list[str]  # proxy_set_header for the application


def directives(s: SignIn, host: str, access: str) -> Directives:
    """`access`: allow and deny lines for the service's pages under the site's name."""
    service = SERVICES[s.kind]
    url = f"https://{host}$request_uri"
    # All of them, also those this service does not read: a client can send any of these itself.
    about = [
        f"proxy_set_header X-Original-URL     {url};",
        "proxy_set_header X-Original-Method  $request_method;",
        "proxy_set_header X-Forwarded-Method $request_method;",
        "proxy_set_header X-Forwarded-Proto  https;",
        f"proxy_set_header X-Forwarded-Host   {host};",
        "proxy_set_header X-Forwarded-Uri    $request_uri;",
        "proxy_set_header X-Forwarded-For    $remote_addr;",
        "proxy_set_header X-Real-IP          $remote_addr;",
        'proxy_set_header Connection         "";',
        "proxy_http_version 1.1;",
        "proxy_buffer_size 32k;",  # the answers carry session cookies and tokens
        "proxy_buffers 8 32k;",
        "proxy_cache off;",
    ]
    if service.pages:  # it finds the site by the name it is called with
        about.insert(0, f"proxy_set_header Host               {host};")
    if s.address.startswith("https://"):
        about.append("proxy_ssl_server_name on;")

    error_page = "error_page 401 = @oas_control_sign_in;"
    remember, user, headers = [], [], []
    for number, (name, answer) in enumerate(service.headers):
        remember.append(f"auth_request_set $oas_control_user{number} {_variable(answer)};")
        user.append(f"proxy_set_header {name} $oas_control_user{number};")
        if answer != name:  # an application may know the service's own name of it too
            user.append(f'proxy_set_header {answer} "";')
    if service.location:
        remember.append(f"auth_request_set $oas_control_sign_in {_variable(service.location)};")
        go = [*_block('if ($oas_control_sign_in = "")', ["return 401;"]), "return 302 $oas_control_sign_in;"]
    else:
        remember.append("auth_request_set $oas_control_cookie $upstream_http_set_cookie;")
        headers.append("add_header Set-Cookie $oas_control_cookie;")  # a session the service has renewed
        go = [f"return 302 {service.start}?rd={url};"]
    blocks = _block(
        f"location = {AUTH_LOCATION}",
        [
            "internal;",
            "auth_request off;",
            "client_max_body_size 0;",  # nginx checks it for the question too; the site's own limit still holds
            "proxy_pass_request_body off;",
            'proxy_set_header Content-Length     "";',
            *about,
            f"proxy_pass {s.address}{service.check};",
        ],
    )
    blocks += _block("location @oas_control_sign_in", go)
    if service.pages:
        blocks += _block(
            f"location ^~ {service.pages}",
            [*access.splitlines(), "auth_request off;", *about, f"proxy_pass {s.address};"],
        )
    return Directives([f"auth_request {AUTH_LOCATION};", error_page], error_page, remember, blocks, headers, user)
