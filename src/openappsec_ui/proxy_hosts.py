"""nginx configuration the UI writes: proxy hosts in its own directory (PROXY_CONF_DIR), and files
in the directories of existing hand-written files and access lists.

nginx includes these directories. The UI never reloads nginx itself: it writes a request file, and
contrib/nginx-reload-watcher.sh in the nginx container answers. Every change goes through it twice.
First the watcher tests it in a copy of the whole configuration, before any file is changed. Then
the UI writes the files and the watcher runs `nginx -t`, reloads and confirms that nginx took over.
If that fails, or without an answer, the UI puts the old files back.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import ssl
import stat
import time
from collections.abc import Callable, Collection, Iterator, Sequence
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field, fields, replace
from functools import partial

import regex
from jinja2 import meta as jinja_meta
from jinja2.sandbox import SandboxedEnvironment

from . import access_lists
from .config import Settings
from .errors import ChangeRefused
from .nginx_syntax import _TOKEN, ParseError, Statement, marks_default, parse
from .nginx_version import VERSION_FILE
from .policy import name_matches
from .sign_in import SERVICES, SignIn, labelled, sign_in_choices, slug
from .sign_in import directives as sign_in_directives
from .site_text import Found, SiteText, _included, expanded, normalize_custom_config, without

log = logging.getLogger(__name__)

MARKER = "# openappsec-ui proxy host "
MARKER_CONT = "# openappsec-ui proxy host+ "
_MARKER_CHUNK = 3000  # stay well below nginx's 4096-byte comment token buffer
NOTE = "# Written by openappsec-ui. Changes made here are overwritten: edit the host on the nginx page."
# as versions before 0.11 wrote it: an unchanged file is recognised by its text
_MAP_NOTE = "# Written by openappsec-ui. Changes made here are overwritten: edit the host on the Proxy hosts page."
MAP_FILE = "00-openappsec-ui.conf"
MAP_VARIABLE = "$openappsec_ui_connection"
MAP_TEXT = f"""{_MAP_NOTE}
# Connection header for websockets, used by the proxy hosts in this directory.
map $http_upgrade $openappsec_ui_connection {{
    default upgrade;
    ''      close;
}}
"""
REQUEST_FILE = ".reload-request"
CHECK_FILE = ".check-request"  # a file of its own: an older watcher must not take a test for a reload
RESULT_FILE = ".reload-result"
CANDIDATE_FILE = ".reload-candidate"  # with .1, .2, ...: new contents for the watcher to test

HOST_RE = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
UPSTREAM_RE = re.compile(
    r"https?://(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])"
    r"(?::(?P<port>[0-9]{1,5}))?(?:/[A-Za-z0-9._~%/-]*)?"
)
BODY_RE = re.compile(r"[0-9]{1,6}[kmgKMG]?")
CERT_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*")
SNIPPET_RE = re.compile(r"/[A-Za-z0-9._/-]+")
MANUAL_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.conf")
MAX_CUSTOM_LEN = 32768
PENDING_FILE = "proxy-pending.json"  # in DATA_DIR: how to undo the change being applied
INVALID_PENDING_PREFIX = "proxy-pending.invalid"

PRIVATE_NETWORKS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1")

BUILTIN_TEMPLATE = """\
{% if redirect_http %}
server {
    listen 80;
    listen [::]:80;
    server_name {{ host }};

    location / {
        return 301 https://$host$request_uri;
    }
}

{% endif %}
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name {{ host }};

    ssl_certificate     {{ cert_path }}/fullchain.pem;
    ssl_certificate_key {{ cert_path }}/privkey.pem;

    # open-appsec goes by the Host header: it must name this site, and no other than the request line.
    # nginx also sends requests for unknown names here if no server block is the default_server.
{% set name = host | replace('.', '\\\\.') %}
{% if http3 %}
    # Over HTTP/3 there may be no such header.
    set $openappsec_ui_names "$http3 $host $http_host";
    if ($openappsec_ui_names !~* "^(h3 {{ name }} |(h3)? {{ name }} {{ name }}\\.?(:[0-9]*)?)$") {
{% else %}
    set $openappsec_ui_names "$host $http_host";
    if ($openappsec_ui_names !~* "^{{ name }} {{ name }}\\.?(:[0-9]*)?$") {
{% endif %}
        return 400;
    }

    access_log {{ log_dir }}/{{ host }}.access.log combined;
{% if server_options %}

    {{ server_options | indent(4) }}
{% endif %}

    location / {
{% if access %}
        {{ access | indent(8) }}
{% endif %}
        proxy_http_version 1.1;
        proxy_set_header Host              {{ host_header }};
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
{% if websockets %}
        proxy_set_header Upgrade           $http_upgrade;
        proxy_set_header Connection        $openappsec_ui_connection;
{% endif %}
{% if max_body %}
        client_max_body_size {{ max_body }};
{% endif %}
{% if location_options %}
        {{ location_options | indent(8) }}
{% endif %}
{% if custom_location %}
        {{ custom_location | indent(8) }}
{% endif %}
        proxy_pass {{ upstream }};
    }
{% if custom_server %}

    {{ custom_server | indent(4) }}
{% endif %}
}
"""


# For a site taken over from an existing file: only what the form shows is written by the template
# (see settled() for options that the file had set itself).
# Listeners, headers and log files stay as they were, in custom_server and custom_location.
ADOPTED_TEMPLATE = """\
server {
    server_name {{ host }};

    ssl_certificate     {{ cert_path }}/fullchain.pem;
    ssl_certificate_key {{ cert_path }}/privkey.pem;

{% if server_options %}
    {{ server_options | indent(4) }}

{% endif %}
{% if custom_server %}
    {{ custom_server | indent(4) }}

{% endif %}
    location / {
{% if access %}
        {{ access | indent(8) }}
{% endif %}
{% if max_body %}
        client_max_body_size {{ max_body }};
{% endif %}
{% if location_options %}
        {{ location_options | indent(8) }}
{% endif %}
{% if custom_location %}
        {{ custom_location | indent(8) }}
{% endif %}
        proxy_pass {{ upstream }};
    }
}
"""


@dataclass
class ProxyHost:
    host: str
    upstream: str
    cert: str
    access: str
    redirect_http: bool = True
    websockets: bool = True
    max_body: str = ""
    custom_location: str = ""
    custom_server: str = ""
    hsts: str = ""  # a key of HSTS
    noindex: bool = False
    frame: str = ""  # X-Frame-Options, "" to leave it to the application
    request_buffering: bool = True
    response_buffering: bool = True
    upstream_host: bool = False  # send the upstream's name as Host, not the site's
    sign_in: str = ""  # key of a SignIn
    client_ca: str = ""  # key of a ClientCA: ask browsers for a certificate from it
    client_cert_optional: bool = False  # let requests without one through, and tell the application
    http3: str = ""  # "on": also listen for QUIC, and tell browsers
    adopted: bool = False  # taken over from an existing file, see adopt.py
    rev: str = field(default="", compare=False)  # new with every save, so no two saved files are the same

    @classmethod
    def from_form(
        cls,
        host: str,
        upstream: str,
        cert: str,
        access: str,
        redirect_http: bool = True,
        websockets: bool = True,
        max_body: str = "",
        custom_location: str = "",
        custom_server: str = "",
        **switches: str | bool,
    ) -> ProxyHost:
        return cls(
            host.strip().lower().rstrip("."),
            upstream.strip(),
            cert.strip(),
            access.strip(),
            redirect_http,
            websockets,
            max_body.strip(),
            normalize_custom_config(custom_location),
            normalize_custom_config(custom_server),
            **switches,
        )

    def adopt_from(self, existing: ProxyHost, settings: Settings) -> None:
        """For an edit: a host taken over from a file stays one. Its redirect and websockets are where
        the file has them."""
        self.adopted = existing.adopted
        if self.adopted:
            self.redirect_http = self.websockets = False
            if existing.upstream_host and not self.upstream_host:
                _send_own_host(self, settings)


HSTS = {"": "", "on": "max-age=63072000", "preload": "max-age=63072000; includeSubDomains; preload"}
FRAME = ("", "SAMEORIGIN", "DENY")
OFF = "off"  # for a host taken over from a file, where "" leaves what the file says: take it out


@dataclass
class Certificate:
    name: str
    names: list[str]


@dataclass
class Access:
    key: str
    label: str
    lines: str  # nginx directives for the location, "" for none


@dataclass
class ManualConfig:
    """An existing hand-written nginx .conf file in PROXY_EXTRA_CONF_DIR."""

    filename: str
    server_names: list[str]
    upstreams: list[str]
    cert: str
    access: str
    max_body: str
    version: str
    writable: bool
    editable_encoding: bool = True
    is_default_server: bool = False
    is_symlink: bool = False
    regex_names: list[str] = field(default_factory=list)


def certificates(settings: Settings) -> list[Certificate]:
    """Certificate directories (certbot's live/<name>/) with the host names they cover."""
    root = settings.proxy_cert_dir
    if not root:
        return []
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        return []
    result = []
    for name in entries:
        chain = os.path.join(root, name, "fullchain.pem")
        if not CERT_RE.fullmatch(name) or not os.path.isfile(chain):
            continue
        try:
            names = _certificate_names(chain)
        except (OSError, ssl.SSLError, ValueError):
            names = []
        result.append(Certificate(name, names))
    return result


def _certificate_names(path: str) -> list[str]:
    """The DNS names a PEM certificate is for. Python has no public function for this; it decodes the
    file with the one its own tests use (tests/test_proxy_hosts.py fails if a Python drops it).
    Without it, certificates show no names and nothing is suggested, but the pages still work."""
    decode = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decode is None:
        return []
    return [value for kind, value in decode(path).get("subjectAltName", ()) if kind == "DNS"]


def covers(names: list[str], host: str) -> bool:
    for name in names:
        name = name.lower()
        if name == host:
            return True
        if name.startswith("*.") and "." in host and host.split(".", 1)[1] == name[2:]:
            return True
    return False


@dataclass
class ClientCA:
    """An authority whose client certificates a site can ask for."""

    key: str
    label: str
    path: str  # as nginx sees it


def client_cas(settings: Settings) -> list[ClientCA]:
    """PROXY_CLIENT_CA: "Label=/path/ca.pem; ..."."""
    found: dict[str, ClientCA] = {}
    for item, label, path in labelled(settings.proxy_client_ca):
        key = slug(label)
        if not key or key in found or not SNIPPET_RE.fullmatch(path):
            log.warning("PROXY_CLIENT_CA: ignored %r (Label=/absolute/path.pem, unique labels)", item)
            continue
        found[key] = ClientCA(key, label, path)
    return list(found.values())


def sign_ins(settings: Settings) -> list[SignIn]:
    return sign_in_choices(settings.proxy_sign_in)


def access_choices(settings: Settings) -> list[Access]:
    """PROXY_ACCESS ("Label=/path/snippet.conf; ...") or the built-in private networks, then the other
    access lists in PROXY_ACCESS_DIR; Public last."""
    choices: list[Access] = []
    for item, label, path in labelled(settings.proxy_access):
        key = slug(label) or "access"
        if not label or not SNIPPET_RE.fullmatch(path) or key == "public" or key in {c.key for c in choices}:
            log.warning("PROXY_ACCESS: ignored %r (Label=/absolute/path.conf, unique labels, not 'Public')", item)
            continue
        choices.append(Access(key, label, f"include {path};"))
    if not choices:
        lines = "\n".join([*(f"allow {net};" for net in PRIVATE_NETWORKS), "deny all;"])
        choices.append(Access("private", "Private networks", lines))
    known = {c.lines for c in choices}
    for access, _text in access_lists.read_lists(settings.proxy_access_dir):
        lines = f"include {settings.proxy_access_path}/{access.name}.conf;"
        if lines not in known:
            choices.append(Access(f"file:{access.name}", access.name, lines))
    choices.append(Access("public", "Public", ""))
    return choices


def template_variables(settings: Settings) -> set[str] | None:
    """The variables PROXY_TEMPLATE uses; None for the built-in template, which uses them all, and
    for one that cannot be read."""
    if not settings.proxy_template:
        return None
    try:
        with open(settings.proxy_template, encoding="utf-8") as fh:
            source = fh.read()
        env = SandboxedEnvironment(autoescape=False, trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True)
        return jinja_meta.find_undeclared_variables(env.parse(source))
    except Exception:  # noqa: BLE001 - let render() report unreadable/broken templates
        return None


def template_custom_support(settings: Settings) -> tuple[bool, bool]:
    """Whether the active proxy host template references custom_location and custom_server."""
    found = template_variables(settings)
    return (True, True) if found is None else ("custom_location" in found, "custom_server" in found)


def _sets(directive: str, names: Collection[str]) -> Callable[[Statement], bool]:
    """Whether a statement is this directive for one of these (lower-case) headers."""
    return lambda s: s.values[0] == directive and len(s.values) > 1 and s.values[1].lower() in names


def _header_names(h: ProxyHost) -> set[str]:
    """The response headers the form decides about."""
    return {
        name.lower()
        for name, chosen in (
            ("Strict-Transport-Security", h.hsts),
            ("X-Robots-Tag", h.noindex),
            ("X-Frame-Options", h.frame),
            ("Alt-Svc", h.http3),
        )
        if chosen
    }


def _has_quic(s: Statement) -> bool:
    return s.values[0] == "listen" and "quic" in s.values[2:]


def _tls_addresses(h: ProxyHost, server: SiteText) -> list[str]:
    """Where the site listens for HTTPS, as in its listen directives."""
    if not h.adopted:
        return ["443", "[::]:443"]
    return list(
        dict.fromkeys(
            f.values[1] for f in server.named("listen") if "ssl" in f.values[2:] and not f.values[1].startswith("unix:")
        )
    )


def _http3_directives(h: ProxyHost, server: SiteText) -> tuple[list[str], str]:
    """The listen directives for HTTP/3, next to those for HTTPS, and the header that tells browsers."""
    addresses = _tls_addresses(h, server)
    if not addresses:
        raise ChangeRefused("HTTP/3: the site has no listen directive with ssl to go by")
    ports = dict.fromkeys(m[1] if (m := re.search(r"(?:^|:)([0-9]+)$", address)) else "80" for address in addresses)
    offer = ", ".join(f'h3=":{port}"; ma=86400' for port in ports)
    return ([f"listen {address} quic;" for address in addresses], f"add_header Alt-Svc '{offer}' always;")


def _variables(words: Sequence[str]) -> set[str]:
    return {(m[1] or m[2]).lower() for m in re.finditer(r"\$(?:\{(\w+)\}|(\w+))", " ".join(words))}


def _against_http3(text: str, settings: Settings) -> str:
    """What in a server block with HTTP/3 would not work there, where requests need not have a Host
    header. nginx keeps an empty $http_host that a set or if has read, even if the attachment adds the
    header afterwards."""

    def walk(
        statements: Sequence[Statement], conditions: tuple[Statement, ...] = ()
    ) -> Iterator[tuple[Statement, set[str]]]:
        """Each directive with the variables it depends on: its own and those of the if around it."""
        for s in statements:
            around = (*conditions, s) if s.values[0] == "if" else conditions
            yield s, _variables([word for c in (s, *conditions) for word in c.values[1:]])
            yield from walk(s.children, around)

    for server in expanded(parse(text), settings):
        if server.values[0] != "server" or not any(_has_quic(s) for s in server.children):
            continue
        found = list(walk(server.children))
        early = {name for s, used in found if s.values[0] in ("if", "set") for name in used}
        by_host, before = {"http_host"}, 0
        while len(by_host) != before:  # variables that are set from others
            before = len(by_host)
            for s, used in found:
                if s.values[0] == "set" and len(s.values) == 3 and (used - _variables(s.values[1:2])) & by_host:
                    by_host |= _variables(s.values[1:2])
        if "http3" in early:  # it makes a difference for them
            by_host = {"http_host"}
        for s, _used in found:
            own = _variables(s.values[1:]) & by_host
            if (
                own
                and "http3" not in early
                and s.values[0] == "if"
                and any(inner.values[0] in ("return", "rewrite") for inner in s.children)
            ):
                return (
                    "the site compares $http_host, which is empty there, so nobody could open it that way. Use the "
                    "check for HTTP/3 in docs/agent-behavior.md instead"
                )
            if own and "http_host" in early and _sets("proxy_set_header", {"host"})(s):
                return (
                    "the site passes $http_host on to the application, which is empty there after the set or if that "
                    "reads it; use $host in proxy_set_header Host"
                )
    return ""


def _about(h: ProxyHost, settings: Settings) -> list[str]:
    """The lines that tell the application who the user is."""
    about = (
        [
            "proxy_set_header X-SSL-Client-Verify $ssl_client_verify;",
            "proxy_set_header X-SSL-Client-S-DN   $ssl_client_s_dn;",
        ]
        if h.client_ca
        else []
    )
    service = next((s for s in sign_ins(settings) if s.key == h.sign_in), None)
    return about + (sign_in_directives(service, h.host, "").about_user if service else [])


def lifted(h: ProxyHost, settings: Settings) -> ProxyHost:
    """A host taken over from a file, with the directives that are exactly a switch of the form shown
    as that switch. What nginx reads stays the same."""
    if not h.adopted:
        return h
    for directive, name in (
        ("proxy_request_buffering", "request_buffering"),
        ("proxy_buffering", "response_buffering"),
    ):
        try:
            site = SiteText(h.custom_location, settings)
        except ParseError:
            return h
        found = site.named(directive)
        if site.unreadable or len(found) != 1 or found[0].file or found[0].values != [directive, "off"]:
            continue
        text = h.custom_location
        h = replace(h, custom_location=without(text, 0, len(text), [found[0].statement]), **{name: False})
    return h


def settled(h: ProxyHost, settings: Settings) -> ProxyHost:
    """A host taken over from a file, ready to be written: the options of the form take the place of the
    same directives in its own text and in the files that includes. nginx would refuse some of them
    twice, and send others twice."""
    if not h.adopted:
        return h
    if h.http3 == "on" and any(_has_quic(f.statement) for f in SiteText(h.custom_server, settings).found):
        h = replace(h, http3="")  # it has that already
    names, about = _header_names(h), {line.split()[1].lower() for line in _about(h, settings)}
    single = {
        d
        for d, on in (
            ("proxy_request_buffering", not h.request_buffering),
            ("proxy_buffering", not h.response_buffering),
            ("proxy_ssl_server_name", h.upstream_host and h.upstream.startswith("https://")),
        )
        if on
    }
    if not (names or single or h.upstream_host or h.sign_in or h.client_ca):
        return h
    server, location = SiteText(h.custom_server, settings), SiteText(h.custom_location, settings)
    only_location = not (names or h.upstream_host or h.sign_in or h.client_ca)
    unreadable = location.unreadable + ([] if only_location else server.unreadable)
    if unreadable:
        raise ChangeRefused(
            f"the UI cannot read {', '.join(dict.fromkeys(unreadable))}, which this site includes, so it "
            "cannot tell how the chosen options and that file work together. It reads single files in "
            "PROXY_ACCESS_DIR"
        )
    header, to_app = _sets("add_header", names), about | ({"host"} if h.upstream_host else set())
    passed, passed_here = _sets("proxy_set_header", about), _sets("proxy_set_header", to_app)
    no_quic = h.http3 == OFF
    if no_quic:
        listens = server.named("listen")
        quic = [f for f in listens if _has_quic(f.statement)]
        if any("reuseport" in f.values or marks_default(f.values) for f in quic):
            raise ChangeRefused(
                "HTTP/3: the listen directive of this site has reuseport or default_server, which counts for every "
                "site with HTTP/3. Move it to a server block of its own first"
            )
        if quic and not any("ssl" in f.values[2:] for f in listens):
            raise ChangeRefused("HTTP/3: without it, this site would not listen for HTTPS at all")
    h = replace(
        h,
        hsts="" if h.hsts == OFF else h.hsts,
        frame="" if h.frame == OFF else h.frame,
        http3="" if no_quic else h.http3,
        custom_server=h.custom_server
        if only_location
        else server.take_out(lambda s: header(s) or passed(s) or (no_quic and _has_quic(s))),
        custom_location=location.take_out(lambda s: header(s) or passed_here(s) or s.values[0] in single),
    )
    if max(len(text.encode()) for text in (h.custom_server, h.custom_location)) > MAX_CUSTOM_LEN:
        raise ChangeRefused(
            f"with the lines of the included files, the custom configuration is longer than {MAX_CUSTOM_LEN} bytes"
        )
    return h


def _send_own_host(h: ProxyHost, settings: Settings) -> None:
    """The host name of the upstream is no longer wanted. The line with this site's was taken out for
    it, and without one nginx goes on sending that of the upstream."""
    if "upstream_host" in written(h, settings):
        return
    try:
        in_server = SiteText(h.custom_server, settings).named("proxy_set_header") and not SiteText(
            h.custom_location, settings
        ).named("proxy_set_header")
    except ParseError:
        return  # validate() says so
    name = "custom_server" if in_server else "custom_location"  # a line in the location would hide those of the server
    setattr(h, name, normalize_custom_config(getattr(h, name) + "\nproxy_set_header Host $host;"))


def _header_inheritance(server: SiteText, location: SiteText) -> str:
    """What add_header_inherit says for location /: on (only if it has no add_header), off or merge."""
    found = location.named("add_header_inherit") or server.named("add_header_inherit")
    return found[-1].values[-1].lower() if found else "on"


def written(h: ProxyHost, settings: Settings) -> dict[str, Found]:
    """What the text of a host taken over from a file says about the options of the form, and where."""
    try:
        server, location = SiteText(h.custom_server, settings), SiteText(h.custom_location, settings)
    except ParseError:
        return {}
    result = {}
    for key, directive, header in (
        ("hsts", "add_header", "strict-transport-security"),
        ("frame", "add_header", "x-frame-options"),
        ("noindex", "add_header", "x-robots-tag"),
        ("upstream_host", "proxy_set_header", "host"),
        ("request_buffering", "proxy_request_buffering", ""),
        ("response_buffering", "proxy_buffering", ""),
    ):
        found_in = location.found if location.named(directive) else server.found  # nginx takes one or the other
        if directive == "add_header" and (mode := _header_inheritance(server, location)) != "on":
            found_in = location.found + (server.found if mode == "merge" else [])
        wanted = _sets(directive, (header,)) if header else (lambda s, d=directive: s.values[0] == d)
        found = next((f for f in found_in if wanted(f.statement) and len(f.values) > (2 if header else 1)), None)
        if found:
            result[key] = found
    quic = next((f for f in server.found if _has_quic(f.statement)), None)
    if quic:
        result["http3"] = quic
    return result


def _clashes(h: ProxyHost, settings: Settings) -> list[str]:
    """Why a sign-in or client certificate would not hold next to the custom directives."""
    if not (h.sign_in or h.client_ca):
        return []
    try:
        server, location = SiteText(h.custom_server, settings), SiteText(h.custom_location, settings)
    except ParseError:
        return []  # reported as such
    both, errors = [*server.found, *location.found], []
    service = next((s for s in sign_ins(settings) if s.key == h.sign_in), None)
    if service and any(f.values[0] == "auth_request" for f in both):
        errors.append(
            "Sign-in: the site has an auth_request of its own for all pages, in its custom directives or a file they "
            "include. Take it out, or leave the sign-in off here."
        )
    if (
        service
        and not SERVICES[service.kind].location
        and any(f.values[0] == "auth_basic" and f.values[1:] != ["off"] for f in both)
    ):
        errors.append(
            f"Sign-in: the site also asks for a password (auth_basic). With {service.label}, the browser would "
            "never show that question. Take auth_basic out, or leave the sign-in off."
        )
    if h.client_ca and server.named("ssl_client_certificate", "ssl_verify_client"):
        errors.append(
            "Client certificate: the site has ssl_client_certificate or ssl_verify_client of its own. Take them out, "
            "or leave the client certificate off here."
        )
    listens = server.named("listen")
    if (
        h.client_ca
        and not h.client_cert_optional
        and ((h.adopted and not listens) or any(not {"ssl", "quic"} & set(f.values) for f in listens))
    ):
        errors.append(
            "Client certificate: the site also listens without TLS, where nginx asks nobody for a certificate. Give "
            "that listener a server block of its own."
        )
    return errors


def _access_lines(h: ProxyHost, settings: Settings) -> str:
    """The access directives of the host's choice. Only the choice "public" has none: a choice that is
    not offered (any more), say an access list removed meanwhile, must not turn into a public site."""
    lines = next((a.lines for a in access_choices(settings) if a.key == h.access), None)
    if lines is None:
        raise ChangeRefused(f"the access choice {h.access!r} is not offered (any more); pick another one")
    return lines


def switch_directives(h: ProxyHost, settings: Settings) -> dict[str, str]:
    """What the switches of the form add: directives for the server block, for location /, and the
    Host header for the upstream. A ValueError for a choice that is not offered (any more): a site
    must not lose its sign-in because a setting is gone."""
    in_server, in_location = SiteText(h.custom_server, settings), SiteText(h.custom_location, settings)
    headers = [
        (name, value)
        for name, value in (
            ("Strict-Transport-Security", HSTS[h.hsts]),
            ("X-Robots-Tag", "noindex, nofollow" if h.noindex else ""),
            ("X-Frame-Options", h.frame),
        )
        if value
    ]
    add = [f'add_header {name} "{value}" always;' for name, value in headers]
    hide = [f"proxy_hide_header {name};" for name, _value in headers]  # the application may send it too
    server, location, about = [], [], _about(h, settings)
    if h.http3 == "on":
        listens, offer = _http3_directives(h, in_server)
        server += listens
        add.append(offer)
        hide.append("proxy_hide_header Alt-Svc;")
    if h.client_ca:
        ca = next((c for c in client_cas(settings) if c.key == h.client_ca), None)
        if ca is None:
            raise ChangeRefused(f"PROXY_CLIENT_CA does not offer {h.client_ca!r}")
        server += [
            f"ssl_client_certificate {ca.path};",
            f"ssl_verify_client {'optional' if h.client_cert_optional else 'on'};",
        ]
    if h.sign_in:
        service = next((s for s in sign_ins(settings) if s.key == h.sign_in), None)
        if service is None:
            raise ChangeRefused(f"PROXY_SIGN_IN does not offer {h.sign_in!r}")
        # people who are not on the list must reach the sign-in if one of the two is enough
        satisfy = in_location.named("satisfy") or in_server.named("satisfy")
        either = any(f.values[-1].lower() == "any" for f in satisfy)
        d = sign_in_directives(service, h.host, "" if either else _access_lines(h, settings))
        server += [*d.ask, *d.remember, *d.blocks]
        add += d.headers
        # see below; an error page of one's own for 401 stays the only one
        if in_location.named("auth_request_set"):
            location += d.remember
        pages = [f.values[1:-1] for f in in_location.named("error_page")]
        if pages and not any("401" in codes for codes in pages):
            location.append(d.error_page)
    # The template's location / has proxy_set_header lines of its own, that of a file may have none and
    # then gets those of the server block
    to_app = in_location.named("proxy_set_header")
    own = bool(to_app) or not h.adopted
    if h.upstream_host and not own:
        to_app, own = in_server.named("proxy_set_header"), True
        location += [
            " ".join(f.statement.words) + ";" for f in to_app if not _sets("proxy_set_header", {"host"})(f.statement)
        ]
    # Who it is: here for location /, and in the server block for further locations that have none
    server += about
    if own:
        location += about
    # nginx inherits neither directive into a location that has one of its own
    mode = _header_inheritance(in_server, in_location)
    if mode == "off" or (in_location.named("add_header") and mode != "merge"):
        location += add
    if in_location.named("proxy_hide_header"):
        location += hide
    if not h.request_buffering:
        location.append("proxy_request_buffering off;")
    if not h.response_buffering:
        location.append("proxy_buffering off;")
    if h.upstream_host:
        if h.adopted:
            location.append("proxy_set_header Host              $proxy_host;")
        if not any(_sets("proxy_set_header", {"x-forwarded-host"})(f.statement) for f in to_app):
            location.append("proxy_set_header X-Forwarded-Host  $host;")
        if h.upstream.startswith("https://"):
            location.append("proxy_ssl_server_name on;")
    return {
        "server_options": "\n".join(add + hide + server),
        "location_options": "\n".join(location),
        "host_header": "$proxy_host" if h.upstream_host else "$host",
    }


def validate(h: ProxyHost, settings: Settings) -> list[str]:
    errors = []
    if not HOST_RE.fullmatch(h.host):
        errors.append("Host name: a full name like app.example.com, letters, digits, dots and dashes.")
    m = UPSTREAM_RE.fullmatch(h.upstream)
    if not m or (m.group("port") and not 1 <= int(m.group("port")) <= 65535):
        errors.append(
            "Upstream: http:// or https://, a host or address, an optional port and path, "
            "for example http://127.0.0.1:3000."
        )
    if h.cert not in {c.name for c in certificates(settings)}:
        errors.append("Certificate: pick one of the listed certificates.")
    if h.access not in {a.key for a in access_choices(settings)}:
        errors.append("Access: pick one of the listed choices.")
    if h.max_body and not BODY_RE.fullmatch(h.max_body):
        errors.append("Maximum body size: a number with an optional k, m or g, for example 20m.")
    off = (OFF,) if h.adopted else ()
    if h.hsts not in (*HSTS, *off) or h.frame not in (*FRAME, *off):
        return [*errors, "HSTS and framing: pick one of the listed choices."]
    if h.http3 not in ("", "on", *off):
        return [*errors, "HTTP/3: pick one of the listed choices."]
    if h.http3 == "on" and not settings.proxy_http3:
        errors.append(
            "HTTP/3: it is not set up (PROXY_HTTP3). Turn it off for this site, or set it up as the README says."
        )
    service = next((s for s in sign_ins(settings) if s.key == h.sign_in), None)
    if (h.sign_in and service is None) or (h.client_ca and h.client_ca not in {c.key for c in client_cas(settings)}):
        return [*errors, "Sign-in and client certificate: pick one of the listed choices."]
    if service is not None and h.upstream.rstrip("/").lower() == service.address.lower():
        errors.append(f"This site is {service.label} itself. Behind its own sign-in, nobody could sign in any more.")
    errors += _clashes(h, settings)
    if h.hsts == "preload" and not h.redirect_http and not h.adopted:
        errors.append(
            "HSTS with preload needs the redirect from HTTP to HTTPS: browsers' lists accept a site only with it."
        )
    known = None if h.adopted else template_variables(settings)
    if known is not None:
        plain = switch_directives(ProxyHost(h.host, h.upstream, h.cert, h.access), settings)
        try:
            missing = [k for k, v in switch_directives(h, settings).items() if v != plain[k] and k not in known]
        except ParseError:  # reported below
            missing = []
        if missing:
            errors.append(
                f"Your PROXY_TEMPLATE does not include {', '.join(f'{{{{ {k} }}}}' for k in missing)}, which "
                "the chosen options need; add it to the template or leave them off."
            )
    if h.custom_location or h.custom_server:
        supports_loc, supports_srv = (True, True) if h.adopted else template_custom_support(settings)
        for var_name, value, label, supported in (
            ("custom_location", h.custom_location, "Custom location configuration", supports_loc),
            ("custom_server", h.custom_server, "Custom server configuration", supports_srv),
        ):
            if not value:
                continue
            if len(value.encode("utf-8")) > MAX_CUSTOM_LEN:
                errors.append(f"{label}: at most {MAX_CUSTOM_LEN} bytes.")
            else:
                errors.extend(_validate_nginx_structure(value, label=label))
            if not supported:
                errors.append(
                    f"{label}: your PROXY_TEMPLATE does not include {{{{ {var_name} }}}}; "
                    "add it to the template or leave this field empty."
                )
    return errors


# left out of the marker while they have their default, so older versions read the file too
_MARKER_OMIT_DEFAULT = {
    "rev": "",
    "custom_location": "",
    "custom_server": "",
    "adopted": False,
    "hsts": "",
    "noindex": False,
    "frame": "",
    "request_buffering": True,
    "response_buffering": True,
    "upstream_host": False,
    "sign_in": "",
    "client_ca": "",
    "client_cert_optional": False,
    "http3": "",
}


def _encode_marker(payload: str) -> str:
    """Encode marker JSON across one or more bounded comment lines (< nginx's 4096-byte limit)."""
    chunks = [payload[i : i + _MARKER_CHUNK] for i in range(0, len(payload), _MARKER_CHUNK)] or [""]
    lines = [MARKER + chunks[0], *(MARKER_CONT + chunk for chunk in chunks[1:])]
    return "\n".join(lines)


def render(h: ProxyHost, settings: Settings) -> str:
    """The file for a host: the marker line(s) with its settings, a note, the server blocks."""
    h = settled(h, settings)
    context = {
        "host": h.host,
        "upstream": h.upstream,
        "cert_path": f"{settings.proxy_cert_path or settings.proxy_cert_dir}/{h.cert}",
        "log_dir": settings.proxy_log_dir,
        "access": _access_lines(h, settings),
        "access_key": h.access,
        "redirect_http": h.redirect_http,
        "websockets": h.websockets,
        "max_body": h.max_body,
        "http3": h.http3 == "on",
        "custom_location": h.custom_location,
        "custom_server": h.custom_server,
        **switch_directives(h, settings),
    }
    env = SandboxedEnvironment(autoescape=False, trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True)
    try:
        if h.adopted:
            source = ADOPTED_TEMPLATE
        elif settings.proxy_template:
            with open(settings.proxy_template, encoding="utf-8") as fh:
                source = fh.read()
        else:
            source = BUILTIN_TEMPLATE
        body = env.from_string(source).render(**context)
    except Exception as exc:  # any error in a user template is reported, not a 500
        raise ChangeRefused(f"the proxy host template could not be rendered: {exc}") from exc
    if h.http3 == "on" and (reason := _against_http3(body, settings)):
        raise ChangeRefused(f"HTTP/3: {reason}")
    payload = json.dumps({k: v for k, v in asdict(h).items() if _MARKER_OMIT_DEFAULT.get(k) != v}, sort_keys=True)
    return f"{_encode_marker(payload)}\n{NOTE}\n{body.rstrip()}\n"


def parse_host_file(text: str, name: str | None = None) -> ProxyHost | None:
    """The settings on a file's marker line(s); None for a file the UI did not write, a marker of the
    wrong shape, or (with `name`) one that names another host than its file."""
    lines = text.split("\n")
    if not lines or not lines[0].startswith(MARKER):
        return None
    parts = [lines[0][len(MARKER) :]]
    for line in lines[1:]:
        if line.startswith(MARKER_CONT):
            parts.append(line[len(MARKER_CONT) :])
        else:
            break
    try:
        data = json.loads("".join(parts))
        h = ProxyHost(**{f.name: data[f.name] for f in fields(ProxyHost) if f.name in data})
    except (ValueError, TypeError, AttributeError):
        return None
    types_ok = all(
        isinstance(getattr(h, f), str)
        for f in (
            "host",
            "upstream",
            "cert",
            "access",
            "max_body",
            "custom_location",
            "custom_server",
            "rev",
            "hsts",
            "frame",
            "sign_in",
            "client_ca",
            "http3",
        )
    ) and all(
        isinstance(getattr(h, f), bool)
        for f in (
            "redirect_http",
            "websockets",
            "adopted",
            "noindex",
            "request_buffering",
            "response_buffering",
            "upstream_host",
            "client_cert_optional",
        )
    )
    if (
        not types_ok
        or h.hsts not in HSTS
        or h.frame not in FRAME
        or h.http3 not in ("", "on")
        or (name is not None and h.host != name)
    ):
        return None
    return h


_PLAIN_NAME = re.compile(r"[a-z0-9.*_-]+")


def server_names(text: str) -> list[str]:
    """The names the server blocks of a file answer to (a template may use more than the host);
    regular expressions are left out, nginx does not report clashes between them and names."""
    names, directive = [], []
    for m in _TOKEN.finditer(text):
        if m["mark"]:
            if directive[:1] == ["server_name"]:
                names += (n.lower() for n in directive[1:])
            directive = []
        elif m.lastgroup:  # not a comment
            directive.append(m[m.lastgroup])
    return list(dict.fromkeys(n for n in names if _PLAIN_NAME.fullmatch(n)))


def _directives(text: str) -> list[list[str]]:
    """Simple directives (keyword + arguments) in an nginx config, comments stripped."""
    result, current = [], []
    for m in _TOKEN.finditer(text):
        if m["mark"]:
            if m["mark"] == ";" and current:
                result.append(current)
            current = []
        elif m.lastgroup:
            current.append(m[m.lastgroup])
    return result


def _cert_label(path: str) -> str:
    parts = [p for p in path.strip().split("/") if p]
    if not parts:
        return ""
    if len(parts) >= 2 and parts[-1] in ("fullchain.pem", "cert.pem", "certificate.pem"):
        return parts[-2]
    return parts[-1]


def _is_valid_utf8(text: str) -> bool:
    try:
        text.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def _display_text(value: str) -> str:
    """Replace any non-UTF-8 surrogateescape bytes so template rendering never raises UnicodeEncodeError."""
    return value.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def nginx_name_matches(pattern: str, host: str) -> bool:
    """Match a plain or wildcard nginx server_name against `host`, see policy.name_matches."""
    return name_matches(pattern, host)


def regex_server_names(text: str) -> list[str]:
    """Regex server_name patterns (~... / ~*...) declared in an nginx config."""
    patterns: list[str] = []
    for d in _directives(text):
        if d[:1] == ["server_name"]:
            for arg in d[1:]:
                if arg.startswith("~") and arg not in patterns:
                    patterns.append(arg)
    return patterns


def has_default_server(text: str) -> bool:
    """Whether any listen directive in the config marks a default_server."""
    return any(d[:1] == ["listen"] and marks_default(d) for d in _directives(text))


def covers_host_config(text: str, host: str) -> bool:
    """Whether an nginx config's plain, wildcard, or regex server_name entries match `host`. A regular
    expression that Python cannot read or that takes too long counts as a match: nginx reads it with
    PCRE, and this guards the UI against a change that would lock it out."""
    if not host:
        return False
    host = host.strip().lower().rstrip(".")
    if any(nginx_name_matches(name, host) for name in server_names(text)):
        return True
    for raw in regex_server_names(text):
        flags = regex.IGNORECASE if raw.startswith("~*") else 0
        pattern = raw[2:] if raw.startswith("~*") else raw[1:]
        try:
            if regex.search(pattern, host, flags=flags, timeout=0.05) is not None:
                return True
        except (regex.error, TimeoutError):
            return True
    return False


CUSTOM_ACCESS = "Own rules"  # access rules the UI does not show as one of its choices
_ACCESS_DIRECTIVES = ("allow", "deny", "satisfy", "auth_basic", "auth_request", "auth_jwt")
_PASS_DIRECTIVES = ("proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass")


def manual_access(text: str, settings: Settings, snippet_labels: dict[str, str], proxies: bool) -> str:
    """Who may reach a hand-written site, only as far as its structure says so for sure: the label of
    one of the access choices (exactly one include of it, for the whole server block or in location /
    when that is the block's only location, in the only server block that passes requests on, and no
    other access rules), "Public" (no access rules at all,
    and no included file the UI cannot read, while it passes requests on), CUSTOM_ACCESS for anything
    else, "" for a file that passes nothing on and has no rules."""
    try:
        top = parse(text)
    except ParseError:
        return CUSTOM_ACCESS
    lists: list[tuple[str, bool]] = []  # (label, whether it counts for every request of its server block)
    other_rules = unreadable = False
    proxying_servers = 0

    def passes_on(statements: Sequence[Statement]) -> bool:
        return any(
            st.values[0] in _PASS_DIRECTIVES or (st.body is not None and passes_on(st.children)) for st in statements
        )

    def walk(statements: Sequence[Statement], for_root: bool, seen: tuple[str, ...]) -> None:
        nonlocal other_rules, unreadable, proxying_servers
        locations = sum(1 for st in statements if st.body is not None and st.values[0] == "location")
        for st in statements:
            word = st.values[0]
            if st.body is not None:
                if word == "server" and passes_on(st.children):
                    proxying_servers += 1
                # location / covers every request only while no other location takes some of them
                root = word in ("server", "http") or (word == "location" and st.values[1:] == ["/"] and locations == 1)
                walk(st.children, for_root and root, seen)
            elif word == "include" and len(st.values) == 2:
                label = snippet_labels.get(f"include {st.values[1]};")
                if label is not None:
                    lists.append((label, for_root))
                    continue
                inner = None if st.values[1] in seen else _included(st.values[1], settings)
                try:
                    if inner is not None:
                        walk(parse(inner), for_root, (*seen, st.values[1]))
                        continue
                except ParseError:
                    pass
                unreadable = True
            # "auth_basic off;" lifts only a rule that counts as one already
            elif word in _ACCESS_DIRECTIVES and st.values[1:] != ["off"]:
                other_rules = True

    walk(top, True, ())
    # An included file the UI cannot read (listen.conf, ssl.conf ...) does not undo a list: allow and deny
    # of a location replace those of the server block, and satisfy or auth_* there count as rules.
    if other_rules or len(lists) > 1:
        return CUSTOM_ACCESS
    if lists:
        label, for_root = lists[0]
        return label if for_root and proxying_servers <= 1 else CUSTOM_ACCESS
    if not proxies:
        return ""
    return CUSTOM_ACCESS if unreadable else "Public"


def parse_manual_config(
    text: str, filename: str, writable: bool, settings: Settings, *, snippet_labels: dict[str, str] | None = None
) -> ManualConfig:
    """Extract a summary of a hand-written nginx .conf file for display in the list of hosts."""
    directives = _directives(text)
    raw_names = server_names(text)
    named = [n for n in raw_names if n != "_"]
    names = [_display_text(n) for n in (named or raw_names)]
    rx_names = [_display_text(p) for p in regex_server_names(text)]

    upstreams: list[str] = []
    cert = ""
    max_body = ""
    is_default = False

    for d in directives:
        kw = d[0]
        if kw == "proxy_pass" and len(d) >= 2 and d[1] not in upstreams:
            upstreams.append(d[1])
        elif kw == "ssl_certificate" and len(d) >= 2 and not cert:
            cert = _cert_label(d[1])
        elif kw == "client_max_body_size" and len(d) >= 2 and not max_body:
            max_body = d[1]
        elif kw == "listen" and marks_default(d):
            is_default = True

    if snippet_labels is None:
        snippet_labels = {a.lines: a.label for a in access_choices(settings) if a.lines.startswith("include ")}
    access = manual_access(text, settings, snippet_labels, bool(upstreams))

    return ManualConfig(
        filename=filename,
        server_names=names,
        upstreams=[_display_text(u) for u in upstreams],
        cert=_display_text(cert),
        access=_display_text(access),
        max_body=_display_text(max_body),
        version=file_version(text),
        writable=writable,
        editable_encoding=_is_valid_utf8(text),
        is_default_server=is_default,
        regex_names=rx_names,
    )


def normalize_manual_config(text: str) -> str:
    """Normalize browser CRLF line endings to Unix LF and end non-empty configs with a newline."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if normalized and not normalized.endswith("\n"):
        normalized += "\n"
    return normalized


def _validate_nginx_structure(text: str, *, label: str = "") -> list[str]:
    """Quick structural check (NUL bytes, balanced braces and quotes) before asking nginx -t."""
    prefix = f"{label}: " if label else ""
    if "\x00" in text:
        return [f"{label or 'Configuration'} contains a NUL byte."]
    errors: list[str] = []
    line = 1
    in_comment = False
    quote: str | None = None
    quote_line = 0
    at_token_start = True
    brace_lines: list[int] = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if in_comment:
            if c == "\n":
                line += 1
                in_comment = False
                at_token_start = True
            i += 1
            continue
        if quote is not None:
            if c == "\\" and i + 1 < n:
                if text[i + 1] == "\n":
                    line += 1
                i += 2
                continue
            if c == quote:
                quote = None
            elif c == "\n":
                line += 1
            i += 1
            continue
        if c in (" ", "\t", "\r", "\n"):
            if c == "\n":
                line += 1
            at_token_start = True
            i += 1
            continue
        if c == "#" and at_token_start:
            in_comment = True
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            if text[i + 1] == "\n":
                line += 1
            at_token_start = False
            i += 2
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "{":
            end = text.find("}", i + 2)
            nl = text.find("\n", i + 2)
            if end != -1 and (nl == -1 or end < nl):
                at_token_start = False
                i = end + 1
                continue
        if c in ('"', "'") and at_token_start:
            quote = c
            quote_line = line
            at_token_start = False
        elif c == "{":
            brace_lines.append(line)
            at_token_start = True
        elif c == "}":
            if not brace_lines:
                errors.append(f"{prefix}Unmatched '}}' on line {line}.")
                break
            brace_lines.pop()
            at_token_start = True
        elif c == ";":
            at_token_start = True
        else:
            at_token_start = False
        i += 1
    if quote is not None:
        errors.append(f"{prefix}Unclosed {quote} quote starting on line {quote_line}.")
    if brace_lines:
        errors.append(f"{prefix}Unclosed '{{' starting on line {brace_lines[-1]}.")
    return errors


def validate_manual_config(text: str) -> list[str]:
    """Quick structural check before writing and asking nginx -t to verify the full config."""
    if not text.strip():
        return ["Configuration cannot be empty."]
    if "\x00" in text:
        return ["Configuration contains a NUL byte."]
    if text.split("\n", 1)[0].startswith((MARKER, MARKER_CONT)):
        return ["A hand-written configuration must not start with the openappsec-ui marker line."]
    return _validate_nginx_structure(text)


def file_version(text: str) -> str:
    """Identifies the content of a host file, so a change applies only to what its author saw."""
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


async def _in_thread(fn, *args, **kwargs):
    """Like asyncio.to_thread, but a cancelled caller goes on only after the thread has finished:
    a write still under way must not land after the change was undone or the lock released."""
    future = asyncio.get_running_loop().run_in_executor(None, partial(fn, *args, **kwargs))
    try:
        return await asyncio.shield(future)
    except asyncio.CancelledError:
        while not future.done():
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.wait([future])
        if not future.cancelled():
            future.exception()  # seen; the cancellation counts
        raise


class ProxyHostChanged(ChangeRefused):
    """The host to edit or delete is gone, or no longer what the request was based on."""


# host files are read and written byte for byte: no newline translation, and files written by hand
# may hold other encodings
_EXACT = {"encoding": "utf-8", "errors": "surrogateescape", "newline": ""}


@dataclass(frozen=True)
class FileChange:
    """One file of a change: `old` is replaced by `new`, None stands for no file."""

    dir: str
    filename: str
    old: str | None
    new: str | None
    mode: int = 0o644
    # what the watcher makes sure of: "loaded", nginx does load this file; "unused", it does not; "any"
    need: str = "loaded"


class ProxyHostFiles:
    """The UI's own files in PROXY_CONF_DIR, and the optional directories of existing configs
    (PROXY_EXTRA_CONF_DIR) and access lists (PROXY_ACCESS_DIR)."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.dir = settings.proxy_conf_dir
        self.extra_dir = settings.proxy_extra_conf_dir
        self.access_dir = settings.proxy_access_dir
        self.pending = os.path.join(settings.data_dir, PENDING_FILE)
        self.lock = asyncio.Lock()
        self.applying = False  # a change is in place and waits for its first answer

    def _allowed_dirs(self) -> tuple[str, ...]:
        return tuple(d for d in (self.dir, self.extra_dir, self.access_dir) if d)

    def nginx_path(self, directory: str, filename: str) -> str:
        """How the watcher knows a file: by its name in the UI's own directory, else by the path
        nginx sees."""
        if os.path.realpath(directory) == os.path.realpath(self.dir):
            return filename
        root = self.settings.proxy_extra_conf_path if directory == self.extra_dir else self.settings.proxy_access_path
        return f"{root}/{filename}"

    def path(self, host: str) -> str:
        if not HOST_RE.fullmatch(host):
            raise ChangeRefused(f"not a host name: {host!r}")
        return os.path.join(self.dir, f"{host}.conf")

    def manual_path(self, filename: str) -> str:
        if not self.extra_dir:
            raise ChangeRefused("PROXY_EXTRA_CONF_DIR is not configured")
        if not MANUAL_NAME_RE.fullmatch(filename) or filename == MAP_FILE:
            raise ChangeRefused(f"not a valid configuration file name: {filename!r}")
        return os.path.join(self.extra_dir, filename)

    def entries(self) -> list[tuple[ProxyHost, str]]:
        """The UI's hosts, each with the version of its file."""
        names = (
            name[: -len(".conf")]
            for name in sorted(os.listdir(self.dir))
            if name.endswith(".conf") and name != MAP_FILE
        )
        return [entry for entry in map(self.entry, names) if entry is not None]

    def entry(self, host: str) -> tuple[ProxyHost, str] | None:
        text = self.read_raw(host) if HOST_RE.fullmatch(host) else None
        h = parse_host_file(text, host) if text is not None else None
        return (h, file_version(text)) if h is not None else None

    def get(self, host: str) -> ProxyHost | None:
        entry = self.entry(host)
        return entry[0] if entry is not None else None

    def _read_regular(self, path: str) -> str | None:
        try:
            st = os.lstat(path)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None
        try:
            with open(path, **_EXACT) as fh:
                return fh.read()
        except (FileNotFoundError, IsADirectoryError, PermissionError):
            return None

    def _read_for_restore(self, path: str) -> str | None:
        """Read a rollback target, returning None only when absent or replaced by a non-regular entry.
        PermissionError and other inspection errors propagate so recovery retries instead of dropping."""
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None
        try:
            with open(path, **_EXACT) as fh:
                return fh.read()
        except FileNotFoundError:
            return None

    @staticmethod
    def _is_writable(directory: str, path: str) -> bool:
        return os.access(directory, os.W_OK | os.X_OK) and os.access(path, os.W_OK)

    def _is_managed_in_extra(self, filename: str, text: str) -> bool:
        if not self.extra_dir or os.path.realpath(self.extra_dir) != os.path.realpath(self.dir):
            return False
        stem = filename[: -len(".conf")]
        return bool(HOST_RE.fullmatch(stem) and parse_host_file(text, stem) is not None)

    def manual_entries(self) -> list[ManualConfig]:
        """Hand-written .conf files in PROXY_EXTRA_CONF_DIR (explicit opt-in)."""
        if not self.extra_dir or not os.path.isdir(self.extra_dir):
            return []
        try:
            filenames = sorted(os.listdir(self.extra_dir))
        except OSError:
            return []
        snippet_labels = {a.lines: a.label for a in access_choices(self.settings) if a.lines.startswith("include ")}
        items: list[ManualConfig] = []
        for filename in filenames:
            if not MANUAL_NAME_RE.fullmatch(filename) or filename == MAP_FILE:
                continue
            path = os.path.join(self.extra_dir, filename)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                items.append(
                    ManualConfig(
                        filename=filename,
                        server_names=[],
                        upstreams=[],
                        cert="",
                        access="",
                        max_body="",
                        version="",
                        writable=False,
                        editable_encoding=False,
                        is_symlink=True,
                    )
                )
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            text = self._read_regular(path)
            if text is None or self._is_managed_in_extra(filename, text):
                continue
            items.append(
                parse_manual_config(
                    text,
                    filename,
                    self._is_writable(self.extra_dir, path),
                    self.settings,
                    snippet_labels=snippet_labels,
                )
            )
        return items

    def manual_entry(self, filename: str) -> tuple[ManualConfig, str] | None:
        try:
            path = self.manual_path(filename)
        except ValueError:
            return None
        text = self._read_regular(path)
        if text is None or self._is_managed_in_extra(filename, text):
            return None
        return parse_manual_config(text, filename, self._is_writable(self.extra_dir, path), self.settings), text

    def check_free(self, host: str) -> None:
        """For a new host: no file of that name, or one the UI wrote."""
        text = self.read_raw(host)
        if text is not None and parse_host_file(text) is None:
            raise ChangeRefused(f"{host}.conf exists in the proxy host directory and was not written by openappsec-ui")

    def read_raw(self, host: str) -> str | None:
        try:
            with open(self.path(host), **_EXACT) as fh:
                return fh.read()
        except FileNotFoundError:
            return None

    def _write(self, path: str, text: str, mode: int = 0o644) -> None:
        if os.path.islink(path):
            raise OSError(f"refusing to overwrite symlink: {path}")
        tmp = f"{path}.tmp-{secrets.token_hex(4)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        try:
            with os.fdopen(fd, "w", **_EXACT) as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())  # a crash of the host must not leave an empty or cut file
            os.chmod(tmp, mode)
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        _sync_dir(path)

    def unchanged(self, change: FileChange) -> bool:
        """Whether the file is still what the change is based on."""
        path = os.path.join(change.dir, change.filename)
        if change.old is None:
            return not os.path.lexists(path)
        return self._read_for_restore(path) == change.old

    def put(self, change: FileChange) -> None:
        """Make the change. Checked right before, because an editor knows no lock of ours; the moment
        in between is as short as it is for any two programs that save the same file."""
        path = os.path.join(change.dir, change.filename)
        if not self.unchanged(change):
            raise ProxyHostChanged(f"{change.filename} was changed by someone else meanwhile")
        if change.new is not None:
            self._write(path, change.new, change.mode)
        else:
            with contextlib.suppress(FileNotFoundError):
                os.remove(path)

    def put_all(self, label: str, changes: Sequence[FileChange]) -> None:
        """Make the recorded changes. If someone else was faster with one, the record is cut down to
        those made so far: what others did is not ours to undo."""
        for number, change in enumerate(changes):
            try:
                self.put(change)
            except ProxyHostChanged:
                self.begin(label, changes[:number])
                raise

    def map_change(self) -> list[FileChange]:
        """The shared websocket map, if it is missing."""
        if os.path.exists(os.path.join(self.dir, MAP_FILE)):
            return []
        return [FileChange(self.dir, MAP_FILE, None, MAP_TEXT)]

    # A change is recorded before it is made, and the record stays until nginx has confirmed the
    # change, or the files from before it. While there is a record, nginx may be running something
    # else than the files say (see settle).
    def begin(self, label: str, changes: Sequence[FileChange]) -> None:
        record = {
            "host": label,
            "files": [
                {
                    "dir": c.dir,
                    "filename": c.filename,
                    "old": c.old,
                    "mode": c.mode,
                    "written": file_version(c.new) if c.new is not None else None,
                }
                for c in changes
            ],
        }
        # Always keep the rollback record owner-only so credentials in manual configs are never widened.
        self._write(self.pending, json.dumps(record), mode=0o600)

    def finish(self) -> None:
        with contextlib.suppress(FileNotFoundError):
            os.remove(self.pending)

    def _record(self) -> dict | None:
        """The recorded change, None without one. A record that cannot be read (cut short by a crash of
        the host, or changed by hand) is moved aside like one that points to a lost directory: it cannot
        be undone, and it must not block every later change."""
        try:
            with open(self.pending, encoding="utf-8") as fh:
                record = json.load(fh)
        except FileNotFoundError:
            return None
        except ValueError as exc:  # also a JSONDecodeError or bytes that are not UTF-8
            self._quarantine(f"it cannot be read: {exc}")
            return None
        try:
            if "files" not in record:  # written by a version before 0.11: one file, and maybe the map
                files = [
                    {
                        "dir": record.get("dir") or self.dir,
                        "old": record["old"],
                        "written": record["written"],
                        "filename": record.get("filename") or f"{record['host']}.conf",
                        "mode": record.get("mode", 0o644),
                    }
                ]
                if record["map_written"]:
                    files.append(
                        {
                            "dir": self.dir,
                            "filename": MAP_FILE,
                            "old": None,
                            "mode": 0o644,
                            "written": file_version(MAP_TEXT),
                        }
                    )
                record["files"] = files
            if (
                not isinstance(record["host"], str)
                or not isinstance(record["files"], list)
                or not all(
                    isinstance(item, dict)
                    and isinstance(item["dir"], str)
                    and isinstance(item["filename"], str)
                    and isinstance(item["old"], str | None)
                    and isinstance(item["written"], str | None)
                    for item in record["files"]
                )
            ):
                raise TypeError("unexpected structure")
        except (KeyError, TypeError, AttributeError) as exc:
            self._quarantine(f"it is not a record of a change ({type(exc).__name__}: {exc})")
            return None
        return record

    def _quarantine(self, reason: str) -> None:
        """Move the record aside under a name of its own; the nginx page says so (has_invalid_pending).
        A failure to move it propagates: a record that stays must not count as settled."""
        quarantine = os.path.join(
            os.path.dirname(self.pending) or ".", f"{INVALID_PENDING_PREFIX}-{secrets.token_hex(6)}.json"
        )
        log.error(
            "the rollback record of an unfinished nginx change cannot be used, %s; moving it to %s", reason, quarantine
        )
        try:
            os.replace(self.pending, quarantine)
        except FileNotFoundError:
            pass  # another caller (a page, the settle loop) moved it aside at the same time

    def unsettled(self) -> str | None:
        """The host or file of a change that is recorded and not confirmed."""
        record = self._record()
        return record["host"] if record is not None else None

    def has_invalid_pending(self) -> bool:
        """Whether any older pending record was quarantined because its target dir became unavailable."""
        parent = os.path.dirname(self.pending) or "."
        try:
            return any(
                name.startswith(INVALID_PENDING_PREFIX) and name.endswith(".json") for name in os.listdir(parent)
            )
        except FileNotFoundError:
            return False
        except OSError:  # unknown, so do not say that all is well
            return True

    def _pending_path(self, item: dict) -> str:
        directory, filename = item["dir"], item["filename"]
        if directory not in self._allowed_dirs() or not MANUAL_NAME_RE.fullmatch(filename):
            raise ValueError(f"invalid pending target: {directory}/{filename}")
        return os.path.join(directory, filename)

    def restore(self) -> str | None:
        """Put back the files from before the recorded change, if they are still as the change wrote
        them (anything else was put there by someone else). Its host, or None without a record."""
        record = self._record()
        if record is None:
            return None
        try:
            items = [(self._pending_path(item), item) for item in record["files"]]
        except (ValueError, KeyError) as exc:
            self._quarantine(f"it targets an unavailable path ({exc})")
            return None
        for path, item in reversed(items):
            old, current = item["old"], self._read_for_restore(path)
            if current == old:
                continue
            if current is None and os.path.lexists(path):
                log.warning("%s is a link or a directory now; left as it is", path)
                continue
            if (file_version(current) if current is not None else None) != item["written"]:
                log.warning("%s was changed by someone else during an unfinished change; left as it is", path)
            elif old is not None:
                self._write(path, old, mode=item["mode"] if isinstance(item["mode"], int) else 0o644)
            elif not self._is_map(item):
                with contextlib.suppress(FileNotFoundError):
                    os.remove(path)
        # the map goes last, and only if no host that is left needs it
        for path, item in items:
            if self._is_map(item) and item["old"] is None and _read_text(path) == MAP_TEXT and not self._map_used():
                with contextlib.suppress(FileNotFoundError):
                    os.remove(path)
        return record["host"]

    def _is_map(self, item: dict) -> bool:
        return item["filename"] == MAP_FILE and item["dir"] == self.dir

    def _map_used(self) -> bool:
        return any(
            MAP_VARIABLE in _read_text(os.path.join(self.dir, name))
            for name in os.listdir(self.dir)
            if name.endswith(".conf") and name != MAP_FILE
        )


# A change asked for by a page waits for the watcher up to four times (settle, test, reload, settle).
# All of it must end within the time the proxy in front of the UI waits for an answer (nginx: 60 s by
# default; deploy/ sets proxy_read_timeout higher), or the user would see a gateway error and not know
# what became of the change. What is left over when the time is up is done by the settle loop.
CHANGE_SECONDS = 50.0
MIN_SECONDS_TO_APPLY = 10.0  # a change is not written with less time than this left to confirm it
_change_deadline: ContextVar[float | None] = ContextVar("nginx_change_deadline", default=None)


@contextlib.contextmanager
def time_limit(seconds: float = CHANGE_SECONDS) -> Iterator[None]:
    """Every wait for the watcher inside ends `seconds` from now at the latest."""
    token = _change_deadline.set(time.monotonic() + seconds)
    try:
        yield
    finally:
        _change_deadline.reset(token)


def _time_left() -> float | None:
    deadline = _change_deadline.get()
    return None if deadline is None else deadline - time.monotonic()


class Reloader:
    """Asks the watcher in the nginx container to test and reload, and waits for its answer."""

    def __init__(self, directory: str, timeout: float = 45.0, interval: float = 0.25) -> None:
        self.dir, self.timeout, self.interval = directory, timeout, interval

    async def _ask(self, lines: Sequence[str], file: str = REQUEST_FILE) -> str:
        token = secrets.token_hex(16)
        request = os.path.join(self.dir, file)
        tmp = f"{request}.tmp"
        await _in_thread(_write_text, tmp, "\n".join([token, *lines]) + "\n")
        await _in_thread(os.replace, tmp, request)
        return token

    async def _answer(self, token: str, file: str = REQUEST_FILE) -> tuple[str, str] | None:
        """(status, output), or None when the watcher does not answer in time."""
        request, result = os.path.join(self.dir, file), os.path.join(self.dir, RESULT_FILE)
        waited, left = 0.0, _time_left()
        limit = self.timeout if left is None else min(self.timeout, left)
        # When the page's time runs out first, a reload request stays: the watcher then still loads
        # the files as they are, which after an undo are the ones from before the change.
        keep = file == REQUEST_FILE and limit < self.timeout
        while waited < limit:
            await asyncio.sleep(self.interval)
            waited += self.interval
            answer = await asyncio.to_thread(_read_text, result)
            if answer:
                head, _sep, output = answer.partition("\n")
                got, _sep, status = head.partition(" ")
                if got == token:
                    return status.strip(), output.strip()
        if not keep:
            with contextlib.suppress(FileNotFoundError):
                await _in_thread(os.remove, request)
        return None

    def _silent(self) -> str:
        left = _time_left()
        if left is not None and left <= self.interval:
            return (
                f"nginx has not confirmed this within the {CHANGE_SECONDS:g} seconds a page waits. What is "
                "not confirmed is undone in the background, and the nginx page shows when that is done."
            )
        return (
            f"No answer from the reload watcher in the nginx container within {self.timeout:g} seconds. "
            "Check that contrib/nginx-reload-watcher.sh runs there and watches this directory."
        )

    async def request(self, names: Sequence[str] = ()) -> str:
        """Ask for a test and a reload without waiting; the token of the answer. The watcher
        refuses, before loading, if another server block uses one of `names` too."""
        return await self._ask([" ".join(names)])

    async def reload(self, names: Sequence[str] = ()) -> tuple[bool | None, str]:
        """(True, output) tested and loaded, (False, output) refused or not loaded, (None, message) no answer."""
        answer = await self._answer(await self.request(names))
        return (None, self._silent()) if answer is None else (answer[0] == "ok", answer[1])

    async def check(
        self, files: ProxyHostFiles, changes: Sequence[FileChange], names: Sequence[str] = ()
    ) -> tuple[bool | None, str]:
        """Have the watcher test the changes in a copy of nginx's configuration. No file nginx reads
        is touched. Answers like reload()."""
        if not await asyncio.to_thread(os.path.isfile, os.path.join(self.dir, VERSION_FILE)):
            return None, (
                "The reload watcher in the nginx container is not running, or it is older than this UI and "
                "cannot test a change. Nothing was changed. Update contrib/nginx-reload-watcher.sh there "
                "and restart the nginx container."
            )
        lines, candidates = [" ".join(names)], []
        try:
            for number, c in enumerate(changes, start=1):
                lines.append(f"{'remove' if c.new is None else 'write'} {c.need} {files.nginx_path(c.dir, c.filename)}")
                if c.new is not None:
                    path = os.path.join(self.dir, f"{CANDIDATE_FILE}.{number}")
                    candidates.append(path)
                    with contextlib.suppress(FileNotFoundError):
                        await _in_thread(os.remove, path)  # left over, or not ours
                    await _in_thread(files._write, path, c.new, c.mode)
            answer = await self._answer(await self._ask(lines, CHECK_FILE), CHECK_FILE)
        finally:
            for path in candidates:
                with contextlib.suppress(FileNotFoundError):
                    await _in_thread(os.remove, path)
        if answer is None:
            return None, self._silent()
        return answer[0] == "checked", answer[1]


def _sync_dir(path: str) -> None:
    """Make a rename in the file's directory survive a crash of the host. Some file systems cannot
    sync a directory; the file itself is synced already."""
    try:
        fd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError as exc:
        log.debug("cannot sync the directory of %s: %s", path, exc)
    finally:
        os.close(fd)


def _write_text(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _read_text(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="") as fh:
            return fh.read()
    except (FileNotFoundError, IsADirectoryError):
        return ""


async def settle(files: ProxyHostFiles, reloader) -> tuple[bool | None, str]:
    """Undo a change that was not confirmed, and have nginx load the files from before it. The
    record is removed only when the watcher confirms. It answers requests one after the other, so
    then no earlier request is still at work. To be called with files.lock held.
    (True, ...) settled or nothing to do, otherwise the answer of Reloader.reload."""
    if await _in_thread(files.restore) is None:
        return True, ""
    ok, output = await reloader.reload()
    if ok:
        await _in_thread(files.finish)
    return ok, output


NOT_SETTLED = (
    "\nopenappsec-ui: an earlier change was undone, and nginx has not confirmed that it loaded the files "
    "from before it. No other change is made until it does."
)
NOT_TESTED = (
    "openappsec-ui: nginx has not confirmed an earlier change yet, so nothing can be tested now. The nginx "
    "page shows when that is done."
)


async def blocked(files: ProxyHostFiles, reloader, test_only: bool) -> str | None:
    """Why no change can be made now, None if nothing is in the way. A test changes nothing, so it
    does not undo an unfinished change either, it waits for that."""
    if test_only:
        return None if await _in_thread(files.unsettled) is None else NOT_TESTED
    settled, output = await settle(files, reloader)
    return None if settled else output + NOT_SETTLED


def _with_clashes(output: str, names: Sequence[str]) -> str:
    clashes = [n for n in names if f'conflicting server name "{n}"' in output]
    if not clashes:
        return output
    return output + (
        f"\nopenappsec-ui: another server block uses the same host name ({', '.join(clashes)}), so "
        "nginx would ignore one of them."
    )


async def apply_changes(
    files: ProxyHostFiles,
    reloader,
    label: str,
    changes: Sequence[FileChange],
    names: Sequence[str] = (),
    test_only: bool = False,
    guard: Callable[[], None] | None = None,
) -> tuple[bool, str]:
    """Test the changes in a copy of the configuration, then write them and have nginx load them.
    If the test fails, nothing is written. Without a confirmation, and on any error, the files are
    put back (see settle). Returns (ok, nginx output). With `test_only` it ends after the test.

    `names`: host names that no other server block may use. To be called with files.lock held and
    earlier changes settled. `guard` is called after the test and raises if the change is no longer wanted."""
    changes = sorted(changes, key=lambda c: c.new is None)  # a host that moves is there before it goes
    ok, output = await reloader.check(files, changes, names)
    if not ok or test_only:
        return bool(ok), _with_clashes(output, names)
    for change in changes:  # the test took a moment, and others may edit these files too
        if not await _in_thread(files.unchanged, change):
            raise ProxyHostChanged(f"{change.filename} was changed by someone else during the test")
    if guard is not None:
        await _in_thread(guard)
    left = _time_left()
    if left is not None and left < MIN_SECONDS_TO_APPLY:
        return False, ("openappsec-ui: the test took most of the time a page waits, so nothing was written. Try again.")
    files.applying = True
    try:
        await _in_thread(files.begin, label, changes)
        await _in_thread(files.put_all, label, changes)
        ok, output = await reloader.reload(names)
        if ok:
            await _in_thread(files.finish)
            return True, output
    except BaseException:
        try:  # at once, as far as possible; the record stays until settle() has a confirmation
            await _in_thread(files.restore)
            await reloader.request()
        except (OSError, ValueError):
            log.exception("undoing the change of %s failed; it is tried again", label)
        raise
    finally:
        files.applying = False
    output = _with_clashes(output, names)
    # also after a refusal: something else may have reloaded nginx while the change was in place
    settled, settle_output = await settle(files, reloader)
    if settled is None:
        output += (
            "\nopenappsec-ui: the previous files are back, but the watcher did not answer, so nginx "
            "may still run the changed configuration. openappsec-ui keeps trying to reload it."
        )
    elif not settled:
        output += "\nopenappsec-ui: reloading the previous files failed too:\n" + settle_output
    return False, output


async def apply_change(
    files: ProxyHostFiles,
    reloader,
    host: str,
    text: str | None,
    new: bool = False,
    expected: str | None = None,
    test_only: bool = False,
    guard: Callable[[ProxyHost | None], None] | None = None,
) -> tuple[bool, str]:
    """Write (or with text None remove) a host's file, see apply_changes.

    Checked under the lock: an earlier change must be settled; with `new` the host must not exist
    yet; otherwise it must be a file the UI wrote, and with `expected` (see file_version) still the
    one the request was based on. `guard` gets the host as it is now and raises to refuse the change."""
    async with files.lock:
        if reason := await blocked(files, reloader, test_only):
            return False, reason
        old = await _in_thread(files.read_raw, host)
        managed = old is not None and parse_host_file(old, host) is not None
        if new and old is not None:
            raise ChangeRefused(
                f"{host} already exists"
                if managed
                else f"{host}.conf exists in the proxy host directory and was not written by openappsec-ui"
            )
        if not new and not managed:
            raise ProxyHostChanged(f"{host} was removed or replaced in the meantime")
        if not new and expected is not None and file_version(old) != expected:
            raise ProxyHostChanged(f"{host} was changed since this page was opened")
        if guard is not None:
            await _in_thread(guard, parse_host_file(old, host) if managed else None)
        changes = [FileChange(files.dir, f"{host}.conf", old, text)]
        if text is not None:
            changes = [*files.map_change(), *changes]
        names = server_names(text) if text is not None else []  # a removal cannot cause a name clash
        return await apply_changes(files, reloader, host, changes, names, test_only)


async def apply_manual_change(
    files: ProxyHostFiles,
    reloader,
    filename: str,
    text: str | None,
    *,
    expected: str | None = None,
    ui_host: str = "",
    check_writable: bool = False,
    test_only: bool = False,
) -> tuple[bool, str]:
    """Update or remove an existing hand-written nginx .conf file in PROXY_EXTRA_CONF_DIR, see
    apply_changes."""
    async with files.lock:
        if reason := await blocked(files, reloader, test_only):
            return False, reason
        path = files.manual_path(filename)
        old = await _in_thread(files._read_regular, path)
        if old is None:
            raise ProxyHostChanged(f"{filename} was removed or is no longer a regular file")
        if files._is_managed_in_extra(filename, old):
            raise ProxyHostChanged(f"{filename} is managed by openappsec-ui; edit it from the list of hosts")
        if expected is not None and file_version(old) != expected:
            raise ProxyHostChanged(f"{filename} was changed since this page was opened")
        if check_writable and not await _in_thread(files._is_writable, files.extra_dir, path):
            raise PermissionError(f"{filename} is read-only")
        if text is None:
            if ui_host and covers_host_config(old, ui_host):
                raise ChangeRefused(f"{filename} serves this UI ({ui_host}) and cannot be removed from here")
            if has_default_server(old):
                raise ChangeRefused(f"{filename} defines a default_server block and cannot be removed from here")
        elif ui_host and covers_host_config(old, ui_host) and not covers_host_config(text, ui_host):
            raise ChangeRefused(
                f"{filename} serves this UI ({ui_host}), and the edited configuration no longer matches {ui_host}"
            )
        mode = await _in_thread(lambda: stat.S_IMODE(os.stat(path).st_mode) or 0o644)
        # Only check server names newly added by this edit so existing catch-all (_) or pre-existing
        # configs can still be edited safely.
        old_names = set(server_names(old))
        names = [n for n in server_names(text) if n != "_" and n not in old_names] if text is not None else []
        return await apply_changes(
            files, reloader, filename, [FileChange(files.extra_dir, filename, old, text, mode)], names, test_only
        )


async def reload_nginx(files: ProxyHostFiles, reloader) -> tuple[bool, str]:
    """Ask the watcher in the nginx container to run nginx -t and reload nginx."""
    async with files.lock:
        settled, output = await settle(files, reloader)
        if not settled:
            return False, output + (
                "\nopenappsec-ui: an earlier change was undone, and nginx has not confirmed that "
                "it loaded the files from before it."
            )
        ok, output = await reloader.reload()
        return bool(ok), output
