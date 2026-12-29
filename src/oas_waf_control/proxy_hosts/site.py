"""One site of the form (ProxyHost): its switches, the server block rendered from it and reading
it back from the marker in its file."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field, fields, replace
from typing import Any

from jinja2.sandbox import SandboxedEnvironment

from .. import access_lists, before_1_0
from ..access_lists import AccessList
from ..config import Settings
from ..errors import ChangeRefused
from ..nginx_syntax import TOKEN, ParseError, Statement, marks_default, parse
from ..sign_in import directives as sign_in_directives
from ..site_text import Found, SiteText, expanded, normalize_custom_config, without
from .model import (
    AGENT_DOWN,
    FRAME,
    HSTS,
    MARKER,
    MARKER_CONT,
    MAX_CUSTOM_LEN,
    NOTE,
    OFF,
    WAF,
    Access,
    access_choices,
    client_cas,
    combine_access,
    sign_ins,
    template_lacks_access,
)

log = logging.getLogger(__name__)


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

    # The agent goes by the Host header: it must name this site, and no other than the request line.
    # nginx also sends requests for unknown names here if no server block is the default_server.
{% set name = host | replace('.', '\\\\.') %}
{% if http3 %}
    # Over HTTP/3 there may be no such header.
    set $oas_control_names "$http3 $host $http_host";
    if ($oas_control_names !~* "^(h3 {{ name }} |(h3)? {{ name }} {{ name }}\\.?(:[0-9]*)?)$") {
{% else %}
    set $oas_control_names "$host $http_host";
    if ($oas_control_names !~* "^{{ name }} {{ name }}\\.?(:[0-9]*)?$") {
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
        proxy_set_header Connection        $oas_control_connection;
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


def indent(text: str, width: int | str = 4, first: bool = False, blank: bool = False) -> str:
    """Jinja's filter of that name for nginx: only a line feed ends a line (not U+2028 or a form feed,
    after which the rest of a comment would become a directive), and quoted text that spans lines
    stays as it is."""
    text = str(text).replace("\r\n", "\n").replace("\r", "\n")
    inside = [m.span() for m in TOKEN.finditer(text) if "\n" in m[0]]
    lines, start = [], 0
    for m in re.finditer("\n", text):
        if not any(a <= m.start() < b for a, b in inside):
            lines.append(text[start : m.start()])
            start = m.end()
    lines.append(text[start:])
    space = width if isinstance(width, str) else " " * width
    return "\n".join(space + line if (line or blank) and (i or first) else line for i, line in enumerate(lines))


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
    waf: str = "on"  # whether nginx asks the agent, "" for a file that was taken over and does not say
    agent_down: str = "pass"  # what nginx does if the agent does not answer, "" as above
    adopted: bool = False  # taken over from an existing file, see adopt.py
    extra_access: list[str] = field(default_factory=list)  # further access choices when more than one is picked
    # for several choices: the access list behind each ("" for none), written by render(), see current_access
    access_files: list[str] = field(default_factory=list, compare=False)
    rev: str = field(default="", compare=False)  # new with every save, so no two saved files are the same

    @property
    def accesses(self) -> list[str]:
        """All selected access keys in order, without duplicates."""
        return list(dict.fromkeys(k for k in (self.access, *self.extra_access) if k))

    @property
    def holds_rules(self) -> bool:
        """Whether the file has the rules of several access lists in it instead of including one."""
        return len(self.accesses) > 1 or len(self.access_files) > 1

    @classmethod
    def from_form(
        cls,
        host: str,
        upstream: str,
        cert: str,
        access: str | Sequence[str],
        redirect_http: bool = True,
        websockets: bool = True,
        max_body: str = "",
        custom_location: str = "",
        custom_server: str = "",
        **switches: Any,  # the other fields by name, each with its own type
    ) -> ProxyHost:
        raw = [access] if isinstance(access, str) else list(access)
        keys = list(dict.fromkeys(k.strip() for k in raw if k.strip()))
        primary = keys[0] if keys else ""
        if "extra_access" in switches:
            if len(keys) > 1:
                raise ValueError("pass either multiple values in access or extra_access, not both")
        else:
            switches["extra_access"] = keys[1:]
        return cls(
            host.strip().lower().rstrip("."),
            upstream.strip(),
            cert.strip(),
            primary,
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
    header. nginx keeps an empty $http_host that a set or if has read, even if the module adds the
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
                    "check for HTTP/3 in the README (How it works) instead"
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


def lifted_waf(h: ProxyHost, settings: Settings) -> ProxyHost:
    """The directives of the module for the whole site as the switches of the form."""
    for directive, name, known in (("waf", "waf", WAF), ("waf_agent_down", "agent_down", AGENT_DOWN)):
        try:
            site = SiteText(h.custom_server, settings)
        except ParseError:
            return h
        found = site.named(directive)
        if site.unreadable or len(found) != 1 or found[0].file or found[0].values[1:] not in ([word] for word in known):
            continue
        text = h.custom_server
        switch: dict[str, Any] = {name: found[0].values[1]}
        h = replace(h, custom_server=without(text, 0, len(text), [found[0].statement]), **switch)
    return h


def lifted(h: ProxyHost, settings: Settings) -> ProxyHost:
    """A host taken over from a file, with the directives that are exactly a switch of the form shown
    as that switch. What nginx reads stays the same."""
    if not h.adopted:
        return h
    h = lifted_waf(h, settings)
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
        switch: dict[str, Any] = {name: False}
        h = replace(h, custom_location=without(text, 0, len(text), [found[0].statement]), **switch)
    return h


def settled(h: ProxyHost, settings: Settings) -> ProxyHost:
    """A host taken over from a file, ready to be written: the options of the form take the place of the
    same directives in its own text and in the files that includes. nginx would refuse some of them
    twice, and send others twice."""
    if not h.adopted:
        return h
    if h.http3 == "on" and any(_has_quic(f.statement) for f in SiteText(h.custom_server, settings).found):
        h = replace(h, http3="")  # it has that already
    module = {name for name, value in (("waf", h.waf), ("waf_agent_down", h.agent_down)) if value}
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
    if not (names or single or module or h.upstream_host or h.sign_in or h.client_ca):
        return h
    server, location = SiteText(h.custom_server, settings), SiteText(h.custom_location, settings)
    only_location = not (names or h.upstream_host or h.sign_in or h.client_ca)
    unreadable = location.unreadable + ([] if only_location else server.unreadable)
    if unreadable:
        raise ChangeRefused(
            f"the UI cannot read {', '.join(dict.fromkeys(unreadable))}, which this site includes, so it "
            "cannot tell how the chosen options and that file work together. It reads single files in "
            "OAS_CONTROL_PROXY_ACCESS_DIR"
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
        if only_location and not any(f.values[0] in module for f in server.found)
        else server.take_out(lambda s: s.values[0] in module or header(s) or passed(s) or (no_quic and _has_quic(s))),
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


def _access_lines(
    h: ProxyHost,
    settings: Settings,
    access_overrides: Mapping[str, AccessList] | None = None,
    offered: Sequence[Access] | None = None,
) -> str:
    """The access directives of the host's choice(s). Only the choice "public" has none: a choice that is
    not offered (any more), say an access list removed meanwhile, must not turn into a public site.
    When more than one list is selected, their allow/deny rules are combined into one block."""
    keys = h.accesses
    if not keys:
        raise ChangeRefused("no access choice is selected; pick at least one")
    choices = {a.key: a for a in (access_choices(settings) if offered is None else offered)}
    if len(keys) == 1:
        if keys[0] not in choices:
            raise ChangeRefused(f"the access choice {keys[0]!r} is not offered (any more); pick another one")
        return choices[keys[0]].lines
    return access_lists.render(combine_access(keys, settings, access_overrides, choices)).rstrip("\n")


def switch_directives(
    h: ProxyHost,
    settings: Settings,
    access_overrides: Mapping[str, AccessList] | None = None,
    offered: Sequence[Access] | None = None,
) -> dict[str, str]:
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
    if h.waf:
        server.append(f"waf {h.waf};")
    if h.agent_down and h.waf != "off":
        server.append(f"waf_agent_down {h.agent_down};")
    if h.http3 == "on":
        listens, offer = _http3_directives(h, in_server)
        server += listens
        add.append(offer)
        hide.append("proxy_hide_header Alt-Svc;")
    if h.client_ca:
        ca = next((c for c in client_cas(settings) if c.key == h.client_ca), None)
        if ca is None:
            raise ChangeRefused(f"OAS_CONTROL_PROXY_CLIENT_CA does not offer {h.client_ca!r}")
        server += [
            f"ssl_client_certificate {ca.path};",
            f"ssl_verify_client {'optional' if h.client_cert_optional else 'on'};",
        ]
    if h.sign_in:
        service = next((s for s in sign_ins(settings) if s.key == h.sign_in), None)
        if service is None:
            raise ChangeRefused(f"OAS_CONTROL_PROXY_SIGN_IN does not offer {h.sign_in!r}")
        # people who are not on the list must reach the sign-in if one of the two is enough
        satisfy = in_location.named("satisfy") or in_server.named("satisfy")
        either = any(f.values[-1].lower() == "any" for f in satisfy)
        access = "" if either else _access_lines(h, settings, access_overrides, offered)
        d = sign_in_directives(service, h.host, access)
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


_BUILT_IN = "built-in private networks"  # no key of a choice has blanks, so this one is never offered


def current_access(h: ProxyHost, choices: Sequence[Access]) -> ProxyHost:
    """The host with the choices that stand for its access lists today. A site that combines lists holds
    their rules itself, so the names of the lists count: the labels in OAS_CONTROL_PROXY_ACCESS may have changed.
    The built-in private networks have no list; a list that has their key now does not stand for them."""
    if len(h.access_files) != len(h.accesses):  # one choice, or written before 0.19.1
        return h
    list_of = {a.key: a.list_name for a in choices}
    key_of = {a.list_name: a.key for a in choices if a.list_name}

    def today(key: str, name: str) -> str:
        if not name:
            return _BUILT_IN if list_of.get(key) else key
        return key if list_of.get(key) == name else key_of.get(name, f"file:{name}")

    keys = [today(key, name) for key, name in zip(h.accesses, h.access_files, strict=True)]
    return h if keys == h.accesses else replace(h, access=keys[0], extra_access=keys[1:])


_MARKER_CHUNK = 3000  # stay well below nginx's 4096-byte comment token buffer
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
    "agent_down": "pass",
    "extra_access": [],
    "access_files": [],
}


def _encode_marker(payload: str) -> str:
    """Encode marker JSON across one or more bounded comment lines (< nginx's 4096-byte limit)."""
    chunks = [payload[i : i + _MARKER_CHUNK] for i in range(0, len(payload), _MARKER_CHUNK)] or [""]
    lines = [MARKER + chunks[0], *(MARKER_CONT + chunk for chunk in chunks[1:])]
    return "\n".join(lines)


def render(
    h: ProxyHost,
    settings: Settings,
    access_overrides: Mapping[str, AccessList] | None = None,
    choices: Sequence[Access] | None = None,
) -> str:
    """The file for a host: the marker line(s) with its settings, a note, the server blocks. `choices`:
    the access choices, if the caller has them (see access_choices)."""
    h = settled(h, settings)
    offered = access_choices(settings) if choices is None else choices
    access = _access_lines(h, settings, access_overrides, offered)
    if access and not h.adopted and (reason := template_lacks_access(settings, len(h.accesses) > 1)):
        raise ChangeRefused(reason)
    lists = {a.key: a.list_name for a in offered}
    h = replace(h, access_files=[lists[key] for key in h.accesses] if len(h.accesses) > 1 else [])
    context = {
        "host": h.host,
        "upstream": h.upstream,
        "cert_path": f"{settings.proxy_cert_path or settings.proxy_cert_dir}/{h.cert}",
        "log_dir": settings.proxy_log_dir,
        "access": access,
        "access_key": h.access,
        "access_keys": h.accesses,
        "redirect_http": h.redirect_http,
        "websockets": h.websockets,
        "max_body": h.max_body,
        "http3": h.http3 == "on",
        "waf": h.waf,
        "agent_down": h.agent_down,
        "custom_location": h.custom_location,
        "custom_server": h.custom_server,
        **switch_directives(h, settings, access_overrides, offered),
    }
    env = SandboxedEnvironment(autoescape=False, trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True)
    env.filters["indent"] = indent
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
    old = bool(lines) and lines[0].startswith(before_1_0.MARKER)
    marker, following = (before_1_0.MARKER, before_1_0.MARKER_CONT) if old else (MARKER, MARKER_CONT)
    if not lines or not lines[0].startswith(marker):
        return None
    parts = [lines[0][len(marker) :]]
    for line in lines[1:]:
        if line.startswith(following):
            parts.append(line[len(following) :])
        else:
            break
    try:
        data = json.loads("".join(parts))
        h = ProxyHost(**{f.name: data[f.name] for f in fields(ProxyHost) if f.name in data})
    except (ValueError, TypeError, AttributeError):
        return None
    types_ok = (
        all(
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
                "waf",
                "agent_down",
            )
        )
        and all(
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
        and isinstance(h.extra_access, list)
        and all(isinstance(k, str) and bool(k) for k in h.extra_access)
        and isinstance(h.access_files, list)
        and all(isinstance(name, str) for name in h.access_files)
    )
    if (
        not types_ok
        or h.hsts not in HSTS
        or h.frame not in FRAME
        or h.http3 not in ("", "on")
        or h.waf not in ("", *WAF)
        or h.agent_down not in ("", *AGENT_DOWN)
        or (name is not None and h.host != name)
    ):
        return None
    return h
