"""Reading nginx text the UI did not write: server names, directives, whether a file serves the UI
or is the default server, and what the nginx page shows for a hand-written file."""

from __future__ import annotations

import logging
import re
from collections.abc import Sequence

import regex

from .. import before_1_0
from ..config import Settings
from ..nginx_syntax import TOKEN, ParseError, Statement, always_returns, marks_default, parse
from ..policy import name_matches
from ..site_text import expanded, included_text, visible_text
from .model import (
    MARKER,
    MARKER_CONT,
    ManualConfig,
    access_choices,
    file_version,
)
from .older import outdated

log = logging.getLogger(__name__)


_PLAIN_NAME = re.compile(r"[a-z0-9.*_-]+")


def server_names(text: str) -> list[str]:
    """The names the server blocks of a file answer to (a template may use more than the host);
    regular expressions are left out, nginx does not report clashes between them and names."""
    names: list[str] = []
    directive: list[str] = []
    for m in TOKEN.finditer(text):
        if m["mark"]:
            if directive[:1] == ["server_name"]:
                names += (n.lower() for n in directive[1:])
            directive = []
        elif m.lastgroup:  # not a comment
            directive.append(m[m.lastgroup])
    return list(dict.fromkeys(n for n in names if _PLAIN_NAME.fullmatch(n)))


def directives(text: str) -> list[list[str]]:
    """Simple directives (keyword + arguments) in an nginx config, comments stripped."""
    result: list[list[str]] = []
    current: list[str] = []
    for m in TOKEN.finditer(text):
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
    for d in directives(text):
        if d[:1] == ["server_name"]:
            for arg in d[1:]:
                if arg.startswith("~") and arg not in patterns:
                    patterns.append(arg)
    return patterns


def has_default_server(text: str) -> bool:
    """Whether any listen directive in the config marks a default_server."""
    return any(d[:1] == ["listen"] and marks_default(d) for d in directives(text))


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
                inner = None if st.values[1] in seen else included_text(st.values[1], settings)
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


# files with parameters that come with nginx, where it puts them. In another folder they are somebody's own.
_OF_NGINX = frozenset(("proxy_params", "fastcgi_params", "uwsgi_params", "scgi_params", "fastcgi.conf", "mime.types"))


def _unread(statements: Sequence[Statement], in_server: bool = False, *, every: bool = False) -> list[str]:
    """The files that are still included in server blocks which pass requests on, or in `every` one."""
    found = []
    for s in statements:
        if s.body is not None:
            inside = in_server or (
                s.values[0] == "server" and (every or bool(_names(s.children) & {*_PASS_DIRECTIVES}))
            )
            found += _unread(s.children, inside, every=every)
        elif in_server and s.values[0] == "include" and len(s.values) == 2:
            found += [s.values[1]] if s.values[1].removeprefix("/etc/nginx/") not in _OF_NGINX else []
    return list(dict.fromkeys(found))


def _hands_out_files(server: Sequence[Statement]) -> bool:
    """Whether a server block does so itself, for what no location of it is for."""
    has_root_location = any(s.values[0] == "location" and s.values[1:] in _ROOTS for s in server)
    return not has_root_location and any(s.values[0] == "root" for s in server)


def manual_waf(text: str, settings: Settings, *, with_files: bool = False) -> tuple[str, list[str]]:
    """Whether nginx asks the agent about the requests of a hand-written file, as far as the file and those that it
    includes say so: "on" or "off" for all server blocks that pass requests on, "some" if it differs, "" if one of
    them does not say. And the included files that cannot be read here, so they can say something else.
    `with_files`: also for what passes nothing on, unless it only has a fixed answer."""
    try:
        top = expanded(parse(text), settings, read=visible_text)
    except ParseError:
        return "", []

    def walk(
        statements: Sequence[Statement], around: str, block: str = "", server: Sequence[Statement] = ()
    ) -> set[str]:
        server = statements if block == "server" else server
        own = next((s.values[1].lower() for s in statements if s.values[0] == "waf" and len(s.values) == 2), "")
        said = own or around
        counts = any(s.values[0] in _PASS_DIRECTIVES for s in statements)
        is_place = own if block != "server" else _hands_out_files(statements)
        if with_files and said and (block == "location" or is_place):
            is_fixed = any(s.values[0] in ("return", "internal") for s in statements)
            counts = counts or not (is_fixed or always_returns(statements, server))
        found = {said} if counts else set()
        return found.union(*(walk(s.children, said, s.values[0], server) for s in statements if s.body is not None))

    found = walk(top, "")
    unread = _unread(top, every=with_files and not _names(top) & {*_PASS_DIRECTIVES})
    if not found or "" in found:
        return "", unread
    return found.pop() if len(found) == 1 else "some", unread


_NO_SERVERS = (
    "map",
    "geo",
    "geoip2",
    "split_clients",
    "upstream",
    "types",
    "otel_exporter",
)  # blocks beside the server blocks
_ROOTS = (["/"], ["^~", "/"])


def may_serve(text: str, settings: Settings) -> bool:
    """Whether a file may answer a visitor with an app or with files. In doubt it does. It surely does not without a
    server block, or if each only gives fixed answers and hands out the files by which a certificate is renewed."""
    try:
        return _may_serve(expanded(parse(text), settings))
    except ParseError:
        return True


def _may_serve(top: Sequence[Statement]) -> bool:
    for s in top:
        word = s.values[0]
        if word == "server" and _server_may_serve(s.children) or word == "http" and _may_serve(s.children):
            return True
        if word == "include" or (s.body is not None and word not in ("server", "http", *_NO_SERVERS)):
            return True
    return False


def _returns(statements: Sequence[Statement]) -> bool:
    """Whether each request that comes here gets a fixed answer, whatever else stands here."""
    for s in statements:
        if s.values[0] in ("include", "rewrite", "if"):  # may lead somewhere else before
            return False
        if s.values[0] == "return":
            return True
    return False


def _server_may_serve(statements: Sequence[Statement]) -> bool:
    if _names(statements) & {*_PASS_DIRECTIVES}:
        return True
    # the pages for errors. They are fixed answers too if all locations are, also those that they name
    pages = [s.values[-1] for s in statements if s.values[0] == "error_page"]
    if not pages and _returns(statements):
        return False
    if any(s.values[0] in ("include", "rewrite", "if") for s in statements):
        return True
    listens = [s.values for s in statements if s.values[0] == "listen"]
    if any(s.values == ["ssl_reject_handshake", "on"] for s in statements) and listens and not pages:
        if all({"ssl", "quic"} & set(listen) for listen in listens):
            return False
    places = [s for s in statements if s.values[0] == "location"]

    def is_fixed(s: Statement) -> bool:
        if _names(s.children) & {"include", "location", "error_page"}:
            return False
        is_renewal = s.values[-1].startswith("/.well-known/acme-challenge") and not s.values[1].startswith("~")
        return is_renewal or _returns(s.children) or always_returns(s.children, statements)

    def is_known(page: str) -> bool:
        if page.startswith("@"):
            return any(s.values == ["location", page] for s in places)
        return page.startswith("/") and "$" not in page and not page.startswith("/.well-known/")

    is_whole = always_returns(statements, statements) or any(s.values[1:] in _ROOTS for s in places)
    return not (is_whole and all(map(is_fixed, places)) and all(map(is_known, pages)))


def _names(statements: Sequence[Statement]) -> set[str]:
    return {s.values[0] for s in statements}.union(*(_names(s.children) for s in statements))


def parse_manual_config(
    text: str, filename: str, writable: bool, settings: Settings, *, snippet_labels: dict[str, str] | None = None
) -> ManualConfig:
    """Extract a summary of a hand-written nginx .conf file for display in the list of hosts."""
    statements = directives(text)
    raw_names = server_names(text)
    named = [n for n in raw_names if n != "_"]
    names = [_display_text(n) for n in (named or raw_names)]
    rx_names = [_display_text(p) for p in regex_server_names(text)]

    upstreams: list[str] = []
    cert = ""
    max_body = ""
    is_default = False

    for d in statements:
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

    waf, waf_unread = manual_waf(text, settings, with_files=True)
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
        waf=waf,
        waf_unread=waf_unread,
        serves=bool(upstreams or rx_names) or may_serve(text, settings),
        outdated=outdated(text),
    )


def normalize_manual_config(text: str) -> str:
    """Normalize browser CRLF line endings to Unix LF and end non-empty configs with a newline."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if normalized and not normalized.endswith("\n"):
        normalized += "\n"
    return normalized


def validate_nginx_structure(text: str, *, label: str = "") -> list[str]:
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
    if text.split("\n", 1)[0].startswith((MARKER, MARKER_CONT, before_1_0.MARKER, before_1_0.MARKER_CONT)):
        return ["A hand-written configuration must not start with the oas-waf-control marker line."]
    return validate_nginx_structure(text)
