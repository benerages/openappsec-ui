"""Taking an existing nginx file over into the form, without changing what nginx does.

The form shows the host name, the certificate, the access list, the size limit and the upstream.
Everything else stays as it was written, in the fields for custom directives. A file is taken over
only if the result has exactly the same directives in the same blocks."""

from __future__ import annotations

import os
import secrets
import stat
import textwrap
from collections.abc import Sequence
from dataclasses import dataclass, field

from .access_changes import include_matches, snippet_files
from .config import Settings
from .proxy_hosts import (
    _TOKEN,
    BODY_RE,
    HOST_RE,
    NOT_SETTLED,
    UPSTREAM_RE,
    Access,
    Certificate,
    FileChange,
    ProxyHost,
    ProxyHostChanged,
    ProxyHostFiles,
    _directives,
    _in_thread,
    access_choices,
    apply_changes,
    certificates,
    file_version,
    normalize_custom_config,
    parse_host_file,
    render,
    settle,
    validate,
)


class NotAdoptable(ValueError):
    """Why the form cannot hold a file."""


@dataclass
class Statement:
    words: list[str]  # as written, quotes included
    values: list[str]  # without the quotes
    start: int
    end: int = 0
    body: tuple[int, int] | None = None  # where the text between the braces is
    children: list[Statement] = field(default_factory=list)


def parse(text: str) -> list[Statement]:
    top: list[Statement] = []
    stack: list[Statement] = []
    current: Statement | None = None
    for m in _TOKEN.finditer(text):
        if m["mark"] is None:
            if m.lastgroup:
                if current is None:
                    current = Statement([], [], m.start())
                current.words.append(m[0])
                current.values.append(m[m.lastgroup])
            continue
        if m["mark"] == "}":
            if current is not None or not stack:
                raise NotAdoptable("its braces do not match")
            block = stack.pop()
            block.end, block.body = m.end(), (block.body[0], m.start())
            continue
        if current is None:
            raise NotAdoptable(f"there is a “{m['mark']}” without a directive")
        (stack[-1].children if stack else top).append(current)
        if m["mark"] == "{":
            current.body = (m.end(), m.end())
            stack.append(current)
        else:
            current.end = m.end()
        current = None
    if current is not None or stack:
        raise NotAdoptable("its last directive or block is not closed")
    return top


def same_directives(old: str, new: str) -> bool:
    """Whether both texts have the same directives in the same blocks, in whatever order."""
    def shape(statements: Sequence[Statement]) -> list:
        return sorted(([s.words, s.body is not None, shape(s.children)] for s in statements), key=repr)
    return shape(parse(old)) == shape(parse(new))


def _without(text: str, start: int, end: int, removed: Sequence[Statement]) -> str:
    """text[start:end] without these statements, and without the lines that leaves empty."""
    gap = "\x00"
    parts, at = [], start
    for s in sorted(removed, key=lambda s: s.start):
        parts += [text[at:s.start], gap]
        at = s.end
    parts.append(text[at:end])
    lines = []
    for line in "".join(parts).split("\n"):
        indent = len(line) - len(line.lstrip())
        rest = line[indent:]
        kept = line[:indent] + (rest.replace(gap, "").lstrip() if rest.startswith(gap) else rest.replace(gap, ""))
        if kept.strip() or gap not in line:
            lines.append(kept.rstrip() if gap in line else line)
    # at most one empty line in a row, where directives were taken out
    tidy = [line for i, line in enumerate(lines) if line.strip() or (i and lines[i - 1].strip())]
    return normalize_custom_config(textwrap.dedent("\n".join(tidy)))


def _one(statements: Sequence[Statement], keyword: str, where: str) -> Statement:
    found = [s for s in statements if s.values[0] == keyword]
    if len(found) != 1 or len(found[0].values) != 2 or found[0].body is not None:
        raise NotAdoptable(f"the form needs exactly one {keyword} with one value in {where}")
    return found[0]


def _restricting(settings: Settings) -> set[str]:
    """The files in PROXY_ACCESS_DIR, as nginx sees them, with access rules in them or in a file there
    that they include."""
    files = ProxyHostFiles(settings)
    texts = {f"{settings.proxy_access_path}/{name}": _directives(text)
             for name, text in snippet_files(files)} if files.access_dir else {}
    found = {path for path, ds in texts.items() if any(d[0] in ("allow", "deny", "satisfy") for d in ds)}
    while True:
        more = {path for path, ds in texts.items() if path not in found and any(
            d[0] == "include" and len(d) == 2 and any(include_matches(d[1], f) for f in found) for d in ds)}
        if not more:
            return found
        found |= more


def _access(location: Statement, server: Statement, accesses: Sequence[Access],
            settings: Settings) -> tuple[str, list[Statement]]:
    """The access choice of location /, and the statement it stands for."""
    paths = {a.lines[len("include "):-1]: a.key for a in accesses if a.lines.startswith("include ")}

    restricting = [*paths, *_restricting(settings)]

    def rules(s: Statement) -> bool:
        """Whether a statement holds access rules the form would not show."""
        if s.values[0] in ("allow", "deny", "satisfy"):
            return True
        if s.values[0] != "include" or len(s.values) != 2:
            return False
        return any(include_matches(s.values[1], path) for path in restricting)

    if any(rules(s) for s in server.children if s.body is None):
        raise NotAdoptable("it has access rules outside of location /, which the form would not show")
    lists = [s for s in location.children if s.body is None and rules(s)]
    if not lists:
        return "public", []
    if len(lists) != 1 or lists[0].values[0] != "include" or lists[0].values[1] not in paths:
        raise NotAdoptable("its access rules in location / are not exactly one of the access lists the form offers")
    if any(s.values[0] == "include" for s in location.children[:location.children.index(lists[0])]):
        raise NotAdoptable("another file is included before the access list, and the order of access rules matters")
    return paths[lists[0].values[1]], lists


def adopt(text: str, settings: Settings, certs: Sequence[Certificate] | None = None,
          accesses: Sequence[Access] | None = None) -> ProxyHost:
    """The form's settings for an existing file; NotAdoptable says why there are none."""
    certs = certificates(settings) if certs is None else certs
    accesses = access_choices(settings) if accesses is None else accesses
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise NotAdoptable("it is not valid UTF-8") from None
    if "\x00" in text:
        raise NotAdoptable("it contains a NUL byte")
    text = text.replace("\r\n", "\n")
    top = parse(text)
    if len(top) != 1 or top[0].words != ["server"] or top[0].body is None:
        raise NotAdoptable("the form holds files with exactly one server block and nothing beside it")
    server = top[0]
    if any(s.values[0] == "listen" and "default_server" in s.values for s in server.children):
        raise NotAdoptable("it is a default server")

    name = _one(server.children, "server_name", "the server block")
    host = name.values[1]
    if not HOST_RE.fullmatch(host):
        raise NotAdoptable(f"the form needs one full host name in lower case, not {host}")
    cert = _one(server.children, "ssl_certificate", "the server block")
    key = _one(server.children, "ssl_certificate_key", "the server block")
    root = settings.proxy_cert_path or settings.proxy_cert_dir
    cert_name = next((c.name for c in certs if cert.values[1] == f"{root}/{c.name}/fullchain.pem"
                      and key.values[1] == f"{root}/{c.name}/privkey.pem"), None)
    if cert_name is None:
        raise NotAdoptable("its certificate is not one the form offers (PROXY_CERT_DIR, PROXY_CERT_PATH)")

    locations = [s for s in server.children if s.values == ["location", "/"] and s.body is not None]
    if len(locations) != 1:
        raise NotAdoptable("the form needs exactly one block “location /”")
    location = locations[0]
    upstream = _one(location.children, "proxy_pass", "location /")
    if not UPSTREAM_RE.fullmatch(upstream.values[1]):
        raise NotAdoptable(f"the form cannot hold the upstream {upstream.values[1]}")
    access, lists = _access(location, server, accesses, settings)
    limits = [s for s in location.children if s.values[0] == "client_max_body_size" and len(s.values) == 2
              and BODY_RE.fullmatch(s.values[1])]
    limits = limits if len(limits) == 1 else []

    outside = [normalize_custom_config(text[:server.start]), normalize_custom_config(text[server.end:])]
    inside = _without(text, *server.body, [name, cert, key, location])
    h = ProxyHost(
        host=host, upstream=upstream.values[1], cert=cert_name, access=access, redirect_http=False,
        websockets=False, max_body=limits[0].values[1] if limits else "", adopted=True,
        custom_location=_without(text, *location.body, [upstream, *lists, *limits]),
        custom_server="\n".join(part for part in (outside[0], inside, outside[1]) if part))
    errors = validate(h, settings)
    if errors:
        raise NotAdoptable(" ".join(errors))
    if not same_directives(text, render(h, settings)):
        raise NotAdoptable("the result would not have exactly the same directives")
    return h


async def apply_adoption(files: ProxyHostFiles, reloader, filename: str, expected: str,
                         test_only: bool = False) -> tuple[bool, str]:
    """Replace an existing file by the form's file for the same site, in one change (see apply_changes)."""
    async with files.lock:
        settled, output = await settle(files, reloader)
        if not settled:
            return False, output + NOT_SETTLED
        path = files.manual_path(filename)
        old = await _in_thread(files._read_regular, path)
        if old is None or files._is_managed_in_extra(filename, old) or file_version(old) != expected:
            raise ProxyHostChanged(f"{filename} was changed since this page was opened")
        if not await _in_thread(files._is_writable, files.extra_dir, path):
            raise PermissionError(f"{filename} is read-only")
        mode = await _in_thread(lambda: stat.S_IMODE(os.stat(path).st_mode))
        if not mode & stat.S_IROTH:
            raise ValueError(f"not everyone may read {filename}, so it may hold secrets; the files of the form are "
                             "readable for everyone")
        h = await _in_thread(adopt, old, files.settings)
        h.rev = secrets.token_hex(8)
        text = await _in_thread(render, h, files.settings)
        target = f"{h.host}.conf"
        if os.path.realpath(files.extra_dir) == os.path.realpath(files.dir) and target == filename:
            changes = [FileChange(files.dir, target, old, text)]
        else:
            taken = await _in_thread(files.read_raw, h.host)
            if taken is not None:
                raise ValueError(f"{h.host} already exists" if parse_host_file(taken, h.host) else
                                 f"{target} exists in the proxy host directory already")
            changes = [FileChange(files.dir, target, None, text), FileChange(files.extra_dir, filename, old, None, mode)]
        return await apply_changes(files, reloader, h.host, changes, [h.host], test_only)
