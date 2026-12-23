"""Compares a service profile with what was seen: the site's access logs and its stored events.

Nothing here changes nginx or the policy. The report says how much of the traffic the profile
knows, and what rules made from it would have done."""

from __future__ import annotations

import gzip
import ipaddress
import os
import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import IO, Any
from urllib.parse import unquote_to_bytes

from .db import EventGroup
from .service_profile import Profile, Route, is_free_text
from .timefmt import to_agent_ts
from .traffic import LOG_SUFFIX

MAX_LOG_BYTES = 32 * 1024 * 1024  # of the newest lines, all files together
MAX_ROWS = 50  # in each table of the report
MAX_ADDRESSES = 3  # shown for a route
MIN_COVERAGE = 80  # percent; below it rules for methods would not be reliable

_LINE = re.compile(
    r'^(\S+) \S+ .*?\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\] "([A-Z]{1,20}) ((?:[^"\\ ]|\\.)+)(?: [^"]*)?" (\d{3}) '
)
_ESCAPE = re.compile(r"\\x([0-9A-Fa-f]{2})")
_BAD_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_PLACE = re.compile(r"\{[A-Za-z0-9_-]+\*?\}")


@dataclass(frozen=True)
class Request:
    ip: str
    when: str
    method: str
    path: str
    status: int

    @property
    def ok(self) -> bool:
        """Answered by the service. A redirect is not counted: it often leads any address to the login."""
        return 200 <= self.status < 300 or self.status == 304


# paths


def normalize(target: str) -> str | None:
    """The path of a request target as nginx compares it ($uri): without the query, decoded once,
    "//" merged, "." and ".." resolved. None if there is none, or if nginx refuses it."""
    if not target.startswith("/"):
        scheme, sep, rest = target.partition("://")
        if not sep or scheme.lower() not in ("http", "https"):
            return None
        target = "/" + rest.partition("/")[2]
    raw = re.split(r"[?#]", target, maxsplit=1)[0]
    path = unquote_to_bytes(raw).decode("utf-8", "replace")
    if _BAD_ESCAPE.search(raw) or "\0" in path:
        return None
    parts: list[str] = []
    pieces = path.split("/")[1:]
    for i, piece in enumerate(pieces):
        last = i == len(pieces) - 1
        if piece == "..":
            if not parts:
                return None
            parts.pop()
        elif piece not in ("", "."):
            parts.append(piece)
            continue
        if last:
            parts.append("")  # the path ends with a slash
    return "/" + "/".join(parts)


def _glob(pieces: tuple[str, ...], text: str) -> bool:
    """Whether text is these fixed pieces with something in every gap. Takes no longer than reading
    the text once, whatever the pieces are."""
    first, *middle, last = pieces
    if not text.startswith(first):
        return False
    at = len(first)
    for piece in middle:
        at = text.find(piece, at + 1)
        if at < 0:
            return False
        at += len(piece)
    return len(text) - len(last) > at and text.endswith(last)


@dataclass
class _Node:
    fixed: dict[str, _Node] = field(default_factory=dict)
    globs: dict[tuple[str, ...], _Node] = field(default_factory=dict)  # a part with {name}
    stars: dict[tuple[str, ...], _Node] = field(default_factory=dict)  # a part with {name*}
    routes: list[Route] = field(default_factory=list)


class Matcher:
    """Finds the routes of a profile that a path belongs to, under every prefix the service has."""

    def __init__(self, profile: Profile, prefix: str = "") -> None:
        self._fold: Callable[[str], str] = str if profile.case_sensitive else str.casefold
        self._prefixes = sorted({self._fold(p) for p in (prefix, *profile.prefixes) if p}, key=len, reverse=True)
        self._root = _Node()
        for route in profile.routes:
            node = self._root
            for part in self._fold(route.path)[1:].split("/"):
                pieces = tuple(_PLACE.split(part))
                if len(pieces) == 1:
                    node = node.fixed.setdefault(part, _Node())
                else:
                    node = (node.stars if "*}" in part else node.globs).setdefault(pieces, _Node())
            node.routes.append(route)
        self._cache: dict[str, tuple[Route, ...]] = {}

    def find(self, path: str) -> tuple[Route, ...]:
        """All routes a normalized path fits, whatever comes first in the service."""
        found = self._cache.get(path)
        if found is None:
            text = self._fold(path)
            found = self._variants(text)
            if not found:  # with or without the slash at the end
                found = self._variants(text[:-1] if text.endswith("/") and text != "/" else text + "/")
            self._cache[path] = found
        return found

    def _variants(self, path: str) -> tuple[Route, ...]:
        bare = [path] + [path[len(p) :] or "/" for p in self._prefixes if path == p or path.startswith(p + "/")]
        forms = dict.fromkeys([*bare, *(p + b for p in self._prefixes for b in bare)])
        return tuple(dict.fromkeys(route for form in forms for route in self._walk(form)))

    def _walk(self, path: str) -> Iterator[Route]:
        parts = path[1:].split("/")
        seen: set[tuple[int, int]] = set()
        todo = [(self._root, 0)]
        while todo:
            node, at = todo.pop()
            if (id(node), at) in seen:
                continue
            seen.add((id(node), at))
            if at == len(parts):
                yield from node.routes
                continue
            part = parts[at]
            if part in node.fixed:
                todo.append((node.fixed[part], at + 1))
            todo += [(child, at + 1) for pieces, child in node.globs.items() if _glob(pieces, part)]
            for pieces, child in node.stars.items():
                for end in range(at + 1, len(parts) + 1):
                    if _glob(pieces, "/".join(parts[at:end])):
                        todo.append((child, end))


# access logs


def parse_request(line: str) -> Request | None:
    """A line in combined format, None if it is not one or has no usable path."""
    match = _LINE.match(line)
    if not match:
        return None
    ip, when, method, target, status = match.groups()
    # nginx writes a quote, a backslash and bytes outside of ASCII as \xXX
    path = normalize(_ESCAPE.sub(lambda m: "%" + m.group(1), target))
    if path is None:
        return None
    try:
        time = to_agent_ts(datetime.strptime(when, "%d/%b/%Y:%H:%M:%S %z"))
    except (ValueError, OverflowError):
        return None
    return Request(ip, time, method, path, int(status))


def log_files(directory: str, site: str) -> list[str]:
    """The access log of a site and its rotated files, the newest first."""
    base = site + LOG_SUFFIX
    pattern = re.compile(re.escape(base) + r"([.-][0-9]+)?(\.gz)?")
    found = []
    for entry in os.scandir(directory):
        if pattern.fullmatch(entry.name) and entry.is_file(follow_symlinks=False):
            found.append((entry.name == base, entry.stat().st_mtime, entry.path))
    return [path for _current, _time, path in sorted(found, reverse=True)]


def read_requests(paths: Iterable[str], limit: int = MAX_LOG_BYTES) -> tuple[list[Request], int, bool]:
    """Requests of the newest `limit` bytes, how many lines could not be read, and whether older
    lines were left out."""
    requests, unread, cut = [], 0, False
    for path in paths:
        if limit <= 0:
            cut = True
            break
        try:
            with open(path, "rb") as fh:
                data, more = _tail(fh, path.endswith(".gz"), limit)
        except FileNotFoundError:
            continue  # rotated since the listing
        cut = cut or more
        limit -= len(data)
        for line in data.decode("utf-8", "replace").split("\n"):
            request = parse_request(line)
            if request is not None:
                requests.append(request)
            elif line:
                unread += 1
    return requests, unread, cut


def _tail(fh: IO[bytes], compressed: bool, limit: int) -> tuple[bytes, bool]:
    """The last `limit` bytes from the start of a line on, and whether something came before them.
    Of a compressed file it is the first ones: its end cannot be read without all of it."""
    if compressed:
        with gzip.GzipFile(fileobj=fh) as unpacked:
            data = unpacked.read(limit + 1)
        return (data[: data.rfind(b"\n", 0, limit) + 1], True) if len(data) > limit else (data, False)
    size = fh.seek(0, os.SEEK_END)
    if size <= limit:
        fh.seek(0)
        return fh.read(limit), False
    fh.seek(size - limit)
    return fh.read(limit).partition(b"\n")[2], True


# the report


@dataclass
class _Row:
    requests: int = 0
    answered: int = 0
    addresses: Counter[str] = field(default_factory=Counter)

    def add(self, request: Request) -> None:
        self.requests += 1
        self.answered += request.ok
        self.addresses[request.ip] += 1

    def facts(self) -> dict[str, Any]:
        return {
            "requests": self.requests,
            "answered": self.answered,
            "addresses": len(self.addresses),
            "examples": [ip for ip, _n in self.addresses.most_common(MAX_ADDRESSES)],
            "outside": sum(_is_public(ip) for ip in self.addresses),
        }


def _is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def make_report(
    profile: Profile,
    prefix: str,
    requests: list[Request],
    events: list[EventGroup],
    *,
    unread: int = 0,
    cut: bool = False,
) -> dict[str, Any]:
    """Plain values only: the report is stored as JSON."""
    matcher = Matcher(profile, prefix)
    known: set[str] = set()
    broad: set[str] = set()
    unknown: Counter[str] = Counter()
    seen: set[str] = set()
    admin: dict[str, _Row] = {}  # by route
    admins: dict[str, _Row] = {}  # by address
    admin_routes: dict[str, set[str]] = {}  # address -> routes
    methods: dict[tuple[str, str], _Row] = {}
    for request in requests:
        routes = matcher.find(request.path)
        if request.ok:
            if not routes:
                unknown[request.path] += 1
            else:
                seen.update(route.path for route in routes)
                known.add(request.path)
                if all(route.path.startswith("/{") for route in routes):
                    broad.add(request.path)
        for route in routes:
            if route.admin:
                admin.setdefault(route.path, _Row()).add(request)
                admins.setdefault(request.ip, _Row()).add(request)
                admin_routes.setdefault(request.ip, set()).add(route.path)
                break
        # a rule would let through what any of the routes accepts, so all of them have to be sure
        if routes and all(r.methods_complete for r in routes) and not any(request.method in r.methods for r in routes):
            methods.setdefault((request.method, routes[0].path), _Row()).add(request)
    paths = len(known) + len(unknown)
    times = [request.when for request in requests]
    fields, waiting = _fields(profile, matcher, events)
    return {
        "from": min(times, default=""),
        "to": max(times, default=""),
        "requests": len(requests),
        "unread": unread,
        "cut": cut,
        "paths": paths,
        "known": len(known),
        "broad": len(broad),
        # rounded down: 79.9 % must not look like the 80 % that are needed
        "coverage": len(known) * 100 // paths if paths else None,
        "unknown": [{"path": path, "requests": n} for path, n in unknown.most_common(MAX_ROWS)],
        "routes_seen": len(seen),
        "admin": _rows(admin, lambda path: {"path": path}),
        "admin_total": len(admin),
        "admins": _rows(admins, lambda ip: {"ip": ip, "routes": str(len(admin_routes[ip]))}),
        "admins_total": len(admins),
        "admins_public": sum(_is_public(ip) for ip in admins),
        "methods": _rows(methods, lambda key: {"method": key[0], "path": key[1]}),
        "methods_total": len(methods),
        "methods_requests": sum(row.requests for row in methods.values()),
        "methods_answered": sum(row.answered for row in methods.values()),
        "fields": fields[:MAX_ROWS],
        "fields_total": len(fields),
        "fields_waiting": waiting,
    }


def _rows[K](rows: dict[K, _Row], name: Callable[[K], dict[str, str]]) -> list[dict[str, Any]]:
    """The rows with answered requests first: those are the ones that may have come from real users."""
    ordered = sorted(rows.items(), key=lambda item: (-item[1].answered, -item[1].requests, str(item[0])))
    return [{**name(key), **row.facts()} for key, row in ordered[:MAX_ROWS]]


def _fields(profile: Profile, matcher: Matcher, events: list[EventGroup]) -> tuple[list[dict[str, Any]], int]:
    """Free-text fields with events, and how many have none. Only an event makes a field worth an
    exception, so the others are just counted."""
    candidates = {(f.path, _leaf(f.name)): f for f in profile.fields if is_free_text(f)}
    counted: Counter[tuple[str, str]] = Counter()
    types: dict[tuple[str, str], set[str]] = {}
    for group in events:
        path = normalize(group.path) if group.matched_parameter else None
        if path is None:
            continue
        for route in matcher.find(path):
            key = (route.path, _leaf(group.matched_parameter))
            if key in candidates:
                counted[key] += group.count
                types.setdefault(key, set()).update(t.strip() for t in group.incident_type.split(",") if t.strip())
    rows = [
        {
            "path": candidates[key].path,
            "name": candidates[key].name,
            "type": candidates[key].type,
            "events": n,
            "attack_types": sorted(types[key]),
        }
        for key, n in counted.most_common()
    ]
    return rows, len(candidates) - len(rows)


def _leaf(name: str) -> str:
    """The last part of a name: the agent and the source write the way to a field in different ways."""
    return re.split(r"[.\[\]#]+", name.strip(".[]").casefold())[-1]
