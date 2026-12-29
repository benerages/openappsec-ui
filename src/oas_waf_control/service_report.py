"""Compares a service profile with what was seen: the site's access logs and its stored events.

Nothing here changes nginx or the policy. The report says how much of the traffic the profile
knows, and what rules made from it would have done."""

from __future__ import annotations

import gzip
import ipaddress
import os
import re
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
from typing import IO, Any
from urllib.parse import unquote_to_bytes

from .db import EventGroup
from .service_exception import CHECK_SECONDS, Offer, make_offer
from .service_profile import PLACE, Profile, Route, free_text, has_fixed_part, is_free_text, leaf, without
from .timefmt import to_agent_ts
from .traffic import LOG_SUFFIX

MAX_LOG_BYTES = 32 * 1024 * 1024  # of the newest lines, all files together
MAX_REQUESTS = 300_000  # of the newest lines
MAX_UNPACKED = 512 * 1024 * 1024  # of one compressed file, which has to be read from its start
REPORT_SECONDS = 30.0  # for finding the routes of all requests
MAX_ROWS = 50  # in each table of the report
MAX_ADDRESSES = 3  # shown for a route
MIN_COVERAGE = 80  # percent; below it rules for methods would not be reliable

_READING = frozenset(("GET", "HEAD", "OPTIONS"))
_CHUNK = 4 * 1024 * 1024
_LINE = re.compile(
    r'^(\S+) \S+ .*?\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\] "([A-Z]{1,20}) ((?:[^"\\ ]|\\.)+)(?: [^"]*)?" (\d{3}) '
)
_ESCAPE = re.compile(r"\\x([0-9A-Fa-f]{2})")
_BAD_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")


class TooSlow(Exception):
    """Comparing takes too long, because of the profile or of the paths in the log."""


@dataclass(frozen=True, slots=True)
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
        target = re.sub(r"^[^/?#]*", "", rest)
        if target.startswith("#"):
            return None
    raw = re.split(r"[?#]", target, maxsplit=1)[0] or "/"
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


type GroupKey = tuple[str, str, str, str]  # host, path, attack type, parameter


@dataclass
class _Node:
    fixed: dict[str, _Node] = field(default_factory=dict)
    globs: dict[tuple[str, ...], _Node] = field(default_factory=dict)  # a part with {name}
    stars: dict[tuple[str, ...], _Node] = field(default_factory=dict)  # a part with {name*}: before and after it
    routes: list[Route] = field(default_factory=list)


def _vague(route: Route) -> tuple[int, int, int, str]:
    """Sorts the route that says most about a path first."""
    return route.path.count("*}"), route.path.count("{"), -len(route.path), route.path


class Matcher:
    """Finds the routes of a profile that a path belongs to, under every prefix the service has.
    `prefix` is where this installation runs the service, the profile's are part of the service.
    Raises TooSlow once `seconds` are over: the profile and the paths both come from outside."""

    def __init__(self, profile: Profile, prefix: str = "", seconds: float = REPORT_SECONDS) -> None:
        self._fold: Callable[[str], str] = str if profile.case_sensitive else str.casefold
        self._outer = self._fold(prefix)
        self._prefixes = tuple(dict.fromkeys(self._fold(p) for p in profile.prefixes))
        self._deadline = time.monotonic() + seconds
        self._root = _Node()
        for route in profile.routes:
            node = self._root
            for part in self._fold(route.path)[1:].split("/"):
                pieces = tuple(PLACE.split(part))
                if len(pieces) == 1:
                    node = node.fixed.setdefault(part, _Node())
                else:
                    node = (node.stars if "*}" in part else node.globs).setdefault(pieces, _Node())
            node.routes.append(route)
        self._cache: dict[str, tuple[Route, ...]] = {}

    def find(self, path: str) -> tuple[Route, ...]:
        """All routes a normalized path fits, whatever comes first in the service; the one that says
        most about the path first."""
        found = self._cache.get(path)
        if found is None:
            forms = self._forms(self._fold(path))
            routes = self._walk(forms)
            if all("*}" in route.path for route in routes):  # with or without the slash at the end
                routes += self._walk([form[:-1] if form.endswith("/") else form + "/" for form in forms if form != "/"])
            found = tuple(sorted(dict.fromkeys(routes), key=_vague))
            self._cache[path] = found
        return found

    def _forms(self, path: str) -> list[str]:
        """The path as the profile may write it: without the prefix of this installation, and with each
        prefix of the service in the place of the one it has."""
        forms = {path: None}
        for text in (path, without(self._outer, path)):
            if text is None:
                continue
            forms[text] = None
            for prefix in self._prefixes:
                rest = without(prefix, text)
                if rest is not None:
                    forms[rest] = None
                    forms.update(dict.fromkeys(other + rest for other in self._prefixes))
        return list(forms)

    def _walk(self, paths: Iterable[str]) -> list[Route]:
        return [route for path in paths for route in self._routes(path[1:].split("/"))]

    def _routes(self, parts: list[str]) -> Iterator[Route]:
        """Reads the path once, part by part, and keeps every place in the tree it may be at."""
        nodes = {id(self._root): self._root}
        inside: dict[int, tuple[str, _Node]] = {}  # begun with {name*}: what has to follow it, and the node then
        for part in parts:
            if time.monotonic() > self._deadline:
                raise TooSlow
            ended = [child for after, child in inside.values() if part.endswith(after)]
            for node in nodes.values():
                if part in node.fixed:
                    ended.append(node.fixed[part])
                ended += [child for pieces, child in node.globs.items() if _glob(pieces, part)]
                for (before, after), child in node.stars.items():
                    if part.startswith(before):
                        inside[id(child)] = (after, child)
                        if len(part) > len(before) + len(after) and part.endswith(after):
                            ended.append(child)
            nodes = {id(node): node for node in ended}
            if not nodes and not inside:
                return
        for node in nodes.values():
            yield from node.routes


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
        return Request(ip, _agent_time(when), method, path, int(status))
    except (ValueError, OverflowError):
        return None


@lru_cache(maxsize=4096)
def _agent_time(when: str) -> str:
    return to_agent_ts(datetime.strptime(when, "%d/%b/%Y:%H:%M:%S %z"))


def log_files(directory: str, site: str) -> list[str]:
    """The access log of a site and its rotated files, the newest first."""
    base = site + LOG_SUFFIX
    pattern = re.compile(re.escape(base) + r"(?:\.([0-9]+)|-([0-9]+(?:[-_.][0-9]+)*))?(?:\.gz)?")
    found = []
    with os.scandir(directory) as entries:
        for entry in entries:
            match = pattern.fullmatch(entry.name)
            if not match or not entry.is_file(follow_symlinks=False):
                continue
            try:
                changed = entry.stat().st_mtime
            except FileNotFoundError:
                continue  # rotated since the listing
            # with the same time, .1 is newer than .2, and a later date than an earlier one
            found.append((entry.name == base, changed, -int(match[1] or 0), match[2] or "", entry.path))
    return [item[-1] for item in sorted(found, reverse=True)]


def read_requests(paths: Iterable[str], limit: int = MAX_LOG_BYTES) -> tuple[list[Request], int, bool]:
    """Requests of the newest `limit` bytes and MAX_REQUESTS lines, how many lines could not be read,
    and whether older lines were left out."""
    requests: list[Request] = []
    unread, left, cut = 0, MAX_REQUESTS, False
    for path in paths:
        if cut or limit <= 0 or left <= 0:
            return requests, unread, True
        try:
            with open(path, "rb") as fh:
                data, more = _tail(fh, path.endswith(".gz"), limit)
        except FileNotFoundError:
            continue  # rotated since the listing
        limit -= len(data)
        lines = data.splitlines()
        cut = more or len(lines) > left
        lines = lines[-left:]
        left -= len(lines)
        for line in lines:
            request = parse_request(line.decode("utf-8", "replace"))
            if request is not None:
                requests.append(request)
            elif line:
                unread += 1
    return requests, unread, cut


def _tail(fh: IO[bytes], compressed: bool, limit: int) -> tuple[bytes, bool]:
    """The last `limit` bytes from the start of a line on, and whether something came before them.
    Of a compressed file larger than MAX_UNPACKED, nothing."""
    if compressed:
        data, size = b"", 0
        with gzip.GzipFile(fileobj=fh) as unpacked:
            while chunk := unpacked.read(_CHUNK):
                size += len(chunk)
                if size > MAX_UNPACKED:
                    return b"", True
                data += chunk
                if len(data) > limit + _CHUNK:
                    data = data[-limit:]
        return (data[-limit:].partition(b"\n")[2], True) if size > limit else (data, False)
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
            "outside": sum(is_public(ip) for ip in self.addresses),
        }


def is_public(ip: str) -> bool:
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
    site: str = "",
    sources: Callable[[list[EventGroup]], Mapping[GroupKey, set[str]]] = lambda _: {},
    unread: int = 0,
    cut: bool = False,
) -> dict[str, Any]:
    """Plain values only: the report is stored as JSON. Raises TooSlow, see Matcher."""
    matcher = Matcher(profile, prefix)
    known: set[str] = set()
    broad: set[str] = set()
    unknown: Counter[str] = Counter()
    seen: set[str] = set()
    named: set[str] = set()  # of those with a fixed part, the one that says most about a path
    admin: dict[str, _Row] = {}  # by route
    admins: dict[str, _Row] = {}  # by address
    admin_routes: dict[str, set[str]] = {}  # address -> routes
    methods: dict[tuple[str, str], _Row] = {}
    writable: dict[tuple[str, str], set[str]] = {}  # (route, method) -> free-text fields
    for item in filter(is_free_text, profile.fields):
        if item.method not in _READING:
            writable.setdefault((item.path, item.method), set()).add(leaf(item.name).casefold())
    used: set[tuple[str, str]] = set()  # (route, field) something was sent to; the log does not say what
    for request in requests:
        routes = matcher.find(request.path)
        if request.ok:
            if not routes:
                unknown[request.path] += 1
            else:
                seen.update(route.path for route in routes)
                known.add(request.path)
                fixed = next((route.path for route in routes if has_fixed_part(route.path)), None)
                if fixed is None:
                    broad.add(request.path)
                else:
                    named.add(fixed)
        if request.status < 400:  # many services answer a form with a redirect
            target = next((route.path for route in routes if request.method in route.methods), "")
            used.update((target, name) for name in writable.get((target, request.method), ()))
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
    fields, fields_total, waiting = _fields(profile, matcher, events, prefix, site, sources)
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
        "admins_public": sum(is_public(ip) for ip in admins),
        "methods": _rows(methods, lambda key: {"method": key[0], "path": key[1]}),
        "methods_total": len(methods),
        "methods_requests": sum(row.requests for row in methods.values()),
        "methods_answered": sum(row.answered for row in methods.values()),
        "fields": fields,
        "fields_total": fields_total,
        "fields_waiting": waiting,
        # for the verdict
        "sources": profile.sources,
        "named": len(named),
        "nameable": sum(has_fixed_part(route.path) for route in profile.routes),
        "free_fields": len({(path, name) for (path, _method), names in writable.items() for name in names}),
        "fields_used": len(used),
        "contradicted": len(
            {path for (method, path), row in methods.items() if row.answered and method not in ("HEAD", "OPTIONS")}
        ),
    }


def _rows[K](rows: dict[K, _Row], name: Callable[[K], dict[str, str]]) -> list[dict[str, Any]]:
    """The rows with answered requests first: those are the ones that may have come from real users."""
    ordered = sorted(rows.items(), key=lambda item: (-item[1].answered, -item[1].requests, str(item[0])))
    return [{**name(key), **row.facts()} for key, row in ordered[:MAX_ROWS]]


def _fields(
    profile: Profile,
    matcher: Matcher,
    events: list[EventGroup],
    prefix: str,
    site: str,
    sources: Callable[[list[EventGroup]], Mapping[GroupKey, set[str]]],
) -> tuple[list[dict[str, Any]], int, int]:
    """Free-text fields with events, by the name the agent reported, the first MAX_ROWS of them; how
    many there are; and how many fields of the profile have no event. Only an event makes a field worth
    an exception, so those are just counted."""
    candidates = free_text(profile)
    found: dict[tuple[str, str], list[EventGroup]] = {}
    for group in events:
        path = normalize(group.path) if group.matched_parameter else None
        if path is None:
            continue
        name = leaf(group.matched_parameter).casefold()
        # only the route that says most about the path: a wide one next to it would open more than needed
        route = next((r.path for r in matcher.find(path) if (r.path, name) in candidates), None)
        if route is not None:
            found.setdefault((route, group.matched_parameter), []).append(group)
    ordered = sorted(found.items(), key=lambda item: -sum(group.count for group in item[1]))
    deadline = time.monotonic() + REPORT_SECONDS
    offers = []
    for (route, param), groups in ordered[:MAX_ROWS]:
        offer = Offer(route, param, candidates[route, leaf(param).casefold()].type)
        if time.monotonic() + CHECK_SECONDS < deadline:  # else only the review page checks it
            offer = make_offer(profile, prefix, site, route, param, events)
        offers.append((offer, list(offer.groups) or groups))  # the same events as on the review page
    seen = sources([group for _, groups in offers for group in groups])
    rows = []
    for offer, groups in offers:
        keys = [(g.host, g.path, g.incident_type, g.matched_parameter) for g in groups]
        ips = sorted(set().union(*(seen.get(key, set()) for key in keys)), key=lambda ip: (not is_public(ip), ip))
        rows.append(
            {
                "path": offer.route,
                "param": offer.param,
                "type": offer.type,
                "events": sum(group.count for group in groups),
                "attack_types": sorted({t.strip() for g in groups for t in g.incident_type.split(",") if t.strip()}),
                "addresses": len(ips),
                "examples": ips[:MAX_ADDRESSES],
                "outside": sum(map(is_public, ips)),
                "hosts": list(dict.fromkeys(group.host for group in groups)),
                "urls": list(offer.urls),
                "refused": offer.refused,
            }
        )
    with_events = {(route, leaf(param).casefold()) for route, param in found}
    return rows, len(found), len(candidates) - len(with_events)
