"""Which sites a question of Control tells something about, by the files of nginx.

On another port nginx would give the question to its default site there, whose answer says nothing about this one. And
if nginx answers the path by itself although the site passes other requests on, the service was not asked."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from urllib.parse import urlsplit

import regex

from .config import Settings
from .nginx_syntax import ParseError, Statement, parse
from .site_text import expanded

PASSES = frozenset({"proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass"})
ELSEWHERE, BY_NGINX, SIGN_IN = "elsewhere", "by-nginx", "sign-in"  # what stands between a question and the service
_PORTS = {"https": 443, "http": 80}


def _passes_on(statements: Iterable[Statement]) -> bool:
    return any(s.values[0] in PASSES or _passes_on(s.children) for s in statements)


def _has(statements: Iterable[Statement], word: str) -> bool:
    return any(s.values[0] == word for s in statements)


def _listens(server: Sequence[Statement], port: int, tls: bool) -> bool:
    """Also if a file that is included there and cannot be read may say where."""
    listens = [s.values[1:] for s in server if s.values[0] == "listen" and len(s.values) > 1]
    if not listens:
        return _has(server, "include") or (port == 80 and not tls)
    for address, *words in listens:
        if address.startswith("unix:") or "quic" in words:
            continue
        last = address.rpartition(":")[2] if not address.endswith("]") else ""
        if int(last if last.isdecimal() else 80) == port and ("ssl" in words) == tls:
            return True
    return False


def _location(server: Sequence[Statement], path: str) -> tuple[Statement | None, bool]:
    """The location that nginx takes for this path, and whether that is sure."""
    locations = [s for s in server if s.values[0] == "location" and len(s.values) > 1]
    best, length = None, 0
    for s in locations:
        kind, place = s.values[1] if len(s.values) == 3 else "", s.values[-1]
        if kind == "=" and place == path:
            return s, True
        if kind in ("", "^~") and place[:1] == "/" and path.startswith(place) and len(place) > length:
            best, length = s, len(place)
    if best is None or best.values[1] != "^~":
        for s in locations:
            if s.values[1] not in ("~", "~*") or len(s.values) != 3:
                continue
            try:
                if regex.search(s.values[2], path, regex.IGNORECASE if s.values[1] == "~*" else 0, timeout=0.05):
                    return s, True
            except (regex.error, TimeoutError):  # nginx reads it with PCRE
                return best, False
    if best is not None:
        # an included file can hold a location that is nearer, but none is nearer to "/" than its own
        return best, path == "/" or not _has(server, "include")
    return None, not _has(server, "include") and not any(s.values[1].startswith("~") for s in locations)


def _answers_itself(server: Sequence[Statement], path: str) -> bool:
    """Whether nginx answers this path without the service, as far as that is sure."""
    if _has(server, "return"):
        return True
    found, is_sure = _location(server, path)
    if found is not None:
        return is_sure and _has(found.children, "return")
    return is_sure and not _passes_on(s for s in server if s.body is None)


def _asks_for_sign_in(server: Sequence[Statement], path: str) -> bool:
    """Whether nginx can ask for a sign-in before it passes this path on."""
    found, _is_sure = _location(server, path)
    for word in ("auth_request", "auth_basic"):
        said = [s.values[1:] for part in (found.children if found else (), server) for s in part if s.values[0] == word]
        if said and said[0] != ["off"]:
            return True
    return False


def _servers(texts: Iterable[str], settings: Settings) -> dict[str, list[list[Statement]]]:
    """The server blocks of each name, in lower case."""
    blocks: dict[str, list[list[Statement]]] = {}
    for text in texts:
        try:
            servers = [s.children for s in expanded(parse(text), settings) if s.values[0] == "server"]
        except ParseError:
            continue
        for server in servers:
            for name in {n.lower() for s in server if s.values[0] == "server_name" for n in s.values[1:]}:
                blocks.setdefault(name, []).append(server)
    return blocks


def _finding(servers: Sequence[Sequence[Statement]], path: str, address: str) -> str:
    url = urlsplit(address)
    port, tls = url.port or _PORTS[url.scheme], url.scheme == "https"
    there = [server for server in servers if _listens(server, port, tls)]
    if not there:
        return ELSEWHERE
    if any(_passes_on(server) for server in servers) and all(_answers_itself(server, path) for server in there):
        return BY_NGINX
    return SIGN_IN if any(_asks_for_sign_in(server, path) for server in there) else ""


def tell_nothing(texts: Iterable[str], address: str, settings: Settings, paths: Mapping[str, str]) -> set[str]:
    """The names in these files, in lower case, that are not worth a question at this address of nginx. `paths`: what
    some of them are asked for instead of "/"."""
    return {
        name
        for name, servers in _servers(texts, settings).items()
        if _finding(servers, paths.get(name, "/"), address) in (ELSEWHERE, BY_NGINX)
    }


def about(name: str, path: str, texts: Iterable[str], address: str, settings: Settings) -> str:
    """What nginx does with a question to this site: ELSEWHERE, BY_NGINX, SIGN_IN, or "" for nothing in the way."""
    servers = _servers(texts, settings).get(name.lower())
    return _finding(servers, path, address) if servers else ""
