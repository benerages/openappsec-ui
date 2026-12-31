"""Which sites a question of Control tells something about, by the files of nginx.

On another port nginx would give the question to its default site there, whose answer says nothing about this one. And
if nginx answers the path by itself although the site passes other requests on, the service was not asked. A site with
several names is asked under the first one whose server blocks pass the path on."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

import regex

from .config import Settings
from .nginx_syntax import ParseError, Statement, always_returns, parse
from .site_text import expanded

PASSES = frozenset({"proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass"})
# what stands between a question and the service. FILES: the start page comes from files. It is asked all the same.
ELSEWHERE, BY_NGINX, FILES, SIGN_IN = "elsewhere", "by-nginx", "files", "sign-in"
_PORTS = {"https": 443, "http": 80}
# with these a location can hand a request on, or nobody knows what it does
_HANDS_ON = re.compile(r".*_pass|include|rewrite|if|.*by_lua.*|js_content|perl")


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


def _kind(location: Statement) -> tuple[str, str]:
    """How it compares and with what. nginx takes "~x" for "~ x" too."""
    if len(location.values) > 2:
        return location.values[1], location.values[2]
    found = re.match(r"(~\*|\^~|~|=|)(.*)", location.values[1], re.DOTALL)
    assert found is not None  # it fits every text
    return found[1], found[2]


@dataclass(frozen=True)
class _Place:
    """What nginx takes for a path. `around`: the blocks from the server block to the location, if it is in one."""

    around: tuple[Sequence[Statement], ...]
    is_sure: bool = True
    is_final: bool = False  # no pattern further out comes before it

    @property
    def is_location(self) -> bool:
        return len(self.around) > 1

    def said(self, word: str) -> list[list[str]]:
        """What the nearest block with this directive says, for those that nginx hands down."""
        for block in reversed(self.around):
            if found := [s.values[1:] for s in block if s.values[0] == word]:
                return found
        return []


def _place(around: tuple[Sequence[Statement], ...], path: str) -> _Place:
    """In the order of nginx: the longest place that the path begins with, what is inside of it, then the patterns."""
    block = around[-1]
    locations = [(*_kind(s), s.children) for s in block if s.values[0] == "location" and len(s.values) > 1]
    # an included file can hold a location that is nearer, but none is nearer to "/" than its own
    is_open = len(around) == 1 and _has(block, "include")
    best, length, before_patterns = None, 0, False
    for kind, place, inside in locations:
        if kind == "=" and place == path:
            return _Place((*around, inside), is_final=True)
        if kind in ("", "^~") and place[:1] == "/" and path.startswith(place) and len(place) > length:
            best, length, before_patterns = inside, len(place), kind == "^~"
    if best is None:
        found = _Place(around, not is_open)
    else:
        inner = _place((*around, best), path)
        found = _Place(inner.around, inner.is_sure and (path == "/" or not is_open), inner.is_final)
    if found.is_final or before_patterns:
        return found
    for kind, place, inside in locations:
        if kind not in ("~", "~*"):
            continue
        try:
            fits = regex.search(place, path, regex.IGNORECASE if kind == "~*" else 0, timeout=0.05)
        except (regex.error, TimeoutError):  # nginx reads it with PCRE
            return _Place(found.around, False)
        if fits:
            inner = _place((*around, inside), path)
            return _Place(inner.around, inner.is_sure, True)
    return found


def _is_from_files(place: _Place, path: str, seen: frozenset[str]) -> bool:
    """Whether nginx surely answers this path with a file, also if it looks for another one there."""
    server, block = place.around[0], [s for s in place.around[-1] if s.values[0] != "location"]
    if any(_HANDS_ON.fullmatch(s.values[0]) for s in block if place.is_location or s.body is None):
        return False
    if _has(server, "rewrite") or any(_has(s.children, "rewrite") for s in server if s.values[0] == "if"):
        return False  # it comes before the locations
    tries = next((s.values[1:] for s in block if s.values[0] == "try_files"), [])
    targets = [words[-1] for words in place.said("error_page") if words] + tries[-1:]
    index = [word for words in place.said("index") for word in words] or ["index.html"]
    folders = [path] if path.endswith("/") else []
    if "$uri/" in tries[:-1] and not folders and path.rpartition("/")[2] not in index:  # else nginx found that file
        folders = [f"{path}/"]
    targets += [word if word.startswith("/") else folder + word for folder in folders for word in index]
    for target in targets:
        if target.startswith("=") or target.startswith(("http://", "https://")):
            continue
        if target.startswith("@"):
            named = next((s.children for s in server if s.values == ["location", target]), None)
            if named is None:
                return False
            if target not in seen and not _by_itself(_Place((server, named)), path, seen | {target}):
                return False
            continue
        target = path if target == "$uri" else target.partition("?")[0]
        if "$" in target or not target.startswith("/"):
            return False
        if target not in seen and not _by_itself(_place((server,), target), target, seen | {target}):
            return False
    return True


def _by_itself(place: _Place, path: str, seen: frozenset[str]) -> bool:
    if len(seen) > 9:  # nginx gives up after ten as well
        return False
    return place.is_sure and (_has(place.around[-1], "return") or _is_from_files(place, path, seen))


def _answers_itself(server: Sequence[Statement], path: str) -> str:
    """BY_NGINX if nginx answers this path without the service, as far as that is sure. FILES if it does so with files
    that a location has for the start page."""
    if _has(server, "return"):
        return BY_NGINX
    place = _place((server,), path)
    if not _by_itself(place, path, frozenset({path})):
        return ""
    is_fixed = _has(place.around[-1], "return") or always_returns(place.around[-1], server)
    is_start = path == "/" and place.is_location and not is_fixed
    return FILES if is_start else BY_NGINX


def _asks_for_sign_in(server: Sequence[Statement], path: str) -> bool:
    """Whether nginx can ask for a sign-in before it passes this path on."""
    place = _place((server,), path)
    return any(said and said[0] != ["off"] for said in (place.said("auth_request"), place.said("auth_basic")))


Servers = Mapping[str, Sequence[Sequence[Statement]]]


def servers_of(texts: Iterable[str], settings: Settings) -> Servers:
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
    if any(_passes_on(server) for server in servers):
        alone = [_answers_itself(server, path) for server in there]
        if all(alone):
            return FILES if FILES in alone else BY_NGINX
    return SIGN_IN if any(_asks_for_sign_in(server, path) for server in there) else ""


def asked(servers: Servers, names: Sequence[str], path: str, address: str) -> tuple[str, str]:
    """The name under which a site is asked for this path at this address of nginx, and what is in the way there:
    ELSEWHERE and BY_NGINX if no name is worth a question, FILES, SIGN_IN, or "" for nothing. `names`: the plain ones of
    one site, at least one. If any of them has an app, those that only redirect to it are left out."""
    blocks = {name: servers.get(name.lower(), ()) for name in names}
    with_app = [name for name in names if any(_passes_on(server) for server in blocks[name])]
    # a file that cannot be read says nothing about its names
    found = [(name, _finding(blocks[name], path, address) if blocks[name] else "") for name in with_app or names]
    return next((one for one in found if one[1] not in (ELSEWHERE, BY_NGINX)), found[0])
