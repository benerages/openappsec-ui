"""Which sites a question for "/" tells something about, by the files of nginx.

On another port nginx would give the question to its default site there, whose answer says nothing about this one. And
if nginx answers "/" by itself although the site passes other requests on, the service was not asked."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from urllib.parse import urlsplit

from .config import Settings
from .nginx_syntax import ParseError, Statement, parse
from .site_text import expanded

PASSES = frozenset({"proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass"})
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


def _answers_itself(server: Sequence[Statement]) -> bool:
    """Whether nginx answers "/" without the service, as far as that is sure."""
    if _has(server, "return"):
        return True
    locations = {tuple(s.values[1:]): s for s in server if s.values[0] == "location"}
    found = next((locations[key] for key in (("=", "/"), ("^~", "/"), ("/",)) if key in locations), None)
    if found is not None:
        return _has(found.children, "return")
    is_sure = not _has(server, "include") and not any(key[0].startswith("~") for key in locations if key)
    return is_sure and not _passes_on(s for s in server if s.body is None)


def tell_nothing(texts: Iterable[str], address: str, settings: Settings) -> set[str]:
    """The names in these files, in lower case, that are not worth a question at this address of nginx."""
    url = urlsplit(address)
    port, tls = url.port or _PORTS[url.scheme], url.scheme == "https"
    blocks: dict[str, list[list[Statement]]] = {}
    for text in texts:
        try:
            servers = [s.children for s in expanded(parse(text), settings) if s.values[0] == "server"]
        except ParseError:
            continue
        for server in servers:
            for name in {n.lower() for s in server if s.values[0] == "server_name" for n in s.values[1:]}:
                blocks.setdefault(name, []).append(server)
    found = set()
    for name, servers in blocks.items():
        there = [server for server in servers if _listens(server, port, tls)]
        has_service = any(_passes_on(server) for server in servers)
        if not there or (has_service and all(_answers_itself(server) for server in there)):
            found.add(name)
    return found
