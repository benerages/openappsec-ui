"""What nginx files of versions before 1.0.0 have, and the same for today's module and UI.

nginx does not start with a directive that its module does not know, so all files have to change together."""

from __future__ import annotations

import re
from collections.abc import Sequence

from .. import before_1_0
from ..nginx_syntax import ParseError, Statement, parse
from .model import MAP_VARIABLE

_ATTACHMENT, _ENGINE = "cp-nano-nginx-attachment", "waf_engine"
_GONE = ("ngx_cp_async_mode", "cp_worker_processes", "waf_observer", "waf_observer_socket")
OLD_DIRECTIVES = (_ATTACHMENT, _ENGINE, *_GONE)


def _names(statements: Sequence[Statement]) -> set[str]:
    return {s.values[0] for s in statements}.union(*(_names(s.children) for s in statements))


def outdated(text: str) -> list[str]:
    """What the file has that nginx or the UI does not know any more."""
    try:
        found = _names(parse(text))
    except ParseError:
        found = set()  # nginx does not read it either
    names = [name for name in OLD_DIRECTIVES if name in found]
    if before_1_0.MAP_VARIABLE in text:
        names.append(before_1_0.MAP_VARIABLE)
    if text.startswith(before_1_0.MARKER):
        names.append("the form of an earlier version")
    return names


def converted(text: str) -> str:
    """The text with today's directives. Requests that an agent examined are examined, and others are not. A
    ParseError if it cannot be read."""
    edits: list[tuple[int, int, str]] = []

    def walk(statements: Sequence[Statement], was_off: bool) -> None:
        own = {s.values[0]: s for s in statements if s.body is None and len(s.values) == 2}
        said = own[_ATTACHMENT].values[1].lower() if _ATTACHMENT in own else ""
        is_off = said == "off" or (was_off and said != "on")
        new = ""
        if "waf" not in own and (said or (_ENGINE in own and not is_off)):
            new = "waf off;" if is_off else "waf on;"
        for s in statements:
            if s.body is not None:
                walk(s.children, is_off)
            elif s.values[0] in OLD_DIRECTIVES:
                keeps = s.values[0] in (_ATTACHMENT, _ENGINE)  # the first of the two becomes the new one
                edits.append((s.start, s.end, new if keeps else ""))
                new = "" if keeps else new

    walk(parse(text), False)
    for start, end, new in reversed(edits):
        text = _replaced(text, start, end, new)
    return text.replace(before_1_0.MAP_VARIABLE, MAP_VARIABLE)


def _replaced(text: str, start: int, end: int, new: str) -> str:
    if new:
        return text[:start] + new + text[end:]
    first = text.rfind("\n", 0, start) + 1
    last = text.find("\n", end)
    last = len(text) if last < 0 else last + 1
    # a line that has nothing else goes, also with a comment behind the directive
    if not text[first:start].strip() and re.fullmatch(r"[ \t\r]*(?:#[^\n]*)?\n?", text[end:last]):
        return text[:first] + text[last:]
    return text[:start] + text[end:].lstrip(" \t")


def silent(text: str) -> bool:
    """Whether a server block passes requests on and neither it nor the file around it says whether the agent
    examines them."""
    return bool(_silent_servers(text))


def switched_on(text: str) -> str:
    """The text with "waf on;" in each of those server blocks."""
    for server in reversed(_silent_servers(text)):
        assert server.body is not None  # only blocks were taken
        start = server.body[0]
        first = server.children[0].start
        indent = re.search(r"[ \t]*$", text[:first])
        space = "\n" + (indent[0] if indent else "    ") if "\n" in text[start:first] else " "
        text = text[:start] + space + "waf on;" + text[start:]
    return text


_PASS = ("proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass")


def _silent_servers(text: str) -> list[Statement]:
    try:
        top = parse(text)
    except ParseError:
        return []
    if any(s.values[0] == "waf" for s in top):
        return []
    return [
        s
        for s in top
        if s.values[0] == "server"
        and s.children
        and _names(s.children) & set(_PASS)
        and "waf" not in _names(s.children)
    ]
