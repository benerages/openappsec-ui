"""The custom directives of a site together with the files they include: what is set there, and
taking directives out of it."""

from __future__ import annotations

import os
import posixpath
import textwrap
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, replace

from .config import Settings
from .errors import ChangeRefused
from .nginx_syntax import ParseError, Statement, parse
from .textfiles import read_file

MAX_SNIPPET = 1024 * 1024  # bytes; no configuration is larger
ACCESS_RULES = ("allow", "deny", "satisfy")


def normalize_custom_config(text: str) -> str:
    """Normalize CRLF to LF and trim outer blank lines while preserving inner indentation."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    start = 0
    end = len(lines)
    while start < end and not lines[start].strip():
        start += 1
    while end > start and not lines[end - 1].strip():
        end -= 1
    return "\n".join(lines[start:end])


def without(text: str, start: int, end: int, removed: Sequence[Statement]) -> str:
    """text[start:end] without these statements, and without the lines that leaves empty."""
    gap = "\x00"
    parts, at = [], start
    for s in sorted(removed, key=lambda s: s.start):
        parts += [text[at : s.start], gap]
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


def _text_in(argument: str, own_dir: str, nginx_dir: str) -> str | None:
    """`own_dir`: where the UI has the folder that is `nginx_dir` for nginx, "" for nowhere."""
    directory, name = posixpath.split(posixpath.normpath(argument))
    root = posixpath.normpath(nginx_dir) if own_dir else ""
    # nginx takes a relative path from the folder of nginx.conf, which the UI does not know
    same = directory == root if argument.startswith("/") else bool(directory) and root.endswith("/" + directory)
    if not root or not same or any(c in argument for c in "*?[$\0"):
        return None
    text = read_file(os.path.join(own_dir, name), MAX_SNIPPET)
    return None if text is None or "\0" in text else normalize_custom_config(text)


def included_text(argument: str, settings: Settings) -> str | None:
    """The text of an included file, if it is a file in OAS_CONTROL_PROXY_ACCESS_DIR. None for any other, for a
    link and for a pattern: the UI does not know what nginx reads there."""
    return _text_in(argument, settings.proxy_access_dir, settings.proxy_access_path)


def visible_text(argument: str, settings: Settings) -> str | None:
    """The same, also for a file in OAS_CONTROL_PROXY_EXTRA_CONF_DIR."""
    text = included_text(argument, settings)
    return _text_in(argument, settings.proxy_extra_conf_dir, settings.proxy_extra_conf_path) if text is None else text


def expanded(
    statements: Sequence[Statement],
    settings: Settings,
    seen: tuple[str, ...] = (),
    read: Callable[[str, Settings], str | None] = included_text,
) -> list[Statement]:
    """These directives, also those in blocks inside, with the lines of included files in their place as
    far as the UI can read them. Their places in the text are not meaningful."""
    result = []
    for s in statements:
        if s.body is not None:
            result.append(replace(s, children=expanded(s.children, settings, seen, read)))
            continue
        if s.values[0] == "include" and len(s.values) == 2 and s.values[1] not in seen:
            inner = read(s.values[1], settings)
            try:
                if inner is not None:
                    result += expanded(parse(inner), settings, (*seen, s.values[1]), read)
                    continue
            except ParseError:
                pass
        result.append(s)
    return result


@dataclass
class Found:
    statement: Statement
    file: str  # the included file it stands in, "" for the site itself

    @property
    def values(self) -> list[str]:
        return self.statement.values


class SiteText:
    """The directives of one block: its own lines and, in their place, those of included files.
    Directives in blocks inside do not count. `unreadable`: includes the UI cannot look into."""

    def __init__(self, text: str, settings: Settings) -> None:
        self.text, self.settings = text, settings
        self.unreadable: list[str] = []
        self.found = list(self._collect(text, "", ()))

    def _collect(self, text: str, file: str, seen: tuple[str, ...]) -> Iterator[Found]:
        for s in parse(text):
            if s.body is not None:
                continue
            if s.values[0] != "include" or len(s.values) != 2:
                yield Found(s, file)
                continue
            inner = None if s.values[1] in seen else included_text(s.values[1], self.settings)
            try:
                found = None if inner is None else list(self._collect(inner, s.values[1], (*seen, s.values[1])))
            except ParseError:
                found = None
            if found is None:
                self.unreadable.append(s.values[1])
            else:
                yield from found

    def named(self, *names: str) -> list[Found]:
        return [f for f in self.found if f.values[0] in names]

    def take_out(self, unwanted: Callable[[Statement], bool]) -> str:
        """The text without these directives. An include that has one is replaced by its other lines."""
        text = self.text
        for _depth in range(20):  # files that include files
            before = text
            for s in reversed(parse(text)):  # from the end, so that the places of the others stay right
                if s.body is not None or s.values[0] != "include" or len(s.values) != 2:
                    continue
                inner = included_text(s.values[1], self.settings)
                if inner is None:
                    continue
                found = SiteText(inner, self.settings).found
                if not any(unwanted(f.statement) for f in found):
                    continue
                if any(f.values[0] in ACCESS_RULES for f in found) or _has(ACCESS_RULES, parse(inner)):
                    raise ChangeRefused(
                        f"{s.values[1]} sets this option and also has access rules, so the UI does not "
                        "copy its lines into the site; take the directive out of that file"
                    )
                text = _replaced(text, s, inner)
            if text == before:
                break
        else:
            raise ChangeRefused("the files this site includes are nested too deeply to take the directive out of them")
        removed = [s for s in parse(text) if s.body is None and unwanted(s)]
        return without(text, 0, len(text), removed) if removed else text


def _has(names: Sequence[str], statements: Sequence[Statement]) -> bool:
    """Whether one of these directives stands here or in a block inside."""
    return any(s.values[0] in names or _has(names, s.children) for s in statements)


def _replaced(text: str, include: Statement, inner: str) -> str:
    line = text[text.rfind("\n", 0, include.start) + 1 : include.start]
    indent = line[: len(line) - len(line.lstrip())]
    rest = text[include.end :]
    if rest.split("\n", 1)[0].strip():  # the last line of the file may be a comment
        rest = "\n" + indent + rest.lstrip(" \t")
    return (
        text[: include.start]
        + textwrap.indent(f"# copied from {include.values[1]}\n{inner}", indent).removeprefix(indent)
        + rest
    )
