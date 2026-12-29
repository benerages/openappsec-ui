"""The blocks and directives of an nginx configuration, with their places in the text."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field

from .errors import ChangeRefused

# nginx configuration as nginx splits it: comments, quoted words, the marks ; { } and other words
TOKEN = re.compile(
    r"""#[^\n]*|"(?P<dq>(?:\\.|[^"\\])*)"|'(?P<sq>(?:\\.|[^'\\])*)'|(?P<mark>[;{}])"""
    r"""|(?P<word>(?:\\.|\$\{[^}]*\}|[^\s;{\\])+)""",
    re.DOTALL,
)


class ParseError(ChangeRefused):
    """Why a text has no such structure."""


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
    for m in TOKEN.finditer(text):
        if m["mark"] is None:
            if m.lastgroup:
                if current is None:
                    current = Statement([], [], m.start())
                current.words.append(m[0])
                current.values.append(m[m.lastgroup])
            continue
        if m["mark"] == "}":
            if current is not None or not stack:
                raise ParseError("its braces do not match")
            block = stack.pop()
            assert block.body is not None  # set when its "{" was read
            block.end, block.body = m.end(), (block.body[0], m.start())
            continue
        if current is None:
            raise ParseError(f"there is a “{m['mark']}” without a directive")
        (stack[-1].children if stack else top).append(current)
        if m["mark"] == "{":
            current.body = (m.end(), m.end())
            stack.append(current)
        else:
            current.end = m.end()
        current = None
    if current is not None or stack:
        raise ParseError("its last directive or block is not closed")
    return top


def marks_default(listen: Sequence[str]) -> bool:
    """Whether the words of a listen directive make its server block the default. nginx knows two."""
    return any(word in ("default_server", "default") for word in listen[2:])
