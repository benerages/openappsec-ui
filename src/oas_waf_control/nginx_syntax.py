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


# with these a place may do something else than its try_files says, or nobody knows what
_OTHERWISE = re.compile(r"include|rewrite|if|error_page|.*_pass|.*by_lua.*|js_content|perl")


def always_returns(block: Sequence[Statement], server: Sequence[Statement]) -> bool:
    """Whether a `try_files` finds no file here and leads to a fixed answer, whatever is asked for. A `return` alone
    comes before nginx asks the agent, and one behind `try_files /none @name;` after it. `server`: the server block with
    the named locations. A file counts as missing if its name has no variable and no dot, and is no folder."""
    tries = [s.values[1:] for s in block if s.values[0] == "try_files"]
    if len(tries) != 1 or len(tries[0]) < 2 or any(_OTHERWISE.fullmatch(s.values[0]) for s in block):
        return False
    *files, last = tries[0]
    if any("$" in file or file.endswith("/") or "." in file.rpartition("/")[2] for file in files):
        return False
    if last.startswith("="):
        return True
    named = next((s.children for s in server if s.values == ["location", last]), [])
    words = [s.values[0] for s in named]
    return last.startswith("@") and "return" in words and not any(map(_OTHERWISE.fullmatch, words))


def marks_default(listen: Sequence[str]) -> bool:
    """Whether the words of a listen directive make its server block the default. nginx knows two."""
    return any(word in ("default_server", "default") for word in listen[2:])
