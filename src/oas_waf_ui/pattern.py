"""What a pattern may hold so that oas-agent takes it.

One pattern that it cannot use makes the agent refuse the whole policy, so the UI refuses it before. The agent
matches in one pass over the text: it looks neither ahead nor back and refers to no group."""

from __future__ import annotations

import re

# The one text that looks ahead and that the agent knows: the path must have nothing that servers read in
# different ways. The agent knows it as a whole, right behind the ^. It is written for the routes of a service.
PLAIN_PATH = r"(?!.*(?:^|/)\.{1,2}(?:/|$))(?!.*(?://|[;#\\]|%2[eEfF35]|%5[cC]|%3[bBfF]|%[01]|%7[fF]))"
MAX_LENGTH = 4096
MAX_REPEAT = 1000

_LOOKS = "it looks ahead or back, which the agent cannot do. Write what may stand there, such as [^/]+ for one part of a path"
_CLASS_ESCAPES = frozenset("dDsSwWpP")
_ESCAPES = _CLASS_ESCAPES | frozenset("aftnrvAzbBxuU")
_IN_BRACES = re.compile(r"\\[pPxuUb]\{[^}]*\}")
_REPEAT = re.compile(r"\{([0-9]+)(?:,([0-9]*))?\}")
_GROUP = re.compile(r"\(\?(?:[imsxuUR-]+[:)]|:|P?<[A-Za-z_][A-Za-z0-9_.\[\]]*>)")


def problem(pattern: str) -> str:
    """Why the agent refuses the pattern, "" if it takes it. That it is a regular expression at all is checked
    elsewhere."""
    if len(pattern) > MAX_LENGTH:
        return f"it is too long, at most {MAX_LENGTH} characters"
    rest = _without_plain_path(pattern)
    at = 0
    while at < len(rest):
        sign = rest[at]
        if sign == "\\":
            length, why = _escape(rest, at)
        elif sign == "[":
            length, why = _brackets(rest, at)
        elif rest.startswith("(?", at):
            length, why = 1, _group(rest, at)
        elif rest.startswith("{,", at):
            length, why = 1, "“{,3}” has two meanings. Write {0,3}"
        else:
            length, why = 1, ""
            if found := _REPEAT.match(rest, at):
                length = len(found[0])
                if any(int(n) > MAX_REPEAT for n in found.groups() if n):
                    why = f"a part may be repeated at most {MAX_REPEAT} times"
        if why:
            return why
        at += length
    return ""


def _without_plain_path(pattern: str) -> str:
    any_case, rest = ("(?i)", pattern[4:]) if pattern.startswith("(?i)") else ("", pattern)
    if not rest.startswith("^" + PLAIN_PATH):
        return pattern
    rest = "^" + rest[1 + len(PLAIN_PATH) :]
    return pattern if has_alternatives(rest) else any_case + rest


def has_alternatives(pattern: str) -> bool:
    """Whether the pattern has a "|" outside of groups."""
    depth = 0
    for part in re.findall(r"\\.|\[\^?\]?(?:\\.|[^\]\\])*\]|.", pattern, re.DOTALL):
        depth += (part == "(") - (part == ")")
        if part == "|" and depth == 0:
            return True
    return False


def _escape(text: str, at: int) -> tuple[int, str]:
    sign = text[at + 1 : at + 2]
    if found := _IN_BRACES.match(text, at):
        return len(found[0]), ""
    if sign.isdigit():
        return 2, "it refers to a group, which the agent cannot do. Write each text that is meant, such as aa|bb"
    if sign.isascii() and sign.isalpha() and sign not in _ESCAPES:
        return 2, f"the agent does not know \\{sign}"
    return 2, ""


def _group(text: str, at: int) -> str:
    if text.startswith(("(?=", "(?!", "(?<=", "(?<!"), at):
        return _LOOKS
    if text.startswith("(?>", at):
        return "the agent does not know “(?>”. Write (?: instead"
    return "" if _GROUP.match(text, at) else f"the agent does not know “{text[at : at + 4]}”"


def _brackets(text: str, at: int) -> tuple[int, str]:
    """The length of the part in square brackets."""
    start, first = at, True
    at += 2 if text.startswith("[^", at) else 1
    while at < len(text) and (first or text[at] != "]"):
        first = False
        length, is_class, why = _member(text, at)
        if why:
            return 1, why
        at += length
        if text.startswith("-", at) and not text.startswith("-]", at) and not is_class:
            length, is_class, why = _member(text, at + 1)
            if why or is_class:
                return 1, why or "a range in square brackets ends with a class. Write the - at the end"
            at += 1 + length
        elif text.startswith("-", at) and not text.startswith("-]", at):
            at += 1  # behind a class it stands for itself
    return at + 1 - start, ""


def _member(text: str, at: int) -> tuple[int, bool, str]:
    """Length, whether it is a class, and what is wrong."""
    if text[at : at + 1] == "\\":
        length, why = _escape(text, at)
        return length, text[at + 1 : at + 2] in _CLASS_ESCAPES, why
    if named := re.compile(r"\[:\^?[a-z]+:\]").match(text, at):
        return len(named[0]), True, ""
    return 1, False, ""
