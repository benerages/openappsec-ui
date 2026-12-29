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
_POSITIONS = frozenset("AzbB<>")  # they stand between signs, so not in square brackets
_ESCAPES = _CLASS_ESCAPES | _POSITIONS | frozenset("aftnrvxuU")
_IN_BRACES = re.compile(r"\\[pPxuUb]\{[^}]*\}")
_REPEAT = re.compile(r"\{([0-9]+)(?:,([0-9]*))?\}")
_NAME = re.compile(r"\(\?P?<([A-Za-z_][^>]*)>")
_GROUP = re.compile(r"\(\?(?:[imsuUR-]+[:)]|:|P?<[A-Za-z_][A-Za-z0-9_.\[\]]*>)")

# In \p{...}: kinds of signs, scripts and a few more, without the signs that do not count in them. The agent
# knows more scripts than these.
_PROPERTY = re.compile(r"\\[pP](?:([A-Z])|\{([^}]*)\})")
_KINDS = frozenset(
    "l lu ll lt lc lm lo m mn mc me n nd nl no p pc pd ps pe pi pf po s sm sc sk so z zs zl zp c cc cf co cn "
    "letter uppercaseletter lowercaseletter titlecaseletter casedletter modifierletter otherletter mark "
    "nonspacingmark spacingmark enclosingmark number decimalnumber letternumber othernumber digit punctuation punct "
    "connectorpunctuation dashpunctuation openpunctuation closepunctuation initialpunctuation finalpunctuation "
    "otherpunctuation symbol mathsymbol currencysymbol modifiersymbol othersymbol separator spaceseparator "
    "lineseparator paragraphseparator other control format privateuse unassigned".split()
)
_SCRIPTS = frozenset(
    "latin greek cyrillic armenian hebrew arabic syriac thaana devanagari bengali gurmukhi gujarati oriya tamil "
    "telugu kannada malayalam sinhala thai lao tibetan myanmar georgian hangul ethiopic cherokee khmer mongolian "
    "hiragana katakana bopomofo han yi common inherited".split()
)
_MORE = frozenset("alphabetic uppercase lowercase whitespace any ascii assigned emoji".split())

# How much of the size that the agent allows one part takes at most, measured with the agent. With letters
# beyond ASCII, a class holds many ranges.
_PLAIN, _PLAIN_UNICODE = 1 / 8000, 1 / 1000
_DIGITS_UNICODE, _WORDS_UNICODE = 1 / 80, 1 / 18
_UNICODE = re.compile(r"\\[pP]|[^\x00-\x7f]|\(\?[a-zA-Z]*u")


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
    names = _NAME.findall(rest)
    if len(names) != len(set(names)):
        return "two groups have the same name"
    return "it is too large. Repeat less: each {100} counts as a hundred parts" if _size(rest) > 1 else ""


def _size(pattern: str) -> float:
    """About how much of the size that the agent allows the pattern has once its repetitions are written out."""
    unicode = _UNICODE.search(pattern) is not None
    groups, last = [0.0], 0.0
    at = 0
    while at < len(pattern):
        sign, length = pattern[at], 1
        if sign == "(":
            groups.append(0.0)
            last = 0.0
        elif sign == ")" and len(groups) > 1:
            last = groups.pop()
            groups[-1] += last
        elif found := _REPEAT.match(pattern, at):
            length = len(found[0])
            more = last * (max(int(n) for n in found.groups() if n) - 1)
            groups[-1] += max(more, 0.0)
            last += max(more, 0.0)
        elif sign not in "*+?|^$":
            if sign == "\\":
                length = _escape(pattern, at)[0]
            elif sign == "[":
                length = _brackets(pattern, at)[0]
            last = _part(pattern[at : at + length], unicode)
            groups[-1] += last
        at += length
    return sum(groups)


def _part(text: str, unicode: bool) -> float:
    if not unicode or text != "." and re.fullmatch(r"\\?[^\w\[]|\w", text):  # one sign
        return _PLAIN
    if re.search(r"\\[pPwW]", text):
        return _WORDS_UNICODE
    return _DIGITS_UNICODE if re.search(r"\\[dD]", text) else _PLAIN_UNICODE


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
    if sign in ("p", "P"):
        found = _PROPERTY.match(text, at)
        if found and _knows(found[1] or found[2]):
            return len(found[0]), ""
        return (
            2,
            f"the agent does not know the property “{text[at : at + 12]}”. Write one such as \\p{{L}}, \\p{{Greek}}",
        )
    if found := _IN_BRACES.match(text, at):
        return len(found[0]), ""
    if sign.isdigit():
        return 2, "it refers to a group, which the agent cannot do. Write each text that is meant, such as aa|bb"
    if sign and (not sign.isascii() or (sign.isalpha() and sign not in _ESCAPES)):
        return 2, f"the agent does not know \\{sign}"
    return 2, ""


def _knows(name: str) -> bool:
    kind, sign, name = re.sub(r"[\s_-]", "", name.lower()).rpartition("=" if "=" in name else ":")
    if not sign:
        return name in _KINDS | _SCRIPTS | _MORE
    return name in {"gc": _KINDS, "generalcategory": _KINDS, "sc": _SCRIPTS, "script": _SCRIPTS}.get(kind, ())


def _group(text: str, at: int) -> str:
    if text.startswith(("(?=", "(?!", "(?<=", "(?<!"), at):
        return _LOOKS
    if text.startswith("(?>", at):
        return "the agent does not know “(?>”. Write (?: instead"
    if re.match(r"\(\?[a-zA-Z-]*x[a-zA-Z-]*[:)]", text[at:]):
        return "the mode x, which leaves out blanks and comments, cannot be used here"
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
        if not why and text[at + 1 : at + 2] in _POSITIONS:
            why = f"\\{text[at + 1]} cannot stand in square brackets"
        return length, text[at + 1 : at + 2] in _CLASS_ESCAPES, why
    if named := re.compile(r"\[:\^?[a-z]+:\]").match(text, at):
        return len(named[0]), True, ""
    return 1, False, ""
