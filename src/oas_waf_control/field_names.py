"""Names of parameters as oas-agent compares them with `paramName`, see docs/behaviour/exceptions.md there.

Besides the name itself it takes the one under which it learns: a number is `_num` in it, and the path of the request is
the name of the path itself and of a body without names."""

from __future__ import annotations

import re
import unicodedata

NUMBER = "_num"
_RUN = re.compile(r"[A-Za-z0-9]+")
_IS_NUMBER = re.compile(r"[0-9]+|[0-9A-Fa-f]{6,}")
# only where a number can stand: order_num is a name like any other, items[_num] is not
_STANDS_FOR_NUMBERS = re.compile(r"(?<![A-Za-z0-9])_num(?![A-Za-z0-9])", re.IGNORECASE)

# Signs of these kinds, and a few letters and marks, are drawn as nothing or like a blank.
_HIDDEN_KINDS = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
_HIDDEN = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\ufffd\U000e0100-\U000e01ef]"
)


def is_hidden(sign: str) -> bool:
    kind = unicodedata.category(sign)
    return kind in _HIDDEN_KINDS or kind == "Zs" and sign != " " or _HIDDEN.match(sign) is not None


def hidden_sign(text: str) -> str:
    """The first sign that cannot be seen, such as U+200B; empty if there is none."""
    return next((f"U+{ord(sign):04X}" for sign in text if is_hidden(sign)), "")


def visible(text: str) -> str:
    """The text with a number instead of each sign that cannot be seen."""
    return "".join(f"‹U+{ord(sign):04X}›" if is_hidden(sign) else sign for sign in text)


def normalised_name(name: str) -> str:
    return _RUN.sub(lambda run: NUMBER if _IS_NUMBER.fullmatch(run[0]) else run[0], name)


def normalised_path(path: str) -> str:
    """The name of a path, which has to be without the part after ?."""

    def one(segment: str) -> str:
        digits = segment.replace("-", "")
        is_number = re.fullmatch("[0-9A-Fa-f]+", digits) and re.search("[0-9]", digits)
        return NUMBER if is_number and (segment.isdigit() or len(digits) >= 6) else segment

    return "/".join(map(one, path.split("/")))


def stands_for_numbers(name: str) -> bool:
    return _STANDS_FOR_NUMBERS.search(name) is not None


def why_not_offered(name: str) -> str:
    """Why no exception is made of the name of a parameter in an event; empty if one can be."""
    if hidden_sign(name):
        return "Its name has signs that cannot be seen, so it could be taken for another one."
    if name.startswith("/"):
        return "Its name is like a path, so an exception for it would also count for the path and for a body without names."
    if stands_for_numbers(name):
        return (
            "In an exception, _num stands for all numbers, so one for it would also count for the parameters beside it."
        )
    return ""
