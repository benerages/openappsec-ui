"""The fields for the place, the method and the end of an exception, the same in every form that has them. They are
there only if the running OAS WAF reads these keys, or if the exception has them already: see exception_limits.py."""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, NamedTuple
from zoneinfo import ZoneInfo

from fastapi import Form, Request

from ..app_state import state
from ..exception_limits import (
    END,
    FOREVER,
    HOURS,
    KEEP,
    LIMIT_KEYS,
    LIMIT_LABELS,
    METHOD,
    METHODS,
    OFFERED_METHODS,
    PLACE,
    PLACES,
    UNTIL,
    known_keys,
    read_end,
    shown_time,
)
from ..protection_state import numbers_now

NOT_SAID = (
    "The place, the method and an end can be chosen here once OAS WAF has said that it knows them, "
    "about a minute after its start."
)
TOO_OLD = "This version of OAS WAF knows no place, method or end in an exception. You can choose them after an update."


def known(request: Request) -> set[str] | None:
    """Which of these keys the running OAS WAF reads; None as long as it has not said it."""
    return known_keys(numbers_now(state(request).store))


def check_known(request: Request, conditions: Iterable[str], had: Collection[str] = ()) -> None:
    """Raises ValueError for a key that OAS WAF may not read: it would refuse all protection settings. `had`: what the
    exception has in the file already."""
    new = [key for key in LIMIT_KEYS if key in conditions and key not in had]
    reads = known(request) if new else set()
    if reads is None:
        raise ValueError(NOT_SAID)
    if missing := [LIMIT_LABELS[key].lower() for key in new if key not in reads]:
        raise ValueError(f"This version of OAS WAF cannot read this in an exception: {', '.join(missing)}.")


class Lasts(NamedTuple):
    """How long an exception lasts, as it was entered."""

    lasts: str = ""
    until: str = ""

    def read(self, request: Request) -> str:
        """The end with its zone, "" for none; ValueError for what is none of both."""
        tz = state(request).settings.tz
        return read_end(self.lasts, self.until, datetime.now(ZoneInfo(tz)), tz)


NO_END, AS_IT_IS = Lasts(), Lasts(KEEP)


def how_long(lasts: str = Form(""), until: str = Form("")) -> Lasts:
    return Lasts(lasts, until)


@dataclass(frozen=True)
class LimitFields:
    """What _limits.html shows. A choice is (value, words, whether it is ticked)."""

    places: list[tuple[str, str, bool]] = field(default_factory=list)
    methods: list[tuple[str, str, bool]] = field(default_factory=list)
    more_methods: list[tuple[str, str, bool]] = field(default_factory=list)  # they stand apart, as few need them
    lasts: list[tuple[str, str, bool]] = field(default_factory=list)
    hours: list[tuple[str, str]] = field(default_factory=list)  # for the buttons of a temporary exception
    until: str = ""
    tz: str = ""
    why_not: str = ""

    def __bool__(self) -> bool:
        return bool(self.places or self.methods or self.lasts)


def limit_fields(
    request: Request,
    *,
    places: Collection[str] = (),
    methods: Collection[str] = (),
    lasts: Lasts | None = None,
    has: Mapping[str, list[str]] | None = None,
    sent: str = "",
) -> LimitFields:
    """`has`: the conditions of an exception that is changed; `sent`: the method of the event."""
    has, lasts, reads = has or {}, lasts or NO_END, known(request)
    offered = {key for key in LIMIT_KEYS if key in (reads or ()) or key in has}
    tz = state(request).settings.tz
    found: dict[str, Any] = {"tz": tz}
    if PLACE in offered:
        shown = [*PLACES, *(p for p in places if p not in PLACES)]
        found["places"] = [(p, PLACES.get(p, (p,))[0], p in places) for p in shown]
    if METHOD in offered:
        also = [*methods, *([sent] if sent in METHODS else [])]
        shown = list(dict.fromkeys([*OFFERED_METHODS, *also]))
        found["methods"] = [(m, m, m in methods) for m in shown]
        found["more_methods"] = [(m, m, False) for m in sorted(METHODS.difference(shown))]
    if END in offered:
        choices = {FOREVER: "Without an end", **HOURS, UNTIL: "Until a day and time"}
        if has.get(END):
            choices = {KEEP: f"As it is, until {shown_time(has[END][0], tz)}", **choices}
        wanted = lasts.lasts or (UNTIL if lasts.until else "")  # a day alone is an end that was meant
        chosen = wanted if wanted in choices else next(iter(choices))
        found.update(
            lasts=[(v, w, v == chosen) for v, w in choices.items()], until=lasts.until, hours=list(HOURS.items())
        )
    if not offered >= set(LIMIT_KEYS):
        found["why_not"] = NOT_SAID if reads is None else TOO_OLD if not reads else ""
    return LimitFields(**found)
