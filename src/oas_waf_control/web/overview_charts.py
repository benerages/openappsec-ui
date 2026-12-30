"""The numbers behind the overview: each with the period before, and what the charts show."""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import timedelta
from typing import Any
from urllib.parse import urlencode

from fastapi import Request

from ..attack_names import attack_name, attack_types
from ..geoip import GeoIP
from .display import compact

FEW = 20  # below it a share says nothing, so the number of the period before stands there
SAME = 5  # percent that count as no change
# range key -> (label, length, bucket)
RANGES = {
    "24h": ("24 hours", timedelta(hours=24), "hour"),
    "7d": ("7 days", timedelta(days=7), "6h"),
    "30d": ("30 days", timedelta(days=30), "day"),
}
ROWS = 8  # bars in a chart; the rest is one number
ADDRESSES = 1000  # so many of the busiest addresses are asked for their country


def compared(now: int, before: int | None, period: str) -> str:
    """`before`: None if there are no numbers from then."""
    if before is None:
        return ""
    if before < FEW or now == 0:
        return f"{compact(before) if before else 'none'} in the {period} before"
    change = round(100 * (now - before) / before)
    if abs(change) <= SAME:
        return f"about as many as in the {period} before"
    if now >= 3 * before:
        return f"{round(now / before)} times as many as in the {period} before"
    return f"{abs(change)} % {'more' if change > 0 else 'fewer'} than in the {period} before"


def sparkline(values: list[int]) -> str:
    """The points of a line in a box of 100 by 30, from zero up. "" for fewer than two values."""
    if len(values) < 2:
        return ""
    top = max(values) or 1
    return " ".join(f"{100 * i / (len(values) - 1):.1f},{28 - 26 * v / top:.1f}" for i, v in enumerate(values))


@dataclass(frozen=True)
class Tile:
    key: str
    label: str
    number: str
    said: str = ""  # the comparison
    line: str = ""  # the points of the sparkline
    href: str = ""


@dataclass(frozen=True)
class Bar:
    label: str
    count: int
    pct: float
    href: str = ""
    code: str = ""  # of the country
    title: str = ""  # the technical word of an attack type


def _bars(counts: Mapping[tuple[str, str], int], href: Callable[[str], str]) -> tuple[list[Bar], int]:
    """(label, code) -> count as bars, the most first, and how many events the rows left out have."""
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    top = ranked[0][1] if ranked else 1
    shown = [Bar(label, n, round(100 * n / top, 1), href(label), code) for (label, code), n in ranked[:ROWS]]
    return shown, sum(n for _key, n in ranked[ROWS:])


def kinds_chart(kinds: Mapping[str, int], period: list[tuple[str, str]]) -> tuple[list[Bar], int]:
    """What was found. An event with several types counts for each of them."""
    counts: dict[tuple[str, str], int] = {}
    for text, n in kinds.items():
        for name in dict.fromkeys(attack_types(text)):
            counts[(name, "")] = counts.get((name, ""), 0) + n
    bars, more = _bars(counts, lambda name: "/events?" + urlencode([("view", "list"), ("type", name), *period]))
    return [replace(b, label=attack_name(b.label), title=b.label) for b in bars], more


def countries_chart(addresses: Iterable[tuple[str, int]], geoip: GeoIP) -> tuple[list[Bar], int]:
    counts: dict[tuple[str, str], int] = {}
    for ip, n in addresses:
        found = geoip.country(ip)
        key = (found.name, found.code) if found else ("Not known", "")
        counts[key] = counts.get(key, 0) + n
    return _bars(counts, lambda _name: "")


class Slow:
    """Answers that took long are used again for 20 times as long, a minute at most. Quick ones are always fresh."""

    WORTH, TIMES, MOST, KEPT = 0.05, 20, 60.0, 32

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._kept: dict[object, tuple[float, Any]] = {}

    def get[T](self, key: object, make: Callable[[], T]) -> T:
        start = self._clock()
        found = self._kept.get(key)
        if found is not None and start < found[0]:
            return found[1]
        value = make()
        end = self._clock()
        self._kept.pop(key, None)
        if end - start >= self.WORTH:
            while len(self._kept) >= self.KEPT:
                self._kept.pop(next(iter(self._kept)), None)
            self._kept[key] = (end + min(self.MOST, self.TIMES * (end - start)), value)
        return value


def kept_answers(request: Request) -> Slow:
    """One for the program, so that reading 30 days again and again does not keep the database busy."""
    app = request.app.state
    if getattr(app, "overview_kept", None) is None:
        app.overview_kept = Slow()
    return app.overview_kept
