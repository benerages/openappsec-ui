"""Small helpers that shape event data for display."""

from __future__ import annotations

import json
import re

from ..exception_builder import one_spelling

ELLIPSIS = "…"


def compact(n: int) -> str:
    """Short human count: 950 -> '950', 1500 -> '1.5K', 2000000 -> '2M'."""
    if n < 1000:
        return str(n)
    for size, suffix in ((1_000_000_000, "G"), (1_000_000, "M"), (1000, "K")):
        if n >= size:
            value = f"{n / size:.1f}".removesuffix(".0")
            return f"{value}{suffix}"
    return str(n)


def pretty_json(raw: str) -> str:
    """JSON indented for reading; anything else as it is."""
    try:
        return json.dumps(json.loads(raw), indent=2, ensure_ascii=False)
    except (ValueError, TypeError):
        return raw


def short_path(path: str, limit: int = 60) -> str:
    """The path at most `limit` characters long: its first one or two segments, "/…/" and as
    many trailing segments as fit, so that both ends stay readable. A path whose segments do
    not allow that is cut at the end (then one character longer, for the ellipsis)."""
    if len(path) <= limit:
        return path
    parts = path.split("/")
    lead = 1 if path.startswith("/") else 0
    for keep in (2, 1):
        head = "/".join(parts[: lead + keep])
        rest = parts[lead + keep :]
        tail: list[str] = []
        for segment in reversed(rest):
            candidate = "/".join([segment, *tail])
            if len(head) + len("/" + ELLIPSIS + "/") + len(candidate) > limit:
                break
            tail.insert(0, segment)
        if tail and len(tail) < len(rest) and head.strip("/"):
            return f"{head}/{ELLIPSIS}/" + "/".join(tail)
    return path[:limit] + ELLIPSIS


def attack_types(text: str) -> list[str]:
    """The attack types of an event; the agent joins several with commas."""
    return [part.strip() for part in text.split(",") if part.strip()]


# the agent's learning levels, lowest first
LEVELS = ("kindergarten", "primary school", "high school", "graduate", "phd")


def learning(stats: dict | None) -> dict | None:
    """Learning level and recommendation from the learning service's statistics. level is 0 for a
    name this list does not know; the name is shown then without the steps."""
    if not stats:
        return None
    name = str(stats.get("readinessDisplayName") or stats.get("readiness") or "")
    key = name.lower().strip()
    return {
        "level": LEVELS.index(key) + 1 if key in LEVELS else 0,
        "name": name,
        "tip": str(stats.get("readinessToolTip") or ""),
        "advice": str(stats.get("recommendationDisplayName") or stats.get("recommendation") or ""),
        "advice_tip": str(stats.get("recommendationToolTip") or ""),
    }


_META = re.compile(r"[\\.^$|?*+()\[\]{}]")


def readable(pattern: str) -> str:
    """A condition as a person would write it: an anchored pattern that stands for one text only
    is shown as that text, anything else stays as it is."""
    text = one_spelling(pattern)  # the host name of a trusted address
    if text.startswith("^") and text.endswith("$") and not text.endswith("\\$"):
        text = text[1:-1]
    plain = re.sub(r"\\([^A-Za-z0-9])", "", text)  # without the escaped characters
    if not plain and not text or _META.search(plain):
        return pattern
    return re.sub(r"\\([^A-Za-z0-9])", r"\1", text)
