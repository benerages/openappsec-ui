"""Small helpers that shape event data for display."""

from __future__ import annotations

ELLIPSIS = "…"


def short_path(path: str, limit: int = 60) -> str:
    """The path at most `limit` characters long: its first one or two segments, "/…/" and as
    many trailing segments as fit, so that both ends stay readable. A path whose segments do
    not allow that is cut at the end (then one character longer, for the ellipsis)."""
    if len(path) <= limit:
        return path
    parts = path.split("/")
    lead = 1 if path.startswith("/") else 0
    for keep in (2, 1):
        head = "/".join(parts[:lead + keep])
        rest = parts[lead + keep:]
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
