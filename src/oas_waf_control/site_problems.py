"""What is a problem of a site, and since when. The one place that says so: the overview goes by it, and whatever tells
somebody about a problem can do the same.

The state itself comes from site_health.py, and the time after which an error counts as one too: a short restart of a
service is no problem. That a site only reports attacks is none either, nor that its examination was switched off for
it, nor that nothing is known of it."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

from .site_health import MISSING, STOPPED, Health

NO_ANSWER, ERRORS, ERROR_PAGE, GONE, NOT_EXAMINED = "no-answer", "errors", "error-page", "gone", "not-examined"
NO_START = frozenset({MISSING, STOPPED})  # nginx would not start again, for no site at all
# the key of the state -> kind and level: "bad" if nobody reaches the site, "warn" if nginx does and the service not
_KINDS = {
    "nginx-gone": (GONE, "bad"),
    "error-page": (ERROR_PAGE, "bad"),
    MISSING: (MISSING, "warn"),
    STOPPED: (STOPPED, "warn"),
    "unreachable": (NO_ANSWER, "warn"),
    "failing": (ERRORS, "warn"),
    "not-examined": (NOT_EXAMINED, "warn"),
}


@dataclass(frozen=True)
class Problem:
    site: str
    kind: str
    level: str
    since: datetime | None  # None: not known

    @property
    def is_down(self) -> bool:
        """Whether visitors do not get what they came for."""
        return self.kind != NOT_EXAMINED and self.kind not in NO_START


def problem_of(site: str, health: Health) -> Problem | None:
    found = _KINDS.get(health.key)
    return Problem(site, *found, health.since) if found and health.level != "ok" else None


def problems(sites: Iterable[tuple[str, Health]]) -> list[Problem]:
    """Of all sites, the worst first and then the oldest."""
    found = [p for name, health in sites if (p := problem_of(name, health)) is not None]
    order = list(dict.fromkeys(kind for kind, _level in _KINDS.values()))
    return sorted(found, key=lambda p: (order.index(p.kind), p.since is None, p.since, p.site.lower()))


def answers(health: Health) -> str:
    """Whether the site answers its visitors, whatever is known about the examination: ok, warn, bad or unknown."""
    problem = problem_of("", health)
    if problem is not None and problem.is_down:
        return problem.level
    service = health.marks[1].state
    return service if service in ("ok", "unknown") else "warn"
