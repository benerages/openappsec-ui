"""The learning workshop: what the events and access logs that Control has say about ordinary use of the sites.

It asks nothing of the agent and changes nothing by itself. What the agent has learned is not known here."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

from ..db import Store
from ..exception_builder import MatchBudget, Matcher
from ..policy import PolicySnapshot
from ..protection import Protection
from .decisions import ATTACK, LATER, Decision, decide, decisions, take_back
from .records import DAYS, Record, read
from .senders import Senders
from .sites import Advice, Affected, Site, advice, survey
from .suggestions import Suggestion, suggest

MATCHING = 2.0  # seconds for the comparison with the exceptions that are there

__all__ = [
    "ATTACK",
    "LATER",
    "Advice",
    "Affected",
    "Decision",
    "Findings",
    "Site",
    "Suggestion",
    "advice",
    "decide",
    "decisions",
    "look",
    "take_back",
]


@dataclass
class Findings:
    suggestions: list[Suggestion]
    sites: dict[str, Site]
    decided: dict[str, Decision]
    cut_off: bool  # there were more events than are read


def look(
    store: Store,
    policy: PolicySnapshot,
    protection: Mapping[str, Protection],
    sites: Mapping[str, str],
    now: datetime,
) -> Findings:
    """`sites`: each site that is known, with its name in the access logs."""
    records, cut_off, traffic = read(store, now, now - timedelta(days=DAYS))
    decided = decisions(store, now)
    attackers = {network for made in decided.values() for network in made.networks}
    senders = Senders(records, traffic, sites, attackers)
    matcher = Matcher([e for e in policy.exceptions if e.action in ("skip", "accept")], MatchBudget(MATCHING))

    def covered(r: Record) -> bool:
        return bool(matcher.covering(r.event()))

    suggestions = suggest(records, senders, protection, sites, decided, covered)
    surveyed = survey(records, traffic, senders, policy.rules, protection, sites, covered, now)
    for suggestion in suggestions:
        if suggestion.site in surveyed:
            surveyed[suggestion.site].suggestions += 1
    return Findings(suggestions, surveyed, decided, cut_off)
