"""What somebody decided about a suggestion. It is kept in the database of Control: the agent does not know of it."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta

from ..db import Store
from ..timefmt import to_agent_ts
from .suggestions import Suggestion

ATTACK = "attack"
LATER = "later"
LATER_DAYS = 7
_PREFIX = "workshop:decision:"
_KEY = re.compile("[0-9a-f]{32}")


@dataclass
class Decision:
    what: str
    by: str
    at: str
    until: str  # "" for good
    site: str
    route: str
    field: str
    networks: list[str]
    key: str = ""


def decide(store: Store, about: Suggestion, what: str, user: str, now: datetime) -> None:
    if what not in (ATTACK, LATER):
        raise ValueError(f"unknown decision: {what}")
    until = to_agent_ts(now + timedelta(days=LATER_DAYS)) if what == LATER else ""
    networks = list(about.networks) if what == ATTACK else []
    made = Decision(what, user, to_agent_ts(now), until, about.site, about.route, about.field, networks)
    store.set_state(_PREFIX + about.key, json.dumps(asdict(made)))


def take_back(store: Store, key: str) -> None:
    if _KEY.fullmatch(key):  # the store takes patterns
        store.replace_states([_PREFIX + key], {}, [])


def decisions(store: Store, now: datetime) -> dict[str, Decision]:
    """Those that count now, the newest first."""
    at = to_agent_ts(now)
    found = {}
    for name, text in store.states(_PREFIX).items():
        made = Decision(**(json.loads(text) | {"key": name.removeprefix(_PREFIX)}))
        if not made.until or made.until > at:
            found[made.key] = made
    return dict(sorted(found.items(), key=lambda item: item[1].at, reverse=True))
