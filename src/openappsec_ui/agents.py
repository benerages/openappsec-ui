"""What is kept for each agent in the state of the database.

One agent has the keys as they are, such as last_docker_ts: the first one that was set up, and with it
everybody who has only one. The keys of every other agent have its name behind an "@". Whom the plain keys
belong to is stored (OWNER), so when names are added, removed or change places, no agent gets the read
position of another one."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import NamedTuple

from .config import Settings
from .db import Store
from .events import Problem, Report
from .timefmt import to_agent_ts

OWNER = "agent_state_name"  # whose keys have no name in them
SEVERAL = "agent_several"  # set once AGENT_CONTAINER has had more than one name
PLAIN_HASH = "agent_plain_hash"  # an agent with a name in its keys, but not in the hashes of its lines
GAPS = "agent_gaps"
STATS = "agent_stats"
KEEP_GAPS = 100
KEYS = (
    "ingest_status",
    "last_docker_ts",
    "agent_log_backfilled",
    "agent_backfill_ts",
    "agent_container_id",
    "last_seen_at",
    "agent_running",
    "policy_loaded_at",
    "policy_loaded_report",
    "policy_refused_at",
    "policy_refused_report",
    STATS,
)
RUNNING, STOPPED, MISSING = "running", "stopped", "missing"  # agent_running


class Gap(NamedTuple):
    start: str
    end: str
    agent: str = ""  # "" if there is only one


@dataclass
class AgentState:
    """The state of one agent. An empty value counts as none."""

    store: Store
    name: str
    owner: bool

    def key(self, key: str) -> str:
        return key if self.owner else f"{key}@{self.name}"

    def get(self, key: str) -> str | None:
        return self.store.get_state(self.key(key)) or None

    def set(self, key: str, value: str) -> None:
        self.store.set_state(self.key(key), value)

    @property
    def hash_prefix(self) -> str:
        """In front of each line before it is hashed, so that equal lines of two agents are both kept."""
        return "" if self.owner or self.get(PLAIN_HASH) else f"{self.name}\n"

    def first_position(self) -> str | None:
        """For a database from before the position was kept: the newest event. Only if no other
        agent can have written it."""
        return self.store.last_docker_ts() if self.owner and self.store.get_state(SEVERAL) is None else None

    def counts(self) -> bool:
        """Whether it runs, as far as is known."""
        return self.get("agent_running") in (None, RUNNING)

    def report(self, what: str) -> Report:
        """The problems with the policy it loaded last ("loaded") or refused last ("refused")."""
        try:
            data = json.loads(self.get(f"policy_{what}_report") or "{}")
            return Report(tuple(Problem(*p) for p in data.get("problems", ())), int(data.get("left_out", 0)))
        except (ValueError, TypeError, AttributeError):
            return Report()

    def stats(self) -> tuple[str, str] | None:
        """When it wrote its last numbers, and the line."""
        at, sep, line = (self.get(STATS) or "").partition(" ")
        return (at, line) if sep else None

    def add_gap(self, start: str, end: str) -> None:
        if self.owner:
            self.store.add_gap(start, end)
        else:
            self.set(GAPS, json.dumps([*self._own_gaps(), (start, end)][-KEEP_GAPS:]))

    def _own_gaps(self) -> list[tuple[str, str]]:
        return [(start, end) for start, end in json.loads(self.get(GAPS) or "[]")]

    def gaps(self, since: datetime) -> list[tuple[str, str]]:
        if self.owner:
            return self.store.gaps(since)
        return [gap for gap in self._own_gaps() if gap[1] >= to_agent_ts(since)]


def register(store: Store, settings: Settings) -> None:
    """At the start: note whom the keys without a name belong to."""
    names, owner, state = settings.agent_containers, store.get_state(OWNER), {}
    if owner is None:
        state[OWNER] = names[0]
    elif len(names) == 1 and owner != names[0] and store.get_state(SEVERAL) is None:
        # There was never more than one: it goes on where the last one was, as after renaming the
        # container. Should that one come back beside it, its position is still there.
        state = {f"{key}@{owner}": store.get_state(key) or "" for key in KEYS}
        state |= {f"{PLAIN_HASH}@{owner}": "1", OWNER: names[0]}
    if len(names) > 1 and store.get_state(SEVERAL) is None:
        state[SEVERAL] = "1"
    if state:
        store.ingest([], [], state)


def agent_state(store: Store, settings: Settings, name: str) -> AgentState:
    return AgentState(store, name, name == (store.get_state(OWNER) or settings.agent_container))


def agent_states(store: Store, settings: Settings) -> list[AgentState]:
    """In the order of AGENT_CONTAINER."""
    return [agent_state(store, settings, name) for name in settings.agent_containers]


def log_gaps(store: Store, settings: Settings, since: datetime) -> list[Gap]:
    """When the log of an agent was not read, the newest first."""
    states = agent_states(store, settings)
    if len(states) == 1:
        return [Gap(*gap) for gap in states[0].gaps(since)]
    found = [Gap(*gap, state.name) for state in states for gap in state.gaps(since)]
    return sorted(found, reverse=True)
