"""What the database keeps about the agent: how far its log was read, and what it said about the policy."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass

from .db import Store
from .events import Problem, Report

STATS = "agent_stats"
HASH_PREFIX = "agent_hash_prefix"
RUNNING, STOPPED, MISSING = "running", "stopped", "missing"  # agent_running


@dataclass
class AgentState:
    """An empty value counts as none."""

    store: Store

    def get(self, key: str) -> str | None:
        return self.store.get_state(key) or None

    def set(self, key: str, value: str) -> None:
        self.store.set_state(key, value)

    def line_hasher(self) -> Callable[[str], str]:
        """What a line that is read again is known by."""
        prefix = self.get(HASH_PREFIX) or ""
        return lambda line: hashlib.sha256((prefix + line).encode()).hexdigest()

    def report(self, what: str) -> Report:
        """The problems with the policy it loaded last ("loaded") or refused last ("refused")."""
        try:
            data = json.loads(self.get(f"policy_{what}_report") or "{}")
            return Report(tuple(Problem(*p) for p in data.get("problems", ())), int(data.get("left_out", 0)))
        except (ValueError, TypeError, AttributeError):
            return Report()

    @property
    def refused_at(self) -> str:
        """When it refused the policy that the file has now, "" if it did not."""
        refused = self.get("policy_refused_at") or ""
        later = max(self.get("policy_written_at") or "", self.get("policy_loaded_at") or "")
        return refused if refused and refused >= later else ""

    def stats(self) -> tuple[str, str] | None:
        """When it wrote its last numbers, and the line."""
        at, sep, line = (self.get(STATS) or "").partition(" ")
        return (at, line) if sep else None


# Version 0.28 could follow several agents. The first one had the keys as they are, every other one its name
# behind an "@", and in front of each line before it was hashed.
_OF_ONE_AGENT = (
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
_GAPS, _PLAIN_HASH = "agent_gaps", "agent_plain_hash"


def keep_one_agent(store: Store, name: str) -> None:
    """At the start: what a database of 0.28 holds about this agent takes the plain keys, and what it holds
    about others goes. Without it, reading goes on where it was, whatever the container was called."""
    own = {key: store.get_state(f"{key}@{name}") for key in (*_OF_ONE_AGENT, _GAPS, _PLAIN_HASH)}
    gaps: list[tuple[str, str]] = []
    state: dict[str, str] = {}
    if any(own[key] for key in _OF_ONE_AGENT):
        state = {key: own[key] or "" for key in _OF_ONE_AGENT}
        state[HASH_PREFIX] = "" if own[_PLAIN_HASH] else f"{name}\n"
        gaps = [(start, end) for start, end in json.loads(own[_GAPS] or "[]")]
    store.replace_states([*(f"{key}@*" for key in own), "agent_state_name", "agent_several"], state, gaps)
