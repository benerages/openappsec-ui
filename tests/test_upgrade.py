"""A database and files of the versions before 1.0.0: what they hold stays."""

import hashlib
from datetime import UTC, datetime

import pytest

from oas_waf_ui.agents import AgentState, keep_one_agent
from oas_waf_ui.db import Store

SINCE = datetime(2026, 12, 1, tzinfo=UTC)
LINE = "2026-12-13T21:44:34.800000000Z equal"


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "t.db"))
    yield s
    s.close()


def state_keys(store):
    return {row[0] for row in store._q("SELECT key FROM state")}


def test_the_position_of_the_one_agent_that_is_left(store):
    """0.28 could follow several agents: the first one had plain keys, the others their name behind an @."""
    for key, value in {
        "agent_state_name": "other-agent",
        "agent_several": "1",
        "last_docker_ts": "2026-12-13T20:00:00.000000000Z",
        "policy_loaded_at": "2026-12-13T19:00:00.000",
        "agent_container_id": "other-id",
        "last_docker_ts@oas-agent": "2026-12-13T21:44:34.800000000Z",
        "agent_log_backfilled@oas-agent": "1",
        "policy_loaded_at@oas-agent": "2026-12-13T21:00:00.000",
        "agent_gaps@oas-agent": '[["2026-12-12T01:00:00.000", "2026-12-12T02:00:00.000"]]',
        "policy_written_at": "2026-12-13T20:59:00.000",
        "session_generation:me@example.com": "3",
    }.items():
        store.set_state(key, value)
    keep_one_agent(store, "oas-agent")

    state = AgentState(store)
    assert state.get("last_docker_ts") == "2026-12-13T21:44:34.800000000Z"
    assert state.get("policy_loaded_at") == "2026-12-13T21:00:00.000"
    assert state.get("agent_container_id") is None  # the one of the other agent
    assert store.gaps(SINCE) == [("2026-12-12T01:00:00.000", "2026-12-12T02:00:00.000")]
    assert store.get_state("policy_written_at") and store.get_state("session_generation:me@example.com") == "3"
    assert not [key for key in state_keys(store) if "@oas" in key or key in ("agent_state_name", "agent_several")]
    # a line that was stored with the name of its agent in the hash is known when it comes again
    assert state.line_hasher()(LINE) == hashlib.sha256(f"oas-agent\n{LINE}".encode()).hexdigest()

    before = dict(store._q("SELECT key, value FROM state"))
    keep_one_agent(store, "oas-agent")  # the next start changes nothing
    assert dict(store._q("SELECT key, value FROM state")) == before


@pytest.mark.parametrize("owner", [{}, {"agent_state_name": "other-agent"}, {"agent_state_name": "oas-agent"}])
def test_one_agent_goes_on_where_the_last_one_was(store, owner):
    """0.27, or 0.28 with one name: also if the container has another name now."""
    for key, value in {**owner, "last_docker_ts": "2026-12-13T20:00:00.000000000Z"}.items():
        store.set_state(key, value)
    keep_one_agent(store, "oas-agent")
    assert AgentState(store).get("last_docker_ts") == "2026-12-13T20:00:00.000000000Z"
    assert AgentState(store).line_hasher()(LINE) == hashlib.sha256(LINE.encode()).hexdigest()
