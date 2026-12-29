"""A database and files of the versions before 1.0.0: what they hold stays."""

import hashlib
import json
import os
import shutil
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

from oas_waf_control import backup, before_1_0
from oas_waf_control.agents import AgentState, keep_one_agent
from oas_waf_control.db import EventFilter, Store
from support import ev, insert_event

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


def as_0_28(path):
    """Take a database back to what 0.27 and 0.28 wrote."""
    db = sqlite3.connect(path)
    db.execute("DROP INDEX events_ref")
    for column in ("signature", "country"):
        db.execute(f"ALTER TABLE events DROP COLUMN {column}")
    db.execute("PRAGMA user_version = 6")
    db.commit()
    db.close()


def test_a_database_of_the_version_before_opens(tmp_path):
    old, new = tmp_path / before_1_0.DATABASE, tmp_path / backup.DATABASE
    store = Store(str(old))

    def raw(**data):
        return json.dumps({"eventName": "Web Request", "eventData": data})

    insert_event(store, "d1", "h1", ev(raw=raw(matchedSignature="base-env"), ref_id="ref-1"))
    insert_event(
        store, "d2", "h2", ev(incident_type="Geo Filter", raw=raw(waapIncidentDetails="CH"), matched_parameter="")
    )
    insert_event(store, "d3", "h3", ev(raw="{cut", path="/cut"))
    store.replace_admin_list([("192.0.2.0/24", "office")])
    store.set_state("last_docker_ts", "2026-12-13T20:00:00.000000000Z")
    store.add_hide("source", None, "203.0.113.5", "noise", "admin")
    store.close()
    as_0_28(old)

    backup.take_over_database(str(tmp_path))
    assert new.exists() and not old.exists()
    store = Store(str(new))
    events = {e.docker_ts: e for e in store.query_events(EventFilter(None, None))[0]}
    assert {k: (e.signature, e.country) for k, e in events.items()} == {
        "d1": ("base-env", ""),
        "d2": ("", "CH"),
        "d3": ("", ""),
    }
    assert store.events_by_reference("ref-1", 5) == [events["d1"].id]
    assert store.admin_list() == [("192.0.2.0/24", "office")] and len(store.hides()) == 1
    assert store.get_state("last_docker_ts") == "2026-12-13T20:00:00.000000000Z"
    store.close()


def test_what_was_not_written_back_yet_comes_along(tmp_path):
    """A UI that was killed leaves a write-ahead log beside its database."""
    old = tmp_path / before_1_0.DATABASE
    db = sqlite3.connect(tmp_path / "live.db")
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("CREATE TABLE t (x)")
    db.execute("INSERT INTO t VALUES (7)")
    db.commit()
    for end in ("", "-wal"):
        shutil.copyfile(f"{tmp_path}/live.db{end}", f"{old}{end}")
    db.close()
    os.rename(f"{old}-wal", tmp_path / f"{backup.DATABASE}-wal")  # an earlier start was interrupted here
    backup.take_over_database(str(tmp_path))
    db = sqlite3.connect(tmp_path / backup.DATABASE)
    assert db.execute("SELECT x FROM t").fetchall() == [(7,)]
    db.close()


def test_a_new_database_is_left_alone(tmp_path):
    (tmp_path / backup.DATABASE).write_text("new")
    (tmp_path / before_1_0.DATABASE).write_text("old")
    backup.take_over_database(str(tmp_path))
    assert (tmp_path / backup.DATABASE).read_text() == "new"
    backup.take_over_database(str(tmp_path / "missing"))


def test_the_app_starts_with_the_data_of_the_version_before(make_client, settings, policy):
    client = make_client()  # makes the users, too
    data = Path(settings.data_dir)
    client.app.state.store.set_state("policy_written_at", "2026-12-13T20:59:00.000")
    client.__exit__(None, None, None)
    as_0_28(data / backup.DATABASE)
    os.rename(data / backup.DATABASE, data / before_1_0.DATABASE)
    client = make_client()
    assert client.app.state.store.get_state("policy_written_at") == "2026-12-13T20:59:00.000"
    assert client.get("/account").status_code == 200
