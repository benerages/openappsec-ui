"""The queue of messages in the database: pauses, the end after a day, the limit, and what a restart does."""

import json
import sqlite3
from datetime import UTC, datetime

import pytest

from oas_waf_control.db import SCHEMA_VERSION, Store
from oas_waf_control.notify.outbox import DAY, HOURLY, Outbox

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC).timestamp()


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "t.db"))
    yield s
    s.close()


def put(box, key="k", account="anna", channel="ntfy", occasion="attack", at=NOW, due=None, title="t"):
    with box.store.change() as db:
        return box.put(db, account, [channel], occasion, key, lambda c: {"title": title}, at, due)


def take(box, at=NOW, channel="ntfy"):
    return box.take(channel, at)


def test_an_older_database_gets_the_tables_and_keeps_what_it_has(tmp_path):
    path = str(tmp_path / "old.db")
    Store(path).close()
    db = sqlite3.connect(path)
    db.execute("DROP TABLE notify_users")
    db.execute("DROP TABLE notify_queue")
    db.execute("INSERT INTO state (key, value) VALUES ('kept', '1')")
    db.execute("PRAGMA user_version = 8")
    db.commit()
    db.close()
    store = Store(path)
    assert store._q("PRAGMA user_version")[0][0] == SCHEMA_VERSION >= 9 and store.get_state("kept") == "1"
    box = Outbox(store)
    assert put(box) and take(box).body == {"title": "t"}
    store.close()


def test_a_message_goes_out_once(store):
    box = Outbox(store)
    assert put(box) and not put(box)
    row = take(box)
    assert row.account == "anna" and take(box) is None  # it is on its way
    box.sent(row, NOW + 1)
    assert take(box, NOW + 9) is None and not put(box)
    assert store._q("SELECT body FROM notify_queue")[0][0] == "{}"  # what it said is not kept


def test_what_was_on_its_way_at_a_restart_does_not_go_out_twice(store, tmp_path):
    box = Outbox(store)
    put(box, "a")
    put(box, "b")
    take(box)
    after = Outbox(Store(str(tmp_path / "t.db")))
    after.start()
    assert [take(after).key, take(after)] == ["b", None]
    assert after.channels("anna", NOW)["ntfy"].unknown == 1
    after.store.close()


def test_the_pauses_grow_and_it_gives_up_after_a_day(store):
    box, at, tried = Outbox(store), NOW, []
    put(box)
    while (row := take(box, at)) is not None or box.channels("anna", at)["ntfy"].waiting:
        if row is None:
            at += 30
            continue
        tried.append(at)
        box.failed(row, "HTTP 500", at)
    pauses = [b - a for a, b in zip(tried, tried[1:], strict=False)]
    assert pauses == sorted(pauses) and pauses[0] <= 60 and 3600 <= pauses[-1] <= 4 * 3600
    assert DAY - 4 * 3600 <= tried[-1] - NOW <= DAY and len(tried) < 30
    channel = box.channels("anna", at)["ntfy"]
    assert channel.given_up == 1 and channel.error == "HTTP 500" and not channel.works


def test_a_channel_that_fails_is_not_asked_for_every_message(store):
    box = Outbox(store)
    for key in ("a", "b", "c"):
        put(box, key)
    put(box, "a", account="bert")
    box.failed(take(box), "HTTP 500", NOW)
    assert take(box).account == "bert" and take(box) is None  # the others of anna wait with the first
    row = take(box, NOW + 60)
    box.sent(row, NOW + 60)
    assert take(box, NOW + 60).account == "anna"
    assert box.channels("anna", NOW + 60)["ntfy"].works


def test_protection_goes_first_and_a_message_can_wait_for_the_morning(store):
    box = Outbox(store)
    put(box, "a", due=NOW + 100)
    put(box, "b")
    put(box, "c", occasion="gone")
    assert [take(box).key, take(box).key, take(box)] == ["c", "b", None]
    assert take(box, NOW + 100).key == "a"


def test_after_so_many_in_an_hour_one_message_says_that_it_ends(store):
    box = Outbox(store)
    for n in range(HOURLY + 5):
        put(box, f"k{n}", at=NOW + n)
    rows = store._q("SELECT key FROM notify_queue ORDER BY id")
    assert len(rows) == HOURLY + 1 and rows[-1][0].startswith("limit:")
    assert put(box, "protection", occasion="gone", at=NOW + 30)  # that one still goes out
    assert put(box, "later", at=NOW + 3700)


def test_a_user_who_goes_leaves_nothing_and_a_new_name_takes_it_along(store):
    box = Outbox(store)
    put(box)
    box.rename("anna", "maria")
    assert take(box).account == "maria"
    box.forget("maria")
    assert not store._q("SELECT * FROM notify_queue")


def test_old_ones_are_removed(store):
    box = Outbox(store)
    put(box)
    box.sent(take(box), NOW)
    box.purge(NOW + 3 * DAY)
    assert store._q("SELECT count(*) FROM notify_queue")[0][0] == 1
    box.purge(NOW + 30 * DAY)
    assert store._q("SELECT count(*) FROM notify_queue")[0][0] == 0


def test_the_body_is_json(store):
    box = Outbox(store)
    put(box, title="Gr\u00fcsse")
    assert json.loads(store._q("SELECT body FROM notify_queue")[0][0])["title"] == "Gr\u00fcsse"
