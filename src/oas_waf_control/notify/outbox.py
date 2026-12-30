"""The queue of messages in the database, so that a restart loses none and repeats none.

A row is `waiting`, `sending`, `sent`, `given up`, or `unknown`: it was being sent when Control stopped, and nobody
knows whether it arrived. It does not go out again then. A row stays for a while after it was sent, without its words,
because its key keeps the same message from coming twice."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from ..db import Store
from .prefs import CHANNELS

DAY = 24 * 3600
KEPT = 14 * DAY
PAUSES = (30, 60, 120, 300, 900, 1800, 3600, 7200, 10800)  # seconds after the first failure, the second and so on
HOURLY = 20  # messages for one user; that the protection is gone has a count of its own
HOURLY_TESTS = 10
ALONE = ("gone", "test")  # occasions that count alone

Body = Callable[[str], dict]


def begin_of(key: str) -> str | None:
    """The key of the beginning, for a message about something that goes on or is over."""
    what, _, state = key.rpartition(":")
    return f"{what}:begin" if state == "end" or state.startswith("news-") else None


@dataclass(frozen=True)
class Row:
    id: int
    account: str
    channel: str
    occasion: str
    key: str
    created: float
    first_due: float
    tries: int
    body: dict = field(repr=False)


@dataclass(frozen=True)
class ChannelState:
    """For the account page. Times are 0 if there is none."""

    waiting: int = 0
    next_at: float = 0
    given_up: int = 0  # since a message went out last
    unknown: int = 0
    error: str = ""  # of the last try
    tried: float = 0
    sent: float = 0
    busy: bool = False  # something goes out right now, or could

    @property
    def works(self) -> bool:
        return bool(self.sent) and not self.error


class Outbox:
    def __init__(self, store: Store) -> None:
        self.store = store

    def start(self) -> None:
        """What was being sent when Control stopped."""
        with self.store.change() as db:
            db.execute("UPDATE notify_queue SET state = 'unknown', body = '{}' WHERE state = 'sending'")

    def put(
        self,
        db: sqlite3.Connection,
        account: str,
        channels: Iterable[str],
        occasion: str,
        key: str,
        body: Body,
        now: float,
        due: float | None = None,
        full: Body = lambda channel: {},
    ) -> bool:
        """Queue one message for these channels, inside a change of the caller. False if it is there already or the user
        has had enough for this hour; the last one of an hour, `full`, says that."""
        channels = list(channels)
        known = "SELECT 1 FROM notify_queue WHERE account = ? AND channel = ? AND key = ?"
        if not any(not db.execute(known, (account, channel, key)).fetchone() for channel in channels):
            return False
        group = occasion if occasion in ALONE else ""
        rows = db.execute(
            "SELECT DISTINCT key FROM notify_queue WHERE account = ? AND created > ? "
            "AND CASE WHEN occasion IN ('gone', 'test') THEN occasion ELSE '' END = ?",
            (account, now - 3600, group),
        ).fetchall()
        so_far = {row[0] for row in rows}
        if len(so_far - {key}) >= (HOURLY_TESTS if occasion == "test" else HOURLY) and key not in so_far:
            if occasion == "test" or any(k.startswith("limit:") for k in so_far):
                return False
            key, body, added = f"limit:{group}:{int(now)}", full, False
        else:
            added = True
        when = max(now, due or 0)
        for channel in channels:
            db.execute(
                "INSERT OR IGNORE INTO notify_queue (account, channel, occasion, key, body, created, first_due, due) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (account, channel, occasion, key, json.dumps(body(channel), ensure_ascii=False), now, when, when),
            )
        if (begin := begin_of(key)) is not None:
            # what waits after a failure goes first: nobody hears of the end, or that it goes on, before the beginning
            about = begin.removesuffix("begin")
            db.execute(
                "UPDATE notify_queue SET due = min(due, ?) "
                "WHERE account = ? AND substr(key, 1, ?) = ? AND state = 'waiting'",
                (when, account, len(about), about),
            )
        return added

    def take(self, channel: str, now: float) -> Row | None:
        """The next message of this channel; it counts as being sent from now on."""
        waiting = "SELECT 1 FROM notify_queue WHERE channel = ? AND state = 'waiting' AND due <= ? LIMIT 1"
        if not self.store.aside(waiting, (channel, now)):
            return None
        with self.store.change() as db:
            db.execute(
                "UPDATE notify_queue SET state = 'given up', body = '{}', tried = ? "
                "WHERE channel = ? AND state = 'waiting' AND first_due < ?",
                (now, channel, now - DAY),
            )
            found = db.execute(
                "SELECT id, account, channel, occasion, key, created, first_due, tries, body FROM notify_queue "
                "WHERE channel = ? AND state = 'waiting' AND due <= ? "
                "ORDER BY occasion NOT IN ('gone', 'test'), id LIMIT 1",
                (channel, now),
            ).fetchone()
            if found is None:
                return None
            db.execute(
                "UPDATE notify_queue SET state = 'sending', tries = tries + 1, tried = ? WHERE id = ?", (now, found[0])
            )
            id, account, channel, occasion, key, created, first_due, tries, body = found
            return Row(id, account, channel, occasion, key, created, first_due, tries + 1, json.loads(body))

    def sent(self, row: Row, now: float) -> None:
        with self.store.change() as db:
            db.execute(
                "UPDATE notify_queue SET state = 'sent', body = '{}', error = '', tried = ? WHERE id = ?", (now, row.id)
            )

    def failed(self, row: Row, why: str, now: float, *, final: bool = False) -> None:
        """Try again later. The other messages of the same user for the same channel wait as long."""
        due = now + PAUSES[min(row.tries, len(PAUSES)) - 1]
        final = final or due > row.first_due + DAY
        with self.store.change() as db:
            db.execute(
                "UPDATE notify_queue SET state = ?, body = CASE WHEN ? THEN '{}' ELSE body END, error = ?, tried = ?, "
                "due = ? WHERE id = ?",
                ("given up" if final else "waiting", final, why, now, due, row.id),
            )
            if not final:
                db.execute(
                    "UPDATE notify_queue SET due = max(due, ?), error = ? "
                    "WHERE account = ? AND channel = ? AND state = 'waiting'",
                    (due, why, row.account, row.channel),
                )

    def has(self, db: sqlite3.Connection, account: str, key: str) -> set[str]:
        """The channels that this message was queued for."""
        found = db.execute("SELECT channel FROM notify_queue WHERE account = ? AND key = ?", (account, key))
        return {row[0] for row in found}

    def channels(self, account: str, now: float) -> dict[str, ChannelState]:
        found = {}
        for channel in CHANNELS:
            rows = self.store.short(
                "SELECT state, due, tried, error FROM notify_queue WHERE account = ? AND channel = ?",
                (account, channel),
            )
            by = {s: [r for r in rows if r[0] == s] for s in ("waiting", "sending", "sent", "given up", "unknown")}
            last = max((r for r in rows if r[2] and r[0] != "sending"), key=lambda r: r[2], default=None)
            sent = max((r[2] for r in by["sent"]), default=0)
            found[channel] = ChannelState(
                waiting=len(by["waiting"]),
                next_at=min((r[1] for r in by["waiting"]), default=0),
                given_up=sum(r[2] >= sent for r in by["given up"]),
                unknown=sum(r[2] >= sent for r in by["unknown"]),
                error=last[3] if last else "",
                tried=last[2] if last else 0,
                sent=sent,
                busy=bool(by["sending"]) or any(r[1] <= now for r in by["waiting"]),
            )
        return found

    def rename(self, old: str, new: str) -> None:
        with self.store.change() as db:
            db.execute("UPDATE OR IGNORE notify_queue SET account = ? WHERE account = ?", (new, old))
            db.execute("DELETE FROM notify_queue WHERE account = ?", (old,))

    def forget(self, account: str) -> None:
        with self.store.change() as db:
            db.execute("DELETE FROM notify_queue WHERE account = ?", (account,))

    def purge(self, now: float) -> None:
        with self.store.change() as db:
            db.execute(
                "DELETE FROM notify_queue WHERE state IN ('sent', 'given up', 'unknown') AND created < ?", (now - KEPT,)
            )
