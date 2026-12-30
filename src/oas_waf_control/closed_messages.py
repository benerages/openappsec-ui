"""The messages at the top of a page that a user has closed.

Closed means gone for this user until the reason changes, the message disappears and comes back, or its time is over. A
red one can only be made small, for an hour. It is kept on the server, so it counts on every device of the user."""

from __future__ import annotations

import hashlib
import json
import re
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from .db import Store

PREFIX = "closed:"  # and the user; the value is {key: [mark of the reason, closed until]}
ALARM = "alarm-"  # the messages on every page, see protection_state.py
OPEN = "open-to-everybody"
PAST = "times-unexamined"
NOBODY_TOLD = "nobody-told"
SMALL_FOR = timedelta(hours=1)
CLOSED_FOR = {"warn": timedelta(days=7), "hint": timedelta(days=30), "bad": SMALL_FOR}
MARK = re.compile(r"[0-9a-f]{16}", re.ASCII)
_LOCK = threading.Lock()  # read, change and write are one step


@dataclass(frozen=True)
class Message:
    """What the list of closed messages says. `level`: bad (can only be made small), warn or hint."""

    title: str
    level: str = "warn"


MESSAGES: Mapping[str, Message] = {
    "alarm-stopped": Message("OAS WAF is stopped", "bad"),
    "alarm-missing": Message("OAS WAF is not there", "bad"),
    "alarm-log": Message("It is not known whether requests are checked", "bad"),
    "alarm-log-not-yet": Message("The log of OAS WAF is not read yet", "hint"),
    "alarm-unhealthy": Message("OAS WAF does not answer", "bad"),
    "alarm-no-numbers": Message("Not known yet whether requests are checked", "hint"),
    "alarm-old-numbers": Message("It is not known whether requests are checked", "bad"),
    "alarm-no-policy": Message("No protection settings are in force", "bad"),
    "alarm-no-connection": Message("nginx has no connection to OAS WAF", "bad"),
    "alarm-refused": Message("New protection settings refused", "bad"),
    "alarm-alone": Message("Some requests were not checked"),
    "alarm-gap": Message("Requests were not checked"),
    "alarm-countries": Message("Countries may not be in force"),
    OPEN: Message("This interface can be reached from everywhere"),
    NOBODY_TOLD: Message("Nobody is notified when the protection is down", "hint"),
    PAST: Message("Requests were not checked for a while"),
    "no-trusted": Message("No trusted address is entered"),
    "policy-unread": Message("The protection settings could not be read", "bad"),
    "policy-waiting": Message("OAS WAF has not loaded the newest protection settings"),
    "backup-failed": Message("The daily copy of the database failed", "bad"),
    "traffic-unread": Message("The traffic could not be read"),
    "site-events-unread": Message("The events of the sites could not be read"),
    "nginx-unsettled": Message("A change of nginx was not finished"),
    "nginx-record": Message("The record of an unfinished change could not be used"),
    "nginx-old-files": Message("Files of nginx are from an earlier version"),
    "nginx-silent-files": Message("Files of nginx do not say whether OAS WAF checks the requests"),
    "nginx-update": Message("A newer version of nginx is available", "hint"),
    "nginx-branch": Message("nginx has a newer branch", "hint"),
    "own-shared": Message("Another program shares the host of this interface", "hint"),
    "own-site-failed": Message("The protection settings for this interface could not be written"),
    "own-blocked": Message("OAS WAF may block this interface"),
    "events-capped": Message("Large groups of events count as open", "hint"),
    "events-scan": Message("Older groups were not compared with the exceptions", "hint"),
    "events-match": Message("Not every event was compared with the exceptions", "hint"),
    "events-gap": Message("Gap in event collection"),
    "crowdsec-failed": Message("CrowdSec could not be asked"),
    "agent-gap": Message("Gap in reading the log of OAS WAF"),
    "default-left-out": Message("Exceptions of the default are not in force everywhere"),
    "lists-override": Message("The list of admin devices is overridden", "hint"),
    "lists-failed": Message("Access lists could not be updated"),
    "lists-behind": Message("Access lists are not up to date"),
    "geoip-failed": Message("The database of countries could not be read"),
    "learning-failed": Message("The learning service could not be asked about every site"),
}


@dataclass(frozen=True)
class Standing:
    """A message that has a reason to be there, and what this user did with it."""

    key: str
    mark: str
    title: str
    level: str
    until: datetime | None = None  # closed or made small until then

    @property
    def small(self) -> bool:
        return self.level == "bad" and self.until is not None

    @property
    def closed(self) -> bool:
        return self.level != "bad" and self.until is not None

    @property
    def days(self) -> int:
        return CLOSED_FOR[self.level].days


def mark(cause: Any) -> str:
    return hashlib.sha256(repr(cause).encode("utf-8", "replace")).hexdigest()[:16]


def _entries(value: str | None) -> dict[str, tuple[str, float]]:
    """What is stored, without what this version does not know."""
    try:
        data = json.loads(value or "{}")
    except (ValueError, RecursionError):
        return {}
    found = {}
    for key, entry in data.items() if isinstance(data, dict) else ():
        match entry:
            case [str(of), int() | float() as until] if key in MESSAGES and 0 < until < 1e11:
                found[key] = (of, float(until))
    return found


def _change(
    store: Store, user: str, drop: Mapping[str, str], add: Mapping[str, tuple[str, float]] | None = None
) -> None:
    """`drop`: key and the mark it has to have, so that nothing goes that was closed in the meantime."""
    with _LOCK:
        entries = _entries(store.get_state(PREFIX + user))
        left = {k: v for k, v in entries.items() if drop.get(k) != v[0]} | dict(add or {})
        if left != entries:
            store.set_state(PREFIX + user, json.dumps(left))


def close(store: Store, user: str, key: str, of: str, now: datetime | None = None) -> None:
    until = (now or datetime.now(UTC)) + CLOSED_FOR[MESSAGES[key].level]
    _change(store, user, {}, {key: (of, until.timestamp())})


def reopen(store: Store, user: str, key: str) -> None:
    entry = _entries(store.get_state(PREFIX + user)).get(key)
    if entry:
        _change(store, user, {key: entry[0]})


def forget_gone(store: Store, present: Mapping[str, str], now: datetime | None = None) -> None:
    """Once a minute: what is over, and of the messages on every page those that are not there any more. So they come
    back also if nobody had a page open meanwhile. `present`: key and mark."""
    at = (now or datetime.now(UTC)).timestamp()
    for name, value in store.states(PREFIX).items():
        gone = {
            key: of
            for key, (of, until) in _entries(value).items()
            if until <= at or ((key.startswith(ALARM) or key == OPEN) and present.get(key) != of)
        }
        if gone:
            _change(store, name.removeprefix(PREFIX), gone)


class Closed:
    """For one page: which messages this user has closed. A template asks for each message that it can show, also when
    there is no reason for it now."""

    def __init__(self, store: Store, user: str, now: datetime | None = None, *, csrf: str = "", back: str = "") -> None:
        self.csrf, self.back = csrf, back
        self._store, self._user, self._now = store, user, now or datetime.now(UTC)
        self._entries = _entries(store.get_state(PREFIX + user))
        self._gone: dict[str, str] = {}

    def standing(self, key: str, cause: Any) -> Standing | None:
        """None: there is no reason (`cause` is empty)."""
        message, entry = MESSAGES[key], self._entries.get(key)
        of = mark(cause) if cause else ""
        if entry and entry[0] != of:
            self._gone[key] = entry[0]
            entry = None
        if not cause:
            return None
        until = datetime.fromtimestamp(entry[1], UTC) if entry else None
        return Standing(key, of, message.title, message.level, until if until and until > self._now else None)

    def settle(self) -> None:
        """Forget what was closed for a reason that is not there any more."""
        if self._gone:
            _change(self._store, self._user, self._gone)
            self._gone = {}

    def listed(self) -> list[Standing]:
        """What is closed or small now, the next to come back first."""
        found = [
            Standing(key, of, MESSAGES[key].title, MESSAGES[key].level, datetime.fromtimestamp(until, UTC))
            for key, (of, until) in self._entries.items()
            if until > self._now.timestamp() and self._gone.get(key) != of
        ]
        return sorted(found, key=lambda s: (s.until, s.title))
