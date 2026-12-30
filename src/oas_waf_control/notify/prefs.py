"""What each user wants to be told and where, what is set once for all, and the file with the secrets."""

from __future__ import annotations

import contextlib
import json
import os
import re
import tempfile
import threading
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime, time, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from ..db import Store
from .targets import Refused

CHANNELS = ("ntfy", "mail", "webhook")
OCCASIONS = ("gone", "attack", "own", "site", "certificate", "version", "summary")
LANGUAGES = {"en": "English", "de": "Deutsch"}
SUMMARIES = ("off", "daily", "weekly")
MAX_SITES = 500
FLOOR = 5  # "usual" is never less, see Rule
_TIME = re.compile(r"([01][0-9]|2[0-3]):[0-5][0-9]")
_FIRST = frozenset({"gone", "attack"})


def _first_ticks() -> dict[str, frozenset[str]]:
    return {o: frozenset(CHANNELS if o in _FIRST else ()) for o in OCCASIONS}


def _json(text: str | None) -> dict[str, Any]:
    try:
        data = json.loads(text or "{}")
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def is_time(text: str) -> bool:
    return bool(_TIME.fullmatch(text))


def _at(day: datetime, clock: str, zone: ZoneInfo) -> datetime:
    return datetime.combine(day.date(), time.fromisoformat(clock), zone)


@dataclass(frozen=True)
class Prefs:
    """Of one user. The address of a webhook is a secret and not here, see Secrets."""

    lang: str = "en"
    topic: str = ""
    mail: str = ""
    ticks: Mapping[str, frozenset[str]] = field(default_factory=_first_ticks)  # occasion -> channels
    sites: tuple[str, ...] = ()  # none: all
    quiet: bool = False
    quiet_from: str = "22:00"
    quiet_to: str = "07:00"
    through: frozenset[str] = frozenset({"gone"})  # occasions that come through in quiet hours
    summary: str = "off"
    summary_time: str = "08:00"
    summary_day: int = 0  # Monday; for a weekly one
    addresses: bool = False  # addresses of visitors also through ntfy and a webhook

    def __post_init__(self) -> None:
        object.__setattr__(self, "ticks", {o: frozenset(self.ticks.get(o, ())) for o in OCCASIONS})

    def dump(self) -> str:
        data = asdict(self)
        data["ticks"] = {o: sorted(c) for o, c in self.ticks.items()}
        data["through"] = sorted(self.through)
        return json.dumps(data)

    @classmethod
    def load(cls, text: str | None) -> Prefs:
        """What this version does not know, or what nobody can have chosen, counts as not chosen."""
        data = _json(text)
        found: dict[str, Any] = {k: data[k] for k in ("topic", "mail") if isinstance(data.get(k), str)}
        found |= {k: data[k] for k in ("quiet", "addresses") if isinstance(data.get(k), bool)}
        found |= {
            k: data[k]
            for k in ("quiet_from", "quiet_to", "summary_time")
            if isinstance(data.get(k), str) and is_time(data[k])
        }
        if data.get("lang") in LANGUAGES:
            found["lang"] = data["lang"]
        if data.get("summary") in SUMMARIES:
            found["summary"] = data["summary"]
        if data.get("summary_day") in range(7):
            found["summary_day"] = int(data["summary_day"])
        if isinstance(ticks := data.get("ticks"), dict):
            found["ticks"] = {
                o: frozenset(c for c in ticks[o] if c in CHANNELS) for o in OCCASIONS if isinstance(ticks.get(o), list)
            }
        if isinstance(through := data.get("through"), list):
            found["through"] = frozenset(o for o in through if o in OCCASIONS)
        if isinstance(sites := data.get("sites"), list):
            found["sites"] = tuple(s for s in sites if isinstance(s, str))
        return cls(**found)

    def quiet_until(self, now: float, zone: ZoneInfo) -> float | None:
        """The end of the quiet hours if they are now."""
        if not self.quiet or self.quiet_from == self.quiet_to:
            return None
        here = datetime.fromtimestamp(now, zone)
        for day in (here - timedelta(days=1), here):
            start = _at(day, self.quiet_from, zone)
            end = _at(day + timedelta(days=int(self.quiet_to < self.quiet_from)), self.quiet_to, zone)
            if start.timestamp() <= now < end.timestamp():
                return end.timestamp()
        return None

    def summary_due(self, now: float, zone: ZoneInfo) -> float | None:
        """When a summary was due last."""
        if self.summary == "off":
            return None
        here = datetime.fromtimestamp(now, zone)
        for back in range(8):
            due = _at(here - timedelta(days=back), self.summary_time, zone)
            if due.timestamp() <= now and (self.summary == "daily" or due.weekday() == self.summary_day):
                return due.timestamp()
        return None


class People:
    """The choices of all users in the database, by account."""

    def __init__(self, store: Store) -> None:
        self._store = store

    def of(self, account: str) -> Prefs:
        rows = self._store.short("SELECT prefs FROM notify_users WHERE account = ?", (account,))
        return Prefs.load(rows[0][0]) if rows else Prefs()

    def all(self) -> dict[str, tuple[Prefs, float]]:
        """With the time of the last summary."""
        rows = self._store.short("SELECT account, prefs, summary_at FROM notify_users ORDER BY account")
        return {account: (Prefs.load(prefs), at) for account, prefs, at in rows}

    def save(self, account: str, prefs: Prefs, now: float) -> None:
        """The next summary is the next one that becomes due, not one of before."""
        with self._store.change() as db:
            db.execute(
                "INSERT INTO notify_users (account, prefs, summary_at) VALUES (?, ?, ?) ON CONFLICT(account) "
                "DO UPDATE SET prefs = excluded.prefs, summary_at = excluded.summary_at",
                (account, prefs.dump(), now),
            )

    def rename(self, old: str, new: str) -> None:
        with self._store.change() as db:
            db.execute("UPDATE OR REPLACE notify_users SET account = ? WHERE account = ?", (new, old))

    def forget(self, account: str) -> None:
        with self._store.change() as db:
            db.execute("DELETE FROM notify_users WHERE account = ?", (account,))


@dataclass(frozen=True)
class Rule:
    """When an attack is a larger one. In ten minutes at one site: `events`, but at least `factor` times what is usual
    there, or `senders` different addresses."""

    events: int = 20
    factor: int = 3
    senders: int = 5

    @classmethod
    def read(cls, events: str, factor: str, senders: str) -> Rule:
        try:
            rule = cls(*(int(text) for text in (events, factor, senders)))
        except ValueError:
            raise Refused("The thresholds are whole numbers.") from None
        return rule.checked()

    def checked(self) -> Rule:
        if not (1 <= self.events <= 1_000_000 and 1 <= self.factor <= 1000 and 2 <= self.senders <= 1_000_000):
            raise Refused("There have to be at least 1 event, a factor of 1 and 2 addresses.")
        if self.factor * FLOOR > self.events:
            raise Refused(
                f"With a factor of {self.factor}, at least {self.factor * FLOOR} events are needed: what is usual at a "
                f"site counts as at least {FLOOR}."
            )
        return self


@dataclass(frozen=True)
class Common:
    """What is set once for all. Passwords, tokens and the address for the sign of life are in Secrets."""

    ntfy: str = ""
    mail_host: str = ""
    mail_port: int = 587
    mail_tls: str = "starttls"
    mail_user: str = ""
    mail_sender: str = ""
    webhooks: bool = False
    rule: Rule = Rule()
    rules: Mapping[str, Rule] = field(default_factory=dict)  # site -> its own

    def rule_of(self, site: str) -> Rule:
        return self.rules.get(site, self.rule)

    def offers(self, channel: str) -> bool:
        return bool({"ntfy": self.ntfy, "mail": self.mail_host and self.mail_sender, "webhook": self.webhooks}[channel])

    def dump(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def load(cls, text: str | None) -> Common:
        data = _json(text)
        kinds = {"mail_port": int, "webhooks": bool} | dict.fromkeys(
            ("ntfy", "mail_host", "mail_tls", "mail_user", "mail_sender"), str
        )
        found: dict[str, Any] = {k: data[k] for k, kind in kinds.items() if type(data.get(k)) is kind}

        def rule(value: Any) -> Rule | None:
            try:
                return Rule(**{k: int(v) for k, v in value.items()}).checked()
            except (TypeError, ValueError, AttributeError, Refused):
                return None

        if of_all := rule(data.get("rule")):
            found["rule"] = of_all
        if isinstance(rules := data.get("rules"), dict):
            found["rules"] = {site: r for site, value in rules.items() if (r := rule(value))}
        return cls(**found)


STATE = "notify_settings"
CHANGES = threading.Lock()  # read, change and write are one step


def common_of(store: Store) -> Common:
    return Common.load(store.get_state(STATE))


class Secrets:
    """Tokens, passwords and secret addresses, in a file of their own that only Control can read. It is not part of the
    daily copies, and no page shows what is in it."""

    def __init__(self, path: str) -> None:
        self._path, self._lock = path, threading.Lock()

    def _read(self) -> dict[str, str]:
        try:
            with open(self._path, encoding="utf-8") as fh:
                return {k: v for k, v in _json(fh.read()).items() if isinstance(v, str)}
        except (OSError, UnicodeDecodeError):
            return {}

    def get(self, name: str) -> str:
        with self._lock:
            return self._read().get(name, "")

    def set(self, name: str, value: str) -> None:
        """An empty value takes it out."""
        with self._lock:
            before = self._read()
            after = {k: v for k, v in before.items() if k != name} | ({name: value} if value else {})
            if after != before or not os.path.exists(self._path):
                self._write(after)

    def rename(self, old: str, new: str) -> None:
        value = self.get(old)
        self.set(new, value)
        self.set(old, "")

    def _write(self, data: dict[str, str]) -> None:
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(self._path) or ".", prefix=".notify-")  # 0600
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self._path)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)
            raise


def webhook_of(account: str) -> str:
    """The name of its address in Secrets."""
    return f"webhook:{account}"


NTFY_TOKEN, MAIL_PASSWORD, LIFE = "ntfy-token", "mail-password", "sign-of-life"
