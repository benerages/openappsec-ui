"""Puts the parts together: who gets a message, the loops that look and send, and the sign of life.

Looking and sending have threads of their own. A server that does not answer, or a long count, never takes one that the
pages need."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import sqlite3
import time
from collections.abc import Callable, Collection, Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from ..config import Settings
from ..db import Store
from ..policy import name_matches
from ..protection_state import EXAMINED, inspection
from ..site_health import Answers
from ..threads import run_in
from . import send
from .outbox import DAY, Outbox, Row, begin_of
from .prefs import (
    CHANNELS,
    LIFE,
    MAIL_PASSWORD,
    NTFY_TOKEN,
    Common,
    People,
    Prefs,
    Secrets,
    common_of,
    webhook_of,
)
from .targets import Failed, Guard, Refused
from .texts import OTHER, Message, payload, words
from .watch import STATE as WATCHED
from .watch import Certificate, Watcher

log = logging.getLogger(__name__)

# (whether a token is set, what ntfy or a server in front of it answered) -> what to look at
NTFY_REFUSED = {
    (True, 401): "The ntfy server does not take the token that is in the settings (HTTP 401).",
    (False, 401): "The ntfy server wants a token, and the settings have none (HTTP 401).",
    (True, 403): "The ntfy server refused the notification (HTTP 403): the token in the settings may not write to this "
    "topic, or an access list of the server does not have the address of OAS WAF Control.",
    (
        False,
        403,
    ): "The ntfy server refused the notification (HTTP 403): it wants a token for this topic, or an access list "
    "of the server does not have the address of OAS WAF Control.",
}
LOOK_SECONDS = 15
IDLE_SECONDS = 5
LIFE_SECONDS = 60
SECRETS = "notify-secrets.json"
SUMMARY_LATE = 6 * 3600  # Control was off: a summary that is later than this is left out
MOST_SEEN = 1000
PRIORITY = {
    ("gone", "begin"): 5,
    ("attack", "begin"): 4,
    ("attack", "news"): 4,
    ("own", "news"): 4,
    ("site", "begin"): 4,
    ("summary", "news"): 2,
}


@dataclass(frozen=True)
class Life:
    """The last sign of life."""

    at: float = 0
    error: str = ""


def _nothing() -> Any:
    return ()


class Notifier:
    """`exists`: whether an account may still sign in. `accounts`: the names in the file of users, None if they are not
    known now. For the others see Watcher."""

    def __init__(
        self,
        settings: Settings,
        store: Store,
        *,
        exists: Callable[[str], bool],
        accounts: Callable[[], set[str] | None] = lambda: None,
        sites: Callable[[], Iterable[str]] = _nothing,
        no_sites: Callable[[Mapping[str, Answers]], Collection[str]] = lambda answers: (),
        trusted: Callable[[str], bool] = lambda address: False,
        newest: Callable[[], str] = str,
        certificates: Callable[[], Iterable[Certificate]] = _nothing,
        send_web: Callable[..., None] = send.send_web,
        send_mail: Callable[..., None] = send.send_mail,
    ) -> None:
        self.settings, self.store, self.exists, self._accounts = settings, store, exists, accounts
        self.zone = ZoneInfo(settings.tz)
        self.people, self.outbox = People(store), Outbox(store)
        self.secrets = Secrets(os.path.join(settings.data_dir, SECRETS))
        self.guard = Guard(settings)
        self.life = Life()
        self.seen: dict[str, float] = {}
        self._send_web, self._send_mail = send_web, send_mail
        self._watcher = Watcher(
            store,
            sites=sites,
            trusted=trusted,
            newest=newest,
            certificates=certificates,
            seen=self.seen,
            no_sites=no_sites,
        )
        self._loop: asyncio.AbstractEventLoop | None = None
        self._wake: dict[str, asyncio.Event] = {}
        self._purged = 0.0

    # what the pages ask and say
    def common(self) -> Common:
        return common_of(self.store)

    def saw(self, address: str) -> None:
        """Somebody is signed in from here."""
        self.seen[address] = time.time()
        if len(self.seen) > MOST_SEEN:
            self.seen.pop(min(self.seen, key=lambda a: self.seen[a]), None)

    def ready(self, account: str, prefs: Prefs, common: Common | None = None) -> set[str]:
        """The channels that this user has a target for, and that are set up."""
        common = common or self.common()
        has = {"ntfy": prefs.topic, "mail": prefs.mail, "webhook": self.webhook(account)}
        return {channel for channel in CHANNELS if has[channel] and common.offers(channel)}

    def somebody_hears(self) -> bool:
        """Whether anybody would get the message that the protection is gone."""
        common = self.common()
        return any(
            self.exists(account) and prefs.ticks["gone"] & self.ready(account, prefs, common)
            for account, (prefs, _at) in self.people.all().items()
        )

    def webhook(self, account: str) -> str:
        return self.secrets.get(webhook_of(account))

    def rename(self, old: str, new: str) -> None:
        if old == new:
            return
        self.people.rename(old, new)
        self.outbox.rename(old, new)
        self.secrets.rename(webhook_of(old), webhook_of(new))

    def forget(self, account: str) -> None:
        self.people.forget(account)
        self.outbox.forget(account)
        self.secrets.set(webhook_of(account), "")

    def test(self, account: str, channel: str, now: float | None = None) -> bool:
        """False if there were enough of them in the last hour."""
        now = time.time() if now is None else now
        prefs = self.people.of(account)
        message = Message("test", "news", f"test:{channel}:{now:.3f}", now, "/settings/notifications#channels")
        with self.store.change() as db:
            queued = self._queue(db, account, prefs, {channel}, message, now)
        self.wake()
        return queued

    # from what happened to the queue
    def _body(self, prefs: Prefs, message: Message) -> Callable[[str], dict]:
        def body(channel: str) -> dict:
            addresses = channel == "mail" or prefs.addresses
            title, text = words(message, prefs.lang, self.zone, addresses=addresses)
            link = self.settings.base_url + message.path
            if channel == "webhook":
                return payload(message, prefs.lang, self.zone, self.settings.base_url, addresses=addresses)
            return {
                "title": title,
                "text": text,
                "link": link,
                "priority": PRIORITY.get((message.occasion, message.state), 3),
            }

        return body

    def _queue(
        self, db: sqlite3.Connection, account: str, prefs: Prefs, channels: set[str], message: Message, now: float
    ) -> bool:
        always = message.occasion in ("test", "summary") or message.occasion in prefs.through
        full = Message("limit", "news", "limit", now, "/dashboard", why=message.occasion, until=now + 3600)
        return self.outbox.put(
            db,
            account,
            sorted(channels),
            message.occasion,
            message.key,
            self._body(prefs, message),
            now,
            None if always else prefs.quiet_until(now, self.zone),
            self._body(prefs, full),
        )

    def tell(self, messages: Iterable[Message], now: float, state: str | None = None) -> None:
        """Queue the messages for everybody who wants them, and remember what was said, all or nothing."""
        common = self.common()
        people = {a: (p, self.ready(a, p, common)) for a, (p, _at) in self.people.all().items() if self.exists(a)}
        with self.store.change() as db:
            for message in messages:
                for account, (prefs, ready) in people.items():
                    channels = set(prefs.ticks[message.occasion]) & ready
                    if (begin := begin_of(message.key)) is not None:
                        channels &= self.outbox.has(db, account, begin)
                    if channels and self._concerns(prefs, message):
                        self._queue(db, account, prefs, channels, message, now)
            if state is not None:
                db.execute(
                    "INSERT INTO state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (WATCHED, state),
                )
        self.wake()

    @staticmethod
    def _concerns(prefs: Prefs, message: Message) -> bool:
        if not prefs.sites or not message.sites:
            return True
        return any(name_matches(site, chosen) for site in message.sites for chosen in prefs.sites)

    def look(self, now: datetime | None = None) -> None:
        now = now or datetime.now(UTC)
        at = now.timestamp()
        messages, state = self._watcher.look(now)
        self.tell(messages, at, state)
        self._summaries(now)
        if at - self._purged >= DAY / 24:
            self._purged = at
            self.outbox.purge(at)
            self._leave_out_removed()

    def _leave_out_removed(self) -> None:
        """Users that were removed from the file by hand: a new one of the same name begins from the start."""
        names = self._accounts()
        if names:
            for account in self.people.all():
                if ":" not in account and account not in names:
                    self.forget(account)

    def _summaries(self, now: datetime) -> None:
        at, common = now.timestamp(), self.common()
        for account, (prefs, last) in self.people.all().items():
            due = prefs.summary_due(at, self.zone)
            if due is None or due <= last or at - due > SUMMARY_LATE or not self.exists(account):
                continue
            channels = set(prefs.ticks["summary"]) & self.ready(account, prefs, common)
            message = self._summary(prefs, due) if channels else None
            with self.store.change() as db:
                db.execute("UPDATE notify_users SET summary_at = ? WHERE account = ?", (at, account))
                if message is not None:
                    self._queue(db, account, prefs, channels, message, at)
        self.wake()

    def _summary(self, prefs: Prefs, due: float) -> Message:
        until = datetime.fromtimestamp(due, UTC)
        since = until - timedelta(days=7 if prefs.summary == "weekly" else 1)
        events, requests = self.store.summary_counts(since, until)
        named = self._watcher.namer()
        by_site: dict[str, list[int]] = {}
        for host, numbers in events.items():
            site = named(host)
            if prefs.sites and site not in prefs.sites:
                continue
            sums = by_site.setdefault(site, [0, 0])
            sums[0] += numbers[0]
            sums[1] += numbers[1]
        if prefs.sites:
            requests = {site: n for site, n in requests.items() if named(site) in prefs.sites}
        busiest = sorted((s for s in by_site if s != OTHER), key=lambda s: (-sum(by_site[s]), s))
        down = [site for site in self._watcher.down() if not prefs.sites or named(site) in prefs.sites]
        return Message(
            "summary",
            "news",
            f"summary:{int(due)}",
            due,
            "/dashboard?range=" + ("7d" if prefs.summary == "weekly" else "24h"),
            sites=tuple(busiest[:3]),
            since=since.timestamp(),
            facts={
                "examined": inspection(self.store).state,
                "requests": sum(requests.values()) if requests else None,
                "blocked": sum(n[0] for n in by_site.values()),
                "reported": sum(n[1] for n in by_site.values()),
                "down": down,
            },
        )

    # from the queue to the servers
    def work(self, channel: str, now: float | None = None) -> bool:
        """Send one message if one is due. Whether there was one."""
        row = self.outbox.take(channel, time.time() if now is None else now)
        if row is None:
            return False
        why, final = "", False
        try:
            self._deliver(row)
        except Failed as exc:
            why, final = str(exc), isinstance(exc, Refused)
        except Exception as exc:  # noqa: BLE001 - whatever it is, the next one has its turn; its words may name a target
            log.error("sending a message by %s failed unexpectedly: %s", channel, type(exc).__name__)
            why = "The notification could not be sent."
        done = time.time() if now is None else now
        if why:
            log.warning("a message by %s did not go out: %s", channel, why)
            self.outbox.failed(row, why, done, final=final)
        else:
            self.outbox.sent(row, done)
        return True

    def _deliver(self, row: Row) -> None:
        common, prefs, body = self.common(), self.people.of(row.account), row.body
        if row.channel not in self.ready(row.account, prefs, common) or not self.exists(row.account):
            raise Refused("There is no target for this notification any more.")
        if row.channel == "webhook":
            self._send_web(self.webhook(row.account), self.guard.for_webhooks(), _json(body))
        elif row.channel == "ntfy":
            token = self.secrets.get(NTFY_TOKEN)
            data = {
                "topic": prefs.topic,
                "title": body["title"],
                "message": body["text"],
                "priority": body["priority"],
                "click": body["link"],
            }
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            try:
                self._send_web(common.ntfy, self.guard, _json(data), headers)
            except send.Answered as exc:
                raise Failed(NTFY_REFUSED.get((bool(token), exc.status), str(exc))) from exc
        else:
            id = hashlib.sha256(f"{row.account}\0{row.key}\0{row.created}".encode()).hexdigest()[:32]
            self._send_mail(
                self.guard,
                f"<{id}@{urlsplit(self.settings.base_url).hostname or 'localhost'}>",
                prefs.mail,
                body["title"],
                f"{body['text']}\n\n{body['link']}\n",
                host=common.mail_host,
                port=common.mail_port,
                tls=common.mail_tls,
                user=common.mail_user,
                password=self.secrets.get(MAIL_PASSWORD),
                sender=common.mail_sender,
            )

    def sign_of_life(self, now: datetime | None = None) -> None:
        now = now or datetime.now(UTC)
        url = self.secrets.get(LIFE)
        if not url:
            self.life = Life()
            return
        if inspection(self.store, now).state != EXAMINED:
            self.life = replace(self.life, error="Not sent, because requests are not checked, or nobody knows.")
            return
        try:
            self._send_web(url, self.guard)
            self.life = Life(now.timestamp())
        except Failed as exc:
            self.life = replace(self.life, error=str(exc))

    # the loops
    def wake(self) -> None:
        """Somebody may wait at the page for a test message."""
        loop = self._loop
        if loop is not None:
            with suppress(RuntimeError):  # it is closing
                for event in self._wake.values():
                    loop.call_soon_threadsafe(event.set)

    async def run(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._wake = {channel: asyncio.Event() for channel in CHANNELS}
        with ThreadPoolExecutor(len(CHANNELS) + 2, "notify") as threads:
            try:
                await run_in(threads, self.outbox.start)
            except Exception:  # what was being sent stays as it is, the others still go out
                log.exception("the queue of messages could not be prepared")
            async with asyncio.TaskGroup() as group:
                group.create_task(self._again(threads, "looking for what is worth a message", self.look, LOOK_SECONDS))
                group.create_task(self._again(threads, "the sign of life", self.sign_of_life, LIFE_SECONDS))
                for channel in CHANNELS:
                    group.create_task(self._send_loop(threads, channel))

    @staticmethod
    async def _again(threads: ThreadPoolExecutor, what: str, step: Callable[[], None], seconds: float) -> None:
        while True:
            try:
                await run_in(threads, step)
            except Exception:  # keep the loop alive
                log.exception("%s failed", what)
            await asyncio.sleep(seconds)

    async def _send_loop(self, threads: ThreadPoolExecutor, channel: str) -> None:
        event = self._wake[channel]
        while True:
            event.clear()
            more = False
            try:
                more = await run_in(threads, self.work, channel)
            except Exception:  # keep the loop alive
                log.exception("the queue of messages by %s cannot be used", channel)
            if not more:
                with suppress(TimeoutError):
                    await asyncio.wait_for(event.wait(), IDLE_SECONDS)


def _json(data: Mapping[str, Any]) -> bytes:
    return json.dumps(data, ensure_ascii=False).encode()
