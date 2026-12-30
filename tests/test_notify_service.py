"""From what happened to the message: who gets it, on which way, when, and with what."""

import asyncio
import json
import sqlite3
import threading
from contextlib import suppress
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

from oas_waf_control.agents import STATS
from oas_waf_control.config import Settings
from oas_waf_control.db import Store
from oas_waf_control.notify.outbox import HOURLY
from oas_waf_control.notify.prefs import CHANNELS, LIFE, MAIL_PASSWORD, NTFY_TOKEN, STATE, Common, Prefs, webhook_of
from oas_waf_control.notify.send import Answered
from oas_waf_control.notify.service import Notifier
from oas_waf_control.notify.targets import Failed, Refused
from oas_waf_control.notify.texts import Message
from oas_waf_control.timefmt import to_agent_ts
from support import ev, insert_event

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
AT = NOW.timestamp()
SITE = "app.example.com"
ALL = Common(
    ntfy="https://ntfy.example.com",
    mail_host="mail.example.com",
    mail_sender="waf@example.com",
    mail_user="waf",
    webhooks=True,
)
GONE = Message("gone", "begin", "gone:down:1:begin", AT, "/agent", why="stopped", since=AT)
ATTACK = Message(
    "attack", "begin", "attack:1:begin", AT, "/events", sites=(SITE,), count=20, addresses=(("203.0.113.9", 20),)
)


class Lines:
    """The way out: keeps what was sent, or fails with `error`."""

    def __init__(self):
        self.web, self.mail, self.error = [], [], None

    def send_web(self, url, guard, body=None, headers=None):
        self.web.append((url, json.loads(body) if body else None, dict(headers or {})))
        if self.error:
            raise self.error

    def send_mail(self, guard, id, to, title, text, **server):
        self.mail.append((id, to, title, text, server))
        if self.error:
            raise self.error


@pytest.fixture
def lines():
    return Lines()


@pytest.fixture
def notifier(tmp_path, lines):
    store = Store(str(tmp_path / "t.db"))
    settings = Settings(base_url="https://appsec.example.com", data_dir=str(tmp_path), tz="Europe/Zurich")
    n = Notifier(
        settings,
        store,
        exists=lambda account: account != "gone-user",
        send_web=lines.send_web,
        send_mail=lines.send_mail,
    )
    store.set_state(STATE, ALL.dump())
    yield n
    store.close()


def user(notifier, account="anna", **kw):
    notifier.people.save(account, Prefs(**{"topic": "t1", "mail": "anna@example.com", **kw}), AT - 100_000)


def send(notifier, now=AT):
    while any([notifier.work(channel, now) for channel in CHANNELS]):
        pass


def test_a_message_goes_to_each_ticked_channel_with_a_target(notifier, lines):
    user(notifier)
    notifier.secrets.set(webhook_of("anna"), "https://hook.example.com/s3cret")
    notifier.secrets.set(NTFY_TOKEN, "tk")
    notifier.secrets.set(MAIL_PASSWORD, "pw")
    notifier.tell([ATTACK], AT)
    send(notifier)
    ntfy, hook = lines.web
    assert ntfy[0] == ALL.ntfy and ntfy[1]["topic"] == "t1" and ntfy[2] == {"Authorization": "Bearer tk"}
    assert ntfy[1]["click"] == "https://appsec.example.com/events" and SITE in ntfy[1]["message"]
    assert hook[0] == "https://hook.example.com/s3cret" and hook[1]["occasion"] == "attack" and not hook[2]
    ((id, to, _title, text, server),) = lines.mail
    assert (
        to == "anna@example.com" and "https://appsec.example.com/events" in text and id.endswith("@appsec.example.com>")
    )
    assert server["password"] == "pw" and server["user"] == "waf"
    # an address of a visitor goes only by mail unless the user wants it
    assert "203.0.113.9" in text and "203.0.113.9" not in json.dumps(lines.web)


def test_addresses_go_everywhere_if_the_user_wants_it(notifier, lines):
    user(notifier, addresses=True)
    notifier.tell([ATTACK], AT)
    send(notifier)
    assert "203.0.113.9" in lines.web[0][1]["message"]


@pytest.mark.parametrize(
    "kw",
    [
        {"ticks": {}},
        {"topic": "", "mail": ""},
        {"sites": ("other.example.com",)},
        {"account": "gone-user"},
    ],
)
def test_who_gets_nothing(notifier, lines, kw):
    user(notifier, **kw)
    notifier.tell([ATTACK], AT)
    send(notifier)
    assert not lines.web and not lines.mail


def test_what_is_not_about_a_site_comes_with_chosen_sites_too(notifier, lines):
    user(notifier, sites=("other.example.com",), mail="")
    notifier.tell([GONE], AT)
    send(notifier)
    assert len(lines.web) == 1


def test_a_channel_that_was_switched_off_for_all_sends_nothing(notifier, lines):
    user(notifier)
    notifier.tell([ATTACK], AT)
    notifier.store.set_state(STATE, Common().dump())
    send(notifier)
    notifier.tell([replace(ATTACK, key="attack:2:begin")], AT)
    assert (
        not lines.web and not lines.mail and not notifier.store._q("SELECT 1 FROM notify_queue WHERE state='waiting'")
    )


def test_the_end_goes_only_to_those_who_got_the_beginning(notifier, lines):
    user(notifier, "anna", mail="")
    notifier.tell([ATTACK], AT)
    user(notifier, "bert", mail="", topic="t2")
    notifier.tell([replace(ATTACK, state="end", key="attack:1:end")], AT)
    send(notifier)
    assert [w[1]["topic"] for w in lines.web] == ["t1", "t1"]


def test_that_it_goes_on_is_for_those_who_heard_of_it_and_the_others_get_the_beginning(notifier, lines):
    user(notifier, "anna", mail="")
    notifier.tell([ATTACK], AT)
    user(notifier, "bert", mail="", topic="t2")
    notifier.tell([replace(ATTACK, state="news", key="attack:1:news-2"), ATTACK], AT)
    send(notifier)
    titles = {t: [w[1]["title"].split(":")[0] for w in lines.web if w[1]["topic"] == t] for t in ("t1", "t2")}
    assert titles == {"t1": ["Larger attack", "The attack goes on"], "t2": ["Larger attack"]}
    assert {w[1]["priority"] for w in lines.web} == {4}


def test_that_it_goes_on_never_overtakes_a_beginning_that_waits(notifier, lines):
    user(notifier, mail="")
    lines.error = Failed("The server answered with HTTP 500.")
    notifier.tell([ATTACK], AT)
    notifier.work("ntfy", AT)
    lines.error = None
    lines.web.clear()
    notifier.tell([replace(ATTACK, state="news", key="attack:1:news-2"), ATTACK], AT + 1)
    send(notifier, AT + 1)
    assert [w[1]["title"].split(":")[0] for w in lines.web] == ["Larger attack", "The attack goes on"]


def test_quiet_hours_hold_back_what_does_not_come_through(notifier, lines):
    user(notifier, mail="", quiet=True, quiet_from="12:00", quiet_to="14:00")  # it is 13:00 in Zurich
    notifier.tell([ATTACK, GONE], AT)
    send(notifier)
    assert [w[1]["title"] for w in lines.web] == ["Protection is gone"]
    send(notifier, AT + 3600)
    assert len(lines.web) == 2


def test_a_failure_is_shown_and_tried_again_and_never_names_the_target(notifier, lines, caplog):
    user(notifier, mail="")
    lines.error = Failed("The server answered with HTTP 500.")
    notifier.tell([GONE], AT)
    send(notifier)
    state = notifier.outbox.channels("anna", AT)["ntfy"]
    assert state.error == "The server answered with HTTP 500." and state.waiting == 1 and state.next_at > AT
    assert "t1" not in caplog.text and "ntfy.example.com" not in caplog.text
    lines.error = None
    send(notifier, AT + 60)
    assert notifier.outbox.channels("anna", AT + 60)["ntfy"].works


def test_whatever_breaks_in_sending_does_not_stop_the_others(notifier, lines):
    user(notifier, mail="")
    lines.error = RuntimeError("secret words")
    notifier.tell([GONE], AT)
    send(notifier)
    assert "secret" not in notifier.outbox.channels("anna", AT)["ntfy"].error


def examined(store, connections=4):
    line = json.dumps({"state": "ready", "connections": connections})
    store.set_state(STATS, f"{to_agent_ts(NOW)} {line}")
    store.set_state("agent_running", "running")
    store.set_state("ingest_status", "connected")


def test_a_look_stores_the_messages_and_what_was_said_together(notifier, lines):
    examined(notifier.store)
    user(notifier, mail="")
    for n in range(20):
        when = to_agent_ts(NOW - timedelta(minutes=1))
        insert_event(notifier.store, f"{n}", f"h{n}", ev(event_time=when))
    notifier.look(NOW)
    notifier.look(NOW)
    send(notifier)
    assert len(lines.web) == 1 and "Larger attack" in lines.web[0][1]["title"]


def test_a_summary_comes_once_at_its_time(notifier, lines):
    examined(notifier.store)
    user(
        notifier,
        mail="",
        summary="daily",
        summary_time="13:00",
        ticks={"summary": {"ntfy"}},
        quiet=True,
        quiet_from="00:00",
        quiet_to="23:00",
    )
    insert_event(notifier.store, "a", "a", ev(event_time=to_agent_ts(NOW - timedelta(hours=3))))
    notifier.look(NOW - timedelta(minutes=1))
    send(notifier)
    assert not lines.web  # the one of yesterday is too old by now
    notifier.look(NOW)
    notifier.look(NOW + timedelta(minutes=1))
    send(notifier, AT + 90)
    assert len(lines.web) == 1 and "Blocked: 1" in lines.web[0][1]["message"]


def test_a_sign_of_life_only_while_requests_are_examined(notifier, lines):
    notifier.secrets.set(LIFE, "https://push.example.com/k")
    examined(notifier.store, connections=0)
    notifier.sign_of_life(NOW)
    assert not lines.web
    examined(notifier.store)
    notifier.sign_of_life(NOW)
    assert lines.web == [("https://push.example.com/k", None, {})]
    lines.error = Failed("The server answered with HTTP 404.")
    notifier.sign_of_life(NOW)
    assert "404" in notifier.life.error


def test_whether_anybody_hears_that_the_protection_is_gone(notifier):
    assert not notifier.somebody_hears()
    user(notifier, "gone-user")
    user(notifier, "anna", ticks={"attack": {"ntfy"}})
    assert not notifier.somebody_hears()
    user(notifier, "bert")
    assert notifier.somebody_hears()


def test_a_test_message_comes_in_quiet_hours_too_and_not_without_end(notifier, lines):
    user(notifier, mail="", quiet=True, quiet_from="00:00", quiet_to="23:00")
    sent = [notifier.test("anna", "ntfy", AT + n) for n in range(12)]
    send(notifier, AT + 20)
    assert sent == [True] * 10 + [False] * 2 and len(lines.web) == 10


def test_a_new_name_and_a_removed_user(notifier):
    user(notifier)
    notifier.secrets.set(webhook_of("anna"), "https://hook.example.com/x")
    notifier.rename("anna", "maria")
    assert notifier.people.of("maria").topic == "t1" and notifier.secrets.get(webhook_of("maria"))
    notifier.forget("maria")
    assert notifier.people.of("maria") == Prefs() and not notifier.secrets.get(webhook_of("maria"))


def test_the_zone_of_the_messages_is_the_one_of_the_pages(notifier):
    assert notifier.zone == ZoneInfo("Europe/Zurich")


def test_the_end_never_overtakes_a_beginning_that_waits(notifier, lines):
    user(notifier, mail="")
    lines.error = Failed("The server answered with HTTP 500.")
    notifier.tell([GONE], AT)
    for later in (0, 40, 120, 300):
        send(notifier, AT + later)
    lines.web.clear()
    lines.error = None
    notifier.tell([replace(GONE, state="end", key="gone:down:1:end", at=AT + 310)], AT + 310)
    send(notifier, AT + 310)
    assert [w[1]["title"] for w in lines.web] == ["Protection is gone", "Protection is back"]
    lines.web.clear()
    send(notifier, AT + 7200)
    assert not lines.web


def test_a_summary_for_a_chosen_name_with_a_wildcard_counts_its_hosts(notifier, lines):
    notifier._watcher._sites = lambda: ["*.example.com", "app.example.com"]
    ticks, sites = {"summary": {"ntfy"}}, ("*.example.com",)
    user(notifier, mail="", summary="daily", summary_time="13:00", ticks=ticks, sites=sites)
    when = to_agent_ts(NOW - timedelta(hours=3))
    insert_event(notifier.store, "a", "a", ev(event_time=when, http_host="shop.example.com"))
    insert_event(notifier.store, "b", "b", ev(event_time=when))
    notifier.look(NOW)
    send(notifier)
    assert "Blocked: 1" in lines.web[0][1]["message"] and "*.example.com" in lines.web[0][1]["message"]


def test_what_the_pages_ask_does_not_wait_for_a_long_count(notifier):
    user(notifier)
    answers = []

    def ask():
        answers.append((notifier.somebody_hears(), notifier.outbox.channels("anna", AT)["ntfy"].waiting))

    asking = threading.Thread(target=ask, daemon=True)
    with notifier.store._aside_lock:  # a long count holds it
        asking.start()
        asking.join(3)
        assert answers == [(True, 0)]


def test_the_last_message_of_an_hour_about_the_protection_says_what_follows(notifier, lines):
    user(notifier, mail="")
    notifier.tell([replace(GONE, key=f"gone:down:{n}:begin") for n in range(HOURLY + 3)], AT)
    send(notifier)
    assert len(lines.web) == HOURLY + 1
    assert "only hear if the protection" not in lines.web[-1][1]["message"]
    assert "no more about the protection" in lines.web[-1][1]["message"]


def test_a_queue_that_cannot_be_prepared_does_not_end_the_sending(notifier, lines, monkeypatch):
    def broken():
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(notifier.outbox, "start", broken)
    user(notifier, mail="")
    assert notifier.test("anna", "ntfy")

    async def run():
        task = asyncio.create_task(notifier.run())
        for _n in range(60):
            if lines.web or task.done():
                break
            await asyncio.sleep(0.05)
        task.cancel()
        with suppress(asyncio.CancelledError, sqlite3.OperationalError):
            await task

    asyncio.run(run())
    assert len(lines.web) == 1


@pytest.mark.parametrize(
    ("token", "status", "words"),
    [
        ("tk", 401, "does not take the token"),
        ("", 401, "wants a token"),
        ("tk", 403, "may not write to this topic, or an access list"),
        ("", 403, "wants a token for this topic, or an access list"),
    ],
)
def test_a_refusal_of_ntfy_says_what_to_look_at(notifier, lines, token, status, words):
    user(notifier, mail="")
    notifier.secrets.set(NTFY_TOKEN, token)
    lines.error = Answered(status)
    notifier.tell([GONE], AT)
    send(notifier)
    error = notifier.outbox.channels("anna", AT)["ntfy"].error
    assert words in error and f"HTTP {status}" in error


def test_only_a_webhook_is_kept_out_of_private_networks(notifier):
    used = {}
    notifier._send_web = lambda url, guard, *rest: used.update({url: guard})
    notifier._send_mail = lambda guard, *rest, **server: used.update(mail=guard)
    user(notifier)
    notifier.secrets.set(webhook_of("anna"), "https://hook.example.com/x")
    notifier.secrets.set(LIFE, "https://push.example.com/k")
    examined(notifier.store)
    notifier.tell([GONE], AT)
    send(notifier)
    notifier.sign_of_life(NOW)
    for name in (ALL.ntfy, "mail", "https://push.example.com/k"):
        assert used[name].addresses("192.168.7.2", 443)
    with pytest.raises(Refused):
        used["https://hook.example.com/x"].addresses("192.168.7.2", 443)
