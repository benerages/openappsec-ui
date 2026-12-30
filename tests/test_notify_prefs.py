"""What a user and an installation choose, and the words of the messages."""

import json
import os
import stat
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import pytest

from oas_waf_control.db import Store
from oas_waf_control.notify.prefs import CHANNELS, OCCASIONS, Common, Prefs, Rule, Secrets
from oas_waf_control.notify.targets import Refused
from oas_waf_control.notify.texts import Message, payload, words

ZURICH = ZoneInfo("Europe/Zurich")


def at(text):
    return datetime.fromisoformat(text).replace(tzinfo=ZURICH).timestamp()


def test_a_new_user_wants_the_two_most_important_things():
    new = Prefs()
    assert {o: set(new.ticks[o]) for o in OCCASIONS if new.ticks[o]} == {"gone": set(CHANNELS), "attack": set(CHANNELS)}
    assert new.sites == () and not new.quiet and new.summary == "off" and not new.addresses


def test_the_choice_survives_storing_and_nonsense_does_not_break_it():
    chosen = Prefs(lang="de", topic="t", ticks={"site": frozenset({"mail"})}, sites=("a.example.com",), quiet=True)
    assert Prefs.load(chosen.dump()) == chosen and Prefs.load(chosen.dump()).ticks["gone"] == frozenset()
    for text in ("", "[]", "{", '{"ticks": 5, "lang": "xx", "quiet_from": "99:99", "sites": "a", "summary_day": 9}'):
        assert Prefs.load(text) == Prefs()


@pytest.mark.parametrize(
    ("start", "end", "now", "until"),
    [
        ("22:00", "07:00", "2026-12-29T23:30", "2026-12-30T07:00"),
        ("22:00", "07:00", "2026-12-30T03:00", "2026-12-30T07:00"),
        ("22:00", "07:00", "2026-12-30T07:00", None),
        ("12:00", "13:00", "2026-12-30T12:30", "2026-12-30T13:00"),
        ("12:00", "13:00", "2026-12-30T11:59", None),
        ("22:00", "07:00", "2027-03-27T23:00", "2027-03-28T07:00"),  # an hour shorter
        ("08:00", "08:00", "2026-12-30T08:00", None),
    ],
)
def test_quiet_hours(start, end, now, until):
    p = Prefs(quiet=True, quiet_from=start, quiet_to=end)
    assert p.quiet_until(at(now), ZURICH) == (at(until) if until else None)
    assert Prefs(quiet_from=start, quiet_to=end).quiet_until(at(now), ZURICH) is None


def test_when_a_summary_was_due_last():
    daily = Prefs(summary="daily", summary_time="08:00")
    assert daily.summary_due(at("2026-12-30T08:00"), ZURICH) == at("2026-12-30T08:00")
    assert daily.summary_due(at("2026-12-30T07:59"), ZURICH) == at("2026-12-29T08:00")
    weekly = Prefs(summary="weekly", summary_time="08:00", summary_day=0)  # 28.12.2026 is a Monday
    assert weekly.summary_due(at("2026-12-30T12:00"), ZURICH) == at("2026-12-28T08:00")
    assert Prefs().summary_due(at("2026-12-30T12:00"), ZURICH) is None


def test_thresholds():
    assert Rule() == Rule(20, 3, 5)
    for bad in ((0, 3, 5), (20, 0, 5), (20, 3, 1), (20, 5, 5), (10**9, 3, 5)):  # 5 x the least "usual" is more than 20
        with pytest.raises(Refused):
            Rule.read(*map(str, bad))
    assert Rule.read("50", "10", "20") == Rule(50, 10, 20)
    common = Common(rules={"a.example.com": Rule(50, 3, 10)})
    assert common.rule_of("a.example.com").events == 50 and common.rule_of("b.example.com") == Rule()
    assert Common.load(common.dump()) == common and Common.load("nonsense") == Common()


def test_secrets_have_a_file_of_their_own_that_no_copy_of_the_database_holds(tmp_path):
    path = str(tmp_path / "notify-secrets.json")
    secrets = Secrets(path)
    secrets.set("mail", "pw-123")
    assert Secrets(path).get("mail") == "pw-123" and stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert "pw-123" not in repr(secrets)
    secrets.set("mail", "")
    assert Secrets(path).get("mail") == "" and "mail" not in json.loads(open(path).read())
    open(path, "w").write("{")
    assert Secrets(path).get("mail") == ""


ATTACK = Message(
    "attack",
    "begin",
    "attack:1:begin",
    at("2026-12-29T14:03"),
    "/events?view=list",
    sites=("a.example.com", "b.example.com"),
    kind="Vulnerability Scanning",
    count=31,
    blocked=30,
    senders=2,
    addresses=(("203.0.113.9", 30), ("192.168.1.4", 1)),
)
BASE = "https://appsec.example.com"


def test_a_message_says_site_kind_count_and_time_and_an_address_only_if_wanted():
    title, text = words(ATTACK, "en", ZURICH)
    for part in ("a.example.com", "b.example.com", "31", "2 addresses", "Vulnerability Scanning", "14:03"):
        assert part in title + text
    assert "203.0.113.9" not in title + text
    assert "203.0.113.9" in words(ATTACK, "en", ZURICH, addresses=True)[1]
    data = payload(ATTACK, "en", ZURICH, BASE, addresses=False)
    assert "203.0.113.9" not in json.dumps(data)
    assert data["occasion"] == "attack" and data["state"] == "begin" and data["version"] == 1
    assert data["link"] == f"{BASE}/events?view=list" and data["sites"] == ["a.example.com", "b.example.com"]
    assert (data["events"], data["blocked"], data["senders"]) == (31, 30, 2)
    assert data["time"] == "2026-12-29T13:03:00Z"
    assert payload(ATTACK, "en", ZURICH, BASE, addresses=True)["addresses"] == ["203.0.113.9", "192.168.1.4"]


def every_message():
    now = at("2026-12-29T14:03")
    for occasion, state in [
        *[(o, s) for o in ("gone", "attack", "site") for s in ("begin", "end")],
        ("attack", "news"),
        *[(o, "news") for o in ("own", "certificate", "version", "summary", "test", "limit")],
    ]:
        for why in {"gone": ("stopped", "refused", "log", "other"), "own": ("trusted", "signed-in", "regular")}.get(
            occasion, ("",)
        ):
            yield Message(
                occasion,
                state,
                "k",
                now,
                "/x",
                sites=("a.example.com",) * (occasion != "limit"),
                why=why,
                name="wild",
                since=now - 700,
                until=now + 3600,
                count=1,
                blocked=1,
                senders=1,
                facts={"requests": 5, "blocked": 1, "reported": 2, "examined": "examined", "down": ["x.example.com"]},
            )


def test_every_message_has_words_in_both_languages():
    for message in every_message():
        english, german = words(message, "en", ZURICH), words(message, "de", ZURICH)
        assert all(english) and all(german) and english != german, message
        assert "\u00df" not in "".join(german) and "{" not in "".join(english + german)
        assert len(english[0]) < 100 and len(german[0]) < 100
        assert " 1 events" not in english[1] and "1 addresses" not in english[1]


def test_many_sites_are_counted_and_not_all_named():
    many = Message("attack", "begin", "k", 0, "/x", sites=tuple(f"s{n}.example.com" for n in range(40)), count=99)
    assert "and 35 more" in words(many, "en", ZURICH)[1] and "s20." not in words(many, "en", ZURICH)[1]


def test_the_database_keeps_the_choice_by_account(tmp_path):
    from oas_waf_control.notify.prefs import People

    store = Store(str(tmp_path / "t.db"))
    people = People(store)
    people.save("anna", Prefs(topic="a"), datetime(2026, 12, 29, tzinfo=UTC).timestamp())
    assert people.of("anna").topic == "a" and people.of("bert") == Prefs() and list(people.all()) == ["anna"]
    people.rename("anna", "maria")
    assert list(people.all()) == ["maria"]
    people.forget("maria")
    assert not people.all()
    store.close()
