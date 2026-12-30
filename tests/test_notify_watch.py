"""When something is worth a message, and when it is not."""

import json
from datetime import UTC, datetime, timedelta

import pytest

from oas_waf_control.agents import STATS
from oas_waf_control.db import Store
from oas_waf_control.notify.prefs import STATE, Common, Rule
from oas_waf_control.notify.texts import SITE_OFFLINE
from oas_waf_control.notify.watch import Watcher
from oas_waf_control.site_health import NGINX_GONE, PREFIX, Answers
from oas_waf_control.timefmt import to_agent_ts
from support import check, ev, insert_event

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
SITE, SHOP = "app.example.com", "shop.example.com"


class World:
    """A store and a clock. Each step looks as Control does, and keeps what was found."""

    def __init__(self, store):
        self.store, self.now, self.n = store, NOW, 0
        self.trusted, self.newest, self.certs, self.seen = set(), "", [], {}
        self.agent()

    def watcher(self):
        return Watcher(
            self.store,
            sites=lambda: frozenset({SITE, SHOP}),
            trusted=lambda ip: ip in self.trusted,
            newest=lambda: self.newest,
            certificates=lambda: self.certs,
            seen=self.seen,
        )

    def agent(self, connections=4, state="ready", running="running"):
        line = json.dumps({"state": state, "connections": connections, "decisions": {"requests": 1}})
        self.store.set_state(STATS, f"{to_agent_ts(self.now)} {line}")
        for key, value in {"agent_running": running, "ingest_status": "connected"}.items():
            self.store.set_state(key, value)

    def events(self, count=1, ips=1, ago=1.0, **kw):
        for i in range(count):
            self.n += 1
            when = to_agent_ts(self.now - timedelta(minutes=ago))
            e = ev(event_time=when, source_ip=kw.pop("ip", None) or f"203.0.113.{i % ips}", **kw)
            insert_event(self.store, f"{when}{self.n}", f"h{self.n}", e)

    def look(self, minutes=0.0, watcher=None):
        self.now += timedelta(minutes=minutes)
        found, state = (watcher or self.watcher()).look(self.now)
        self.store.set_state("notify_watch", state)
        return [m for m in found]


@pytest.fixture
def world(tmp_path):
    store = Store(str(tmp_path / "t.db"))
    yield World(store)
    store.close()


def said(messages):
    return [(m.occasion, m.state) for m in messages]


# --- the protection ---------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("broken", "why"),
    [
        ({"running": "stopped"}, "stopped"),
        ({"running": "missing"}, "missing"),
        ({"connections": 0}, "no-connection"),
        ({"state": "not_ready"}, "no-policy"),
    ],
)
def test_protection_is_gone_after_a_minute_and_back_once(world, broken, why):
    watcher = world.watcher()
    assert not world.look(watcher=watcher)
    world.agent(**broken)
    assert not world.look(0, watcher) and not world.look(0.9, watcher)
    found = world.look(0.2, watcher)
    assert said(found) == [("gone", "begin")] and found[0].why == why
    assert not world.look(1, watcher)
    world.agent(**broken)
    assert not world.look(0, world.watcher())  # a restart of Control does not say it again
    world.agent()
    assert said(world.look()) == [("gone", "end")] and not world.look()


def test_a_short_restart_is_no_message(world):
    watcher = world.watcher()
    world.agent(running="stopped")
    assert not world.look(0, watcher)
    world.agent()
    assert not world.look(0.8, watcher)
    world.agent(running="stopped")
    assert not world.look(0.8, watcher)


def test_an_agent_that_no_longer_says_how_it_is(world):
    watcher = world.watcher()
    assert not world.look(0, watcher) and not world.look(2.6, watcher)
    assert [m.why for m in world.look(1.1, watcher)] == ["old-numbers"]


def test_a_refused_policy_is_a_message_of_its_own(world):
    watcher = world.watcher()
    world.store.set_state("policy_written_at", to_agent_ts(world.now))
    world.store.set_state("policy_refused_at", to_agent_ts(world.now + timedelta(seconds=5)))
    assert not world.look(0, watcher)
    world.agent()
    assert [(m.occasion, m.why) for m in world.look(1, watcher)] == [("gone", "refused")]
    world.store.set_state("policy_loaded_at", to_agent_ts(world.now + timedelta(minutes=1)))
    assert [(m.state, m.why) for m in world.look(0, watcher)] == [("end", "refused")]


# --- a larger attack --------------------------------------------------------------------------------
def test_twenty_events_of_one_sender_are_an_attack_and_nineteen_are_not(world):
    world.events(19)
    assert not world.look()
    world.events(1)
    (m,) = world.look()
    assert (m.occasion, m.state, m.count, m.blocked, m.senders) == ("attack", "begin", 20, 20, 1)
    assert m.sites == (SITE,) and m.kind == "SQL Injection" and m.addresses == (("203.0.113.0", 20),) and not m.internal


def test_five_senders_are_an_attack_and_four_are_not(world):
    world.events(4, ips=4)
    assert not world.look()
    world.events(5, ips=5)
    assert said(world.look()) == [("attack", "begin")]


def test_one_message_for_the_whole_server_and_one_when_it_is_over(world):
    world.events(20)
    assert said(world.look()) == [("attack", "begin")]
    world.events(6, ips=6, http_host=SHOP, host=SHOP)
    (wider,) = world.look(5)  # for those who watch only the other site; the queue knows who has it already
    assert wider.sites == (SITE, SHOP)
    key = wider.key
    world.agent()
    assert not world.look(5) and not world.look(20)
    world.agent()
    world.events(25)  # within the pause: the same one
    assert not world.look()
    for _ in range(2):
        world.agent()
        assert not world.look(10)
    world.agent()
    (over,) = world.look(11)
    assert (over.occasion, over.state, over.count, over.senders) == ("attack", "end", 51, 6)
    assert over.sites == (SITE, SHOP) and over.key.rpartition(":")[0] == key.rpartition(":")[0]
    assert not world.look()


def goes_on(world, minutes, count, ips=1, **kw):
    """The attack after so many minutes with so many blocked requests, without a gap that would end it."""
    for left in range(minutes - 20, 0, -20):
        world.now += timedelta(minutes=20)
        world.agent()
        world.events(20)
        assert not world.look(), left
    world.now += timedelta(minutes=minutes - 20 * max(0, (minutes - 1) // 20))
    world.agent()
    world.events(count, ips, **kw)
    return world.look()


def test_an_attack_that_grew_tenfold_is_said_again_and_a_smaller_change_is_not(world):
    world.events(20)
    (begin,) = world.look()
    assert not goes_on(world, 40, 199)
    more, again = goes_on(world, 20, 200)
    assert (more.occasion, more.state, more.blocked, more.sites) == ("attack", "news", 200, (SITE,))
    assert more.key.rpartition(":")[0] == begin.key.rpartition(":")[0] and more.key != begin.key
    assert again.key == begin.key  # for those who have not heard of it; the queue leaves out the others
    assert not goes_on(world, 40, 1999)  # measured by what was told last
    assert goes_on(world, 20, 2000)[0].blocked == 2000


def test_there_are_thirty_minutes_between_two_messages(world):
    world.events(20)
    world.look()
    assert not goes_on(world, 15, 200)
    assert not goes_on(world, 14, 200)
    assert goes_on(world, 2, 0)[0].state == "news"


def test_few_blocked_requests_at_the_beginning_do_not_make_every_window_ten_times_as_large(world):
    world.events(20, action="Detect")
    assert world.look()[0].blocked == 0
    assert not goes_on(world, 40, 49)
    assert goes_on(world, 20, 50)[0].blocked == 50


def test_a_site_that_joins_is_said_once_when_the_thirty_minutes_are_over(world):
    shop = {"http_host": SHOP, "host": SHOP}
    world.events(20)
    world.look()
    assert [m.state for m in goes_on(world, 15, 20, **shop)] == ["begin"]  # for those who watch only that one
    assert [m.state for m in goes_on(world, 14, 20, **shop)] == []
    more, _begin = goes_on(world, 2, 20, **shop)
    assert more.state == "news" and more.sites == (SITE, SHOP)
    assert not goes_on(world, 40, 20, **shop)
    assert not goes_on(world, 20, 4, ips=4, http_host="other.example.com", host="Any")  # below the threshold


def test_an_attack_that_goes_on_for_a_day_is_said_once_a_day(world):
    world.events(20)
    begin = world.now
    world.look()
    said_after = []
    while world.now - begin < timedelta(hours=49):
        world.now += timedelta(minutes=20)
        world.agent()
        world.events(5, ips=5)  # a constant number of events would become the usual one
        if found := world.look():
            assert [m.state for m in found] == ["news", "begin"]
            said_after.append((world.now - begin) / timedelta(hours=1))
    assert said_after == [24, 48]


def test_an_attack_that_an_older_version_stored_goes_on(world):
    start = world.now.timestamp() - 600
    attack = {"start": start, "last": start + 500, "sites": [SITE]}
    world.store.set_state("notify_watch", json.dumps({"attack": attack}))
    world.events(20)
    assert not world.look()


@pytest.mark.parametrize(
    "kw",
    [
        {"incident_type": "Geo Filter", "raw": "{}"},
        {"incident_type": "Http limit violation"},
        {"action": "Detect", "override": "Accept"},
    ],
)
def test_what_is_no_attack_does_not_count(world, kw):
    world.events(30, ips=10, **kw)
    assert not world.look()


def test_our_own_checks_are_neither_an_attack_nor_somebody_of_our_own(world):
    world.trusted.add("127.0.0.1")
    for n in range(30):
        insert_event(world.store, f"c{n}", f"c{n}", check(event_time=to_agent_ts(NOW), http_host=SITE))
    assert not world.look()


def test_usual_is_what_nineteen_of_twenty_windows_stay_below(world):
    """A site with constant events: 10 in each ten minutes for two of the fourteen days."""
    with world.store.change() as db:
        for window in range(2 * 144):
            for n in range(10):
                when = to_agent_ts(NOW - timedelta(days=5) + timedelta(minutes=10 * window, seconds=n))
                db.execute(
                    "INSERT INTO events (docker_ts, line_hash, event_time, host, http_host, source_ip, incident_type, "
                    "action) VALUES (?, ?, ?, ?, ?, '203.0.113.1', 'SQL Injection', 'Prevent')",
                    (when, f"u{window}-{n}", when, SITE, SITE),
                )
    assert world.store.usual_events(SITE, NOW - timedelta(days=14), NOW) == 10
    world.events(29)
    assert not world.look()
    world.events(1)
    assert said(world.look()) == [("attack", "begin")]


def test_each_site_can_have_thresholds_of_its_own(world):
    world.store.set_state(STATE, Common(rule=Rule(50, 3, 50), rules={SHOP: Rule(5, 1, 50)}).dump())
    world.events(20)
    assert not world.look()
    world.events(5, http_host=SHOP, host=SHOP)
    assert world.look()[0].sites == (SHOP,)


def test_names_that_no_site_has_are_not_repeated(world):
    for n in range(5):
        world.events(1, ip=f"203.0.113.{n + 1}", http_host=f"made-up-{n}.example.net", host="Any")
    (m,) = world.look()
    assert m.sites == ("*",)


def test_a_private_address_is_marked(world):
    for _ in range(20):
        world.events(1, ip="192.168.1.4")
    assert world.look()[0].internal


# --- somebody of our own ---------------------------------------------------------------------------
def test_a_trusted_or_signed_in_address_that_is_blocked(world):
    world.trusted.add("198.51.100.7")
    world.seen["198.51.100.8"] = world.now.timestamp() - 3600
    world.events(1, ip="198.51.100.7")
    world.events(1, ip="198.51.100.8", http_host=SHOP, host=SHOP)
    world.events(1, ip="198.51.100.9")
    found = world.look()
    assert {(m.occasion, m.why, m.sites) for m in found} == {
        ("own", "trusted", (SITE,)),
        ("own", "signed-in", (SHOP,)),
    }
    assert all(m.path.startswith("/events/") for m in found)
    world.events(3, ip="198.51.100.7")
    assert not world.look(1)  # it was said


def test_an_address_that_only_was_reported_is_not_blocked(world):
    world.trusted.add("198.51.100.7")
    world.events(3, ip="198.51.100.7", action="Detect")
    assert not world.look()


def traffic(world, ip, days, requests=20, c4xx=0):
    for day in range(1, days + 1):
        hour = (world.now - timedelta(days=day)).strftime("%Y-%m-%dT%H")
        world.store.add_traffic({(hour, SITE, ip): (requests, c4xx, 0)}, {})


def test_somebody_who_came_regularly_and_is_blocked_again_and_again(world):
    traffic(world, "198.51.100.1", days=3)
    traffic(world, "198.51.100.2", days=2)
    traffic(world, "198.51.100.3", days=5, c4xx=15)  # somebody who looks for files
    for last in (1, 2, 3):
        for _ in range(2):
            world.events(1, ip=f"198.51.100.{last}")
    assert not world.look()
    for last in (1, 2, 3):
        world.events(1, ip=f"198.51.100.{last}")
    (m,) = [m for m in world.look() if m.occasion == "own"]
    assert (m.why, m.count, m.senders) == ("regular", 3, 1) and m.addresses[0][0] == "198.51.100.1"


# --- a site, a certificate, a version ----------------------------------------------------------------
def answers(world, *steps):
    a = Answers.load(world.store.get_state(PREFIX + SITE))
    for ago, status in steps:
        a.add(world.now - timedelta(minutes=ago), status)
    world.store.set_state(PREFIX + SITE, a.dump())


def test_a_site_that_does_not_answer_for_five_minutes_and_then_does(world):
    answers(world, (20, 200), (4, 502), (0, 502))
    assert not world.look()
    world.agent()
    world.now += timedelta(minutes=2)
    world.agent()
    answers(world, (0, 502))
    (m,) = world.look()
    assert (m.occasion, m.state, m.sites, m.why) == ("site", "begin", (SITE,), "") and not world.look()
    answers(world, (0, 200))
    assert said(world.look()) == [("site", "end")] and not world.look()


def test_a_site_for_which_nginx_does_not_answer_is_told_as_such(world):
    a = Answers()
    for ago, status in ((20, 200), (7, NGINX_GONE), (0, NGINX_GONE)):
        a.note_asked(world.now - timedelta(minutes=ago), status)
    world.store.set_state(PREFIX + SITE, a.dump())
    (m,) = world.look()
    assert (m.occasion, m.state, m.why) == ("site", "begin", SITE_OFFLINE)


def test_an_error_of_yesterday_is_no_message(world):
    answers(world, (1500, 502), (1400, 502))
    assert not world.look()


def test_a_site_that_is_closed_because_the_protection_is_gone_is_not_said_as_well(world):
    watcher = world.watcher()
    world.agent(running="stopped")
    answers(world, (7, 503), (0, 503))
    world.look(0, watcher)
    assert said(world.look(1.1, watcher)) == [("gone", "begin")]


def cert(world, life, left):
    end = world.now + timedelta(days=left)
    world.certs = [("wild", (SITE,), (end - timedelta(days=life)).timestamp(), end.timestamp())]


@pytest.mark.parametrize(
    ("life", "left", "late"),
    [
        (90, 30, False),
        (90, 17, True),
        (6, 3, False),
        (6, 1.1, True),
        (365, 40, False),
        (365, 20, True),
        (90, -40, False),
    ],
)
def test_a_certificate_is_late_measured_by_its_whole_life(world, life, left, late):
    cert(world, life, left)
    assert said(world.look()) == ([("certificate", "news")] if late else [])
    assert not world.look()


def test_a_certificate_that_has_ended_is_said_once_more(world):
    cert(world, 90, 10)
    assert said(world.look()) == [("certificate", "news")]
    world.now += timedelta(days=11)
    world.agent()
    assert said(world.look()) == [("certificate", "news")] and not world.look()


def test_a_new_version_is_said_once(world):
    world.newest = "1.2.0"
    assert [(m.occasion, m.name) for m in world.look()] == [("version", "1.2.0")] and not world.look()
    world.newest = ""  # the answer was not read once
    assert not world.look()
    world.newest = "1.2.0"
    assert not world.look()


NAMED_WRONG = '{"attack": {"start": 1, "last": 1, "sites": [], "told": "x", "named": 5}}'


def test_nonsense_in_the_state_does_not_stop_it(world):
    for text in ("[]", "{", '{"attack": 5, "gone": [], "own": {"x": "y"}, "sites": 1}', NAMED_WRONG):
        world.store.set_state("notify_watch", text)
        assert not world.look()
