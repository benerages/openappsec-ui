"""What the workshop counts. The numbers are compared with a second, simple way to count, over events of all kinds."""

import random
from collections import defaultdict
from datetime import timedelta

import pytest

from oas_waf_control.db import Store
from oas_waf_control.timefmt import to_agent_ts
from oas_waf_control.workshop import ATTACKS, COUNTRIES, LIMITS, PRIVATE, RULES, network_of
from support import ev, insert_event
from workshop_support import BLOG, NOW, POLICY, SENDERS, SHOP, again, flag, seen, write_policy


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "events.db"))
    yield s
    s.close()


@pytest.fixture
def policy_path(tmp_path):
    return write_policy(tmp_path / "policy" / "local_policy.yaml")


KINDS = {
    ATTACKS: ("Cross Site Scripting", "SQL Injection, Remote Code Execution"),
    LIMITS: ("Request Rate Limit", "Http limit violation", "Illegal http method violation", "Schema Validation"),
    COUNTRIES: ("Geo Filter",),
}


def everything(rng, number):
    """Events as an attacker and visitors could cause them, each with the kind that it has."""
    for n in range(number):
        kind = rng.choice([ATTACKS, ATTACKS, RULES, LIMITS, COUNTRIES])
        yield (
            kind,
            ev(
                ref_id=f"r{n}",
                event_time=to_agent_ts(NOW - timedelta(minutes=rng.randrange(1, 40 * 1440))),
                host=rng.choice([BLOG, "Any", "https://blog.example.com:8443", "*.wild.example.com"]),
                http_host=rng.choice(
                    [BLOG, "Blog.Example.com:8443", SHOP, "made-up.example.net", "", "a.wild.example.com"]
                ),
                method=rng.choice(["GET", "POST"]),
                path=rng.choice(["/a", "/a/1/b", "/a/22/b", "/a/x/b", "/a//b", "/a%3bb", "/"]),
                source_ip=rng.choice([*SENDERS, "198.51.100.99", "10.0.0.1", "192.168.1.9", "2001:db8:5:1::9", "***"]),
                incident_type="Path Traversal" if kind == RULES else rng.choice(KINDS[kind]),
                signature="base-env" if kind == RULES else "",
                severity=rng.choice(["Critical", "High", "Medium"]),
                action=rng.choice(["Detect", "Prevent"]),
                matched_location=rng.choice(["body", "cookie", "header", "url parameter", "referer"]),
                matched_parameter=rng.choice(["a", "b", "/a", "items[_num]", ""]),
                override=rng.choice(["None", "None", "None", "Accept", "Drop", "Ignore"]),
            ),
        )


def plainly(event):
    """The site of an event, told in another way than the code does."""
    name = event.http_host.lower().removesuffix(":8443")
    if name in (BLOG, SHOP):
        return name
    return {"Any": "", "https://blog.example.com:8443": BLOG}.get(event.host, event.host)


@pytest.mark.parametrize("seed", range(6))
def test_the_numbers_are_those_of_a_simple_count(store, seed):
    made = list(everything(random.Random(seed), 1500))
    for n, (_kind, event) in enumerate(made):
        insert_event(store, f"d{n:09d}", f"h{n}", event)
    found = seen(store)
    for days in (1, 7, 30):
        start = to_agent_ts(NOW - timedelta(days=days))
        wanted = defaultdict(list)
        for kind, event in made:
            if event.event_time >= start and event.override not in ("Accept", "Drop"):
                wanted[plainly(event), kind].append(event)
        for name in {site for site, _kind in wanted} | set(found.sites):
            for kind in (ATTACKS, RULES, LIMITS, COUNTRIES):
                events = wanted[name, kind]
                count = found.sites[name].periods[days][kind]
                assert count.requests == len(events), (name, days, kind)
                assert count.blocked == sum(e.action == "Prevent" for e in events)
                assert count.senders == len({network_of(e.source_ip) for e in events})
                assert sum(count.severities.values()) == len(events)
    # and the list has each site, method, path but for its numbers, place and field with two days or more
    start = to_agent_ts(NOW - timedelta(days=30))
    alike = {"/a/1/b": "/a/<n>/b", "/a/22/b": "/a/<n>/b"}
    groups = defaultdict(list)
    for kind, e in made:
        if kind == ATTACKS and e.event_time >= start and e.override not in ("Accept", "Drop"):
            where = alike.get(e.path, e.path)
            groups[plainly(e), e.method, where, e.matched_location, e.matched_parameter].append(e)
    wanted_list = {
        key: (len(events), len({network_of(e.source_ip) for e in events}), len(days))
        for key, events in groups.items()
        if len(days := {e.event_time[:10] for e in events}) >= 2
    }
    listed = {
        (one.site, one.method, alike.get(min(one.paths), min(one.paths)), one.place, one.field): (
            one.requests,
            one.senders,
            one.days,
        )
        for one in found.repeated
    }
    assert listed == wanted_list and len(listed) > 20


@pytest.mark.parametrize(
    ("address", "network"),
    [
        ("198.51.100.7", "198.51.100.0/24"),
        ("198.51.100.255", "198.51.100.0/24"),
        ("172.15.0.1", "172.15.0.0/24"),
        ("172.31.255.9", PRIVATE),
        ("::ffff:198.51.100.7", "198.51.100.0/24"),
        ("::ffff:10.1.2.3", PRIVATE),
        ("2001:db8:5:1::9", "2001:db8:5::/48"),
        ("fe80::1%eth0", PRIVATE),
        ("***", "***"),
        ("", ""),
    ],
)
def test_the_network_of_an_address(address, network):
    assert network_of(address) == network


def test_once_is_not_again(store):
    for ip in SENDERS:
        flag(store, ip, 1)
    assert seen(store).repeated == []


def test_one_sender_is_enough_to_look_at_it(store):
    """The owner of a small site is often the only one who writes there."""
    again(store, senders=SENDERS[:1], days=(1, 2))
    [found] = seen(store).repeated
    assert (found.senders, found.days, found.requests) == (1, 2, 2)


def test_what_most_senders_have_comes_first(store):
    again(store, senders=SENDERS[:1], days=range(1, 9), field="one")
    again(store, days=(1, 2), field="many")
    assert [f.field for f in seen(store).repeated] == ["many", "one"]


def test_parts_of_a_divided_value_are_one_field(store):
    again(store, days=(1,), field="body")
    again(store, days=(2,), field="body.pipe.sem")
    [found] = seen(store).repeated
    assert found.field == "body" and found.requests == 6


def test_numbers_in_a_path_are_one_place(store):
    for n in range(1, 4):
        flag(store, SENDERS[0], n, path=f"/notes/{n}/save")
    [found] = seen(store).repeated
    assert found.route == "/notes/<number>/save" and len(found.paths) == 3
    again(store, senders=SENDERS[:1], path="/page/7")
    assert {f.route for f in seen(store).repeated} == {"/notes/<number>/save", "/page/7"}


def test_the_newest_one_says_whether_an_exception_is_there(store, policy_path):
    again(store)
    again(store, field="other")
    text = POLICY.replace(
        "mode: detect-learn, practices: [web], triggers: [log]}",
        "mode: detect-learn, practices: [web], triggers: [log], exceptions: [e]}",
    )
    write_policy(
        policy_path, text + "exceptions:\n  - {name: e, action: skip, paramName: ['^body$'], url: ['^/notes/save$']}\n"
    )
    first, second = seen(store, policy_path).repeated
    assert (first.field, first.state) == ("other", "") and (second.field, second.state) == ("body", "exception")


def test_what_is_hidden_in_the_events_says_so(store):
    again(store)
    store.add_hide("group", (BLOG, "/notes/save", "Cross Site Scripting", "body"), "", "bad_actor", "admin")
    [found] = seen(store).repeated
    assert found.state == "hidden"


def test_older_events_do_not_count(store):
    again(store, days=(31, 32, 33))
    found = seen(store)
    assert found.repeated == [] and found.sites == {}
