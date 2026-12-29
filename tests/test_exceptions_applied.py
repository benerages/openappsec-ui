"""Requests about which an exception decided: they need nobody, and the pages say which exception it was. The
events are those of oas-agent 1.0.0."""

import json
import re
import sqlite3

import pytest

from oas_waf_control.db import EventFilter, Store
from oas_waf_control.events import exception_id, read_line
from support import insert_event

SKIP = "9e40e61b-0d70-8ebe-adf4-04898a82348f"  # of the name skip-q
POLICY = """policies:
  default:
    mode: prevent-learn
    exceptions: [skip-q]
exceptions:
  - name: skip-q
    action: skip
    url: [^/save$]
    paramName: [^q$]
"""


def line(override="Ignore", type_="", action="Detect", severity="Info", ids=(SKIP,), host="app.example.com", **more):
    source = {"assetId": "Any", "serviceName": "HTTP Transaction Handler"}
    if ids:
        source["exceptionIdList"] = list(ids)
    data = {
        "eventReferenceId": more.pop("ref", "e4b173da-8486-4242-83a4-b1fa20bf04c8"),
        "assetId": "Any",
        "httpHostName": host,
        "httpMethod": "GET",
        "httpUriPath": more.pop("path", "/save"),
        "sourceIP": more.pop("ip", "192.0.2.7"),
        "securityAction": action,
        "waapOverride": override,
        "waapIncidentType": type_,
        **more,
    }
    event = {
        "eventTime": more.pop("at", "2026-12-29T19:08:47.000"),
        "eventName": "Web Request",
        "eventSeverity": severity,
        "eventAudience": "Security",
        "eventSource": source,
        "eventData": data,
    }
    return json.dumps(event)


def event(**kw):
    from datetime import UTC, datetime, timedelta

    from oas_waf_control.timefmt import to_agent_ts

    found = read_line(line(**kw))[1]
    found.event_time = to_agent_ts(datetime.now(UTC) - timedelta(minutes=5))
    return found


def store_events(client, *events):
    for n, e in enumerate(events):
        assert insert_event(client.app.state.store, f"d{n}", f"h{n}", e)
    return client.app.state.store.query_events(EventFilter(None, None))[0]


def text(html):
    html = html[html.index("<main") :]
    return " ".join(re.sub(r"<[^>]+>", " ", html).split())


def test_the_id_of_an_exception_is_the_one_of_the_agent():
    assert exception_id("one") == "4d2036d4-940d-8df5-8056-04a00217f583"  # behaviour/exceptions.md
    assert exception_id("skip-q") == SKIP


def test_what_an_exception_decided():
    assert event().exceptions == SKIP and event().settled
    assert event(override="Accept").settled
    assert event(override="Drop", action="Prevent", severity="Medium").settled
    assert event(override="Drop", action="Prevent", type_="Vulnerability Scanning").settled
    # the exception was for one field, and in another one there was something too
    assert not event(type_="Cross Site Scripting", severity="Critical").settled
    assert not event(override="None", type_="Cross Site Scripting").settled


@pytest.mark.parametrize(
    ("kw", "said"),
    [
        ({}, "an exception leaves out what was found"),
        ({"override": "Accept"}, "let through by an exception, not examined"),
        ({"override": "Drop", "action": "Prevent", "severity": "Medium"}, "blocked by an exception"),
    ],
)
def test_the_page_of_such_an_event_asks_for_nothing(client, policy, kw, said):
    policy.write_text(POLICY)
    (e,) = store_events(client, event(**kw))
    page = text(client.get(f"/events/{e.id}").text)
    assert said in page
    assert "attack type unknown" not in page and "nothing found" not in page
    assert "Let this request through" not in page and "False alarm" not in page
    assert "skip-q" in client.get(f"/events/{e.id}").text  # which one it was


def test_such_requests_are_never_open(client, policy):
    policy.write_text(POLICY)
    many = [event(ip=f"192.0.2.{n}") for n in range(1, 70)]  # more senders than the check looks at
    store_events(client, *many, event(override="Drop", action="Prevent", severity="Medium", path="/gone", ids=("x",)))
    assert 'data-count=""' in client.get("/_status/open-count").text
    assert "/save" not in text(client.get("/events?open=1").text)
    covered = text(client.get("/events?open=0").text)
    assert "/save" in covered and "/gone" in covered
    everything = text(client.get("/events").text)
    assert "attack type unknown" not in everything and "let through by an exception" in everything


def test_another_finding_in_the_same_request_stays_open(client, policy):
    policy.write_text(POLICY)
    store_events(client, event(type_="Cross Site Scripting", severity="Critical", matchedParameter="z"))
    assert "/save" in text(client.get("/events?open=1").text)


def test_sites_of_one_rule_are_groups_of_their_own(client, policy):
    policy.write_text(
        POLICY.replace("[^/save$]", "[^/q$]").replace("[^q$]", "[^a$]\n    hostName: ['^blog[.]example[.]com$']")
    )
    finding = {"override": "None", "type_": "Cross Site Scripting", "ids": (), "path": "/q", "matchedParameter": "a"}
    store_events(client, event(host="shop.example.com", **finding), event(host="blog.example.com", **finding))
    page = client.get("/events?open=1").text
    assert "shop.example.com" in text(page) and "2×" not in text(page)
    assert "blog.example.com" not in re.sub(r"(?s)<select.*?</select>", "", page)
    assert 'data-count="1"' in client.get("/_status/open-count").text
    # and the link leads to the events of this site
    link = next(url for url in re.findall(r'class="count" href="([^"]+)"', page)).replace("&amp;", "&")
    assert "site=shop.example.com" in link and "blog.example.com" not in text(client.get(link).text)


# --- what a limit was about ------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("type_", "details"),
    [
        ("Request Rate Limit", "2 per minute for /lim*, 37 more since the last event"),
        ("Http limit violation", "Http request url size exceeded (3000 Bytes)"),
        ("Illegal http method violation", "Http method received: BREW"),
        ("Schema Validation", "missing parameter"),
    ],
)
def test_the_details_of_a_limit_are_shown(client, policy, type_, details):
    policy.write_text(POLICY)
    (e,) = store_events(
        client, event(override="None", type_=type_, action="Prevent", ids=(), waapIncidentDetails=details)
    )
    assert e.details == details
    page = text(client.get(f"/events/{e.id}").text)
    assert details in page and "False alarm" not in page


# --- the database ----------------------------------------------------------------------------------
def test_events_of_an_older_database_are_read_again(tmp_path):
    from oas_waf_control import db

    path = str(tmp_path / "x.db")
    old = sqlite3.connect(path, isolation_level=None)
    for step in db._MIGRATIONS[:7]:
        step(old)
    old.execute("PRAGMA user_version = 7")
    rows = [
        ("shop.example.com", "/a", line()),
        (
            "blog.example.com",
            "/a",
            line(type_="Request Rate Limit", override="None", waapIncidentDetails="2 per minute"),
        ),
        ("", "/a", "no json"),
    ]
    for n, (host, where, raw) in enumerate(rows):
        old.execute(
            "INSERT INTO events (docker_ts, line_hash, host, http_host, path, incident_type, raw, event_time) "
            "VALUES (?, ?, 'Any', ?, ?, 'X', ?, '2026-12-29T19:00:00.000')",
            (f"d{n}", f"h{n}", host, where, raw),
        )
    insert = (
        "INSERT INTO hides (kind, host, path, incident_type, reason, created_by, created_at, upto_id) "
        "VALUES ('group', ?, ?, 'X', 'noise', 'admin', '2026-12-29T19:00:00.000', 3)"
    )
    old.execute(insert, ("Any", "/a"))
    old.execute(insert, ("gone.example.com", "/b"))
    old.close()
    store = Store(path)
    found = {e.http_host: e for e in store.query_events(EventFilter(None, None))[0]}
    assert found["shop.example.com"].exceptions == SKIP
    assert found["blog.example.com"].details == "2 per minute"
    # what was hidden for a rule stays hidden, for each of its sites
    hidden = sorted(h.host for h in store.hides())
    assert hidden == ["Any", "blog.example.com", "gone.example.com", "shop.example.com"]
    store.close()
