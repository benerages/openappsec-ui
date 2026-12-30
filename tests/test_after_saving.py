"""What somebody sees after making an exception: what it does, whether it is in force, and that it works."""

import re
from datetime import UTC, datetime, timedelta
from html import unescape
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import csrf_post
from oas_waf_control.events import exception_id
from oas_waf_control.timefmt import to_agent_ts
from support import add, ev


def words(html):
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", html)))


def sha(policy):
    import hashlib

    return hashlib.sha256(policy.read_bytes()).hexdigest()


@pytest.fixture
def saved(client, policy):
    """The answer after an exception for the first event."""
    [eid] = add(client, ev(severity="High"))
    data = {
        "event": eid,
        "fields": ["hostName", "url", "paramName"],
        "action": "auto",
        "back": "/events?open=1",
        "n": 3,
        "sha256": sha(policy),
        "cond_hostName": r"^app\.example\.com$",
        "cond_url": "^/search$",
        "cond_paramName": "^id$",
    }
    r = csrf_post(client, "/exceptions", data)
    assert r.status_code == 303
    return eid, r.headers["location"]


def test_the_event_stays_and_says_what_happens_now(client, saved):
    eid, where = saved
    parts = urlsplit(where)
    assert parts.path == f"/events/{eid}" and parse_qs(parts.query)["back"] == ["/events?open=1"]
    said = words(client.get(where).text)
    assert (
        "Saved: allow only the finding in parameter id on /search" in said
        and "sent as id to /search on app.example.com" in said
    )
    assert "OAS WAF usually loads it within 10 seconds" in said


def status(client, where):
    path = re.search(r'hx-get="(/_status/exception[^"]*)"', client.get(where).text)
    return client.get(unescape(path[1])).text


def test_it_says_when_it_is_in_force_and_that_it_works(client, saved, policy):
    _eid, where = saved
    store = client.app.state.store
    assert 'hx-trigger="every 3s"' in status(client, where)
    now = datetime.now(UTC)
    store.set_state("policy_loaded_at", to_agent_ts(now + timedelta(seconds=1)))
    said = words(status(client, where))
    assert "In force since" in said and "No request has met it yet" in said
    name = parse_qs(urlsplit(where).query)["saved"][0]
    passed = dict(incident_type="", matched_parameter="", matched_sample="", matched_location="", override="Ignore")
    add(client, ev(action="Detect", exceptions=exception_id(name), ref_id="p", **passed))
    said = client.get(f"/_status/exception?name={name}").text  # what the open page asks for
    assert "1 request has met it" in words(said) and "hx-trigger" not in said


def test_a_refused_policy_is_said(client, saved):
    client.app.state.store.set_state("policy_refused_at", to_agent_ts(datetime.now(UTC) + timedelta(seconds=1)))
    assert "refused" in words(status(client, saved[1]))


def test_undo_takes_it_out_again(client, saved, policy):
    eid, where = saved
    html = client.get(where).text
    form = re.search(r'<form[^>]*action="/exceptions/delete".*?</form>', html, re.S)[0]
    data = {k: unescape(v) for k, v in re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', form)}
    data.pop("csrf")
    r = csrf_post(client, "/exceptions/delete", data)
    assert r.status_code == 303 and r.headers["location"].startswith(f"/events/{eid}?")
    assert "exceptions" not in policy.read_text()
    assert "Exception deleted" in words(client.get(r.headers["location"]).text)


def test_deleting_from_the_list_says_so(client, saved, policy):
    name = parse_qs(urlsplit(saved[1]).query)["saved"][0]
    r = csrf_post(client, "/exceptions/delete", {"name": name, "sha256": sha(policy)})
    assert "Exception deleted" in words(client.get(r.headers["location"]).text)


def test_somebody_elses_name_in_the_address_says_nothing(client, saved):
    eid, _where = saved
    html = client.get(f"/events/{eid}?saved=other").text
    assert "Saved" not in words(html) and "/_status/exception" not in html


def test_the_short_form_shows_plain_values(client, policy):
    [eid] = add(client, ev(path="/a.php"))
    html = client.get(f"/events/{eid}/pane").text
    assert (
        re.search(r'<code class="plain">/a\.php</code>', html) and '<code class="plain">app.example.com</code>' in html
    )
    assert r'value="^/a\.php$"' in html  # the pattern goes along, and can be edited
    assert "Edit as patterns" in html


def test_the_page_itself_says_that_it_works_when_it_is_opened_again(client, saved, policy):
    _eid, where = saved
    client.app.state.store.set_state("policy_loaded_at", to_agent_ts(datetime.now(UTC) + timedelta(seconds=1)))
    name = parse_qs(urlsplit(where).query)["saved"][0]
    passed = dict(incident_type="", matched_parameter="", matched_sample="", matched_location="", override="Ignore")
    add(client, ev(action="Detect", exceptions=exception_id(name), ref_id="p", **passed))
    said = words(client.get(where).text)
    assert "1 request has met it" in said and "No request has met it yet" not in said
