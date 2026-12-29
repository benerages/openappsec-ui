"""Hiding event groups and source addresses on the events page: the routes, tabs and buttons."""

import json
import re

import pytest

from conftest import TEST_USER, csrf_post
from oas_waf_control import open_groups
from support import add, ev


def key(e):
    return json.dumps([e.host, e.path, e.incident_type, e.matched_parameter])


def store(client):
    return client.app.state.store


def menu_count(client):
    return re.search(r'data-count="([^"]*)"', client.get("/_status/open-count").text).group(1)


def test_hiding_a_group_moves_it_to_the_hidden_tab(client, policy):
    e = ev(path="/scan")
    add(client, e)
    r = csrf_post(client, "/events/hides", {"only": key(e), "reason": "bad_actor", "back": "/events?open=1"})
    assert r.status_code == 303 and r.headers["location"] == "/events?open=1"
    assert "/scan" not in client.get("/events?open=1").text
    hidden = client.get("/events?open=h").text
    assert "/scan" in hidden and "Bad actor" in hidden and 'Hidden <span class="n">1</span>' in hidden


def test_hiding_checked_groups_at_once(client, policy):
    a, b, c = ev(path="/a"), ev(path="/b"), ev(path="/c")
    add(client, a, b, c)
    r = csrf_post(client, "/events/hides", {"keys": [key(a), key(b)], "reason": "noise"})
    assert r.status_code == 303
    assert sorted(h.path for h in store(client).hides()) == ["/a", "/b"]
    assert {h.reason for h in store(client).hides()} == {"noise"}
    html = client.get("/events?open=1").text
    assert "/c</code>" in html and "/a</code>" not in html and "/b</code>" not in html
    assert 'Hidden <span class="n">2</span>' in html


def test_the_hide_button_of_a_row_hides_only_that_group(client, policy):
    a, b = ev(path="/a"), ev(path="/b")
    add(client, a, b)
    r = csrf_post(client, "/events/hides", {"keys": [key(a), key(b)], "only": key(b), "reason": "noise"})
    assert r.status_code == 303
    assert [h.path for h in store(client).hides()] == ["/b"]


def test_the_hide_names_who_hid_it(client, policy):
    e = ev(path="/scan")
    add(client, e)
    csrf_post(client, "/events/hides", {"only": key(e), "reason": "noise"})
    assert store(client).hides()[0].created_by == TEST_USER
    hidden = client.get("/events?open=h").text
    assert "Hidden: Noise by admin" in hidden


def test_show_again_brings_the_group_back(client, policy):
    e = ev(path="/scan")
    add(client, e)
    csrf_post(client, "/events/hides", {"only": key(e), "reason": "noise"})
    hide_id = store(client).hides()[0].id
    r = csrf_post(client, "/events/hides/remove", {"hide_id": hide_id, "back": "/events?open=h"})
    assert r.status_code == 303 and r.headers["location"] == "/events?open=h"
    assert store(client).hides() == []
    assert "/scan</code>" in client.get("/events?open=1").text


def test_removing_an_unknown_hide_is_not_found(client, policy):
    assert csrf_post(client, "/events/hides/remove", {"hide_id": 99}).status_code == 404
    assert csrf_post(client, "/events/hides/again", {"hide_id": 99}).status_code == 404


def test_the_menu_count_leaves_hidden_groups_out(client, policy):
    a, b = ev(path="/a"), ev(path="/b")
    add(client, a, b)
    assert menu_count(client) == "2"
    csrf_post(client, "/events/hides", {"only": key(a), "reason": "noise"})
    assert menu_count(client) == "1"


def test_a_post_without_csrf_is_refused(client, policy):
    r = client.post("/events/hides", data={"only": "[]"}, follow_redirects=False)
    assert r.status_code == 403 and client.app.state.store.hides() == []


@pytest.mark.parametrize("path", ["/events/hides/source", "/events/hides/remove", "/events/hides/again"])
def test_the_other_hide_posts_without_csrf_are_refused(client, policy, path):
    s = store(client)
    hide_id = s.add_hide("source", None, "203.0.113.5", "bad_actor", TEST_USER)
    s._db.execute("UPDATE hides SET expired_at = '2026-12-18T00:00:00.000', expired_event_id = 1")
    before = s.hides()
    data = {"source_ip": "198.51.100.7", "reason": "noise", "hide_id": str(hide_id)}
    r = client.post(path, data=data, follow_redirects=False)
    assert r.status_code == 403 and s.hides() == before


def test_the_overview_leaves_hidden_groups_out(client, policy):
    a = ev(path="/a")
    add(client, a, ev(path="/b", ref_id="r-2"))
    html = client.get("/dashboard").text
    assert "All 2 in Events" in html and "2 flagged requests need your decision" in html
    csrf_post(client, "/events/hides", {"only": key(a), "reason": "noise"})
    html = client.get("/dashboard").text
    assert "All 1 in Events" in html and "1 flagged request needs your decision" in html


@pytest.mark.parametrize(
    "data",
    [
        {"only": "not json", "reason": "noise"},
        {"only": json.dumps(["a", "b", "c"]), "reason": "noise"},
        {"only": json.dumps(["a", "b", "c", 4]), "reason": "noise"},
        {"only": json.dumps(["a", "b", "c", "d"]), "reason": "spam"},
        {"only": json.dumps({"a": "b"}), "reason": "noise"},
        {"keys": [json.dumps(["a", "b", "c", "d"]), "[1]"], "reason": "noise"},
        {"keys": [json.dumps(["a", "b", "c", str(i)]) for i in range(501)], "reason": "noise"},
    ],
)
def test_broken_hide_requests_store_nothing(client, policy, data):
    assert csrf_post(client, "/events/hides", data).status_code == 400
    assert client.app.state.store.hides() == []


def test_a_source_that_is_not_an_address_is_refused(client, policy):
    r = csrf_post(client, "/events/hides/source", {"source_ip": "example.com", "reason": "noise"})
    assert r.status_code == 400 and store(client).hides() == []
    r = csrf_post(client, "/events/hides/source", {"source_ip": "", "reason": "noise"})
    assert r.status_code == 400 and store(client).hides() == []
    r = csrf_post(client, "/events/hides/source", {"source_ip": "203.0.113.5", "reason": "spam"})
    assert r.status_code == 400 and store(client).hides() == []


def test_a_source_hide_is_stored(client, policy):
    r = csrf_post(client, "/events/hides/source", {"source_ip": " 203.0.113.5 ", "reason": "bad_actor"})
    assert r.status_code == 303
    [h] = store(client).hides()
    assert (h.kind, h.source_ip, h.reason, h.created_by) == ("source", "203.0.113.5", "bad_actor", TEST_USER)


def test_a_source_hide_keeps_the_address_as_the_events_have_it(client, policy):
    """Events are compared by their address text: "2001:db8::1" would never match this one."""
    add(client, ev(path="/scan", source_ip="2001:DB8::0001"), ev(path="/other", source_ip="198.51.100.7"))
    assert hide_source(client, ip=" 2001:DB8::0001 ").status_code == 303
    assert [h.source_ip for h in store(client).hides()] == ["2001:DB8::0001"]
    html = client.get("/events?open=1").text
    assert "/other</code>" in html and "/scan</code>" not in html


def test_a_source_with_a_zone_is_refused(client, policy):
    assert hide_source(client, ip="fe80::1%eth0").status_code == 400
    assert store(client).hides() == []


def test_back_off_site_goes_to_the_events_page(client, policy):
    e = ev(path="/scan")
    add(client, e)
    r = csrf_post(client, "/events/hides", {"only": key(e), "reason": "noise", "back": "https://evil.example/"})
    assert r.status_code == 303 and r.headers["location"] == "/events?open=1"
    r = csrf_post(client, "/events/hides/remove", {"hide_id": store(client).hides()[0].id, "back": "//evil.example"})
    assert r.headers["location"] == "/events?open=1"


def test_hide_again_renews_an_expired_hide(client, policy):
    e = ev(path="/scan")
    add(client, e)
    csrf_post(client, "/events/hides", {"only": key(e), "reason": "bad_actor"})
    add(client, ev(path="/scan", ref_id="r-2", action="Detect"))  # got through: the hide ends
    html = client.get("/events?open=1").text
    assert "/scan</code>" in html and "Came back: Bad actor" in html and "Hide again" in html
    [h] = store(client).hides()
    assert h.expired and f"/events/{h.expired_event_id}" in html
    r = csrf_post(client, "/events/hides/again", {"hide_id": h.id})
    assert r.status_code == 303
    [renewed] = store(client).hides()
    assert not renewed.expired and renewed.id == h.id and renewed.reason == "bad_actor"
    assert "/scan</code>" not in client.get("/events?open=1").text


def test_a_came_back_hide_can_be_removed(client, policy):
    e = ev(path="/scan")
    add(client, e)
    csrf_post(client, "/events/hides", {"only": key(e), "reason": "bad_actor"})
    add(client, ev(path="/scan", ref_id="r-2", action="Detect"))
    client.get("/events?open=1")
    csrf_post(client, "/events/hides/remove", {"hide_id": store(client).hides()[0].id})
    assert store(client).hides() == []
    assert "Came back" not in client.get("/events?open=1").text


def test_the_all_tab_marks_hidden_groups(client, policy):
    e = ev(path="/scan")
    add(client, e)
    csrf_post(client, "/events/hides", {"only": key(e), "reason": "noise"})
    assert "Hidden: Noise" in client.get("/events").text


def test_the_open_tab_offers_the_hide_controls(client, policy):
    e = ev(path="/scan")
    add(client, e)
    html = client.get("/events?open=1").text
    assert '<form id="hide-form"' in html and 'action="/events/hides"' in html
    assert 'name="keys"' in html and 'name="only"' in html and 'form="hide-form"' in html
    assert '<option value="bad_actor" selected>Bad actor</option>' in html
    # one form for the bar, none inside it: the checkboxes reach it by its id
    bar = html[html.index('<form id="hide-form"') :]
    assert "<form" not in bar[5 : bar.index("</form>")]


def test_the_open_tab_says_how_many_groups_are_hidden(client, policy):
    a, b = ev(path="/a"), ev(path="/b")
    add(client, a, b)
    assert "group hidden" not in client.get("/events?open=1").text
    csrf_post(client, "/events/hides", {"only": key(a), "reason": "noise"})
    html = client.get("/events?open=1&host=app.example.com").text
    assert "1 group hidden" in html
    assert re.search(r'1 group hidden\. <a href="/events\?[^"]*host=app\.example\.com&amp;open=h"', html)


def test_the_hidden_tab_lists_sources_and_other_hides(client, policy):
    add(client, ev(path="/a", source_ip="203.0.113.5"), ev(path="/b", source_ip="203.0.113.5"))
    csrf_post(client, "/events/hides/source", {"source_ip": "203.0.113.5", "reason": "bad_actor"})
    stale = json.dumps(["gone.example.com", "/old", "SQL Injection", "id"])
    csrf_post(client, "/events/hides", {"only": stale, "reason": "noise"})
    html = client.get("/events?open=h").text
    assert 'Hidden <span class="n">2</span>' in html  # both groups, by their source
    assert "203.0.113.5" in html and "gone.example.com" in html and "/old" in html
    source_row = html[html.index('<td data-l="Address"><code>203.0.113.5</code>') :]
    assert re.search(r"<td[^>]*>2</td>", source_row[: source_row.index("</tr>")])  # its events in the period
    assert "Show again" in html


def test_the_hidden_tab_says_when_nothing_is_hidden(client, policy):
    add(client, ev(path="/a"))
    assert "Nothing is hidden." in client.get("/events?open=h").text


def test_the_hidden_tab_needs_the_policy(client):
    add(client, ev(path="/a"))
    html = client.get("/events?open=h").text
    assert "could not be read" in html and "/a</code>" in html  # like Open: every group, with the reason


def test_the_tab_counts_do_not_depend_on_the_tab(client, policy, monkeypatch):
    """An older, unchecked group with a group hide counts under Hidden, not Open, on every tab;
    together the tabs count what "All" lists."""
    monkeypatch.setattr(open_groups, "OPEN_SCAN_LIMIT", 1)
    older = ev(path="/older", minutes_ago=30)
    add(client, ev(path="/new", minutes_ago=5), ev(path="/old", minutes_ago=20), older)
    csrf_post(client, "/events/hides", {"only": key(older), "reason": "noise"})
    for tab in ("1", "0", "h"):
        html = client.get(f"/events?open={tab}").text
        assert 'Open <span class="n">2</span>' in html, tab
        assert 'Hidden <span class="n">1</span>' in html, tab
        assert 'All <span class="n">3</span>' in html, tab
        assert "Only the newest 1 groups were checked" in html, tab
    listed = client.get("/events").text
    assert listed.count('<div class="grp') == 3
    assert listed.count("Hidden: Noise") == 1  # the older group, by its group hide


@pytest.fixture
def only_an_older_group_hidden(client, policy, monkeypatch):
    """The newest group is checked and open; the older one is not checked and has a group hide.
    One more event lies before the period."""
    monkeypatch.setattr(open_groups, "OPEN_SCAN_LIMIT", 1)
    older = ev(path="/older", minutes_ago=30)
    add(client, ev(path="/new", minutes_ago=5), older, ev(path="/before", minutes_ago=60 * 24 * 10))
    csrf_post(client, "/events/hides", {"only": key(older), "reason": "noise"})
    return client


def test_the_note_on_unchecked_groups_follows_the_tab(only_an_older_group_hidden):
    """Open lists every older group that counts as open: none here. Covered and Hidden never
    checked the older groups, hidden or not."""
    client = only_an_older_group_hidden
    html = client.get("/events?open=1").text
    assert "Only the newest 1 groups were checked" not in html and "Show older events" in html
    for tab in ("0", "h"):
        html = client.get(f"/events?open={tab}").text
        assert "Only the newest 1 groups were checked" in html, tab
        assert "Show older events" not in html, tab  # that check ends before them


def test_the_open_note_counts_the_hidden_groups_like_the_tab(only_an_older_group_hidden):
    html = only_an_older_group_hidden.get("/events?open=1").text
    assert 'Hidden <span class="n">1</span>' in html and "1 group hidden." in html


def test_the_hidden_tab_explains_older_hidden_groups(only_an_older_group_hidden):
    html = only_an_older_group_hidden.get("/events?open=h").text
    assert 'Hidden <span class="n">1</span>' in html
    assert "No group of this period is hidden" not in html
    assert "1 older hidden group was not checked; it is listed under Other hidden groups." in html
    assert "older hidden groups that were not checked are listed below" in html
    assert "older ones that were not checked" in html  # the caption of the table
    table = html[html.index("<h2>Other hidden groups</h2>") :]
    assert "/older" in table


def test_the_all_tab_marks_groups_hidden_by_their_source(client, policy):
    add(client, ev(path="/a", source_ip="203.0.113.5"), ev(path="/b"))
    csrf_post(client, "/events/hides/source", {"source_ip": "203.0.113.5", "reason": "bad_actor"})
    html = client.get("/events").text
    assert html.count("Hidden: Bad actor") == 1
    row = html[html.index("<code>/a</code>") :]
    assert "Hidden: Bad actor" in row[: row.index("</div>")]


def test_the_all_tab_checks_no_groups_when_nothing_is_hidden(client, policy, monkeypatch):
    """The check against the exceptions only serves the marks there: with no active hide, none."""
    from oas_waf_control.web import routes_events

    e = ev(path="/a")
    add(client, e, ev(path="/b", ref_id="r-2", action="Detect"))

    async def no_check(*args):
        raise AssertionError("the All tab checked the groups")

    monkeypatch.setattr(routes_events, "cached_scan", no_check)
    html = client.get("/events").text
    assert "/a</code>" in html and "/b</code>" in html and "Hidden:" not in html
    # a hide that ended hides nothing either
    client.app.state.store.add_hide("group", tuple(json.loads(key(e))), "", "bad_actor", TEST_USER)
    add(client, ev(path="/a", ref_id="r-3", action="Detect"))
    assert client.get("/events").status_code == 200
    assert client.app.state.store.hides()[0].expired


def test_the_all_tab_does_not_mark_a_covered_group(client, policy):
    from test_exceptions_web import sha

    e = ev(path="/a")
    [eid] = add(client, e)
    csrf_post(client, "/events/hides", {"only": key(e), "reason": "noise"})
    r = csrf_post(client, "/exceptions", {"event": eid, "fields": ["url"], "action": "accept", "sha256": sha(policy)})
    assert r.status_code == 303
    html = client.get("/events").text
    assert "<code>/a</code>" in html and "Hidden: Noise" not in html  # an exception beats a hide


def test_without_the_policy_the_all_tab_marks_group_hides(client):
    e = ev(path="/a")
    add(client, e)
    client.app.state.store.add_hide("group", tuple(json.loads(key(e))), "", "noise", TEST_USER)
    assert "Hidden: Noise" in client.get("/events").text


def test_a_hidden_group_with_too_many_variants_leaves_no_note(client, policy, monkeypatch):
    monkeypatch.setattr(open_groups, "VARIANT_LIMIT", 1)
    a = ev(path="/a", source_ip="203.0.113.5")
    add(client, a, ev(path="/a", ref_id="r-2", source_ip="203.0.113.6"), ev(path="/b"))
    assert "count as open" in client.get("/events?open=1").text
    csrf_post(client, "/events/hides", {"only": key(a), "reason": "noise"})
    assert "count as open" not in client.get("/events?open=1").text


def hide_source(client, ip="203.0.113.5", reason="bad_actor"):
    return csrf_post(client, "/events/hides/source", {"source_ip": ip, "reason": reason})


def test_the_event_offers_to_hide_its_source(client, policy):
    [i] = add(client, ev(source_ip="203.0.113.5"))
    for url in (f"/events/{i}", f"/events/{i}/pane"):
        html = client.get(url).text
        assert "Hide this source" in html and 'name="source_ip" value="203.0.113.5"' in html


def test_the_events_page_checks_the_end_of_hides_once(client, policy, monkeypatch):
    """The pane's source hide comes from the hides the page loaded, not from a second check."""
    add(client, ev(path="/a", source_ip="203.0.113.5"))
    hide_source(client)
    s = store(client)
    calls = []
    real = s.expire_hides
    monkeypatch.setattr(s, "expire_hides", lambda: calls.append(1) or real())
    html = client.get("/events?open=h").text
    assert "Source hidden (Bad actor)" in html and len(calls) == 1


def test_an_event_without_a_source_offers_nothing(client, policy):
    [i] = add(client, ev(source_ip=""))
    assert "Hide this source" not in client.get(f"/events/{i}").text


def test_a_hidden_source_shows_show_again_on_the_event(client, policy):
    [i] = add(client, ev(source_ip="203.0.113.5"))
    assert hide_source(client).status_code == 303
    for url in (f"/events/{i}", f"/events/{i}/pane"):
        html = client.get(url).text
        assert "Source hidden (Bad actor)" in html and "Show again" in html
        assert "Hide this source" not in html


def test_an_ended_source_hide_can_be_renewed_from_the_event(client, policy):
    [i] = add(client, ev(source_ip="203.0.113.5"))
    hide_source(client)
    add(client, ev(path="/other", ref_id="r-2", action="Detect", source_ip="203.0.113.5"))  # got through
    html = client.get(f"/events/{i}").text
    assert "Hide again" in html and "Remove" in html and "Hide this source" not in html
    assert "/events/hides/again" in html and "/events/hides/remove" in html


def test_hiding_a_source_hides_its_groups_from_open(client, policy):
    add(client, ev(path="/scan", source_ip="203.0.113.5"), ev(path="/other", source_ip="198.51.100.7"))
    hide_source(client)
    html = client.get("/events?open=1").text
    assert "/other</code>" in html and "/scan</code>" not in html


def test_the_list_view_does_not_mark_a_covered_event(client, policy):
    from test_exceptions_web import sha

    e = ev(path="/a")
    [eid] = add(client, e)
    csrf_post(client, "/events/hides", {"only": key(e), "reason": "noise"})
    assert "Hidden: Noise" in client.get("/events?view=list").text
    r = csrf_post(client, "/exceptions", {"event": eid, "fields": ["url"], "action": "accept", "sha256": sha(policy)})
    assert r.status_code == 303
    html = client.get("/events?view=list").text
    assert 'class="covered"' in html and "Hidden: Noise" not in html  # an exception beats a hide


def test_the_list_view_marks_events_of_hidden_sources(client, policy):
    add(client, ev(path="/scan", source_ip="203.0.113.5"))
    assert "Hidden: Bad actor" not in client.get("/events?view=list").text
    hide_source(client)
    assert "Hidden: Bad actor" in client.get("/events?view=list").text


def test_a_row_hide_button_is_locked_while_its_form_is_sent(client):
    """The row's Hide button sits outside #hide-form (form="hide-form"): the lock must reach it,
    and coming back from the browser's cache must free it."""
    js = client.get("/static/app.js").text
    assert "clicked.disabled = true" in js
    restore = js[js.index('addEventListener("pageshow"') :]
    assert 'document.querySelectorAll("[data-locked]")' in restore


def words(html):
    return " ".join(re.sub(r"<[^>]+>", "", html).split())


def test_hidden_requests_are_not_called_covered(client, policy):
    a = ev(path="/a")
    add(client, a, ev(path="/b", ref_id="r-2"))
    csrf_post(client, "/events/hides", {"only": key(a), "reason": "noise"})
    t = words(client.get("/dashboard").text)
    assert "The other 1 is hidden." in t and "cover" not in t.split("Waiting for a decision")[0]
    csrf_post(client, "/events/hides", {"only": key(ev(path="/b")), "reason": "noise"})
    t = words(client.get("/dashboard").text)
    assert "All of them are hidden." in t and "Every flagged request of this period is hidden." in t
    t = words(client.get("/events?open=1").text)
    assert "every group that matches these filters is hidden or covered by an exception, or there is none" in t
    policy.write_text(
        policy.read_text().replace("  default:\n", "  default:\n    exceptions: [b]\n", 1)
        + "\nexceptions:\n  - name: b\n    action: skip\n    url: [^/b$]\n"
    )
    t = words(client.get("/dashboard").text)
    assert "All of them are hidden or covered by exceptions in the policy." in t
    assert "Every flagged request of this period is hidden or covered by an exception." in t


def test_the_event_that_ended_a_hide_is_linked_only_while_it_exists(client, policy):
    e = ev(path="/scan", action="Detect")
    csrf_post(client, "/events/hides", {"only": key(e), "reason": "bad_actor"})
    hide_source(client)
    add(client, ev(path="/scan", action="Detect", minutes_ago=60 * 24 * 3, source_ip="203.0.113.5"))
    html = client.get("/events?open=h").text
    ended = store(client).hides()[0].expired_event_id
    assert ended and html.count(f'<a href="/events/{ended}?') == 2
    assert f'<a href="/events/{ended}?' in client.get("/events?open=1").text
    store(client).purge_older_than(1)
    add(client, ev(path="/scan"))  # the group is there again
    html = client.get("/events?open=h").text
    assert f"/events/{ended}?" not in html and html.count("not blocked") == 2
    html = client.get("/events?open=1").text
    assert "Came back" in html and "Not blocked" in html and f"/events/{ended}?" not in html
