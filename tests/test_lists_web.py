"""Sorting and filtering on the pages that have a list."""

import re
from html import unescape

import pytest

from conftest import csrf_post
from support import add, ev
from test_site_states_web import answered, hclient, row, text  # noqa: F401 - the fixture


def rows(html):
    """A server block whose names have different rules has a row for each."""
    return list(dict.fromkeys(re.findall(r'<tr class="host" data-(?:host|manual)="([^"]+)"', html)))


def first_cells(html):
    return [text(cell).strip() for cell in re.findall(r'<td data-l="Time">.*?<td data-l="Site">(.*?)</td>', html, re.S)]


def test_sites_with_a_problem_come_first_and_the_default_last(hclient):  # noqa: F811
    answered(hclient, "app.example.com", (20, 200))
    answered(hclient, "quiet.example.net", (90, 502), (5, 502))
    order = rows(hclient.get("/sites").text)
    assert order[0] == "quiet.conf" and order[-1] == "Any"


def test_sites_sort_by_their_titles_and_the_default_stays(hclient):  # noqa: F811
    html = hclient.get("/sites?sort=-name").text
    order = rows(html)
    assert order[-1] == "Any" and [r for r in order if r in ("git.conf", "quiet.conf")] == ["quiet.conf", "git.conf"]
    head = re.search(r'<th aria-sort="descending"><a class="sort" href="([^"]+)">Site', html)
    assert unescape(head[1]) == "/sites?sort=name"
    assert rows(hclient.get("/sites").text) == order  # the last order is kept for the user


def test_a_state_filters_and_says_how_many(hclient):  # noqa: F811
    answered(hclient, "app.example.com", (20, 200))
    html = hclient.get("/sites?state=running&q=APP").text
    assert rows(html) == ["app.conf"]
    chips = text(re.search(r'<p class="chips".*?</p>', html, re.S)[0])
    assert "2 of 5" in chips and "State: Online" in chips and "Search: APP" in chips and "Remove all" in chips
    assert "Nothing matches" in hclient.get("/sites?q=nothing-like-this").text


def test_unknown_values_change_nothing(hclient):  # noqa: F811
    everything = rows(hclient.get("/sites").text)
    html = hclient.get('/sites?state="><script>x&sort=__class__&attacks=off').text
    assert rows(html) == everything and "<script>x" not in html and 'class="chips"' not in html


def test_the_filters_come_back_after_a_row_was_changed(hclient):  # noqa: F811
    hclient.get("/sites?attacks=detect&sort=-name")
    r = hclient.get("/sites?now=detect-learn&host=app.example.com", follow_redirects=False)
    assert r.status_code == 303
    assert "attacks=detect" in r.headers["location"] and "now=detect-learn" in r.headers["location"]
    html = hclient.get(r.headers["location"]).text
    assert "is set to “Watch only”" in text(html) and "Attacks: found, not blocked" in text(html)
    hclient.get("/sites")  # opened again without filters: these are gone
    assert hclient.get("/sites?now=detect-learn&host=app.example.com", follow_redirects=False).status_code == 200


def test_only_listed_sites_can_be_chosen(hclient):  # noqa: F811
    html = hclient.get("/sites?q=app").text
    assert set(re.findall(r'class="choose" name="host" value="([^"]+)"', html)) == {
        "app.example.com",
        "www.app.example.com",
    }
    assert "Watch only everywhere" in html and "also those that are not listed now" in text(html)


def test_the_question_names_the_chosen_sites(hclient):  # noqa: F811
    html = hclient.get("/sites").text
    form = {
        "sha256": re.search(r'name="sha256" value="([^"]+)"', html)[1],
        "mode": "detect-learn",
    }
    chosen = {**form, "host": ["app.example.com", "shop.example.com"]}
    said = text(csrf_post(hclient, "/rules/modes", chosen).text)
    assert "2 sites" in said and "Chosen: app.example.com, shop.example.com" in said
    everything = text(csrf_post(hclient, "/rules/modes", {**form, "all": "1"}).text)
    assert "every site, whatever the list showed" in everything


@pytest.fixture
def events(client, policy):
    def at(minutes, **kw):
        return ev(minutes_ago=minutes, **kw)

    add(
        client,
        at(5, http_host="b.example.com", severity="Medium", path="/1", action="Prevent"),
        at(6, http_host="a.example.com", severity="Critical", path="/2", incident_type="Request Rate Limit"),
        at(7, http_host="c.example.com", severity="High", path="/3", incident_type="Geo Filter"),
    )
    return client


def test_single_events_sort(events):
    assert first_cells(events.get("/events?view=list").text) == ["b.example.com", "a.example.com", "c.example.com"]
    assert first_cells(events.get("/events?view=list&sort=time").text)[0] == "c.example.com"
    assert first_cells(events.get("/events?view=list&sort=site").text)[0] == "a.example.com"
    html = events.get("/events?view=list&sort=-severity").text
    assert first_cells(html) == ["a.example.com", "c.example.com", "b.example.com"]  # Critical, High, Medium
    assert 'aria-sort="descending"' in html


def test_events_filter_by_what_found_them(events):
    assert first_cells(events.get("/events?view=list&found=limit").text) == ["a.example.com"]
    assert first_cells(events.get("/events?view=list&found=country").text) == ["c.example.com"]
    assert first_cells(events.get("/events?view=list&found=model").text) == ["b.example.com"]
    assert len(first_cells(events.get("/events?view=list&found=nothing").text)) == 3


def test_event_filters_are_chips_and_values_are_links(events):
    html = events.get("/events?view=list&severity=High&found=country").text
    chips = re.search(r'<p class="chips".*?</p>', html, re.S)[0]
    assert "Severity: High" in text(chips) and "Found by: a country" in text(chips)
    without = [unescape(u) for u in re.findall(r'class="chip" href="([^"]+)"', chips)]
    assert any("found=country" in u and "severity" not in u for u in without)
    cell = re.search(r'<td data-l="Severity">(.*?)</td>', events.get("/events?view=list").text, re.S)[1]
    assert "severity=Medium" in unescape(cell)


def test_a_hostile_event_stays_text_in_links_and_chips(client, policy):
    evil = '"><img src=x onerror=1>'
    add(client, ev(http_host=evil, incident_type=evil, path=evil))
    html = client.get("/events?view=list").text
    assert "<img src=x" not in html
    assert "<img src=x" not in client.get("/events", params={"view": "list", "type": evil, "site": evil}).text
