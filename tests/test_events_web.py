import json
import re
from datetime import UTC, datetime, timedelta
from html import unescape as html_unescape

import httpx
import pytest

from oas_waf_control.crowdsec import CrowdSecClient
from oas_waf_control.events import Event
from oas_waf_control.timefmt import to_agent_ts
from support import add, check, ev


def rows(html):
    return html.count('<tr class="event')


def test_list_filters_and_labels(client):
    add(
        client,
        ev(path="/blocked"),
        ev(
            path="/detected",
            action="Detect",
            severity="High",
            source_ip="198.51.100.9",
            host="shop.example.com",
            http_host="shop.example.com",
            incident_type="Cross Site Scripting",
        ),
    )
    html = client.get("/events?view=list").text
    assert rows(html) == 2
    assert ">blocked<" in html and ">not blocked<" in html
    assert rows(client.get("/events?view=list&action=blocked").text) == 1
    assert "/detected" in client.get("/events?view=list&action=detected").text
    assert rows(client.get("/events?view=list&host=shop.example.com").text) == 1
    assert rows(client.get("/events?view=list&ip=198.51.100.9").text) == 1
    assert rows(client.get("/events?view=list&type=cross").text) == 1
    assert rows(client.get("/events?view=list&severity=Critical").text) == 1


def test_default_range_7_days(client):
    add(client, ev(path="/recent", minutes_ago=60), ev(path="/old", minutes_ago=60 * 24 * 8))
    html = client.get("/events").text
    assert "/recent" in html and "/old" not in html
    old_day = (datetime.now(UTC) - timedelta(days=9)).strftime("%Y-%m-%d")
    assert "/old" in client.get(f"/events?from={old_day}").text


def older_link(html):
    found = re.search(r'<a class="button quiet" href="([^"]+)">Show older events</a>', html)
    return html_unescape(found[1]) if found else None


def test_a_click_shows_the_older_events(client):
    assert older_link(client.get("/events").text) is None
    add(
        client,
        ev(path="/recent", minutes_ago=60),
        ev(path="/old", minutes_ago=60 * 24 * 12),
        ev(path="/oldest", minutes_ago=60 * 24 * 60, host="shop.example.com", http_host="shop.example.com"),
    )
    for address in ("/events", "/events?open=1", "/events?view=list"):
        html = client.get(address).text
        assert "last 7 days" in html and "/old" not in html
        html = client.get(older_link(html)).text
        assert "/recent" in html and "/old" in html and "/oldest" in html
        assert older_link(html) is None
        back = html_unescape(re.search(r'<a href="([^"]+)">Back to the last 7 days</a>', html)[1])
        assert "/old" not in client.get(back).text and ("open=1" in back) == ("open=1" in address)
    # with the filters kept, and only if one of the older events matches them
    link = older_link(client.get("/events?host=app.example.com").text)
    html = client.get(link).text
    assert "/old" in html and "/oldest" not in html
    assert older_link(client.get("/events?ip=198.51.100.200").text) is None
    # nothing in the last days
    link = older_link(client.get("/events?host=shop.example.com").text)
    assert "/oldest" in client.get(link).text


def test_older_single_events_follow_on_the_last_page(client):
    add(client, *[ev(path=f"/p{i}", minutes_ago=i + 1) for i in range(60)], ev(path="/old", minutes_ago=60 * 24 * 12))
    assert older_link(client.get("/events?view=list").text) is None  # the next page comes first
    html = client.get(older_link(client.get("/events?view=list&page=2").text)).text
    assert "/p59" in html and "/old" in html and rows(html) == 11


def test_older_single_events_after_a_full_page_or_one_that_is_gone(client):
    add(client, *[ev(path=f"/p{i}", minutes_ago=i + 1) for i in range(50)], ev(path="/old", minutes_ago=60 * 24 * 12))
    for page in (1, 9):
        html = client.get(older_link(client.get(f"/events?view=list&page={page}").text)).text
        assert "/old" in html and rows(html) == 1


def test_an_event_without_a_time_does_not_hide_the_older_ones(client):
    add(client, ev(path="/old", minutes_ago=60 * 24 * 12), ev(event_time=""), ev(event_time="0000-bad", path="/bad"))
    assert "/old" in client.get(older_link(client.get("/events").text)).text


def test_invalid_dates_fall_back(client):
    add(client, ev(path="/recent"))
    r = client.get("/events?from=yesterday&to=2026-13-45")
    assert r.status_code == 200 and "/recent" in r.text


def test_pagination(client):
    add(client, *[ev(path=f"/p{i}", minutes_ago=i + 1) for i in range(60)])
    first = client.get("/events?view=list").text
    assert rows(first) == 50 and "page=2" in first
    second = client.get("/events?view=list&page=2").text
    assert rows(second) == 10 and "/p59" in second


def test_gap_row_shown(client):
    now = datetime.now(UTC)
    client.app.state.store.add_gap(to_agent_ts(now - timedelta(hours=3)), to_agent_ts(now - timedelta(hours=2)))
    html = client.get("/events").text
    assert "Gap in event collection" in html


def test_the_short_gap_of_an_update_is_only_on_the_status_page(client):
    now = datetime.now(UTC)
    client.app.state.store.add_gap(to_agent_ts(now - timedelta(minutes=9)), to_agent_ts(now - timedelta(minutes=8)))
    assert "Gap in event collection" not in client.get("/events").text
    assert "Gap in reading the log of OAS WAF" in client.get("/agent").text


def test_ban_column(make_client):
    c = make_client(crowdsec_lapi_url="http://lapi.example.com:8080", crowdsec_bouncer_key="k")
    c.app.state.crowdsec = CrowdSecClient(
        c.app.state.settings,
        transport=httpx.MockTransport(
            lambda r: (
                httpx.Response(200, json=[{"type": "ban"}])
                if r.url.params["ip"] == "198.51.100.9"
                else httpx.Response(200, text="null")
            )
        ),
    )
    add(c, ev(path="/a", source_ip="198.51.100.9"), ev(path="/b", source_ip="192.0.2.7"))
    html = c.get("/events?view=list").text
    assert 'title="banned by CrowdSec"' in html and 'title="not banned"' in html


def test_ban_errors_are_explained(make_client):
    c = make_client(crowdsec_lapi_url="http://lapi.example.com:8080", crowdsec_bouncer_key="k")
    c.app.state.crowdsec = CrowdSecClient(
        c.app.state.settings, transport=httpx.MockTransport(lambda r: httpx.Response(401))
    )
    add(c, ev(path="/a", source_ip="198.51.100.9"))
    html = c.get("/events?view=list").text
    assert "CrowdSec could not say whether some addresses are banned" in html
    assert "check OAS_CONTROL_CROWDSEC_BOUNCER_KEY" in html


def test_no_ban_column_without_crowdsec(client):
    add(client, ev())
    assert "banned" not in client.get("/events").text


def test_list_escapes(client):
    add(client, ev(path="/<script>alert(1)</script>"))
    html = client.get("/events").text
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_detail_escapes_payload(client, policy):
    ids = add(
        client,
        ev(
            matched_sample="<script>alert(1)</script>",
            raw=json.dumps({"eventData": {"matchedSample": "<script>alert(1)</script>"}}),
        ),
    )
    html = client.get(f"/events/{ids[0]}").text
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert f'href="/exceptions/new?event={ids[0]}&amp;back=%2Fevents"' in html


def test_detail_missing_fields(client):
    ids = add(
        client,
        Event(
            ref_id="",
            event_time="",
            host="",
            http_host="",
            method="",
            path="",
            query="",
            source_ip="",
            incident_type="",
            severity="",
            action="",
            confidence="",
            matched_location="",
            matched_parameter="",
            matched_sample="",
            raw="not json",
        ),
    )
    r = client.get(f"/events/{ids[0]}")
    assert r.status_code == 200
    assert "not json" in r.text


def test_detail_404(client):
    assert client.get("/events/999").status_code == 404
    assert client.get("/events/abc").status_code in (400, 404)


def test_events_page_shows_saved_notice(client):
    html = client.get("/events?saved=ui-x").text
    assert "Exception ui-x saved. OAS WAF usually loads it within 10 seconds" in html


def test_event_links_carry_back(client):
    add(client, ev())
    html = client.get("/events?view=list&host=app.example.com&saved=ui-x").text
    assert "back=%2Fevents%3Fview%3Dlist%26host%3Dapp.example.com&quot;" not in html
    assert "?back=%2Fevents%3Fview%3Dlist%26host%3Dapp.example.com" in html
    assert "saved%3D" not in html


def test_detail_carries_back(client, policy):
    (eid,) = add(client, ev())
    html = client.get(f"/events/{eid}?back=%2Fevents%3Fhost%3Dapp.example.com").text
    assert 'href="/events?host=app.example.com"' in html
    assert f"/exceptions/new?event={eid}&amp;back=%2Fevents%3Fhost%3Dapp.example.com" in html


# --- grouped view -----------------------------------------------------------------------------
def groups(html):
    return html.count('<div class="grp')


def test_events_grouped_by_default(client):
    add(
        client,
        ev(minutes_ago=3, source_ip="192.0.2.7"),
        ev(minutes_ago=2, source_ip="192.0.2.8"),
        ev(minutes_ago=1, source_ip="192.0.2.7"),
        ev(path="/other"),
    )
    html = client.get("/events").text
    assert groups(html) == 2 and rows(html) == 0
    assert 'title="Show these 3 events">3×</a>' in html
    assert "Single events" in html


def test_events_list_view(client):
    add(client, ev(minutes_ago=3), ev(minutes_ago=2), ev(minutes_ago=1))
    html = client.get("/events?view=list").text
    assert rows(html) == 3 and groups(html) == 0


def test_group_show_events_link_filters(client):
    add(
        client,
        ev(minutes_ago=3, matched_parameter=""),
        ev(minutes_ago=2, matched_parameter=""),
        ev(minutes_ago=1, matched_parameter="id"),
    )
    html = client.get("/events").text
    links = [html_unescape(m) for m in re.findall(r'href="(/events\?view=list[^"]*)"', html)]
    empty = next(link for link in links if "param=&" in link or link.endswith("param="))
    assert rows(client.get(empty).text) == 2
    with_id = next(link for link in links if "param=id" in link)
    assert rows(client.get(with_id).text) == 1


def test_group_create_exception_uses_latest(client, policy):
    ids = add(client, ev(minutes_ago=3), ev(minutes_ago=1), ev(minutes_ago=2))
    latest = ids[0]  # add() returns ids newest first
    html = client.get("/events?host=app.example.com").text
    link = html_unescape(re.search(r'href="(/exceptions/new\?[^"]*)"', html).group(1))
    assert f"event={latest}&" in link and "n=3" in link and "back=%2Fevents%3F" in link
    form = client.get(link).text
    assert "Based on the newest of 3 events in this group." in form
    assert 'name="n" value="3"' in form


def test_pager_keeps_view(client):
    add(client, *[ev(path=f"/p{i}", minutes_ago=i + 1) for i in range(60)])
    html = client.get("/events?view=list").text
    assert "view=list" in re.search(r'href="([^"]*page=2[^"]*)"', html).group(1)
    grouped = client.get("/events").text
    assert groups(grouped) == 50
    assert "view=list" not in re.search(r'href="([^"]*page=2[^"]*)"', grouped).group(1)


def test_filter_form_keeps_group_filters(client):
    html = client.get("/events?view=list&path=%2Fsearch&param=").text
    assert '<input type="hidden" name="view" value="list">' in html
    assert '<input type="hidden" name="path" value="/search">' in html
    assert '<input type="hidden" name="param" value="">' in html


def test_group_link_keeps_host_and_type(client):
    add(
        client,
        ev(minutes_ago=3),
        ev(minutes_ago=2, host="shop.example.com", http_host="shop.example.com"),
        ev(minutes_ago=1, incident_type="Cross Site Scripting"),
        ev(minutes_ago=4, incident_type="SQL Injection 2"),
    )
    html = client.get("/events").text
    links = [html_unescape(m) for m in re.findall(r'href="(/events\?view=list[^"]*path=[^"]*)"', html)]
    assert len(links) == 4
    for link in links:
        assert rows(client.get(link).text) == 1, link


def test_narrowed_list_has_clear_link(client):
    html = client.get("/events?view=list&host=app.example.com&path=%2Fsearch&param=id&itype=SQL+Injection").text
    assert 'href="/events?view=list&amp;' in html
    clear = html_unescape(re.search(r'<a href="([^"]*)">Remove all</a>', html).group(1))
    assert not any(key in clear for key in ("path=", "param=", "itype=", "host=")) and "view=list" in clear
    without = [html_unescape(link) for link in re.findall(r'class="chip" href="([^"]*)"', html)]
    assert len(without) == 4 and sum("path=" not in link for link in without) == 1  # each takes away only itself


def test_group_link_for_events_without_host(client):
    add(client, ev(minutes_ago=2, host="", http_host=""), ev(minutes_ago=1))
    html = client.get("/events").text
    links = [html_unescape(m) for m in re.findall(r'href="(/events\?view=list[^"]*path=[^"]*)"', html)]
    assert len(links) == 2
    hostless = next(link for link in links if "site=&" in link or link.endswith("site="))
    listed = client.get(hostless).text
    assert rows(listed) == 1
    assert '<option value="" selected>(no name)</option>' in listed


# --- grouped layout (v0.5) -------------------------------------------------------------------
def test_grouped_view_has_host_sections_with_totals(client):
    add(
        client,
        ev(minutes_ago=5),
        ev(minutes_ago=4),
        ev(minutes_ago=3, path="/other"),
        ev(minutes_ago=1, host="shop.example.com", http_host="shop.example.com"),
    )
    html = client.get("/events").text
    shop = html.index('<h2 class="host-head">shop.example.com')
    app = html.index('<h2 class="host-head">app.example.com')
    assert shop < app  # the host with the newest event first
    assert "2 groups, 3 events" in html and "1 group, 1 event" in html


def test_host_section_links_single_events(client):
    add(client, ev(minutes_ago=2), ev(minutes_ago=1, host="shop.example.com", http_host="shop.example.com"))
    html = client.get("/events?type=sql").text
    links = [html_unescape(m) for m in re.findall(r'<a href="([^"]*)">All events of this site</a>', html)]
    assert len(links) == 2
    shop = next(link for link in links if "site=shop.example.com" in link)
    assert "view=list" in shop and "type=sql" in shop and "path=" not in shop
    assert rows(client.get(shop).text) == 1


def test_group_shows_two_types_and_more(client):
    add(client, ev(incident_type="Cross Site Scripting, Evasion Techniques, SQL Injection, Path Traversal"))
    html = client.get("/events").text
    assert 'title="Only this attack type">Script attack <small class="tech">Cross Site Scripting</small></a>' in html
    assert 'title="Only this attack type">Disguised attack <small class="tech">Evasion Techniques</small></a>' in html
    assert '<span class="tag more" title="Database attack, File access">+2 more</span>' in html


def test_empty_type_shows_unknown(client):
    add(client, ev(incident_type=""))
    assert "attack type unknown" in client.get("/events").text


def test_section_repeats_on_next_page(client, monkeypatch):
    from oas_waf_control.web import routes_events

    monkeypatch.setattr(routes_events, "PER_PAGE", 1)
    add(client, ev(minutes_ago=2), ev(minutes_ago=1, path="/other"))
    for page in (1, 2):
        html = client.get(f"/events?page={page}").text
        assert groups(html) == 1
        assert '<h2 class="host-head">app.example.com' in html and "2 groups, 2 events" in html


def test_long_path_shortened_in_the_middle(client):
    long_path = "/Clustered0509/homelab/_edit/main/npmrb/nginx/" + "x" * 30 + "/.env"
    add(client, ev(path=long_path))
    html = client.get("/events").text
    assert "/Clustered0509/homelab/…/" in html and "/.env</code>" in html
    assert f'title="{long_path}' in html


def test_site_filter(client):
    add(
        client,
        ev(path="/a", http_host="www.example.org", host="Any"),
        ev(path="/b", http_host="api.example.org", host="Any"),
        ev(path="/c", http_host="", host="old.example.org"),
    )
    for view in ("list", "groups"):
        html = client.get(f"/events?view={view}&site=www.example.org").text
        assert "/a" in html and "/b</" not in html and "/c</" not in html, view
        assert "<span>Site: www.example.org</span>" in html
        assert '<option value="www.example.org" selected>' in html
    assert "/b</" in client.get("/events?view=list&site=*").text  # "All" in the form
    html = client.get("/events?view=list&site=old.example.org").text  # no host name: the rule counts
    assert "/c" in html and "/a</" not in html


def test_site_filter_kept_in_group_and_host_links(client):
    add(client, ev(path="/a", http_host="www.example.org", host="Any"))
    html = html_unescape(client.get("/events?site=www.example.org").text)
    links = re.findall(r'href="(/events\?view=list[^"]*)"', html)
    assert links and all("site=www.example.org" in link for link in links), links


def test_pane_cannot_be_used_while_another_group_loads(client):
    """Otherwise the form of the group before could be sent for the one just chosen."""
    js = client.get("/static/app.js").text
    assert "pane.inert = true" in js and "pane.inert = false" in js


HARMLESS = dict(
    incident_type="",
    matched_parameter="",
    matched_sample="",
    matched_location="",
    severity="Info",
    action="Detect",
    override="Accept",
)


def test_requests_without_a_finding_are_not_listed(client, policy):
    add(client, ev(path="/attack"), ev(path="/fine", **HARMLESS), ev(path="/fine2", **HARMLESS))
    for address in ("/events", "/events?open=1", "/events?view=list"):
        html = client.get(address).text
        assert "/attack" in html and "/fine" not in html, address
        assert "2 more requests" in html
        link = html_unescape(re.search(r'<a href="([^"]+)">Show them too</a>', html)[1])
        html = client.get(link).text
        assert "/attack" in html and "/fine" in html and "Show them too" not in html
        assert "harmless=1" in older_kept(html) and "open=1" not in link  # there they would be covered
        back = html_unescape(re.search(r'<a href="([^"]+)">Leave them out</a>', html)[1])
        assert "/fine" not in client.get(back).text
    assert "more request" not in client.get("/events?ip=203.0.113.200").text


def older_kept(html):
    """The address of the other view, which keeps the filters."""
    return html_unescape(re.search(r'<a href="([^"]+)">(?:Single events|Grouped)</a>', html)[1])


def test_requests_without_a_finding_do_not_count_as_open(client, policy, told):
    add(client, ev(path="/attack"), *(ev(path=f"/fine{i}", **HARMLESS) for i in range(3)))
    assert 'Open <span class="n">1</span>' in client.get("/events?open=1").text
    overview = client.get("/dashboard").text
    assert overview.count("<li data-todo") == 1


def test_the_pane_says_when_nothing_was_found(client, policy):
    ids = add(client, ev(path="/fine", **{**HARMLESS, "override": "None"}), ev(path="/attack"))
    by_path = {client.app.state.store.get_event(i).path: i for i in ids}
    for address in (f"/events/{by_path['/fine']}/pane", f"/events/{by_path['/fine']}"):
        html = client.get(address).text
        assert "needs no exception" in html and "Attack type unknown" not in html
        assert re.search(r"<details class=\"quick\"><summary>Create an exception anyway</summary>\s*<form", html)
    html = client.get(f"/events/{by_path['/attack']}/pane").text
    assert "needs no exception" not in html and "Create an exception anyway" not in html
    assert "needs no exception" in client.get(f"/exceptions/new?event={by_path['/fine']}").text
    assert "needs no exception" not in client.get(f"/exceptions/new?event={by_path['/attack']}").text


def test_the_link_from_open_shows_requests_an_exception_covers(client, policy):
    text = policy.read_text().replace(
        '- host: "app.example.com"\n', '- host: "app.example.com"\n      exceptions: [x]\n', 1
    )
    policy.write_text(text + "exceptions:\n  - name: x\n    action: accept\n    url: ['^/fine$']\n")
    add(client, ev(path="/attack"), ev(path="/fine", **HARMLESS))
    html = client.get("/events?open=1").text
    assert "1 more request" in html and "/fine" not in html
    assert "/fine" in client.get(html_unescape(re.search(r'<a href="([^"]+)">Show them too</a>', html)[1])).text


def test_older_requests_without_a_finding_do_not_count_as_older_events(client):
    add(client, ev(path="/recent"), ev(path="/fine", minutes_ago=60 * 24 * 12, **HARMLESS))
    assert older_link(client.get("/events").text) is None
    assert older_link(client.get("/events?harmless=1").text)


def test_event_pane_hints_at_patterns_without_working_them_out(client, policy, monkeypatch):
    ids = add(client, ev(path="/api/one"))
    pane = client.get(f"/events/{ids[0]}/pane").text
    assert "Create one for all of them" not in pane
    ids = add(client, ev(path="/api/two", ref_id="r-2"))
    store = client.app.state.store
    monkeypatch.setattr(store, "similar_paths", lambda *a, **k: pytest.fail("the pane works out no patterns"))
    pane = client.get(f"/events/{ids[0]}/pane").text
    assert "Create one for all of them" in pane


def test_extreme_dates_and_pages_do_not_fail(client):
    assert client.get("/events?from=0001-01-01&to=9999-12-31").status_code == 200
    assert client.get("/events?view=list&page=999999999999").status_code == 200
    assert client.get("/agent?page=999999999999").status_code == 200


def group_row(html, path):
    row = html[html.index(f"<code>{path}</code>") :]
    return row[: row.index('<div class="grp')] if '<div class="grp' in row else row[: row.index("</section>")]


def test_groups_show_the_newest_source_address(client):
    add(
        client,
        ev(path="/one", source_ip="198.51.100.9", minutes_ago=30),
        ev(path="/many", source_ip="192.0.2.1", minutes_ago=50),
        ev(path="/many", source_ip="192.0.2.2", minutes_ago=40),
        ev(path="/many", source_ip="2001:db8::7", minutes_ago=20),
    )
    html = client.get("/events").text
    one = group_row(html, "/one")
    link = re.search(r'<a href="(/events\?view=list[^"]*)"[^>]*><code[^>]*>198\.51\.100\.9</code></a>', one)
    assert link and html_unescape(link[1]).endswith("&ip=198.51.100.9")
    assert "more" not in one
    many = group_row(html, "/many")
    assert ">2001:db8::7</code></a>" in many and "and 2 more" in many and "192.0.2.1" not in many
    # the other filters stay, the address filter is replaced
    html = client.get("/events?host=app.example.com&ip=2001:db8::7").text
    link = re.search(r'<a href="(/events\?view=list[^"]*)"[^>]*><code[^>]*>2001:db8::7</code></a>', html)
    assert link and "host=app.example.com" in link[1] and link[1].count("ip=") == 1


def test_group_whose_newest_event_has_no_address_counts_them(client):
    add(client, ev(path="/n", source_ip="192.0.2.1", minutes_ago=50), ev(path="/n", source_ip="", minutes_ago=10))
    row = group_row(client.get("/events").text, "/n")
    assert "2 addresses" in row and "from <a" not in row


def test_a_page_past_the_end_is_the_last_one(client, policy):
    add(client, *(ev(path=f"/p{i}", ref_id=f"r{i}") for i in range(60)))
    for url in ("/events", "/events?view=list"):
        html = client.get(f"{url}{'&' if '?' in url else '?'}page=9").text
        assert "page 2 of 2" in html and "No events match" not in html, url
        assert len(set(re.findall(r'href="/events/(\d+)\?', html))) >= 10


def test_an_hour_that_comes_twice_before_midnight_belongs_to_its_day(make_client, policy):
    c = make_client(tz="America/Santiago")  # 4 April 2026, 24:00 becomes 23:00
    add(
        c,
        ev(event_time="2026-04-05T02:30:00.000", path="/first"),
        ev(event_time="2026-04-05T03:30:00.000", path="/second"),
        ev(event_time="2026-04-05T04:00:00.000", path="/next"),
    )

    def day(n):
        html = c.get(f"/events?view=list&from=2026-04-0{n}&to=2026-04-0{n}").text
        return [p for p in ("/first", "/second", "/next") if p in html]

    assert day(4) == ["/first", "/second"] and day(5) == ["/next"]


def test_no_exception_is_suggested_for_a_country_or_a_limit(client, policy):
    """An exception for the path would let everybody through there, without any inspection."""
    types = ("Geo Filter", "Request Rate Limit", "Inspection limit")
    ids = add(client, *(ev(incident_type=t, matched_parameter="", path=f"/{n}") for n, t in enumerate(types)), ev())
    pages = [client.get(f"/events/{i}").text for i in ids]
    assert sum("False alarm?" in page for page in pages) == 1
    assert sum("not because of an attack" in page for page in pages) == 3
    # where the UI has the setting itself, the page leads there
    by_type = {t: page for t in types for page in pages if t in page}
    assert '<a href="/sites/protection?host=app.example.com#countries">countries</a>' in by_type["Geo Filter"]
    assert '<a href="/sites/protection?host=app.example.com#limits">request limit</a>' in by_type["Request Rate Limit"]
    assert "limit in the file with the protection settings" in by_type["Inspection limit"]
    other = add(
        client,
        ev(host="gone.example.com", http_host="gone.example.com", incident_type="Geo Filter", matched_parameter=""),
    )[0]
    assert "/sites/protection?host=Any#countries" in client.get(f"/events/{other}").text
    form = client.get(
        f"/exceptions/new?event={next(i for i, p in zip(ids, pages, strict=True) if 'Geo Filter' in p)}"
    ).text
    checked = re.findall(r'name="fields" value="(\w+)"[^>]* checked', form)
    assert checked == ["hostName", "sourceIp"]


REFERENCE = "0f8b3c1e-1234-8abc-9def-001122334455"


@pytest.mark.parametrize("written", [REFERENCE, REFERENCE.replace("-", ""), f" {REFERENCE.upper()} "])
def test_the_number_on_the_block_page_leads_to_its_event(client, written):
    """However old the event is, and whatever else the filters say."""
    add(client, ev(ref_id="r-2"), ev(ref_id=REFERENCE, path="/blocked", minutes_ago=60 * 24 * 20))
    r = client.get("/events", params={"ref": written, "host": "other.example.com"}, follow_redirects=False)
    assert r.status_code == 303
    page = client.get(r.headers["location"]).text
    assert "/blocked" in page and REFERENCE in page


def test_a_number_of_no_event(client):
    add(client, ev())
    r = client.get("/events", params={"ref": "<b>0f8b3c1e"})
    assert r.status_code == 200 and "No event has the reference number <code>&lt;b&gt;0f8b3c1e</code>" in r.text
    assert "No event has the reference number" not in client.get("/events?ref=").text


@pytest.mark.parametrize("written", ["0f8b3c", "0F8B3C1E12", "0f8b3c1e-1234-8abc-9d", "0f8b3c1e12348abc9def0011"])
def test_the_beginning_of_the_number_is_enough(client, written):
    """Somebody reads it out on the phone."""
    add(
        client,
        ev(ref_id="0f8b3d00-1234-8abc-9def-001122334455"),
        ev(ref_id=REFERENCE, path="/blocked", minutes_ago=30000),
    )
    r = client.get("/events", params={"ref": written, "open": "1"}, follow_redirects=False)
    assert r.status_code == 303
    page = client.get(r.headers["location"]).text
    assert "/blocked" in page
    assert re.search(r'class="back" href="/events\?open=1"', page)  # back to the list that the search was in


def test_several_events_with_this_beginning_are_listed(client):
    add(
        client,
        ev(ref_id=REFERENCE, path="/blocked", minutes_ago=30000),
        ev(ref_id="0f8b3c99-1234-8abc-9def-0011", path="/b"),
        ev(),
    )
    html = client.get("/events?ref=0f8b3c").text
    assert "/blocked" in html and "/b<" in html and rows(html) == 2
    assert "2 events" in html and "Enter more of it" in html


def test_too_little_of_the_number_or_something_else(client):
    add(client, ev(ref_id=REFERENCE, path="/blocked"))
    for written in ("0f8b3", "blocked", "0f8b3c%"):
        html = client.get("/events", params={"ref": written}).text
        assert "No event has the reference number" in html and "at least the first 6 characters" in html


def test_the_comment_of_an_exception_has_the_time_of_the_page(client, policy):
    from conftest import csrf_post

    e = ev(severity="High")
    e.event_time = "2026-12-29T18:20:37.383"
    (i,) = add(client, e)
    sha = re.search(r'name="sha256" value="([^"]+)"', client.get(f"/events/{i}").text).group(1)
    data = {"event": i, "sha256": sha, "fields": ["hostName", "url", "paramName"], "action": "auto", "auto": "1"}
    csrf_post(client, "/exceptions", data)
    assert "From event 29.12.2026 19:20:37" in policy.read_text()  # Europe/Zurich


# --- a text that is longer than the site examines --------------------------------------------
LONGER = {"incident_type": "Inspection limit", "matched_parameter": "", "details": "body (inspection-limit-kb)"}


def test_an_event_of_a_long_text_leads_to_the_setting(make_client, policy, tmp_path):
    (tmp_path / "new.example.com.access.log").touch()
    client = make_client(nginx_log_dir=str(tmp_path))
    shop, other = "shop.example.com", "new.example.com"
    line = "      minimum-confidence: high\n"
    for limit, wanted in ((2048, 4096), (3000, 4096), (8192, 16384)):
        policy.write_text(re.sub(r"      inspection-limit-kb: \d+\n", "", policy.read_text()))
        policy.write_text(policy.read_text().replace(line, f"{line}      inspection-limit-kb: {limit}\n"))
        html = client.get(f"/events/{add(client, ev(host=shop, http_host=shop, **LONGER))[0]}").text
        assert f'href="/sites/protection?host={shop}&amp;up_to={wanted}#texts">This site needs longer texts</a>' in html
        assert "False alarm?" not in html and "limit in the file with the protection settings" not in html
        assert "The reason is only its length, not an attack." in html  # nobody saw the rest of it
    policy.write_text(policy.read_text().replace("inspection-limit-kb: 8192", "inspection-limit-kb: 16384"))
    html = client.get(f"/events/{add(client, ev(host=shop, http_host=shop, **LONGER))[0]}").text
    assert "This site needs longer texts" not in html and "16 MiB" in html and "#texts" in html
    # a site without settings of its own can get them first
    policy.write_text(policy.read_text().replace("inspection-limit-kb: 16384", "inspection-limit-kb: 2048"))
    ids = add(client, ev(host="Any", http_host=other, path="/other", **LONGER))
    event = next(i for i in ids if client.app.state.store.get_event(i).path == "/other")
    html = client.get(f"/events/{event}").text
    form = re.search(r'<form class="inline" method="post" action="/rules/new">.*?</form>', html, re.S)[0]
    assert 'name="host" value="new.example.com"' in form and 'name="up_to" value="4096"' in form


def test_an_event_of_too_little_memory_says_so(client, policy):
    event = ev(incident_type="Inspection limit", matched_parameter="", details="memory")
    html = client.get(f"/events/{add(client, event)[0]}").text
    assert "The reason is only its size, not an attack." in html
    assert "did not have the memory" in html and 'href="/sites/protection?host=app.example.com#texts"' in html
    assert "limit in the file with the protection settings" not in html and "False alarm?" not in html


# --- our own checks --------------------------------------------------------------------------
def test_a_check_from_this_server_is_called_one(client, policy):
    checks = [check("/.env"), check("/"), check("/.env", action="Detect", http_host="shop.example.com")]
    ids = add(client, ev(path="/attack"), *checks)
    store = client.app.state.store
    pages = {(e.path, e.action): client.get(f"/events/{i}").text for i in ids if (e := store.get_event(i)).is_check}
    assert len(pages) == 3
    for (path, action), html in pages.items():
        assert re.search(r"<h1>Self-test on ", html), path
        said = "It was found and blocked." if action == "Prevent" else "This site is set to “Watch only”"
        assert "A self-test from this server." in html and said in html
        assert "False alarm?" not in html and "Hide this address" not in html
        assert re.search(r'<details[^>]*><summary>More options</summary>.*?href="/exceptions/new\?', html, re.S)
    for address in ("/events", "/events?open=1"):
        html = client.get(address).text
        assert "/attack" in html and "/.env" not in html and "3 self-tests from this server" in html
    link = html_unescape(re.search(r'<a href="([^"]+)">Show the self-tests</a>', html)[1])
    html = client.get(link).text
    assert rows(html) == 3 and html.count(">Self-test</a>") == 3 and "/attack" not in html
    assert rows(client.get("/events?view=list").text) == 4


def test_a_check_is_not_an_attack_on_the_overview(client, policy, told):
    add(client, check("/.env"), check("/"))
    html = client.get("/dashboard").text
    assert "Nothing open" in html and "<li data-todo" not in html
    add(client, ev(path="/attack"))
    html = client.get("/dashboard").text
    assert html.count("<li data-todo") == 1 and "Scanning" not in html and "Search for weaknesses" not in html


# --- refused by nginx itself -------------------------------------------------------------------
NGINX_TOO = "nginx itself can refuse a visitor too"


def test_a_search_without_a_result_says_that_nginx_can_refuse_too(client, policy):
    for address in ("/events?ref=0f8b3c1e", "/events?open=1&ip=203.0.113.200", "/events?view=list&ip=203.0.113.200"):
        assert NGINX_TOO in client.get(address).text, address
    add(client, ev())
    for address in ("/events", "/events?open=1", "/events?ip=192.0.2.7", "/events?view=list"):
        assert NGINX_TOO not in client.get(address).text, address


def test_it_leads_to_the_site_and_its_access_list(make_client, policy, tmp_path):
    for name in ("form", "conf.d", "lists"):
        (tmp_path / name).mkdir()
    (tmp_path / "lists" / "office.conf").write_text("allow 192.0.2.0/24;\ndeny all;\n")
    (tmp_path / "conf.d" / "shop.conf").write_text(
        "server {\n    listen 443 ssl;\n    server_name shop.example.com;\n"
        "    include /etc/nginx/snippets/office.conf;\n    location / { proxy_pass http://192.0.2.5; }\n}\n"
    )
    c = make_client(
        proxy_conf_dir=str(tmp_path / "form"),
        proxy_extra_conf_dir=str(tmp_path / "conf.d"),
        proxy_access_dir=str(tmp_path / "lists"),
    )
    html = c.get("/events?site=shop.example.com&view=list").text
    assert '<a href="/nginx/files/edit?name=shop.conf">shop.example.com</a>' in html
    assert '<a href="/nginx/access/edit?name=office">office</a>' in html
    html = c.get("/events?ip=203.0.113.200").text
    assert '<a href="/sites">' in html and '<a href="/nginx/access">' in html
