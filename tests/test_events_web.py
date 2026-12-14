import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import httpx

from openappsec_ui.crowdsec import CrowdSecClient
from openappsec_ui.events import Event
from openappsec_ui.timefmt import to_agent_ts


def ev(minutes_ago=5, **kw):
    t = to_agent_ts(datetime.now(UTC) - timedelta(minutes=minutes_ago))
    base = dict(ref_id="r-1", event_time=t, host="app.example.com", http_host="app.example.com", method="GET",
                path="/search", query="id=1", source_ip="192.0.2.7", incident_type="SQL Injection",
                severity="Critical", action="Prevent", confidence="Very High", matched_location="url parameter",
                matched_parameter="id", matched_sample="1' or 1=1--", raw="")
    base.update(kw)
    if not base["raw"]:
        base["raw"] = json.dumps({"eventName": "Web Request", "eventData": {"httpUriPath": base["path"]}})
    return Event(**base)


def add(client, *events):
    store = client.app.state.store
    ids = []
    for i, e in enumerate(events):
        store.insert_event(f"ts{i}{e.ref_id}{e.path}", f"h{i}{e.ref_id}{e.path}", e)
    for e in store.query_events(_all(), per_page=500)[0]:
        ids.append(e.id)
    return ids


def _all():
    from openappsec_ui.db import EventFilter

    return EventFilter(since=None, until=None)


def rows(html):
    return html.count('<tr class="event')


def test_list_filters_and_labels(client):
    add(client,
        ev(path="/blocked"),
        ev(path="/detected", action="Detect", severity="High", source_ip="198.51.100.9",
           host="shop.example.com", http_host="shop.example.com", incident_type="Cross Site Scripting"))
    html = client.get("/events").text
    assert rows(html) == 2
    assert ">blocked<" in html and ">detected<" in html
    assert rows(client.get("/events?action=blocked").text) == 1
    assert "/detected" in client.get("/events?action=detected").text
    assert rows(client.get("/events?host=shop.example.com").text) == 1
    assert rows(client.get("/events?ip=198.51.100.9").text) == 1
    assert rows(client.get("/events?type=cross").text) == 1
    assert rows(client.get("/events?severity=Critical").text) == 1


def test_default_range_7_days(client):
    add(client, ev(path="/recent", minutes_ago=60), ev(path="/old", minutes_ago=60 * 24 * 8))
    html = client.get("/events").text
    assert "/recent" in html and "/old" not in html
    old_day = (datetime.now(UTC) - timedelta(days=9)).strftime("%Y-%m-%d")
    assert "/old" in client.get(f"/events?from={old_day}").text


def test_invalid_dates_fall_back(client):
    add(client, ev(path="/recent"))
    r = client.get("/events?from=yesterday&to=2026-13-45")
    assert r.status_code == 200 and "/recent" in r.text


def test_pagination(client):
    add(client, *[ev(path=f"/p{i}", minutes_ago=i + 1) for i in range(60)])
    first = client.get("/events").text
    assert rows(first) == 50 and "page=2" in first
    second = client.get("/events?page=2").text
    assert rows(second) == 10 and "/p59" in second


def test_gap_row_shown(client):
    now = datetime.now(UTC)
    client.app.state.store.add_gap(to_agent_ts(now - timedelta(hours=3)), to_agent_ts(now - timedelta(hours=2)))
    html = client.get("/events").text
    assert "Gap in event collection" in html


def test_ban_column(make_client):
    c = make_client(crowdsec_lapi_url="http://lapi.example.com:8080", crowdsec_bouncer_key="k")
    c.app.state.crowdsec = CrowdSecClient(c.app.state.settings, transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json=[{"type": "ban"}]) if r.url.params["ip"] == "198.51.100.9"
        else httpx.Response(200, text="null")))
    add(c, ev(path="/a", source_ip="198.51.100.9"), ev(path="/b", source_ip="192.0.2.7"))
    html = c.get("/events").text
    assert "Banned" in html
    assert 'title="banned by CrowdSec"' in html and 'title="not banned"' in html


def test_no_ban_column_without_crowdsec(client):
    add(client, ev())
    assert "Banned" not in client.get("/events").text


def test_list_escapes(client):
    add(client, ev(path="/<script>alert(1)</script>"))
    html = client.get("/events").text
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_detail_escapes_payload(client):
    ids = add(client, ev(matched_sample="<script>alert(1)</script>",
                         raw=json.dumps({"eventData": {"matchedSample": "<script>alert(1)</script>"}})))
    html = client.get(f"/events/{ids[0]}").text
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert f'href="/exceptions/new?event={ids[0]}&amp;back=%2Fevents"' in html


def test_detail_missing_fields(client):
    ids = add(client, Event(ref_id="", event_time="", host="", http_host="", method="", path="", query="",
                            source_ip="", incident_type="", severity="", action="", confidence="",
                            matched_location="", matched_parameter="", matched_sample="", raw="not json"))
    r = client.get(f"/events/{ids[0]}")
    assert r.status_code == 200
    assert "not json" in r.text


def test_detail_404(client):
    assert client.get("/events/999").status_code == 404
    assert client.get("/events/abc").status_code in (404, 422)


def test_events_page_shows_saved_notice(client):
    html = client.get("/events?saved=ui-x").text
    assert "Exception ui-x saved. The agent loads it within about a minute." in html


def test_event_links_carry_back(client):
    add(client, ev())
    html = client.get("/events?view=list&host=app.example.com&saved=ui-x").text
    assert "back=%2Fevents%3Fview%3Dlist%26host%3Dapp.example.com&quot;" not in html
    assert "?back=%2Fevents%3Fview%3Dlist%26host%3Dapp.example.com" in html
    assert "saved%3D" not in html


def test_detail_carries_back(client):
    (eid,) = add(client, ev())
    html = client.get(f"/events/{eid}?back=%2Fevents%3Fhost%3Dapp.example.com").text
    assert 'href="/events?host=app.example.com"' in html
    assert f"/exceptions/new?event={eid}&amp;back=%2Fevents%3Fhost%3Dapp.example.com" in html
