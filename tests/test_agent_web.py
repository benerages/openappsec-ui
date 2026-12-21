import json
from datetime import UTC, datetime, timedelta

from openappsec_ui.timefmt import to_agent_ts
from support import insert_agent_line


def line(client, n, minutes_ago, kind="system", name="Web AppSec Policy Loaded Successfully", raw=None):
    t = to_agent_ts(datetime.now(UTC) - timedelta(minutes=minutes_ago))
    raw = raw if raw is not None else json.dumps({"eventName": name, "eventSeverity": "Info"})
    insert_agent_line(client.app.state.store, f"d{n}", f"h{n}", t, kind, name, "Info", raw)


def rows(html):
    return html.count('<tr class="agent-line')


def test_agent_page_status_and_rows(client):
    store = client.app.state.store
    store.set_state("agent_container_id", "0123456789abcdef0123")
    store.set_state("policy_loaded_at", "2026-12-14T08:00:00.000")
    store.set_state("ingest_status", "connected")
    line(client, 1, 30)
    line(client, 2, 20, kind="security", name="Web Request")
    line(client, 3, 10, kind="text", name="", raw="Check Point Nano Agent started")
    html = client.get("/agent").text
    assert rows(html) == 3
    assert "0123456789ab" in html and "0123456789abc" not in html
    assert "14.12.2026 09:00:00" in html  # policy load, shown in Europe/Zurich
    assert "Check Point Nano Agent started" in html and "Web Request" in html
    assert "Lines in the last 24 hours" in html and ">3<" in html


def test_agent_page_empty(client):
    html = client.get("/agent").text
    assert rows(html) == 0
    assert "No lines from the agent yet" in html


def test_agent_kind_filter(client):
    line(client, 1, 30)
    line(client, 2, 20, kind="text", name="", raw="plain text")
    html = client.get("/agent?kind=text").text
    assert rows(html) == 1 and "plain text" in html
    assert rows(client.get("/agent?kind=bogus").text) == 2


def test_agent_page_pagination(client):
    for n in range(101):
        line(client, n, n + 1)
    first = client.get("/agent").text
    assert rows(first) == 100 and "page=2" in first
    assert rows(client.get("/agent?page=2").text) == 1


def test_agent_raw_escaped(client):
    line(client, 1, 5, kind="text", name="", raw="<script>alert(1)</script>")
    html = client.get("/agent").text
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_nav_has_agent(client):
    html = client.get("/exceptions").text
    assert '<a href="/agent"' in html
    assert html.index('href="/sites"') < html.index('href="/agent"') < html.index('href="/settings"')


def test_agent_line_says_which_request_and_what_happened(client):
    data = {
        "httpHostName": "app.example.com",
        "httpUriPath": "/search",
        "securityAction": "Prevent",
        "waapIncidentType": "SQL Injection",
    }
    line(client, 1, 5, kind="security", name="Web Request", raw=json.dumps({"eventData": data}))
    line(client, 2, 4, kind="security", name="Web Request", raw=json.dumps({"eventData": ["odd"]}))
    html = client.get("/agent").text
    assert "Web Request: <code>/search</code>" in html and "app.example.com, SQL Injection" in html
    assert html.count('<span class="v blocked">blocked</span>') == 1 and rows(html) == 2


def test_agent_page_lists_the_gaps(client):
    store = client.app.state.store
    start = to_agent_ts(datetime.now(UTC) - timedelta(hours=3))
    end = to_agent_ts(datetime.now(UTC) - timedelta(hours=2))
    store.add_gap(start, end)
    store.add_gap("2020-01-01T00:00:00.000", "2020-01-01T01:00:00.000")  # older than the agent log is kept
    line(client, 1, 5)
    html = client.get("/agent").text
    assert html.count("Gap in reading the agent's log") == 1
    assert "the periods the UI could not read are listed above" in html
    assert "Every line the agent writes is kept" not in html


def test_a_page_behind_the_last_shows_the_last(client):
    line(client, 1, 10)
    html = client.get("/agent?page=999").text
    assert rows(html) == 1 and "Newer" not in html
    assert client.get(f"/agent?page={10**30}").status_code in (200, 400)


def test_empty_filter_is_not_reported_as_a_silent_agent(client):
    client.app.state.store.set_state("ingest_status", "connected")
    line(client, 1, 10)
    html = client.get("/agent?kind=security").text
    assert "No lines of this kind" in html and "once the log stream is connected" not in html
