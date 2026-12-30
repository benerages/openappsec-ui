import json
import os
import re
from datetime import UTC, datetime, timedelta
from html import unescape

import httpx

from oas_waf_control.agent_status import AgentMonitor
from oas_waf_control.app_state import app_state
from oas_waf_control.ingest import LogFollower
from oas_waf_control.timefmt import to_agent_ts
from oas_waf_control.tuning import TuningClient
from oas_waf_control.web.policy_writes import note_written
from support import add, check, ev, insert_agent_line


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
    line(client, 3, 10, kind="text", name="", raw="the agent has started")
    html = client.get("/agent").text
    assert rows(html) == 3
    assert "0123456789ab" in html and "0123456789abc" not in html
    assert "14.12.2026 09:00:00" in html  # policy load, shown in Europe/Zurich
    assert "the agent has started" in html and "Web Request" in html
    assert "Lines in the last 24 hours" in html and ">3<" in html


def test_agent_page_empty(client):
    html = client.get("/agent").text
    assert rows(html) == 0
    assert "No lines from OAS WAF yet" in html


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
    assert "Web Request: <code>/search</code>" in html and "app.example.com, Database attack" in html
    assert html.count('<span class="v blocked">blocked</span>') == 1 and rows(html) == 2


def test_a_request_in_which_nothing_was_found_has_no_attack_type(client):
    data = {"httpHostName": "app.example.com", "httpUriPath": "/", "securityAction": "Accept"}
    line(client, 1, 5, kind="security", name="Web Request", raw=json.dumps({"eventData": data}))
    line(client, 2, 5, raw=json.dumps({"eventData": data | {"waapIncidentType": ""}}))
    r = client.get("/agent")
    assert r.status_code == 200 and rows(r.text) == 2
    assert r.text.count('<div class="muted small-text">app.example.com</div>') == 2


def test_agent_page_lists_the_gaps(client):
    store = client.app.state.store
    start = to_agent_ts(datetime.now(UTC) - timedelta(hours=3))
    end = to_agent_ts(datetime.now(UTC) - timedelta(hours=2))
    store.add_gap(start, end)
    store.add_gap("2020-01-01T00:00:00.000", "2020-01-01T01:00:00.000")  # older than the agent log is kept
    line(client, 1, 5)
    html = client.get("/agent").text
    assert html.count("<div>Gap in reading the log of OAS WAF ") == 1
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


def test_agent_page_live_metrics_and_healthy_verdict(client, policy):
    store = client.app.state.store
    store.set_state("ingest_status", "connected")
    store.set_state("policy_loaded_at", to_agent_ts(datetime.now(UTC) - timedelta(minutes=5)))

    def docker_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/containers/oas-agent/json":
            return httpx.Response(
                200,
                json={
                    "Id": "0123456789abcdef0123",
                    "Name": "/oas-agent",
                    "RestartCount": 0,
                    "Config": {
                        "Image": "ghcr.io/oas-waf/oas-agent:1.0.0",
                        "Labels": {"com.docker.compose.project": "oas-waf"},
                    },
                    "State": {
                        "Status": "running",
                        "Running": True,
                        "StartedAt": (datetime.now(UTC) - timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "Health": {"Status": "healthy"},
                    },
                },
            )
        if request.url.path == "/containers/0123456789abcdef0123/stats":
            return httpx.Response(
                200,
                json={
                    "cpu_stats": {"cpu_usage": {"total_usage": 1500}, "system_cpu_usage": 10000, "online_cpus": 2},
                    "precpu_stats": {"cpu_usage": {"total_usage": 1000}, "system_cpu_usage": 5000},
                    "memory_stats": {
                        "usage": 312 * 1024 * 1024,
                        "limit": 1024 * 1024 * 1024,
                        "stats": {"inactive_file": 0},
                    },
                    "pids_stats": {"current": 37},
                },
            )
        if request.url.path == "/containers/json":
            return httpx.Response(
                200,
                json=[
                    {"Id": "0123456789abcdef0123", "Names": ["/oas-agent"], "State": "running", "Status": "Up"},
                    {
                        "Id": "222",
                        "Names": ["/oas-learnd"],
                        "Image": "ghcr.io/oas-waf/oas-learnd:1.0.0",
                        "State": "running",
                        "Status": "Up 5 hours (healthy)",
                        "Labels": {"com.docker.compose.service": "oas-learnd"},
                    },
                ],
            )
        return httpx.Response(404)

    def tuning_ok(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"statistics": {}})

    client.app.state.agent_monitor = AgentMonitor(
        client.app.state.settings, transport=httpx.MockTransport(docker_handler)
    )
    client.app.state.tuning = TuningClient(client.app.state.settings, transport=httpx.MockTransport(tuning_ok))
    line(client, 1, 2)

    html = client.get("/agent").text
    assert "OAS WAF is running normally" in html
    assert "oas-agent:1.0.0" in html and "0123456789ab" in html
    assert "20.0%" in html and "312 MiB" in html and "37 processes and threads" in html
    assert "Other containers" in html and "oas-learnd" in html
    assert "No errors or warnings in the last 24 hours" in html

    # Refresh link preserves kind and page and sets refresh=1
    filtered = client.get("/agent?kind=system&page=1").text
    assert 'href="/agent?kind=system&amp;refresh=1"' in filtered


def test_agent_page_issues_filter_and_escaping(client):
    store = client.app.state.store
    store.set_state("ingest_status", "connected")
    t = to_agent_ts(datetime.now(UTC) - timedelta(minutes=5))
    # Security attack and negated text lines should NOT be counted as agent errors
    insert_agent_line(
        store,
        "d1",
        "h1",
        t,
        "security",
        "Web Request",
        "Critical",
        json.dumps({"eventAudience": "Security", "eventName": "Web Request", "eventSeverity": "Critical"}),
    )
    insert_agent_line(store, "d5", "h5", t, "text", "", "", "Health check passed with 0 errors")
    # System error and text failure SHOULD be highlighted and matched by ?kind=issues
    insert_agent_line(
        store,
        "d2",
        "h2",
        t,
        "system",
        "Policy Load Error",
        "Error",
        json.dumps({"eventAudience": "System", "eventName": "Policy Load Error", "eventSeverity": "Error"}),
    )
    insert_agent_line(store, "d3", "h3", t, "text", "", "", "Failed to register agent with the Fog")
    insert_agent_line(store, "d4", "h4", t, "text", "", "", "the agent has started")

    # Malicious HTML in Docker health output and container name must be escaped
    def xss_docker(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/json"):
            return httpx.Response(
                200,
                json={
                    "Id": "abc",
                    "Name": "/<b>agent</b>",
                    "Config": {"Image": "<img>agent:1", "Labels": {"com.docker.compose.project": "p"}},
                    "State": {
                        "Status": "running",
                        "Running": True,
                        "Health": {"Status": "unhealthy", "Log": [{"Output": "<script>alert(9)</script>"}]},
                    },
                },
            )
        return httpx.Response(403)

    client.app.state.agent_monitor = AgentMonitor(
        client.app.state.settings, transport=httpx.MockTransport(xss_docker), sample_delay=0
    )

    html = client.get("/agent").text
    assert "2 errors" in html
    assert "Policy Load Error" in html and "Failed to register agent with the Fog" in html
    assert "<script>alert(9)</script>" not in html and "&lt;script&gt;alert(9)&lt;/script&gt;" in html
    assert "<img>" not in html and "HTTP 403" in html

    issues_html = client.get("/agent?kind=issues").text
    assert rows(issues_html) == 2
    assert "Policy Load Error" in issues_html and "Failed to register agent with the Fog" in issues_html
    assert "the agent has started" not in issues_html
    assert "Health check passed with 0 errors" not in issues_html
    assert "Web Request" not in issues_html


def test_a_change_counts_from_when_the_file_was_written(client, policy):
    """An agent that watches the file can load it before the UI has noted the write."""
    written = datetime.now(UTC) - timedelta(seconds=1)
    os.utime(policy, (written.timestamp(), written.timestamp()))
    note_written(app_state(client.app))
    assert client.app.state.store.get_state("policy_written_at") == to_agent_ts(written)


def test_the_pages_show_what_the_agent_says(client, policy):
    store, now = client.app.state.store, datetime.now(UTC)
    store.set_state("policy_written_at", to_agent_ts(now))
    assert "Waiting for OAS WAF" in client.get("/_status").text
    store.set_state("policy_written_at", to_agent_ts(now - timedelta(minutes=3)))
    assert "OAS WAF has not confirmed the protection settings" in client.get("/_status").text

    lines = [
        {"kind": "stats", "seen": 7},
        {
            "eventName": "Web AppSec Policy Not Loaded",
            "eventAudience": "Security",
            "eventTime": to_agent_ts(now),
            "eventData": {
                "policyProblems": [
                    {"weight": "error", "at": "policies.default", "text": "<b>unknown</b> mode"},
                    {"weight": "warning", "at": "practices[1]", "text": "not used"},
                ],
                "policyProblemsLeftOut": 4,
            },
        },
    ]
    follower = LogFollower(client.app.state.settings, store)
    follower._handle_lines([f"{now:%Y-%m-%dT%H:%M:%S.%fZ} {json.dumps(line)}" for line in lines])
    header = client.get("/_status").text
    assert "New protection settings refused" in header and 'href="/agent#policy-problems"' in header
    page = client.get("/agent").text
    assert "policies.default" in page and "&lt;b&gt;unknown&lt;/b&gt; mode" in page
    assert len(re.findall("stays? in force", page)) == 3  # the bar, the verdict and the list of problems, once each
    assert "not used" in page and "4 more" in page and "&#34;seen&#34;: 7" in page


def test_without_a_learning_service_nothing_is_missing(make_client, policy):
    """The agent also learns alone: no page asks for a service or warns about it."""
    client = make_client(tuning_url="")
    assert "earning service" not in client.get("/agent").text
    page = client.get("/tuning")
    assert (
        page.status_code == 200
        and "by itself, and needs nothing for that" in page.text
        and "unreachable" not in page.text
    )
    for path in ("/sites", "/dashboard"):
        assert "Learning service unreachable" not in client.get(path).text


def test_the_log_is_closed_until_somebody_wants_it(client, policy):
    def is_open(address):
        return '<details class="agent-log" id="log" open>' in client.get(address).text

    assert not is_open("/agent") and not is_open("/agent?refresh=1")
    assert is_open("/agent?page=1") and is_open("/agent?kind=issues")


def test_the_numbers_of_the_events_lead_to_just_these(client):
    """The list has as many as the number says: without older ones of the same day and without checks."""
    found = {"blocked": {"action": "Prevent"}, "detected": {}, "by_exception": {"override": "Accept"}}
    n = 0
    for kind, how_many in (("blocked", 3), ("detected", 2), ("by_exception", 1)):
        for minutes in [*range(10, 10 + how_many), 24 * 60 + 1]:  # the last one is a minute too old
            n += 1
            given = {"action": "Detect", "override": "None"} | found[kind]
            add(client, ev(path=f"/{kind}/{n}", ref_id=f"n{n}", minutes_ago=minutes, **given))
    add(client, check("/.env"))
    html = client.get("/agent").text
    links = dict(re.findall(r'<a class="v \w+" href="([^"]+)">(\d+) ', html))
    assert [int(x) for x in links.values()] == [3, 2, 1]
    for (link, number), kind in zip(links.items(), found, strict=True):
        page = client.get(unescape(link)).text
        paths = set(re.findall(r"/(?:blocked|detected|by_exception)/\d+", page))
        assert len(paths) == int(number) and all(path.startswith(f"/{kind}/") for path in paths)
    everything = unescape(re.search(r'<a href="(/events\?[^"]+)">6 events', html)[1])
    page = client.get(everything).text
    assert len(set(re.findall(r"/(?:blocked|detected|by_exception)/\d+", page))) == 6 and "/.env" not in page
    assert "Since: " in page  # a filter that can be taken away


def test_a_start_that_is_none_is_left_out(client):
    for start in ("x", "0001-01-01T00:00:00", "9999-12-31T23:59:59"):
        r = client.get("/events", params={"start": start, "view": "list"})
        assert r.status_code == 200 and "Since: " not in r.text
