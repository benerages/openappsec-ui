import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from oas_waf_control.db import EventFilter, Store
from oas_waf_control.events import Event, PolicyLoaded
from support import check, classify_line, insert_event, parse_line

NAMES = ["web_request", "policy_loaded", "other_service", "broken"]


@pytest.fixture
def lines():
    raw = (Path(__file__).parent / "fixtures" / "events.jsonl").read_text().splitlines()
    return dict(zip(NAMES, raw, strict=True))


def test_web_request(lines):
    e = parse_line(lines["web_request"])
    assert isinstance(e, Event) and e.host == "app.example.com" and e.action == "Detect"
    assert e.incident_type == "SQL Injection" and e.matched_parameter == "id" and e.source_ip == "192.0.2.7"
    assert e.severity == "Critical" and e.path == "/search" and e.method == "GET"
    assert e.ref_id == "11111111-2222-3333-4444-555555555555" and e.event_time == "2026-12-13T21:44:34.718"
    assert e.raw == lines["web_request"]


def test_policy_loaded(lines):
    p = parse_line(lines["policy_loaded"])
    assert isinstance(p, PolicyLoaded) and p.event_time == "2026-12-13T21:43:40.075"


def test_other_and_garbage(lines):
    assert parse_line(lines["other_service"]) is None
    assert parse_line(lines["broken"]) is None
    assert parse_line("not json {") is None and parse_line("") is None


def test_missing_fields():
    e = parse_line('{"eventAudience": "Security", "eventName": "Web Request", "eventData": {}}')
    assert isinstance(e, Event) and e.host == "" and e.path == ""


def test_host_falls_back_to_http_host():
    e = parse_line(
        '{"eventAudience": "Security", "eventName": "Web Request", "eventData": {"httpHostName": "b.example.com"}}'
    )
    assert e.host == "b.example.com"


def test_non_security_and_odd_shapes():
    assert parse_line('{"eventAudience": "Internal", "eventName": "Web Request"}') is None
    assert parse_line("[1, 2]") is None
    e = parse_line('{"eventAudience": "Security", "eventName": "Web Request", "eventData": "x"}')
    assert isinstance(e, Event) and e.host == ""


def test_non_string_values_become_strings():
    e = parse_line(
        '{"eventAudience": "Security", "eventName": "Web Request", "eventData": {"matchedSample": 5, "sourceIP": null}}'
    )
    assert e.matched_sample == "5" and e.source_ip == ""


def test_classify_web_request():
    line = json.dumps({"eventAudience": "Security", "eventName": "Web Request", "eventSeverity": "Critical"})
    assert classify_line(line) == ("security", "Web Request", "Critical")


def test_classify_policy_loaded_system():
    line = json.dumps(
        {"eventAudience": "Security", "eventName": "Web AppSec Policy Loaded Successfully", "eventSeverity": "Info"}
    )
    assert classify_line(line) == ("system", "Web AppSec Policy Loaded Successfully", "Info")
    assert classify_line(json.dumps({"eventName": "Another service started"})) == (
        "system",
        "Another service started",
        "",
    )


def test_classify_text():
    assert classify_line("the agent has started") == ("text", "", "")


def test_classify_json_non_object_text():
    assert classify_line("[1, 2]") == ("text", "", "")
    assert classify_line("42") == ("text", "", "")


def test_parse_keeps_the_override():
    import json

    line = json.dumps(
        {
            "eventAudience": "Security",
            "eventName": "Web Request",
            "eventData": {"waapOverride": "Ignore", "httpHostName": "a.example.com"},
        }
    )
    assert parse_line(line).override == "Ignore"


def test_a_rule_or_a_country_as_the_reason():
    def event(**data):
        return parse_line(json.dumps({"eventName": "Web Request", "eventAudience": "Security", "eventData": data}))

    assert event(matchedSignature="base-env").signature == "base-env"
    assert event(matchedSignature="OAS-1001").signature == "OAS-1001"
    assert event(matchedSignature="local-long-number").signature == "local-long-number"
    assert event(matchedSignature="<b>").signature == event(matchedSignature=7).signature == event().signature == ""
    assert event(waapIncidentType="Geo Filter", waapIncidentDetails="CH").country == "CH"
    assert event(waapIncidentType="Geo Filter", waapIncidentDetails="unknown").country == ""
    assert event(waapIncidentType="Request Rate Limit", waapIncidentDetails="CH").country == ""


UA = "Mozilla/5.0 (oas livetest)"


@pytest.mark.parametrize("path", ["/.env", "/"])
@pytest.mark.parametrize(
    ("change", "wanted"),
    [
        ({}, True),
        ({"source_ip": "::1"}, True),
        ({"action": "Detect"}, True),
        ({"query": ""}, True),  # the policy decides whether it is logged
        ({"data": {"httpRequestHeaders": f"[host: a.example.com; user-agent: {UA}; accept: */*]"}}, True),
        ({"data": {"httpRequestHeaders": "[host: a.example.com; user-agent: curl/8]"}}, False),
        # another program on this server has passed it on
        ({"data": {"httpRequestHeaders": f"[user-agent: {UA}; x-forwarded-for: 127.0.0.1, 203.0.113.9]"}}, False),
        ({"data": {"httpRequestHeaders": f"[Forwarded: for=127.0.0.1; user-agent: {UA}]"}}, False),
        # only the address of the connection counts
        ({"source_ip": "203.0.113.9"}, False),
        ({"source_ip": "127.0.0.2"}, False),
        ({"source_ip": "203.0.113.9", "data": {"proxyIP": "127.0.0.1"}}, False),
        ({"data": {"proxyIP": "203.0.113.9"}}, False),  # somebody else, through a program on this server
        ({"data": {"sourcePort": 0}}, False),  # nginx has the address from a header
        ({"data": {"sourcePort": "40856"}}, False),
        ({"raw": "no json"}, False),
        # and only exactly these requests
        ({"method": "POST"}, False),
        ({"query": "a=1"}, False),
        ({"matched_parameter": "p"}, False),
        ({"incident_type": "SQL Injection"}, False),
        ({"override": "Accept"}, False),  # an exception decided, so it says nothing
    ],
)
def test_a_check_from_the_server_itself(tmp_path, path, change, wanted):
    raw = change.get("raw")
    event = check(path, **{k: v for k, v in change.items() if k not in ("raw", "override")})
    event = replace(event, raw=raw or event.raw, override=change.get("override", event.override))
    assert event.is_check is wanted
    # the database says the same
    store = Store(str(tmp_path / "e.db"))
    insert_event(store, "t", "h", event)
    assert store.count_checks(EventFilter(None, None)) == int(wanted)
    assert store.query_events(EventFilter(None, None, without_checks=True))[1] == int(not wanted)
    assert store.dashboard_events(datetime(2026, 1, 1, tzinfo=UTC)).totals["events"] == int(not wanted)
    store.close()
