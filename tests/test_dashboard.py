import json
import re
from datetime import UTC, datetime, timedelta
from html import unescape as html_unescape

import httpx

from oas_waf_control.crowdsec import CrowdSecClient
from oas_waf_control.events import Event
from oas_waf_control.timefmt import to_agent_ts
from oas_waf_control.web.routes_dashboard import buckets
from support import insert_event


def event(
    site="app.example.com", ip="192.0.2.7", sev="Critical", action="Detect", override="None", minutes_ago=5, rule=None
):
    t = to_agent_ts(datetime.now(UTC) - timedelta(minutes=minutes_ago))
    return Event(
        ref_id="r",
        event_time=t,
        host=rule or site,
        http_host=site,
        method="GET",
        path="/",
        query="",
        source_ip=ip,
        incident_type="SQL Injection",
        severity=sev,
        action=action,
        confidence="High",
        matched_location="",
        matched_parameter="",
        matched_sample="",
        raw=json.dumps({"eventData": {"waapOverride": override}}),
        override=override,
    )


def add(client, *events):
    for i, e in enumerate(events):
        insert_event(client.app.state.store, f"t{i}", f"h{i}{e.event_time}{e.source_ip}{e.http_host}", e)


def hour(minutes_ago=5):
    return (datetime.now(UTC) - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H")


def text(html):
    return re.sub(r"\s+", " ", html_unescape(re.sub(r"<[^>]+>", " ", html)))


def test_root_is_the_dashboard(client, policy):
    html = client.get("/").text
    assert "<h1>Overview</h1>" in html
    assert 'href="/dashboard" aria-current="page"' in html
    assert client.get("/dashboard").status_code == 200


def test_without_logs_explains_how_to_enable_traffic(client, policy):
    html = client.get("/dashboard").text
    assert "OAS_CONTROL_NGINX_LOG_DIR" in html


def test_numbers(make_client, policy, tmp_path):
    client = make_client(nginx_log_dir=str(tmp_path))
    add(
        client,
        event(action="Prevent"),
        event(ip="192.0.2.8", sev="High"),
        event(site="www.example.org", rule="Any", override="Accept", sev="Medium"),
        event(minutes_ago=60 * 24 * 3),
    )  # outside 24 hours
    client.app.state.store.add_traffic(
        {(hour(), "app.example.com", "192.0.2.7"): (1200, 3, 1), (hour(), "www.example.org", "192.0.2.9"): (300, 0, 0)},
        {},
    )
    t = text(client.get("/dashboard").text)
    assert "In the last 24 hours, 1.5K requests reached 2 sites. 1 was blocked and 1 only reported." in t
    assert "1.5K from 2 addresses" in t
    assert "1 blocked" in t and "1 reported only" in t and "1 let through by an exception" in t
    t7 = text(client.get("/dashboard?range=7d").text)
    assert "In the last 7 days, 1.5K requests reached 2 sites. 1 was blocked and 2 only reported." in t7


def test_sites_table_and_links(make_client, policy, tmp_path):
    client = make_client(nginx_log_dir=str(tmp_path))
    add(client, event(action="Prevent"), event(site="www.example.org", rule="Any"))
    client.app.state.store.add_traffic({(hour(), "quiet.example.org", "192.0.2.9"): (10, 0, 0)}, {})
    html = client.get("/dashboard").text
    rows = {m.group(1): m.group(2) for m in re.finditer(r'<tr data-site="([^"]+)">(.*?)</tr>', html, re.S)}
    assert set(rows) == {"app.example.com", "www.example.org", "quiet.example.org"}
    assert "blocked" not in text(rows["app.example.com"].split('data-l="Protection"')[1].split("</td>")[0])
    assert "same as the default" in rows["www.example.org"] and "same as the" not in rows["app.example.com"]
    assert "site=www.example.org" in html_unescape(rows["www.example.org"])
    assert "ip=192.0.2.7" in html_unescape(html)


def test_banned_top_addresses(client, policy):
    def handler(request):
        banned = request.url.params.get("ip") == "192.0.2.7"
        return httpx.Response(200, content=b'[{"type": "ban"}]' if banned else b"null")

    client.app.state.crowdsec = CrowdSecClient(
        client.app.state.settings.__class__(
            base_url="https://x.example", crowdsec_lapi_url="http://lapi", crowdsec_bouncer_key="k"
        ),
        transport=httpx.MockTransport(handler),
    )
    add(client, event(), event(ip="192.0.2.8"))
    t = text(client.get("/dashboard").text)
    assert "1 of the top 2 banned" in t


def test_unknown_ban_state_is_not_counted_as_unbanned(client, policy):
    def handler(request):
        if request.url.params.get("ip") == "192.0.2.7":
            return httpx.Response(200, content=b"null")  # known: not banned
        return httpx.Response(500)  # unknown

    client.app.state.crowdsec = CrowdSecClient(
        client.app.state.settings.__class__(
            base_url="https://x.example", crowdsec_lapi_url="http://lapi", crowdsec_bouncer_key="k"
        ),
        transport=httpx.MockTransport(handler),
    )
    add(client, event(), event(ip="192.0.2.8"))
    t = text(client.get("/dashboard").text)
    assert "0 of the top 1 banned" in t and "1 unknown" in t


def test_ban_claim_left_out_when_crowdsec_cannot_answer(client, policy):
    client.app.state.crowdsec = CrowdSecClient(
        client.app.state.settings.__class__(
            base_url="https://x.example", crowdsec_lapi_url="http://lapi", crowdsec_bouncer_key="k"
        ),
        transport=httpx.MockTransport(lambda request: httpx.Response(500)),
    )
    add(client, event(), event(ip="192.0.2.8"))
    t = text(client.get("/dashboard").text)
    assert "of the top" not in t and "ban state unknown" in t


def test_chart_has_hover_titles_and_a_table(client, policy):
    add(client, event(sev="High"))
    html = client.get("/dashboard").text
    assert "<svg" in html and "<title>" in html
    assert "Show as table" in html


def test_unknown_range_falls_back(client, policy):
    assert 'aria-current="page">24 hours' in client.get("/dashboard?range=nope").text


def test_buckets_follow_local_days_across_dst():
    # 30 days ending after the switch to summer time: every local day is one bucket
    now = datetime(2027, 4, 2, 12, tzinfo=UTC)
    bs = buckets(now, "30d", "Europe/Zurich")
    assert len(bs.starts) == 31 and bs.of_hour["2027-03-28T00"] == bs.of_hour["2027-03-28T21"]
    assert bs.of_hour["2027-03-27T22"] != bs.of_hour["2027-03-27T23"]  # local midnight is 23:00 UTC in winter
    hours = buckets(now, "24h", "Europe/Zurich")
    assert len(hours.starts) == 24 and hours.of_hour[now.strftime("%Y-%m-%dT%H")] == 23


def test_the_repeated_hour_at_the_end_of_summer_time_gets_its_own_bar():
    now = datetime(2027, 10, 31, 12, tzinfo=UTC)  # local 02:00 happens twice that night
    bs = buckets(now, "24h", "Europe/Zurich")
    assert bs.of_hour["2027-10-31T00"] != bs.of_hour["2027-10-31T01"]
    assert len(bs.starts) == 24


def test_attack_link_and_site_links_cover_the_dashboard_period(client, policy):
    add(client, event())
    html = html_unescape(client.get("/dashboard?range=30d").text)
    m = re.search(r'<a href="(/events\?view=list[^"]*)">All 1</a>', html)
    assert m and "from=" in m.group(1)
    assert "whole days" in html


def test_the_protection_of_a_site_is_the_one_of_now(client, policy):
    """The events of the last day may name another rule: the site has got settings of its own since."""
    add(client, event(site="shop.example.com", rule="Any"))
    policy.write_text(
        policy.read_text().replace(
            '"shop.example.com"\n      mode: detect-learn', '"shop.example.com"\n      mode: prevent', 1
        )
    )
    html = client.get("/dashboard").text
    row = re.search(r'<tr data-site="shop.example.com">(.*?)</tr>', html, re.S).group(1)
    assert 'class="v blocked"' in row and "reported only" not in row and "the default" not in row


def test_counting_error_from_the_follower_is_shown(make_client, tmp_path, policy):
    from types import SimpleNamespace

    client = make_client(nginx_log_dir=str(tmp_path))
    client.app.state.store.set_state("traffic_status", "reading")  # the last status that could be stored
    client.app.state.access_log_follower = SimpleNamespace(status="cannot count a.access.log: database or disk is full")
    assert "database or disk is full" in text(client.get("/dashboard").text)


def test_unreadable_traffic_does_not_break_the_dashboard(make_client, tmp_path, policy, monkeypatch):
    import sqlite3

    client = make_client(nginx_log_dir=str(tmp_path))
    add(client, event())

    def broken(*_args):
        raise sqlite3.DatabaseError("database disk image is malformed")

    monkeypatch.setattr(client.app.state.store, "traffic_summary", broken)
    r = client.get("/dashboard")
    assert r.status_code == 200
    t = text(r.text)
    assert (
        "cannot read the traffic counts: database disk image is malformed" in t
        and "In the last 24 hours, 1 request was only reported" in t
    )
    # unavailable, not zero: no request numbers, chart or columns
    assert "0 requests" not in t and "Requests over time" not in r.text and ">Requests</th>" not in r.text


def test_empty_sites_do_not_claim_zero_requests_when_counts_are_missing(make_client, tmp_path, policy, monkeypatch):
    import sqlite3

    client = make_client(nginx_log_dir=str(tmp_path))

    def broken(*_args):
        raise sqlite3.DatabaseError("database disk image is malformed")

    monkeypatch.setattr(client.app.state.store, "traffic_summary", broken)
    t = text(client.get("/dashboard").text)
    assert "0 requests" not in t and "Nothing was blocked or reported in this period" in t


def test_hero_counts_what_waits_for_a_decision(client, policy):
    add(client, event(), event(ip="192.0.2.8"), event(site="b.example.com", rule="Any"))
    html = client.get("/dashboard").text
    assert "2 things to look at" in text(html)  # no exception in the policy covers any
    assert "Nothing was blocked" in text(html)
    links = [html_unescape(u) for u in re.findall(r'<a class="path" href="(/events/[^"]+)"', html)]
    assert len(links) == 2 and all(client.get(u).status_code == 200 for u in links)


def test_hero_without_events_and_without_policy(client, policy):
    assert "Nothing needs you" in text(client.get("/dashboard").text)
    add(client, event())
    policy.write_text("policies: [unclosed\n")
    t = text(client.get("/dashboard").text)
    assert "1 request was blocked or reported" in t and "Not known while the policy" in t


def test_hero_says_when_everything_is_covered(client, policy):
    add(client, event(), event(ip="192.0.2.8"))
    rule = '    - host: "app.example.com"\n'
    policy.write_text(
        policy.read_text().replace(rule, rule + "      exceptions: [all]\n", 1)
        + "\nexceptions:\n  - name: all\n    action: accept\n    hostName:\n      - ^app\\.example\\.com$\n"
    )
    t = text(client.get("/dashboard").text)
    assert "Nothing needs you" in t and "2 reported only" in t


def drop_scan_limit(monkeypatch, n=1):
    from oas_waf_control import open_groups

    monkeypatch.setattr(open_groups, "OPEN_SCAN_LIMIT", n)


COVERS_THE_NEW_ONE = """exceptions:
  - name: exc-new
    action: accept
    sourceIp: ["192.0.2.50"]
"""


def cover(policy, name="exc-new", tail=COVERS_THE_NEW_ONE):
    """Attach an exception to the default rule, so it applies to every site."""
    from oas_waf_control.policy import PolicyFile

    text_before = policy.read_text()
    policy.write_text(re.sub(r"(  default:\n)", rf"\1    exceptions: [{name}]\n", text_before, count=1) + tail)
    assert name in [e.name for e in PolicyFile(str(policy), str(policy.parent / "backups")).read().exceptions]


def test_hero_does_not_call_unchecked_groups_covered(client, policy, monkeypatch):
    cover(policy)
    drop_scan_limit(monkeypatch)
    add(client, event(ip="192.0.2.50", minutes_ago=1), event(ip="192.0.2.8", site="b.example.com", rule="Any"))
    t = text(client.get("/dashboard").text)
    assert "0 things" not in t and "Nothing needs you" not in t
    assert "1 older group was not checked against the exceptions" in t


def test_hero_says_at_least_when_older_groups_were_not_checked(client, policy, monkeypatch):
    drop_scan_limit(monkeypatch)
    add(client, event(minutes_ago=1), event(site="b.example.com", rule="Any"))
    t = text(client.get("/dashboard").text)
    assert "At least 1 thing to look at" in t


def test_learning_without_the_tuning_service_is_not_no_data(client, policy):
    add(client, event())
    html = client.get("/dashboard").text  # the test client's tuning service cannot be reached
    assert 'title="Learning service unreachable"' in html and "No data yet" not in html
    policy.write_text("policies: [unclosed\n")
    assert "No data yet" not in client.get("/dashboard").text


def test_every_site_only_detects_needs_a_detecting_mode(client, policy):
    add(client, event())
    assert "Nothing was blocked, because every site only reports." in text(client.get("/dashboard").text)
    policy.write_text(policy.read_text().replace("mode: detect-learn", "mode: inactive", 1))
    t = text(client.get("/dashboard").text)
    assert "Nothing was blocked." in t and "only reports" not in t


def test_hero_counts_covered_requests_among_all_flagged_ones(client, policy):
    """One is covered now. One was let through by an exception that is not there any more: it needs nothing either."""
    cover(policy)
    add(
        client,
        event(ip="192.0.2.50"),
        event(ip="192.0.2.50", minutes_ago=6),
        event(site="b.example.com", rule="Any", override="Accept"),
    )
    t = text(client.get("/dashboard").text)
    assert "Nothing needs you" in t and "1 let through by an exception" in t
