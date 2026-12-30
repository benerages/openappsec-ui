import hashlib
import re
from datetime import UTC, datetime, timedelta

import httpx

from conftest import csrf_post
from oas_waf_control.events import Event
from oas_waf_control.timefmt import to_agent_ts
from oas_waf_control.tuning import TuningClient
from oas_waf_control.web.own_rule import keep_own_site
from support import insert_event


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def with_tuning(client, handler):
    client.app.state.tuning = TuningClient(client.app.state.settings, transport=httpx.MockTransport(handler))


def stats_handler(request):
    if "app.example.com" in request.url.path:
        return httpx.Response(
            200,
            json={"statistics": {"readinessDisplayName": "Kindergarten", "recommendationDisplayName": "Keep learning"}},
        )
    return httpx.Response(404)


def event(host, action, minutes_ago=5):
    t = to_agent_ts(datetime.now(UTC) - timedelta(minutes=minutes_ago))
    return Event(
        ref_id="r",
        event_time=t,
        host=host,
        http_host=host,
        method="GET",
        path="/",
        query="",
        source_ip="192.0.2.7",
        incident_type="SQL Injection",
        severity="High",
        action=action,
        confidence="High",
        matched_location="",
        matched_parameter="",
        matched_sample="",
        raw="{}",
    )


def row(html, host):
    m = re.search(r'<tr class="host[^"]*" data-host="' + re.escape(host) + r'">(.*?)</tr>', html, re.S)
    assert m, host
    return m.group(1)


def test_root_and_hosts_render(client, policy):
    with_tuning(client, stats_handler)
    assert client.get("/").status_code == 200
    assert client.get("/hosts").status_code == 200


def test_hosts_lists_rules_with_labels(client, policy):
    with_tuning(client, stats_handler)
    html = client.get("/hosts").text
    app_row = row(html, "app.example.com")
    assert '<option value="detect-learn" selected>Watch only</option>' in app_row
    # the agent takes "prevent" and "prevent-learn" for the same, so each is offered once
    assert re.findall(r'<option value="([^"]*)"', app_row) == ["prevent-learn", "detect-learn", "inactive"]
    assert "Kindergarten" in app_row and "Keep learning" in app_row
    assert "No data yet" in row(html, "shop.example.com")
    assert "Default for new sites" in row(html, "Any")
    assert f'name="sha256" value="{sha(policy)}"' in html


def test_a_mode_written_in_the_other_way_stays_as_it_is(client, policy):
    with_tuning(client, stats_handler)
    policy.write_text(policy.read_text().replace("mode: detect-learn", "mode: prevent"))
    app_row = row(client.get("/hosts").text, "app.example.com")
    assert re.findall(r'<option value="([^"]*)"', app_row) == ["prevent", "detect-learn", "inactive"]
    assert '<option value="prevent" selected>Block attacks</option>' in app_row


def test_hosts_counts_events(client, policy):
    with_tuning(client, stats_handler)
    store = client.app.state.store
    insert_event(store, "1", "h1", event("app.example.com", "Prevent"))
    insert_event(store, "2", "h2", event("app.example.com", "Detect"))
    insert_event(store, "3", "h3", event("app.example.com", "Prevent", minutes_ago=60 * 25))
    html = client.get("/hosts").text
    assert "2 in 24 h (1 blocked)" in row(html, "app.example.com")
    assert "<strong>1 open</strong>" in row(html, "app.example.com")  # one group: same path, type and parameter
    assert "0 in 24 h" in row(html, "shop.example.com") and "none open" in row(html, "shop.example.com")


def test_switch_mode_writes_policy(client, policy):
    with_tuning(client, stats_handler)
    r = csrf_post(
        client,
        "/rules/mode",
        {"host": "shop.example.com", "mode": "prevent-learn", "confirmed": "1", "sha256": sha(policy)},
    )
    assert r.status_code == 303 and r.headers["location"].startswith("/sites?now=prevent")
    text = policy.read_text()
    assert '- host: "shop.example.com"\n      mode: prevent-learn' in text
    assert '- host: "app.example.com"\n      mode: detect-learn' in text
    assert client.app.state.store.get_state("policy_written_at")


def test_switch_mode_default_rule(client, policy):
    with_tuning(client, stats_handler)
    r = csrf_post(client, "/rules/mode", {"host": "Any", "mode": "detect", "sha256": sha(policy)})
    assert r.status_code == 303
    assert "  default:\n    mode: detect\n" in policy.read_text()


def test_switch_mode_conflict_message(client, policy):
    with_tuning(client, stats_handler)
    old = sha(policy)
    policy.write_text(policy.read_text() + "\n# edited by hand\n")
    r = csrf_post(
        client, "/rules/mode", {"host": "shop.example.com", "mode": "prevent", "confirmed": "1", "sha256": old}
    )
    assert r.status_code == 409
    assert "The protection settings were changed in the meantime. Reload the page." in r.text
    assert "mode: prevent\n" not in policy.read_text()


def test_switch_mode_invalid(client, policy):
    with_tuning(client, stats_handler)
    r = csrf_post(
        client,
        "/rules/mode",
        {"host": "shop.example.com", "mode": "block-all", "confirmed": "1", "sha256": sha(policy)},
    )
    assert r.status_code == 400
    assert "block-all" in r.text


def test_switch_mode_requires_csrf(client, policy):
    r = client.post(
        "/rules/mode",
        data={"host": "shop.example.com", "mode": "prevent", "sha256": sha(policy)},
        headers={"Origin": "https://appsec.example.com"},
    )
    assert r.status_code == 403


def test_hosts_page_tuning_down(client, policy):
    def handler(request):
        raise httpx.ConnectError("refused")

    with_tuning(client, handler)
    r = client.get("/hosts")
    assert r.status_code == 200
    assert "–" in row(r.text, "app.example.com")


def test_hosts_page_without_policy(client):
    with_tuning(client, stats_handler)
    r = client.get("/hosts")
    assert r.status_code == 200
    assert "The protection settings could not be read" in r.text


# --- policy status --------------------------------------------------------


def _set(client, **values):
    for key, value in values.items():
        client.app.state.store.set_state(key, value)


def test_status_waiting_then_loaded(client):
    now = datetime.now(UTC)
    _set(
        client,
        policy_loaded_at=to_agent_ts(now - timedelta(minutes=10)),
        policy_written_at=to_agent_ts(now - timedelta(seconds=5)),
    )
    r = client.get("/_status")
    assert "Waiting for OAS WAF" in r.text
    assert 'hx-trigger="every 3s"' in r.text
    _set(client, policy_loaded_at=to_agent_ts(now))
    r = client.get("/_status")
    assert "Protection settings loaded" in r.text and 'class="dot ok"' in r.text
    assert "hx-trigger" not in r.text


def test_status_still_waiting_at_25_seconds(client):
    now = datetime.now(UTC)
    _set(
        client,
        policy_loaded_at=to_agent_ts(now - timedelta(minutes=10)),
        policy_written_at=to_agent_ts(now - timedelta(seconds=25)),
    )
    assert "Waiting for OAS WAF" in client.get("/_status").text


def test_status_timeout_warning(client):
    now = datetime.now(UTC)
    _set(
        client,
        policy_loaded_at=to_agent_ts(now - timedelta(minutes=10)),
        policy_written_at=to_agent_ts(now - timedelta(seconds=120)),
    )
    r = client.get("/_status")
    assert "OAS WAF has not confirmed the protection settings." in r.text
    assert "OAS WAF has not confirmed the protection settings" in r.text
    assert 'href="/settings/backups"' in r.text
    assert "hx-trigger" not in r.text


def test_status_in_header(client):
    _set(client, policy_loaded_at=to_agent_ts(datetime.now(UTC)))
    assert 'id="policy-status"' in client.get("/settings").text


# --- backups --------------------------------------------------------------


def test_restore_backup(client, policy):
    with_tuning(client, stats_handler)
    client.portal.call(keep_own_site, client.app)  # as a moment after the start
    original = policy.read_text()
    csrf_post(
        client, "/rules/mode", {"host": "shop.example.com", "mode": "prevent", "confirmed": "1", "sha256": sha(policy)}
    )
    assert policy.read_text() != original
    page = client.get("/settings/backups").text
    names = re.findall(r'name="name" value="(local_policy\.yaml\.[0-9-]+)"', page)
    assert names
    r = csrf_post(client, "/settings/backups/restore", {"name": names[0], "sha256": sha(policy)})
    assert r.status_code == 303
    assert policy.read_text() == original
    assert len(re.findall(r'name="name" value="', client.get("/settings/backups").text)) == 3


def test_restore_unknown_backup(client, policy):
    r = csrf_post(client, "/settings/backups/restore", {"name": "../../etc/passwd", "sha256": sha(policy)})
    assert r.status_code == 400


def test_write_error_shows_reason(client, policy):
    import os

    with_tuning(client, stats_handler)
    os.chmod(policy.parent, 0o555)
    try:
        r = csrf_post(
            client,
            "/rules/mode",
            {"host": "shop.example.com", "mode": "prevent", "confirmed": "1", "sha256": sha(policy)},
        )
    finally:
        os.chmod(policy.parent, 0o755)
    assert r.status_code == 500
    assert "Could not write the protection settings" in r.text and "Permission denied" in r.text
    assert "UID 10001" in r.text


def test_same_mode_writes_nothing_and_keeps_status(client, policy):
    with_tuning(client, stats_handler)
    before = policy.read_bytes()
    r = csrf_post(client, "/rules/mode", {"host": "app.example.com", "mode": "detect-learn", "sha256": sha(policy)})
    assert r.status_code == 303
    assert policy.read_bytes() == before
    assert client.app.state.store.get_state("policy_written_at") is None
    assert 'name="name" value="' not in client.get("/settings/backups").text


def test_restoring_identical_content_keeps_status(client, policy):
    with_tuning(client, stats_handler)
    client.portal.call(keep_own_site, client.app)  # as a moment after the start
    csrf_post(
        client, "/rules/mode", {"host": "shop.example.com", "mode": "prevent", "confirmed": "1", "sha256": sha(policy)}
    )
    names = re.findall(r'name="name" value="(local_policy\.yaml\.[0-9-]+)"', client.get("/settings/backups").text)
    csrf_post(client, "/settings/backups/restore", {"name": names[0], "sha256": sha(policy)})
    store = client.app.state.store
    store.set_state("policy_written_at", "2026-12-14T08:00:00.000")
    store.set_state("policy_loaded_at", "2026-12-14T08:00:30.000")
    r = csrf_post(client, "/settings/backups/restore", {"name": names[0], "sha256": sha(policy)})
    assert r.status_code == 303
    assert store.get_state("policy_written_at") == "2026-12-14T08:00:00.000"


def test_policy_io_runs_off_the_event_loop(client, policy, monkeypatch):
    import asyncio

    from oas_waf_control.policy import PolicyFile

    on_loop = []
    original_read, original_set_mode = PolicyFile.read, PolicyFile.set_mode

    def running_loop():
        try:
            asyncio.get_running_loop()
            return True
        except RuntimeError:
            return False

    def read(self):
        on_loop.append(running_loop())
        return original_read(self)

    def set_mode(self, *args):
        on_loop.append(running_loop())
        return original_set_mode(self, *args)

    monkeypatch.setattr(PolicyFile, "read", read)
    monkeypatch.setattr(PolicyFile, "set_mode", set_mode)
    with_tuning(client, stats_handler)
    client.get("/hosts")
    client.get("/events")
    client.get("/tuning")
    csrf_post(
        client, "/rules/mode", {"host": "shop.example.com", "mode": "prevent", "confirmed": "1", "sha256": sha(policy)}
    )
    assert on_loop and not any(on_loop)


def test_hosts_event_count_links_single_events(client, policy):
    with_tuning(client, stats_handler)
    insert_event(client.app.state.store, "1", "h1", event("app.example.com", "Prevent"))
    app_row = row(client.get("/hosts").text, "app.example.com")
    link = re.search(r'href="(/events\?view=list[^"]*)"', app_row)
    assert link and "&amp;host=app.example.com" in link[1]


def test_backups_show_the_time_in_the_ui_time_zone(client, policy, settings):
    from pathlib import Path

    backups = Path(settings.data_dir) / "policy-backups"
    backups.mkdir(parents=True, exist_ok=True)
    (backups / "local_policy.yaml.20260705-120000").write_text(policy.read_text())
    page = client.get("/settings/backups").text
    assert "05.07.2026 14:00:00" in page and "UTC" not in page  # summer time in Europe/Zurich
    assert "The last 30 changes are kept." in page


def test_dashboard_axis_labels_are_numeric():
    from datetime import UTC, datetime

    from oas_waf_control.web.routes_numbers import RANGES, buckets

    now = datetime(2026, 3, 5, 12, 30, tzinfo=UTC)
    labels = [label for key in RANGES for label in buckets(now, key, "Europe/Zurich").labels]
    assert "5.3." in labels and not any("Mar" in label for label in labels)


def test_switch_mode_old_address_still_works(client, policy):
    with_tuning(client, stats_handler)
    r = csrf_post(
        client,
        "/hosts/mode",
        {"host": "shop.example.com", "mode": "prevent-learn", "confirmed": "1", "sha256": sha(policy)},
    )
    assert r.status_code == 303 and r.headers["location"].startswith("/sites?now=prevent")
    assert '- host: "shop.example.com"\n      mode: prevent-learn' in policy.read_text()
