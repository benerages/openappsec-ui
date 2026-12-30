"""Whether requests are examined: for the whole installation and for each site."""

import json
import re
from datetime import UTC, datetime, timedelta

import pytest

from oas_waf_control.agents import AgentState
from oas_waf_control.db import Store
from oas_waf_control.protection import Effective
from oas_waf_control.protection_state import EXAMINED, NOT_EXAMINED, UNKNOWN, inspection, site_state
from oas_waf_control.timefmt import to_agent_ts
from support import add, ev

NOW = datetime(2026, 12, 29, 19, 0, tzinfo=UTC)
PAGES = ("/dashboard", "/events", "/sites", "/exceptions", "/agent", "/settings", "/account")
BLOCKS = Effective("prevent", "prevent")
OFF = Effective("inactive", "inactive")


def numbers(*, now=NOW, age=20, state="ready", connections=8, why=(), requests=1240, blocked=12, **more):
    line = {
        "kind": "stats",
        "state": state,
        "connections": connections,
        "why": list(why),
        "decisions": {
            "requests": requests,
            "passed": requests - blocked,
            "blocked": blocked,
            "not_judged": {"time": 1},
        },
        "events_lost": 0,
        **more,
    }
    return f"{to_agent_ts(now - timedelta(seconds=age))} {json.dumps(line)}"


def working(store, now=NOW, **kw):
    for key, value in {
        "ingest_status": "connected",
        "agent_running": "running",
        "agent_stats": numbers(now=now, **kw),
        "policy_loaded_at": to_agent_ts(now - timedelta(hours=1)),
    }.items():
        store.set_state(key, value)


@pytest.fixture
def store(tmp_path):
    store = Store(str(tmp_path / "x.db"))
    working(store)
    yield store
    store.close()


def test_requests_are_examined(store):
    found = inspection(store, NOW)
    assert found.state == EXAMINED and found.alarms == ()
    assert (found.numbers.requests, found.numbers.blocked, found.numbers.connections) == (1240, 12, 8)
    assert found.numbers.not_judged == 1


@pytest.mark.parametrize("running", ["stopped", "missing"])
def test_a_stopped_agent_examines_nothing_whatever_its_last_numbers_said(store, running):
    store.set_state("agent_running", running)
    found = inspection(store, NOW)
    assert found.state == NOT_EXAMINED and "stopped" in found.why or "not there" in found.why
    assert found.alarms[0].level == "bad"


def test_without_a_connection_of_nginx_nothing_is_examined(store):
    store.set_state("agent_stats", numbers(connections=0))
    found = inspection(store, NOW)
    assert found.state == NOT_EXAMINED and "nginx" in found.why
    assert found.alarms[0].level == "bad"


def test_without_a_policy_in_force_nothing_is_examined(store):
    store.set_state("agent_stats", numbers(state="not_ready"))
    assert inspection(store, NOW).state == NOT_EXAMINED


def test_an_agent_that_does_not_answer_its_health_check(store):
    store.set_state("agent_health", "unhealthy")
    assert inspection(store, NOW).state == NOT_EXAMINED


def test_what_cannot_be_known_is_not_called_fine(store):
    store.set_state("agent_stats", numbers(age=200))
    assert inspection(store, NOW).state == UNKNOWN and inspection(store, NOW).alarms
    working(store)
    store.set_state("ingest_status", "disconnected: ConnectError: no route")
    found = inspection(store, NOW)
    assert found.state == UNKNOWN and "no route" in found.alarms[0].text
    working(store)
    store.set_state("agent_stats", "2026-12-29T18:59:40.000 no json")
    assert inspection(store, NOW).state == UNKNOWN


def test_a_new_installation_waits_for_the_first_numbers(tmp_path):
    store = Store(str(tmp_path / "new.db"))
    store.set_state("ingest_status", "connected")
    store.set_state("agent_running", "running")
    found = inspection(store, NOW)
    assert found.state == UNKNOWN and found.alarms[0].level == "info"
    store.close()


def test_a_refused_policy_is_an_alarm_although_requests_are_examined(store):
    store.set_state("policy_refused_at", to_agent_ts(NOW - timedelta(minutes=5)))
    found = inspection(store, NOW)
    assert found.state == EXAMINED
    assert [a.level for a in found.alarms] == ["bad"] and "refused" in found.alarms[0].title


@pytest.mark.parametrize("why", ["module", "connections"])
def test_requests_that_nginx_decided_alone_are_an_alarm(store, why):
    store.set_state("agent_stats", numbers(why=[why]))
    found = inspection(store, NOW)
    assert found.state == EXAMINED and [a.level for a in found.alarms] == ["warn"]


def test_a_gap_that_has_just_ended_stays_visible_for_a_while(store):
    store.set_state("unexamined_at", to_agent_ts(NOW - timedelta(minutes=3)))
    (alarm,) = inspection(store, NOW).alarms
    assert alarm.level == "warn" and alarm.at == to_agent_ts(NOW - timedelta(minutes=3))
    store.set_state("unexamined_at", to_agent_ts(NOW - timedelta(minutes=30)))
    assert inspection(store, NOW).alarms == ()


def test_a_site_is_examined_only_if_everything_is_on(store):
    whole = inspection(store, NOW)
    assert site_state(whole, "on", BLOCKS).state == EXAMINED
    assert site_state(whole, "", BLOCKS, in_nginx=False).state == EXAMINED  # sites that this interface does not see
    off = site_state(whole, "off", BLOCKS)
    assert off.state == NOT_EXAMINED and "nginx" in off.why
    assert site_state(whole, "on", OFF).state == NOT_EXAMINED
    assert site_state(whole, "on", Effective("inactive", "inactive", limits="prevent")).state == EXAMINED
    silent = site_state(whole, "", BLOCKS)
    assert silent.state == UNKNOWN and "waf on;" in silent.why
    part = site_state(whole, "some", BLOCKS)
    assert part.state == EXAMINED and "part" in part.why
    own = site_state(whole, "on", OFF, own=True)
    assert own.state == NOT_EXAMINED and "OAS WAF Control" in own.why
    store.set_state("agent_running", "stopped")
    stopped = inspection(store, NOW)
    assert site_state(stopped, "on", BLOCKS).state == NOT_EXAMINED
    assert "nginx" in site_state(stopped, "off", BLOCKS).why  # its own reason stays after a start


# --- pages ---------------------------------------------------------------------------------------
def test_every_page_says_that_the_agent_is_stopped(client, make_client):
    store = client.app.state.store
    working(store, datetime.now(UTC))
    for page in PAGES:
        html = client.get(page).text
        assert 'class="alarm' not in html and "Requests are checked" in html, page
    store.set_state("agent_running", "stopped")
    for page in PAGES:
        html = client.get(page).text
        main = html[html.index("<main") :]
        assert 'class="alarm bad"' in main and "OAS WAF is stopped" in main, page
        assert "waf_agent_down" in main  # what happens to visitors
        assert "Requests are not checked" in html and "Requests are checked" not in html
    assert 'class="alarm' not in make_client(signed_in=False).get("/login").text


def test_a_log_that_can_be_read_does_not_mean_connected(client):
    client.app.state.store.set_state("ingest_status", "connected")
    html = client.get("/settings").text
    assert "Agent connected" not in html and "Requests are checked" not in html


def test_an_open_page_learns_of_a_change(client):
    store = client.app.state.store
    working(store, datetime.now(UTC))
    assert client.get("/_status/protection?known=").status_code == 200
    known = re.search(r"known=([0-9a-f]+)", client.get("/_status/protection").text).group(1)
    assert client.get(f"/_status/protection?known={known}").status_code == 204  # nothing new
    store.set_state("agent_running", "stopped")
    answer = client.get(f"/_status/protection?known={known}")
    assert answer.status_code == 200 and "OAS WAF is stopped" in answer.text


def test_the_state_of_the_health_check_is_kept(store, settings):
    import httpx

    from oas_waf_control.ingest import LogFollower

    follower = LogFollower(settings, store)
    agent = AgentState(store)

    def said(state):
        follower._note_running(httpx.Response(200, json={"State": state}))

    said({"Running": True, "Health": {"Status": "unhealthy"}})
    assert agent.get("agent_health") == "unhealthy"
    said({"Running": False, "Health": {"Status": "unhealthy"}})
    assert agent.get("agent_running") == "stopped" and agent.get("unexamined_at") is None
    said({"Running": True, "Health": {"Status": "healthy"}})
    assert agent.get("agent_health") == "healthy"
    assert agent.get("unexamined_at")  # it was away until now
    said({"Running": True})
    assert agent.get("agent_health") is None


def test_numbers_without_a_connection_are_noted(store, settings):
    from oas_waf_control.ingest import LogFollower

    follower = LogFollower(settings, store)
    line = json.dumps({"kind": "stats", "connections": 0, "why": []})
    follower._handle_lines([f"2026-12-29T18:59:00.000000000Z {line}"])
    assert store.get_state("unexamined_at") == "2026-12-29T18:59:00.000"
    ok = json.dumps({"kind": "stats", "connections": 2, "why": ["late"]})
    follower._handle_lines([f"2026-12-29T19:00:00.000000000Z {ok}"])
    assert store.get_state("unexamined_at") == "2026-12-29T18:59:00.000"
    module = json.dumps({"kind": "stats", "connections": 2, "why": ["module"]})
    follower._handle_lines([f"2026-12-29T19:01:00.000000000Z {module}"])
    assert store.get_state("unexamined_at") == "2026-12-29T19:01:00.000"


# --- the agent page ------------------------------------------------------------------------------
def health_of(info, found):
    from oas_waf_control.agent_status import PolicySummary, assess_health
    from oas_waf_control.db import AgentLogSummary

    loaded = {"state": "loaded", "loaded_at": to_agent_ts(NOW - timedelta(hours=1)), "written_at": ""}
    summary = PolicySummary(readable=True, default_mode="prevent-learn", default_mode_label="Prevent")
    log = AgentLogSummary(lines_24h=10, last_line_time=to_agent_ts(NOW))
    verdict, checks = assess_health(info, [], None, summary, loaded, "connected", log, 0, now=NOW, requests=found)
    return verdict, {check.name: check for check in checks}


def container(**kw):
    from oas_waf_control.agent_status import ContainerInfo

    base = {"status": "running", "running": True, "health": "healthy", "started_at": "2026-12-20T00:00:00Z"}
    return ContainerInfo(id="a", short_id="a", **{**base, "health_output": "ready: policy 1f2e", **kw})


def test_the_agent_page_counts_what_is_examined(store):
    verdict, checks = health_of(container(), inspection(store, NOW))
    assert verdict.level == "ok"
    assert checks["Requests"].level == "ok" and "1240" in checks["Requests"].summary
    assert "8 connections" in checks["Requests"].detail
    store.set_state("agent_stats", numbers(connections=0))
    verdict, checks = health_of(container(), inspection(store, NOW))
    assert verdict.level == "bad" and checks["Requests"].level == "bad"
    assert any("nginx" in text for _level, text in verdict.issues)


def test_nothing_is_green_about_the_policy_of_a_stopped_agent(store):
    # Docker already says so, and the log has not noticed yet
    verdict, checks = health_of(container(status="exited", running=False), inspection(store, NOW))
    assert verdict.level == "bad"
    assert checks["Protection settings"].level != "ok" and "active" not in checks["Protection settings"].summary
    assert checks["Requests"].level == "bad"


def test_the_page_of_a_stopped_agent_does_not_repeat_what_it_said_before(client, settings):
    import httpx

    from oas_waf_control.agent_status import AgentMonitor

    def docker(request):
        if request.url.path.endswith("/json") and "containers/json" not in request.url.path:
            state = {
                "Status": "exited",
                "Running": False,
                "Health": {"Status": "healthy", "Log": [{"Output": "ready: 1f2e"}]},
            }
            return httpx.Response(200, json={"Id": "a" * 64, "Name": "/oas-agent", "State": state, "Config": {}})
        return httpx.Response(200, json=[])

    client.app.state.agent_monitor = AgentMonitor(settings, transport=httpx.MockTransport(docker))
    store = client.app.state.store
    working(store, datetime.now(UTC))
    html = client.get("/agent").text
    assert "ready: 1f2e" not in html and "Loaded &amp; active" not in html
    assert not re.search(r'dot ok" aria-hidden="true"></span>Loaded', html)


def test_less_than_a_minute_is_just_now():
    from oas_waf_control.agent_status import format_ago

    for seconds in (0, 45, 59):
        assert format_ago(to_agent_ts(NOW - timedelta(seconds=seconds)), NOW) == "just now"
    assert format_ago(to_agent_ts(NOW - timedelta(seconds=60)), NOW) == "1 minute ago"


def test_the_bar_names_the_sites_that_nobody_reaches(make_client, tmp_path):
    from oas_waf_control.protection_state import answered_with_503

    site = "server {{ server_name {}; waf on; {} location / {{ proxy_pass http://a; }} }}"
    closed, open_ = site.format("a.example.com", "waf_agent_down block;"), site.format("b.example.com", "")
    assert answered_with_503([closed, open_, "server {"]) == ["a.example.com"]
    conf = tmp_path / "conf"
    conf.mkdir()
    (conf / "a.conf").write_text(closed)
    client = make_client(proxy_conf_dir=str(tmp_path), proxy_extra_conf_dir=str(conf))
    client.app.state.store.set_state("agent_running", "stopped")
    said = client.get("/settings").text
    assert "As long as nginx runs, visitors of a.example.com get an error page (503)." in said
    store = client.app.state.store
    working(store, datetime.now(UTC), connections=0)
    store.set_state("agent_running", "running")
    said = client.get("/settings").text  # nginx may be stopped, and then nobody gets even that page
    assert "If nginx is stopped, nobody reaches your sites. If it runs, visitors of a.example.com get" in said


def test_without_a_connection_nobody_is_told_that_the_sites_are_reachable(client):
    """nginx may be stopped, and then nobody reaches them."""
    store = client.app.state.store
    working(store, datetime.now(UTC), connections=0)
    html = client.get("/settings").text
    assert "If nginx is stopped, nobody reaches your sites." in html
    assert "If it runs, your sites stay reachable, and attacks get through." in html
    store.set_state("agent_running", "stopped")  # it says nothing about nginx, which can be stopped too
    html = client.get("/settings").text
    assert "As long as nginx runs, your sites stay reachable, and attacks get through." in html


def test_what_is_over_can_have_been_nginx(store):
    """Its numbers show no connection also while nginx itself is started again."""
    store.set_state("unexamined_at", to_agent_ts(NOW - timedelta(minutes=3)))
    assert "OAS WAF or nginx was away" in inspection(store, NOW).alarms[0].text


def test_a_part_of_nginx_without_a_connection_is_named(store):
    store.set_state("agent_stats", numbers(why=["connections"]))
    assert "not every worker of nginx" in inspection(store, NOW).alarms[0].text
    said = {}
    for word in ("sender_work", "connections", "no_nginx"):
        verdict, _checks = health_of(container(health_output=f"degraded ({word}): x"), inspection(store, NOW))
        said[word] = " ".join(text for _level, text in verdict.issues)
        assert f"OAS WAF says: {word}" not in said[word]
    assert "Too many requests" in said["sender_work"] and "one or more workers" in said["connections"]


def test_the_numbers_say_whether_the_protection_of_a_site_is_in_force(client, policy):
    store = client.app.state.store
    working(store, now=datetime.now(UTC))
    add(client, ev())
    html = client.get("/events/numbers").text
    assert "Requests are checked" in html
    assert "not in force now" not in html
    store.set_state("agent_running", "stopped")
    html = client.get("/events/numbers").text
    assert "not in force now: OAS WAF is stopped" in html


def test_numbers_from_before_a_start_say_nothing_about_now(store, settings):
    import httpx

    from oas_waf_control.ingest import LogFollower

    store.set_state("agent_stats", numbers(connections=0, age=50))
    started = (NOW - timedelta(seconds=20)).strftime("%Y-%m-%dT%H:%M:%S.%f000Z")
    LogFollower(settings, store)._note_running(
        httpx.Response(200, json={"State": {"Running": True, "StartedAt": started}})
    )
    found = inspection(store, NOW)
    assert found.state == UNKNOWN and [a.level for a in found.alarms] == ["info"]
    store.set_state("agent_stats", numbers(age=5))
    assert inspection(store, NOW).state == EXAMINED


def test_a_refused_policy_leads_to_the_reason_and_to_an_earlier_version(client, policy):
    working(client.app.state.store, now=datetime.now(UTC))
    client.app.state.store.set_state("policy_refused_at", to_agent_ts(datetime.now(UTC)))
    html = client.get("/dashboard").text
    bar = html.split('class="alarm bad"')[1].split("\n</div>\n</div>")[0]
    assert 'href="/agent#policy-problems"' in bar and 'href="/settings/backups"' in bar


def test_countries_without_a_database_are_an_alarm(store):
    store.set_state("agent_stats", numbers(state="degraded", why=["geo"]))
    found = inspection(store, NOW)
    assert found.state == EXAMINED and [a.level for a in found.alarms] == ["warn"]
    assert "Countries" in found.alarms[0].title and "pass" in found.alarms[0].text
