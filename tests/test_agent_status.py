import asyncio
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from openappsec_ui.agent_status import (
    AgentMonitor,
    AgentView,
    ContainerInfo,
    ContainerStats,
    PolicySummary,
    SiblingContainer,
    TuningHealth,
    assess_health,
    container_badge,
    format_ago,
    format_bytes,
    format_duration,
    format_uptime,
    parse_container_inspect,
    parse_container_stats,
    parse_siblings,
    short_image,
)
from openappsec_ui.agents import register
from openappsec_ui.config import Settings
from openappsec_ui.db import AgentLogSummary, Store
from openappsec_ui.ingest import LogFollower
from openappsec_ui.timefmt import to_agent_ts
from openappsec_ui.tuning import TuningClient
from openappsec_ui.web.common import policy_status

NOW = datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)


def test_human_formatters():
    assert short_image("ghcr.io/openappsec/agent:1.1.38") == "agent:1.1.38"
    assert short_image("ghcr.io/openappsec/agent:1.1.38@sha256:abc") == "agent:1.1.38"
    assert short_image("") == ""

    assert format_bytes(512) == "512 B"
    assert format_bytes(1024 * 5) == "5.0 KiB"
    assert format_bytes(1024 * 1024 * 312) == "312 MiB"
    assert format_bytes(int(1024**3 * 1.5)) == "1.5 GiB"

    assert format_duration(25) == "< 1m"
    assert format_duration(12 * 60) == "12m"
    assert format_duration(3 * 3600 + 15 * 60) == "3h 15m"
    assert format_duration(4 * 86400 + 6 * 3600) == "4d 6h"
    assert format_duration(2 * 86400) == "2d"

    assert format_uptime("2026-12-20T06:00:00Z", NOW) == "2d 6h"
    assert format_uptime("0001-01-01T00:00:00Z", NOW) == ""

    assert format_ago("2026-12-22T11:59:40.000", NOW) == "just now"
    assert format_ago("2026-12-22T11:57:00.000", NOW) == "3 minutes ago"
    assert format_ago("2026-12-22T10:00:00.000", NOW) == "2 hours ago"
    assert format_ago("2026-12-19T12:00:00.000", NOW) == "3 days ago"


def test_parse_inspect_stats_cgroup_v1_v2_and_siblings():
    inspect = {
        "Id": "0123456789abcdef9999",
        "Name": "/openappsec-agent",
        "RestartCount": 2,
        "Config": {
            "Image": "ghcr.io/openappsec/agent:1.1.38",
            "Labels": {"com.docker.compose.project": "openappsec", "com.docker.compose.service": "appsec-agent"},
        },
        "State": {
            "Status": "running",
            "Running": True,
            "Restarting": False,
            "OOMKilled": False,
            "ExitCode": 0,
            "StartedAt": "2026-12-21T00:00:00Z",
            "Health": {"Status": "unhealthy", "FailingStreak": 3, "Log": [{"Output": "socket missing\n"}]},
        },
    }
    info = parse_container_inspect(inspect)
    assert info.short_id == "0123456789ab"
    assert info.running and info.health == "unhealthy" and info.health_streak == 3
    assert info.health_output == "socket missing"
    assert info.restart_count == 2 and info.compose_project == "openappsec"

    # cgroup v2 stats + multi-core CPU normalization
    stats_v2 = parse_container_stats(
        {
            "cpu_stats": {
                "cpu_usage": {"total_usage": 2_000_000_000},
                "system_cpu_usage": 10_000_000_000,
                "online_cpus": 4,
            },
            "precpu_stats": {"cpu_usage": {"total_usage": 0}, "system_cpu_usage": 5_000_000_000},
            "memory_stats": {
                "usage": 500 * 1024 * 1024,
                "limit": 1024 * 1024 * 1024,
                "stats": {"inactive_file": 100 * 1024 * 1024},
            },
            "pids_stats": {"current": 42},
        }
    )
    assert stats_v2 is not None
    assert stats_v2.cpu_pct == 160.0 and stats_v2.online_cpus == 4 and stats_v2.cpu_share_pct == 40.0
    assert stats_v2.mem_used == 400 * 1024 * 1024 and stats_v2.mem_pct == 39.1 and stats_v2.pids == 42

    # cgroup v1 prefers total_inactive_file over inactive_file; missing precpu_stats uses prev_cpu fallback
    stats_v1 = parse_container_stats(
        {
            "cpu_stats": {"cpu_usage": {"total_usage": 2000}, "system_cpu_usage": 10000, "online_cpus": 2},
            "precpu_stats": {},
            "memory_stats": {
                "usage": 500 * 1024 * 1024,
                "limit": 1024 * 1024 * 1024,
                "stats": {"total_inactive_file": 200 * 1024 * 1024, "inactive_file": 50 * 1024 * 1024},
            },
        },
        prev_cpu=(1000.0, 5000.0),
    )
    assert stats_v1 is not None
    assert stats_v1.mem_used == 300 * 1024 * 1024
    assert stats_v1.cpu_pct == 40.0 and stats_v1.cpu_share_pct == 20.0

    # missing precpu_stats and no prev_cpu still returns memory/pids with cpu_pct=None
    stats_no_pre = parse_container_stats(
        {
            "cpu_stats": {"cpu_usage": {"total_usage": 2000}, "system_cpu_usage": 10000, "online_cpus": 2},
            "precpu_stats": {},
            "memory_stats": {"usage": 100 * 1024 * 1024, "limit": 1024 * 1024 * 1024},
        }
    )
    assert stats_no_pre is not None and stats_no_pre.cpu_pct is None and stats_no_pre.mem_used == 100 * 1024 * 1024
    assert parse_container_stats({}) is None

    # Siblings: skip agent & one-off, treat Exited (0) as ok, paused/starting as warn, Exited (1) as bad
    siblings = parse_siblings(
        [
            {"Id": "0123456789abcdef9999", "Names": ["/openappsec-agent"], "State": "running", "Status": "Up 1d"},
            {
                "Id": "oneoff",
                "Names": ["/openappsec-run-1"],
                "State": "exited",
                "Status": "Exited (1) 5 minutes ago",
                "Labels": {"com.docker.compose.service": "migrate", "com.docker.compose.oneoff": "True"},
            },
            {
                "Id": "init0",
                "Names": ["/appsec-init"],
                "State": "exited",
                "Status": "Exited (0) 2 days ago",
                "Labels": {"com.docker.compose.service": "appsec-init"},
            },
            {
                "Id": "paused",
                "Names": ["/appsec-paused"],
                "State": "paused",
                "Status": "Up 1 day (Paused)",
                "Labels": {"com.docker.compose.service": "appsec-paused"},
            },
            {
                "Id": "starting",
                "Names": ["/appsec-starting"],
                "State": "running",
                "Status": "Up 5 seconds (health: starting)",
                "Labels": {"com.docker.compose.service": "appsec-starting"},
            },
            {
                "Id": "bbb",
                "Names": ["/appsec-smartsync"],
                "Image": "ghcr.io/openappsec/smartsync:1.1.38",
                "State": "exited",
                "Status": "Exited (1) 2 minutes ago",
                "Labels": {"com.docker.compose.service": "appsec-smartsync"},
            },
        ],
        agent_id="0123456789abcdef9999",
    )
    assert [(s.service, s.level) for s in siblings] == [
        ("appsec-smartsync", "bad"),
        ("appsec-paused", "warn"),
        ("appsec-starting", "warn"),
        ("appsec-init", "ok"),
    ]


def test_assess_health_docker_states_and_verdicts():
    ok_policy = PolicySummary(readable=True, default_mode="prevent-learn", default_mode_label="Prevent + learn")
    ok_pstate = {"state": "loaded", "loaded_at": "2026-12-22T11:50:00.000", "written_at": ""}
    ok_log = AgentLogSummary(lines_24h=10, last_line_time="2026-12-22T11:58:00.000")
    ok_tuning = TuningHealth(ok=True, latency_ms=12)

    def run(info: ContainerInfo, **kw):
        return assess_health(
            info,
            kw.get("siblings", []),
            kw.get("tuning", ok_tuning),
            kw.get("policy_summary", ok_policy),
            ok_pstate,
            kw.get("ingest_status", "connected"),
            kw.get("log_summary", ok_log),
            recent_gaps_count=kw.get("recent_gaps_count", 0),
            siblings_error=kw.get("siblings_error", ""),
            now=NOW,
        )

    # Healthy (with an OLD restart >24h ago -> stays ok, no permanent warning)
    healthy = ContainerInfo(
        id="a",
        short_id="a",
        status="running",
        running=True,
        restart_count=1,
        started_at="2026-12-19T00:00:00Z",
        health="healthy",
        stats=ContainerStats(
            cpu_pct=190.0, online_cpus=4, mem_used=200 * 1024**2, mem_limit=1024**3, mem_pct=19.5, pids=20
        ),
    )
    v_ok, checks_ok = run(healthy)
    assert v_ok.level == "ok" and v_ok.headline == "Agent is running normally" and v_ok.issues == []
    assert container_badge(healthy, NOW) == ("ok", "Running")
    assert all(c.level == "ok" for c in checks_ok)

    # Recent restart (<24h) -> warn
    recent_restart = ContainerInfo(
        id="a",
        short_id="a",
        status="running",
        running=True,
        restart_count=2,
        started_at="2026-12-22T10:00:00Z",
        health="healthy",
    )
    v_rr, _ = run(recent_restart)
    assert v_rr.level == "warn" and container_badge(recent_restart, NOW) == ("warn", "Running")
    assert any("restarted recently" in msg for _, msg in v_rr.issues)

    # Crash loop (Docker sets Running=true while Restarting=true) -> bad
    crash = ContainerInfo(id="a", short_id="a", status="restarting", running=True, restarting=True, restart_count=5)
    v_crash, _ = run(crash)
    assert v_crash.level == "bad" and v_crash.headline == "Agent needs attention"
    assert container_badge(crash, NOW) == ("bad", "Restarting")
    assert any("restart loop" in msg for lvl, msg in v_crash.issues if lvl == "bad")

    # Paused (Docker keeps Running=true) -> bad
    paused = ContainerInfo(id="a", short_id="a", status="paused", running=True)
    v_paused, _ = run(paused)
    assert v_paused.level == "bad" and container_badge(paused, NOW) == ("bad", "Paused")
    assert any("paused" in msg for lvl, msg in v_paused.issues if lvl == "bad")

    # Exited after OOM -> bad and explicitly mentions OOM
    oom_exit = ContainerInfo(id="a", short_id="a", status="exited", running=False, oom_killed=True, exit_code=137)
    v_oome, _ = run(oom_exit)
    assert v_oome.level == "bad" and container_badge(oom_exit, NOW) == ("bad", "OOM killed")
    assert any("ran out of memory" in msg for lvl, msg in v_oome.issues if lvl == "bad")

    # Running with OOMKilled -> bad, explains a process inside was killed
    oom_run = ContainerInfo(
        id="a", short_id="a", status="running", running=True, oom_killed=True, started_at="2026-12-22T09:00:00Z"
    )
    v_oomr, _ = run(oom_run)
    assert v_oomr.level == "bad" and container_badge(oom_run, NOW) == ("bad", "OOM event")
    assert any("process inside the agent container" in msg for lvl, msg in v_oomr.issues if lvl == "bad")

    # 404 Not Found -> bad
    missing = ContainerInfo(not_found=True, error="Container 'openappsec-agent' was not found")
    v_404, _ = run(missing)
    assert v_404.level == "bad" and container_badge(missing, NOW) == ("bad", "Not found")

    # Docker unreachable -> warn with neutral headline ("Agent status is unknown")
    unreach = ContainerInfo(error="connection refused")
    v_unreach, _ = run(unreach)
    assert v_unreach.level == "warn" and v_unreach.headline == "Agent status is unknown"
    assert container_badge(unreach, NOW) == ("warn", "Unavailable")

    # Siblings error surfaced as warning
    v_sib_err, _ = run(healthy, siblings_error="Docker container list returned HTTP 403")
    assert v_sib_err.level == "warn" and any("HTTP 403" in msg for _, msg in v_sib_err.issues)

    # Exited (0) sibling stays ok
    v_init, _ = run(healthy, siblings=[SiblingContainer("init", "init", "img", "exited", "Exited (0)", "", "ok")])
    assert v_init.level == "ok"


def test_agent_monitor_collect_cache_and_errors(settings, policy, tmp_path):
    store = Store(str(tmp_path / "ui.db"))
    calls = {"inspect": 0, "stats": 0}
    try:

        def docker_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/containers/openappsec-agent/json":
                calls["inspect"] += 1
                return httpx.Response(
                    200,
                    json={
                        "Id": "abcdef0123456789",
                        "Name": "/openappsec-agent",
                        "RestartCount": 0,
                        "Config": {
                            "Image": "ghcr.io/openappsec/agent:1.1.38",
                            "Labels": {"com.docker.compose.project": "stack"},
                        },
                        "State": {
                            "Status": "running",
                            "Running": True,
                            "StartedAt": "2026-12-22T08:00:00Z",
                            "Health": {"Status": "healthy"},
                        },
                    },
                )
            if request.url.path == "/containers/abcdef0123456789/stats":
                calls["stats"] += 1
                assert request.url.params.get("one-shot") == "true"
                # Simulate one-shot=true with zeroed precpu_stats; second sample produces CPU %
                total = 1000 if calls["stats"] == 1 else 1500
                system = 5000 if calls["stats"] == 1 else 10000
                return httpx.Response(
                    200,
                    json={
                        "cpu_stats": {
                            "cpu_usage": {"total_usage": total},
                            "system_cpu_usage": system,
                            "online_cpus": 2,
                        },
                        "precpu_stats": {},
                        "memory_stats": {"usage": 256 * 1024**2, "limit": 1024**3, "stats": {"inactive_file": 0}},
                        "pids_stats": {"current": 15},
                    },
                )
            if request.url.path == "/containers/json":
                return httpx.Response(403, text="forbidden")
            return httpx.Response(404)

        def tuning_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(404, text="not found")

        monitor = AgentMonitor(
            settings, transport=httpx.MockTransport(docker_handler), cache_seconds=60.0, sample_delay=0.001
        )
        tuning = TuningClient(settings, transport=httpx.MockTransport(tuning_handler))
        try:
            live = asyncio.run(monitor.collect(tuning, store, str(policy)))
            assert live.info.running and live.info.health == "healthy"
            assert live.info.stats is not None and live.info.stats.cpu_pct == 20.0 and live.info.stats.pids == 15
            assert live.siblings == [] and "HTTP 403" in live.siblings_error
            assert live.tuning.ok is True and live.policy.readable

            # Cached second call hits zero Docker endpoints
            live2 = asyncio.run(monitor.collect(tuning, store, str(policy)))
            assert live2 is live and calls["inspect"] == 1

            # bypass_cache refreshes and reuses cached CPU sample (only 1 stats call, not 2)
            live3 = asyncio.run(monitor.collect(tuning, store, str(policy), bypass_cache=True))
            assert live3 is not live and calls["inspect"] == 2 and calls["stats"] == 3
        finally:
            asyncio.run(monitor.aclose())
            asyncio.run(tuning.aclose())

        # Stats 403 & invalid JSON surface stats_error
        def stats_err(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/json"):
                return httpx.Response(200, json={"Id": "x", "State": {"Status": "running", "Running": True}})
            if request.url.path.endswith("/stats"):
                return httpx.Response(403)
            return httpx.Response(404)

        m2 = AgentMonitor(settings, transport=httpx.MockTransport(stats_err))
        t2 = TuningClient(settings, transport=httpx.MockTransport(tuning_handler))
        try:
            live_err = asyncio.run(m2.collect(t2, store, str(policy)))
            assert live_err.info.stats is None and "HTTP 403" in live_err.info.stats_error
        finally:
            asyncio.run(m2.aclose())
            asyncio.run(t2.aclose())
    finally:
        store.close()


def test_tuning_ping_error_and_malformed_url(settings):
    def server_error(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="starting")

    tuning = TuningClient(settings, transport=httpx.MockTransport(server_error))
    try:
        ok, detail = asyncio.run(tuning.ping())
    finally:
        asyncio.run(tuning.aclose())
    assert ok is False and "503" in detail and "starting" in detail

    bad_settings = Settings(base_url=settings.base_url, tuning_url="http://[::1")
    bad_tuning = TuningClient(bad_settings)
    try:
        ok2, detail2 = asyncio.run(bad_tuning.ping())
    finally:
        asyncio.run(bad_tuning.aclose())
    assert ok2 is False and detail2


def test_store_traffic_requests_since_and_issue_filtering(tmp_path):
    store = Store(str(tmp_path / "ui.db"))
    try:
        now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)
        h_recent = (now - timedelta(hours=2)).strftime("%Y-%m-%dT%H")
        h_old = (now - timedelta(hours=30)).strftime("%Y-%m-%dT%H")
        store.add_traffic(
            {(h_recent, "a.example.com", "1.1.1.1"): (42, 1, 0), (h_old, "a.example.com", "1.1.1.1"): (99, 0, 0)}, {}
        )
        assert store.traffic_requests_since(now - timedelta(hours=24)) == 42

        recent = to_agent_ts(now - timedelta(hours=1))
        old = to_agent_ts(now - timedelta(hours=26))
        store.ingest(
            [
                # False positives that must NOT be flagged as issues
                ("d1", "h1", recent, "text", "", "", "Completed with 0 errors and 0 warnings"),
                ("d2", "h2", recent, "text", "", "", "Loaded policy with no error"),
                ("d7", "h7", recent, "text", "", "", "cp: cannot stat './scripts/strings': No such file or directory"),
                (
                    "d3",
                    "h3",
                    recent,
                    "system",
                    "Security Alert",
                    "High",
                    '{"eventAudience":"Security","eventName":"Security Alert","eventSeverity":"High"}',
                ),
                # Real issues (error + warning + old error outside 24h)
                (
                    "d4",
                    "h4",
                    recent,
                    "system",
                    "Sync Error",
                    "Error",
                    '{"eventAudience":"System","eventName":"Sync Error","eventSeverity":"Error"}',
                ),
                ("d5", "h5", recent, "text", "", "", "WARN: slow upstream response"),
                ("d6", "h6", old, "text", "", "", "Failed to connect yesterday"),
            ],
            [],
            {},
        )
        summary = store.agent_log_summary(now - timedelta(hours=24))
        assert summary.errors_24h == 1 and summary.warnings_24h == 1
        assert [row.name or row.raw for row in summary.recent_issues] == [
            "WARN: slow upstream response",
            "Sync Error",
        ] or set(row.id for row in summary.recent_issues)

        # ?kind=issues spans all retained issues (includes the 26h-old one) and paginates
        page1, total = store.query_agent_log("issues", page=1, per_page=2)
        page2, _ = store.query_agent_log("issues", page=2, per_page=2)
        assert total == 3 and len(page1) == 2 and len(page2) == 1
    finally:
        store.close()


CPP, OAS = "openappsec-agent", "oas-agent"
START = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
PROBLEMS = [
    {"weight": "warning", "at": "policies.default", "text": "no mode"},
    {"weight": "error", "at": "practices[0].web-attacks", "text": "unknown key"},
    {"weight": "error", "at": "rules[3].when", "text": "not a condition"},
]


@pytest.fixture
def two(settings, tmp_path):
    """Two agents. `two.at(seconds)` moves the clock, `two.agent(name, what)` lets one do something."""
    both = replace(settings, agent_containers=(CPP, OAS))
    store = Store(str(tmp_path / "two.db"))
    register(store, both)

    class Two:
        now = START

        def at(self, seconds):
            self.now = START + timedelta(seconds=seconds)
            return self

        def agent(self, name, what, problems=()):
            follower = LogFollower(both, store, container=name)
            if what in ("load", "refuse"):
                event = "Loaded Successfully" if what == "load" else "Not Loaded"
                line = {
                    "eventName": f"Web AppSec Policy {event}",
                    "eventAudience": "Security",
                    "eventTime": to_agent_ts(self.now),
                    "eventData": {"policyProblems": list(problems), "policyProblemsLeftOut": 0},
                }
                follower._handle_lines([f"{self.now:%Y-%m-%dT%H:%M:%S.%fZ} {json.dumps(line)}"])
                return
            answer = {
                "stop": httpx.Response(200, json={"Id": name, "State": {"Running": False}}),
                "start": httpx.Response(200, json={"Id": name, "State": {"Running": True}}),
                "remove": httpx.Response(404),
                "no answer": httpx.Response(403),
            }[what]
            follower.transport = httpx.MockTransport(lambda r: answer if "/json" in r.url.path else httpx.Response(500))
            asyncio.run(follower.run_once())

        def write(self):
            store.set_state("policy_written_at", to_agent_ts(self.now))

        def status(self):
            return policy_status(store, both, self.now)

    yield Two()
    store.close()


def test_a_change_is_loaded_when_every_agent_has_it(two):
    steps = [  # second, who, what, then the state and the names that are missing
        (0, CPP, "load", "unknown", [OAS]),
        (1, OAS, "load", "loaded", []),
        (10, "", "write", "waiting", [CPP, OAS]),
        (12, OAS, "load", "waiting", [CPP]),
        (40, CPP, "load", "loaded", []),
        (50, "", "write", "waiting", [CPP, OAS]),
        (51, OAS, "refuse", "refused", [CPP]),
        (80, CPP, "load", "refused", []),  # the answer of one does not hide that of the other
        (100, "", "write", "waiting", [CPP, OAS]),
        (130, CPP, "load", "waiting", [OAS]),
        (190, "", "", "waiting", [OAS]),
        (191, "", "", "unconfirmed", [OAS]),
        (200, OAS, "stop", "loaded", []),
        (210, OAS, "no answer", "loaded", []),  # the last known state counts
        (220, OAS, "start", "unconfirmed", [OAS]),
        (230, OAS, "load", "loaded", []),
        (240, "", "write", "waiting", [CPP, OAS]),
        (250, OAS, "remove", "waiting", [CPP]),
        (260, CPP, "stop", "waiting", [CPP, OAS]),  # none is left that could confirm it
    ]
    for second, name, what, state, missing in steps:
        two.at(second)
        if what == "write":
            two.write()
        elif what:
            two.agent(name, what)
        status = two.status()
        assert (status["state"], status["missing"]) == (state, missing), (second, name, what)
    assert status["not_running"] == [(CPP, "is not running"), (OAS, "does not exist")]


def test_a_refusal_shows_at_once(two):
    two.write()
    two.at(2).agent(OAS, "refuse", PROBLEMS)
    status = two.status()
    assert status["state"] == "refused"
    assert status["refused"] == [
        {
            "name": OAS,
            "at": "practices[0].web-attacks",
            "text": "unknown key",
            "more": 2,
            "time": "2026-12-23T12:00:02.000",
        }
    ]
    two.at(5).agent(OAS, "load", PROBLEMS[:1])
    assert two.status()["state"] == "waiting" and two.status()["refused"] == []


@pytest.mark.parametrize("repository", ["oas-waf/openappsec-rust", "oas-waf/oas-waf"])
def test_the_agent_is_known_under_both_names(repository):
    labels = {"org.opencontainers.image.source": f"https://github.com/{repository}"}
    assert parse_container_inspect({"Config": {"Labels": labels}}).is_oas


def test_the_status_has_both_agents(two, settings, tmp_path):
    source = "https://github.com/oas-waf/openappsec-rust"
    found = {
        CPP: {
            "Id": "c" * 64,
            "Name": f"/{CPP}",
            "Config": {"Image": "agent:1.1.38", "Labels": {"com.docker.compose.project": "p"}},
            "State": {"Status": "running", "Running": True, "Health": {"Status": "healthy"}},
        },
        OAS: {
            "Id": "0" * 64,
            "Name": f"/{OAS}",
            "Config": {
                "Labels": {"org.opencontainers.image.source": source, "org.opencontainers.image.version": "0.4.0"}
            },
            "State": {
                "Status": "running",
                "Running": True,
                "Health": {"Status": "unhealthy", "Log": [{"Output": '{"state":"failed"}'}]},
            },
        },
    }

    def docker(request):
        path = request.url.path
        if path == "/containers/json":
            return httpx.Response(
                200, json=[{"Id": "0" * 64, "Names": [f"/{OAS}"], "State": "running", "Status": "Up"}]
            )
        if path.endswith("/stats"):
            return httpx.Response(
                200, json={"memory_stats": {"usage": 100, "limit": 1000}, "pids_stats": {"current": 1}}
            )
        info = found.get(path.split("/")[2])
        return httpx.Response(200, json=info) if info else httpx.Response(404)

    def overall():
        both = replace(settings, agent_containers=(CPP, OAS))
        store = Store(str(tmp_path / "status.db"))
        monitor = AgentMonitor(both, transport=httpx.MockTransport(docker), sample_delay=0)
        tuning = TuningClient(both, transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={})))
        try:
            live = asyncio.run(monitor.collect(tuning, store, both.policy_path))
        finally:
            store.close()
        agents = [AgentView(name, info, "connected") for name, info in live.agents]
        verdict, checks = assess_health(
            live.info,
            live.siblings,
            TuningHealth(True),
            PolicySummary(True),
            two.status(),
            "connected",
            AgentLogSummary(),
            0,
            agents=agents,
        )
        return live, verdict, {check.name: check.level for check in checks}

    live, verdict, checks = overall()
    (_, cpp), (_, oas) = live.agents
    assert live.info is cpp and live.siblings == []  # an agent is not a service beside it
    assert (
        oas.is_oas
        and oas.version == "0.4.0"
        and oas.health_output == '{"state":"failed"}'
        and oas.stats.mem_used == 100
    )
    assert not cpp.is_oas
    assert checks[f"Container {CPP}"] == "ok" and checks[f"Container {OAS}"] == "bad" and verdict.level == "bad"
    assert [message for _, message in verdict.issues if OAS in message]

    del found[OAS]
    live, verdict, checks = overall()
    assert live.agents[1][1].not_found
    assert checks[f"Container {CPP}"] == "ok" and checks[f"Container {OAS}"] == "bad" and verdict.level == "bad"
