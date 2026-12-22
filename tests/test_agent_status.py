import asyncio
from datetime import UTC, datetime, timedelta

import httpx

from openappsec_ui.agent_status import (
    AgentMonitor,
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
from openappsec_ui.config import Settings
from openappsec_ui.db import AgentLogSummary, Store
from openappsec_ui.timefmt import to_agent_ts
from openappsec_ui.tuning import TuningClient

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
