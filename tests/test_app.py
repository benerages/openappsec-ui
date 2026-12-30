import os

from fastapi.testclient import TestClient

from oas_waf_control.config import Settings
from oas_waf_control.web.app import create_app


def test_store_created_in_data_dir(settings):
    app = create_app(settings, start_background=False)
    with TestClient(app):
        assert os.path.exists(os.path.join(settings.data_dir, "oas-waf-control.db"))
        assert app.state.store.get_state("x") is None


def test_background_tasks_started_and_stopped(settings, monkeypatch):
    calls = []

    async def fake_run(self):
        calls.append("run")

    monkeypatch.setattr("oas_waf_control.ingest.LogFollower.run", fake_run)
    app = create_app(settings, start_background=True)
    with TestClient(app):
        pass
    assert calls == ["run"]


def test_access_log_follower_only_with_a_log_dir(settings, monkeypatch, tmp_path):
    from dataclasses import replace

    calls = []

    async def fake_run(self):
        calls.append("run")

    async def fake_logs(self):
        calls.append("logs")

    monkeypatch.setattr("oas_waf_control.ingest.LogFollower.run", fake_run)
    monkeypatch.setattr("oas_waf_control.traffic.AccessLogFollower.run", fake_logs)
    with TestClient(create_app(settings, start_background=True)):
        pass
    assert calls == ["run"]
    with TestClient(create_app(replace(settings, nginx_log_dir=str(tmp_path)), start_background=True)):
        pass
    assert calls == ["run", "run", "logs"]


def test_settle_loop_only_with_proxy_hosts(settings, monkeypatch, tmp_path):
    from dataclasses import replace

    from oas_waf_control.web import app as app_module

    calls = []

    async def fake(*_args):
        calls.append("settle")

    async def fake_run(self):
        pass

    monkeypatch.setattr("oas_waf_control.ingest.LogFollower.run", fake_run)
    monkeypatch.setattr(app_module, "_settle_loop", fake)
    with TestClient(create_app(settings, start_background=True)):
        pass
    assert calls == []
    with TestClient(create_app(replace(settings, proxy_conf_dir=str(tmp_path)), start_background=True)):
        pass
    assert calls == ["settle"]


def test_settings_from_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("OAS_CONTROL_BASE_URL", "https://appsec.example.com")
    monkeypatch.setenv("OAS_CONTROL_DATA_DIR", str(tmp_path / "d"))
    app = create_app(start_background=False)
    assert app.state.settings.data_dir == str(tmp_path / "d")


def test_purge_runs_off_the_event_loop(monkeypatch):
    import asyncio
    import threading

    from oas_waf_control.web import app as app_module

    threads = []

    calls = []

    class FakeStore:
        def purge_older_than(self, days):
            threads.append(threading.get_ident())
            calls.append(("events", days))
            return 0

        def purge_ended_exceptions_older_than(self, days):
            threads.append(threading.get_ident())
            calls.append(("ended", days))
            return 0

        def purge_traffic_older_than(self, days):
            threads.append(threading.get_ident())
            calls.append(("traffic", days))
            return 0

        def purge_service_reports_older_than(self, days):
            threads.append(threading.get_ident())
            calls.append(("reports", days))
            return 0

        def purge_agent_log_older_than(self, days):
            threads.append(threading.get_ident())
            calls.append(("agent_log", days))
            return 0

        def purge_audit_older_than(self, days):
            threads.append(threading.get_ident())
            calls.append(("audit", days))
            raise asyncio.CancelledError  # stop the endless loop after one round

    async def main():
        loop_thread = threading.get_ident()
        try:
            await app_module._purge_loop(FakeStore(), Settings(base_url="https://a.example.com"))
        except asyncio.CancelledError:
            pass
        return loop_thread

    loop_thread = asyncio.run(main())
    assert len(threads) == 6 and loop_thread not in threads
    assert calls == [
        *(("events", 90), ("ended", 90), ("traffic", 90), ("reports", 90), ("agent_log", 30), ("audit", 365)),
    ]


def test_failed_traffic_purge_does_not_stop_the_other_purges(monkeypatch):
    import asyncio
    import sqlite3

    from oas_waf_control.web import app as app_module

    monkeypatch.setattr(app_module, "PURGE_INTERVAL_SECONDS", 0)
    calls = []

    class FakeStore:
        def purge_older_than(self, days):
            if "events" in calls:
                raise asyncio.CancelledError  # a second round: stop
            calls.append("events")
            return 0

        def purge_ended_exceptions_older_than(self, days):
            calls.append("ended")
            return 0

        def purge_traffic_older_than(self, days):
            calls.append("traffic")
            raise sqlite3.OperationalError("no such table: traffic")

        def purge_service_reports_older_than(self, days):
            calls.append("reports")
            return 0

        def purge_agent_log_older_than(self, days):
            calls.append("agent_log")
            return 0

        def purge_audit_older_than(self, days):
            calls.append("audit")
            raise asyncio.CancelledError  # stop the endless loop after one round

    async def main():
        try:
            await app_module._purge_loop(FakeStore(), Settings(base_url="https://a.example.com"))
        except asyncio.CancelledError:
            pass

    asyncio.run(main())
    assert calls == ["events", "ended", "traffic", "reports", "agent_log", "audit"]


def test_logging_is_set_up_once_with_time_level_and_logger(monkeypatch):
    import logging

    from oas_waf_control.web.app import configure_logging

    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", [])
    monkeypatch.setattr(root, "level", logging.WARNING)
    configure_logging()
    try:
        assert root.level == logging.INFO and len(root.handlers) == 1
        assert "%(levelname)s %(name)s" in root.handlers[0].formatter._fmt
        assert logging.getLogger("httpx").level == logging.WARNING
        configure_logging()
        assert len(root.handlers) == 1
    finally:
        root.handlers[0].close()
