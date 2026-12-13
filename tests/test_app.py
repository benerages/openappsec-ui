import os

from fastapi.testclient import TestClient

from openappsec_ui.web.app import create_app


def test_store_created_in_data_dir(settings):
    app = create_app(settings, start_background=False)
    with TestClient(app):
        assert os.path.exists(os.path.join(settings.data_dir, "openappsec-ui.db"))
        assert app.state.store.get_state("x") is None


def test_background_tasks_started_and_stopped(settings, monkeypatch):
    calls = []

    async def fake_run(self):
        calls.append("run")

    monkeypatch.setattr("openappsec_ui.ingest.LogFollower.run", fake_run)
    app = create_app(settings, start_background=True)
    with TestClient(app):
        pass
    assert calls == ["run"]


def test_settings_from_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("BASE_URL", "https://appsec.example.com")
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "d"))
    app = create_app(start_background=False)
    assert app.state.settings.data_dir == str(tmp_path / "d")
