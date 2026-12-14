import shutil
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from openappsec_ui.config import Settings

BASE_URL = "https://appsec.example.com"
ADMIN_IP = "192.0.2.10"
FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def fast_bcrypt(monkeypatch):
    """Cheap hashes for tests; production uses users.BCRYPT_ROUNDS = 12."""
    monkeypatch.setattr("openappsec_ui.users.BCRYPT_ROUNDS", 4)


@pytest.fixture
def settings(tmp_path):
    return Settings(base_url=BASE_URL, data_dir=str(tmp_path / "data"),
                    policy_path=str(tmp_path / "policy" / "local_policy.yaml"),
                    admin_allow=("192.0.2.0/24",))


@pytest.fixture
def make_client(settings):
    """Start the app for a client at `ip`; keyword arguments override settings."""
    from openappsec_ui.web.app import create_app

    clients = []

    def make(ip=ADMIN_IP, **overrides):
        app = create_app(replace(settings, **overrides), start_background=False)
        c = TestClient(app, base_url=BASE_URL, client=(ip, 50000))
        c.__enter__()
        clients.append(c)
        return c

    yield make
    for c in clients:
        c.__exit__(None, None, None)


@pytest.fixture
def client(make_client):
    return make_client()


def csrf_post(client, url, data=None, **kwargs):
    """POST like a browser on BASE_URL: fetch a CSRF token first, send Origin."""
    client.get("/settings")
    data = dict(data or {})
    data["csrf"] = client.cookies.get("csrf")
    headers = {"Origin": BASE_URL, **kwargs.pop("headers", {})}
    return client.post(url, data=data, headers=headers, follow_redirects=False, **kwargs)


@pytest.fixture
def policy(settings):
    """The generic policy fixture copied to settings.policy_path."""
    path = Path(settings.policy_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(FIXTURES / "local_policy.yaml", path)
    return path
