import shutil
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

from oas_waf_control.agent_status import AgentMonitor
from oas_waf_control.auth import SESSION_COOKIE
from oas_waf_control.config import Settings
from oas_waf_control.csrf import COOKIE as CSRF_COOKIE
from oas_waf_control.tuning import TuningClient
from oas_waf_control.users import hash_password

BASE_URL = "https://appsec.example.com"
ADMIN_IP = "192.0.2.10"
FIXTURES = Path(__file__).parent / "fixtures"
TEST_USER = "admin"
TEST_PASSWORD = "test-pass-1!"


@pytest.fixture(autouse=True)
def fast_bcrypt(monkeypatch):
    """Cheap hashes for tests; production uses users.BCRYPT_ROUNDS = 12."""
    monkeypatch.setattr("oas_waf_control.users.BCRYPT_ROUNDS", 4)


@pytest.fixture
def settings(tmp_path):
    return Settings(
        base_url=BASE_URL,
        data_dir=str(tmp_path / "data"),
        policy_path=str(tmp_path / "policy" / "local_policy.yaml"),
        admin_allow=("192.0.2.0/24",),
        tuning_url="http://oas-learnd",
    )


@pytest.fixture
def with_services(monkeypatch):
    """The pages of the services, which are off for now."""
    monkeypatch.setattr("oas_waf_control.features.SERVICES", True)


def unreachable(request):
    raise httpx.ConnectError("no such service", request=request)


@pytest.fixture
def told(monkeypatch):
    """Somebody gets the message that the protection is gone, so the overview does not ask for that."""
    monkeypatch.setattr("oas_waf_control.notify.service.Notifier.somebody_hears", lambda self: True)


@pytest.fixture
def make_client(settings):
    """Start the app for a client at `ip`; keyword arguments override settings."""
    from oas_waf_control.web.app import create_app

    clients = []

    def make(ip=ADMIN_IP, signed_in=True, **overrides):
        """signed_in: use the built-in user file (TEST_USER, created unless it exists) and a session."""
        current = replace(settings, **overrides)
        builtin = signed_in and not current.auth_file
        if builtin:
            path = Path(current.data_dir) / "htpasswd"
            if not path.exists():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"{TEST_USER}:{hash_password(TEST_PASSWORD)}\n")
        app = create_app(current, start_background=False)
        # no tuning service or Docker API, without waiting for a name server to say so
        app.state.tuning = TuningClient(current, transport=httpx.MockTransport(unreachable))
        app.state.agent_monitor = AgentMonitor(current, transport=httpx.MockTransport(unreachable))
        c = TestClient(app, base_url=BASE_URL, client=(ip, 50000))
        c.__enter__()
        clients.append(c)
        if builtin:
            auth = app.state.auth
            token = auth.issue(TEST_USER, auth.check_password(TEST_USER, TEST_PASSWORD))
            c.cookies.set(SESSION_COOKIE, token, domain=urlsplit(BASE_URL).hostname)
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
    data["csrf"] = client.cookies.get(CSRF_COOKIE)
    headers = {"Origin": BASE_URL, **kwargs.pop("headers", {})}
    return client.post(url, data=data, headers=headers, follow_redirects=False, **kwargs)


@pytest.fixture
def policy(settings):
    """The generic policy fixture copied to settings.policy_path."""
    path = Path(settings.policy_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(FIXTURES / "local_policy.yaml", path)
    return path
