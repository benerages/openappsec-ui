import pytest
from fastapi.testclient import TestClient

from openappsec_ui.config import Settings


@pytest.fixture
def settings(tmp_path):
    return Settings(base_url="https://appsec.example.com", data_dir=str(tmp_path / "data"),
                    policy_path=str(tmp_path / "policy" / "local_policy.yaml"))


@pytest.fixture
def client(settings):
    from openappsec_ui.web.app import create_app

    with TestClient(create_app(settings, start_background=False)) as c:
        yield c
