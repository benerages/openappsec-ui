import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def client():
    from openappsec_ui.web.app import create_app

    with TestClient(create_app()) as c:
        yield c
