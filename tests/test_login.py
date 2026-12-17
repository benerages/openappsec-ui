import re
from pathlib import Path
from urllib.parse import quote

import bcrypt
import pytest
from fastapi.testclient import TestClient

from conftest import BASE_URL
from openappsec_ui.auth import SESSION_COOKIE, AuthError
from openappsec_ui.csrf import COOKIE as CSRF_COOKIE


def write_htpasswd(path, user="admin", password="secret-pw"):
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=4)).decode()
    path.write_text(f"{user}:{hashed}\n")
    return path


@pytest.fixture
def auth_client(make_client, tmp_path):
    return make_client(auth_file=str(write_htpasswd(tmp_path / "htpasswd")))


def login(client, password="secret-pw", user="admin", next_url="/", headers=None):
    client.get("/login")
    data = {"username": user, "password": password, "next": next_url, "csrf": client.cookies.get(CSRF_COOKIE)}
    return client.post("/login", data=data, headers=headers or {"Origin": BASE_URL}, follow_redirects=False)


def test_first_start_creates_user_and_prints_credentials(make_client, settings, capsys):
    c = make_client(signed_in=False)
    path = Path(settings.data_dir) / "htpasswd"
    lines = path.read_text().splitlines()
    assert len(lines) == 1
    user = lines[0].split(":", 1)[0]
    err = capsys.readouterr().err
    assert user in err and "Change it under Account" in err
    password = re.search(r"Password:\s+(\S+)", err).group(1)
    assert len(password) == 16
    assert login(c, password=password, user=user).status_code == 303


def test_second_start_prints_nothing(make_client, capsys):
    make_client(signed_in=False)
    capsys.readouterr()
    make_client(signed_in=False)
    assert "Password" not in capsys.readouterr().err


def test_without_session_login_required(make_client):
    r = make_client(signed_in=False).get("/hosts", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login?next=")


def test_get_redirects_to_login(auth_client):
    r = auth_client.get("/events?host=a", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login?next=" + quote("/events?host=a", safe="")


def test_post_without_session_401(auth_client):
    r = auth_client.post("/exceptions/delete", data={"name": "x"}, follow_redirects=False)
    assert r.status_code == 401


def test_login_page_autocomplete(auth_client):
    html = auth_client.get("/login").text
    assert 'autocomplete="username"' in html
    assert 'autocomplete="current-password"' in html
    assert 'type="password"' in html


def test_login_success_sets_cookie_and_redirects(auth_client):
    r = login(auth_client, next_url="/events")
    assert r.status_code == 303 and r.headers["location"] == "/events"
    cookie = r.headers["set-cookie"].lower()
    assert "session=" in cookie and "httponly" in cookie and "secure" in cookie and "samesite=strict" in cookie
    page = auth_client.get("/hosts")
    assert page.status_code == 200
    assert "admin" in page.text and "Sign out" in page.text


def test_login_page_redirects_when_signed_in(auth_client):
    login(auth_client)
    r = auth_client.get("/login?next=/events", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/events"


def test_login_wrong_password_401(auth_client):
    r = login(auth_client, password="wrong")
    assert r.status_code == 401
    assert "Wrong user name or password." in r.text
    assert "session=" not in r.headers.get("set-cookie", "")


def test_login_lockout_429(auth_client):
    for _ in range(5):
        assert login(auth_client, password="wrong").status_code == 401
    r = login(auth_client)
    assert r.status_code == 429
    assert "Too many failed sign-ins" in r.text


@pytest.mark.parametrize("target", ["//evil.example", "https://evil.example/x", "/\\evil.example", "events"])
def test_login_next_rejects_foreign(auth_client, target):
    r = login(auth_client, next_url=target)
    assert r.status_code == 303 and r.headers["location"] == "/"


def test_logout_clears_session(auth_client):
    login(auth_client)
    auth_client.get("/hosts")
    r = auth_client.post(
        "/logout",
        data={"csrf": auth_client.cookies.get(CSRF_COOKIE)},
        headers={"Origin": BASE_URL},
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"] == "/login"
    auth_client.cookies.delete(SESSION_COOKIE)  # the client honours the expired cookie like a browser
    assert f"{SESSION_COOKIE}=" in r.headers["set-cookie"]
    assert auth_client.get("/hosts", follow_redirects=False).status_code == 303


def test_logout_ends_the_session_on_the_server(auth_client):
    login(auth_client)
    copy = auth_client.cookies.get(SESSION_COOKIE)
    auth_client.post(
        "/logout",
        data={"csrf": auth_client.cookies.get(CSRF_COOKIE)},
        headers={"Origin": BASE_URL},
        follow_redirects=False,
    )
    auth_client.cookies.set(SESSION_COOKIE, copy, domain="appsec.example.com")  # a copy taken before
    assert auth_client.get("/hosts", follow_redirects=False).status_code == 303
    assert login(auth_client).status_code == 303  # signing in again works
    assert auth_client.get("/settings", follow_redirects=False).status_code == 200


def test_session_cookie_has_the_host_prefix(auth_client):
    r = login(auth_client)
    cookie = r.headers["set-cookie"]
    assert cookie.startswith("__Host-session=")
    assert "secure" in cookie.lower() and "path=/" in cookie.lower() and "domain" not in cookie.lower()


def test_wrong_passwords_lock_the_user_name_from_other_addresses_too(make_client, tmp_path):
    path = str(write_htpasswd(tmp_path / "htpasswd"))
    first = make_client(auth_file=path)
    for _ in range(5):
        assert login(first, password="wrong").status_code == 401
    other = TestClient(first.app, base_url=BASE_URL, client=("192.0.2.77", 50000))
    assert login(other).status_code == 429


def test_allowlist_checked_before_login(make_client, tmp_path):
    c = make_client(ip="203.0.113.9", auth_file=str(write_htpasswd(tmp_path / "htpasswd")))
    assert c.get("/login").status_code == 403


def test_login_requires_csrf(auth_client):
    auth_client.get("/login")
    r = auth_client.post(
        "/login",
        data={"username": "admin", "password": "secret-pw"},
        headers={"Origin": BASE_URL},
        follow_redirects=False,
    )
    assert r.status_code == 403


def test_broken_auth_file_refuses_start(settings, tmp_path):
    from dataclasses import replace

    from openappsec_ui.web.app import create_app

    empty = tmp_path / "empty"
    empty.write_text("")
    with pytest.raises(AuthError):
        create_app(replace(settings, auth_file=str(empty)), start_background=False)


def test_healthz_and_static_open(auth_client):
    assert auth_client.get("/healthz").status_code == 200
    assert auth_client.get("/static/style.css").status_code == 200


def test_non_ascii_session_cookie_redirects_to_login(auth_client):
    """A browser may send any latin-1 byte in a cookie; the test client cannot, so call the app directly."""
    import asyncio

    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "https",
        "path": "/hosts",
        "raw_path": b"/hosts",
        "query_string": b"",
        "root_path": "",
        "headers": [(b"host", b"appsec.example.com"), (b"cookie", b"session=a.b.c.\xe9")],
        "client": ("192.0.2.10", 50000),
        "server": ("appsec.example.com", 443),
    }
    asyncio.run(auth_client.app(scope, receive, send))
    assert sent[0]["status"] == 303


def test_password_field_is_styled_like_other_inputs(auth_client):
    css = auth_client.get("/static/style.css").text
    selector = next(block for block in css.split("}") if "font: inherit;" in block and "input" in block)
    assert 'input[type="password"]' in selector.split("{")[0]
    html = auth_client.get("/login").text
    assert '<div class="signin-card">' in html and '<p class="brand">' in html


def test_parts_of_a_page_do_not_get_the_login_page(auth_client):
    """htmx would follow the redirect and put the whole login page into the part."""
    r = auth_client.get("/events/1/pane?n=1", headers={"HX-Request": "true"}, follow_redirects=False)
    assert r.status_code == 401 and "<html" not in r.text


def test_login_page_says_the_ui_is_unofficial(auth_client):
    assert "Unofficial UI for open-appsec, not affiliated with Check Point." in auth_client.get("/login").text
