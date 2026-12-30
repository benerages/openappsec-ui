"""The audit log: a line for each change and sign-in, and nothing secret in it."""

import re
from datetime import UTC, datetime, timedelta
from html import unescape

import pytest
from fastapi.routing import APIRoute

from conftest import ADMIN_IP, TEST_PASSWORD, TEST_USER, csrf_post
from oas_waf_control import audit
from oas_waf_control.policy import PolicyFile


def lines(client):
    return client.app.state.store.audit(100)


def sha(policy):
    return PolicyFile(str(policy), "").sha256()


def posts(router):
    """The addresses of all forms, also of routers within routers."""
    for route in router.routes:
        if isinstance(route, APIRoute):
            if "POST" in route.methods:
                yield route.path
        elif (inner := getattr(route, "original_router", None)) is not None:
            yield from posts(inner)


def test_every_form_has_a_word_or_is_left_out_on_purpose(client):
    found = set(posts(client.app.router))
    assert len(found) > 50
    known = set(audit.ACTIONS) | audit.NOTHING_CHANGES
    assert found - known == set()
    # a page that is switched off has its words already
    assert {p for p in known - found if not p.startswith("/services")} == {"/login/oidc/callback"}
    assert not set(audit.ACTIONS) & audit.NOTHING_CHANGES


def test_no_field_with_a_secret_is_kept():
    kept = {field for action in audit.ACTIONS.values() for field in action.fields}
    assert not kept & {
        *("password", "current", "new", "confirm", "csrf", "content", "text", "topic", "mail", "webhook", "life"),
        *("ntfy_token", "mail_password", "username"),
    }


def test_a_change_of_the_protection_says_what_it_was(client, policy):
    data = {"host": "app.example.com", "mode": "prevent-learn", "sha256": sha(policy)}
    assert csrf_post(client, "/rules/mode", data).status_code == 200  # it asks first
    assert lines(client) == []
    assert csrf_post(client, "/rules/mode", data | {"confirmed": "1"}).status_code == 303
    (line,) = lines(client)
    assert (line.user, line.ip, line.result) == (TEST_USER, ADMIN_IP, "done")
    assert line.action == "Protection switched" and line.details == "app.example.com set to “Block attacks”"


def test_what_was_refused_is_a_line_too(client, policy):
    data = {"host": "app.example.com", "mode": "detect-learn", "sha256": "old", "confirmed": "1"}
    status = csrf_post(client, "/rules/mode", data).status_code
    (line,) = lines(client)
    assert status == 409 and line.result == "refused" and line.details == "app.example.com, Watch only"


def test_a_failure_on_the_way_is_a_line(client, monkeypatch):
    def broken(*_args, **_kw):
        raise RuntimeError("no")

    monkeypatch.setattr(client.app.state.store, "admin_list", client.app.state.store.admin_list)
    monkeypatch.setattr("oas_waf_control.web.routes_settings.set_on", broken)
    with pytest.raises(RuntimeError):
        csrf_post(client, "/settings/asking", {"on": "1"})
    assert [(x.action, x.details, x.result) for x in lines(client)] == [("Finding outages switched", "on", "failed")]


def test_sign_ins_and_no_password(make_client, settings, caplog):
    c = make_client()
    c.cookies.clear()
    c.get("/login")
    for name, password in ((TEST_USER, "wrong-secret-1"), ("typed-password-2", "wrong-secret-3")):
        assert csrf_login(c, name, password).status_code == 401
    with caplog.at_level("INFO"):
        assert csrf_login(c, TEST_USER, TEST_PASSWORD).status_code == 303
    assert f"audit: {TEST_USER} from {ADMIN_IP}: Sign-in, done" in caplog.text
    csrf_post(c, "/account/password", {"current": "x-secret-4", "new": "x-secret-5", "confirm": "x-secret-5"})
    csrf_post(c, "/logout")
    found = lines(c)
    assert [(x.user, x.action, x.result) for x in reversed(found)] == [
        (TEST_USER, "Sign-in", "refused"),
        ("unknown name", "Sign-in", "refused"),
        (TEST_USER, "Sign-in", "done"),
        (TEST_USER, "Password changed", "refused"),
        (TEST_USER, "Sign-out", "done"),
    ]
    assert "secret" not in str(found) and "typed-password" not in str(found)


def csrf_login(client, name, password):
    from oas_waf_control.csrf import COOKIE

    client.get("/login")
    data = {"username": name, "password": password, "csrf": client.cookies.get(COOKIE)}
    return client.post("/login", data=data, headers={"Origin": str(client.base_url)}, follow_redirects=False)


def test_a_line_that_cannot_be_written_does_not_stop_the_change(client, monkeypatch):
    def full(*_args, **_kw):
        raise OSError("disk full")

    monkeypatch.setattr(client.app.state.store, "add_audit", full)
    assert csrf_post(client, "/settings/asking", {"on": "1"}).status_code == 303


def test_the_page(client, policy):
    client.app.state.store.add_audit(
        "<b>x</b>", "192.0.2.1", "Site added", "\n".join(f"line {n}" for n in range(5)), "done"
    )
    csrf_post(client, "/settings/asking", {})
    html = client.get("/settings/audit").text
    assert "&lt;b&gt;x&lt;/b&gt;" in html and "<b>x</b>" not in html
    rows = re.findall(r"<tr data-audit.*?</tr>", unescape(html), re.S)
    assert "Finding outages switched" in rows[0] and "off" in rows[0] and "2 more" in rows[1]
    assert len(re.findall("<tr data-audit", client.get("/settings/audit?action=Site+added").text)) == 1
    assert len(re.findall("<tr data-audit", client.get("/settings/audit?q=line+4").text)) == 1
    main = html.split("<main")[1]
    assert "/settings/audit/" not in main  # nothing to change or delete


def test_control_characters_and_long_texts(client):
    csrf_post(client, "/settings/admin/delete", {"network": "a\nb\x1b[31m" + "c" * 500})
    (line,) = lines(client)
    assert "\n" not in line.details and "\x1b" not in line.details and len(line.details) == audit.VALUE_MAX


def test_old_lines_go(client):
    store, now = client.app.state.store, datetime.now(UTC)
    store.add_audit("a", "", "Site added", "", "done", now - timedelta(days=366))
    store.add_audit("b", "", "Site added", "", "done", now - timedelta(days=364))
    assert store.purge_audit_older_than(365) == 1 and [x.user for x in store.audit(9)] == ["b"]
