"""The audit log: a line for each change and sign-in, and nothing secret in it."""

import re
from datetime import UTC, datetime, timedelta
from html import unescape
from types import SimpleNamespace

import pytest
from fastapi.routing import APIRoute

from conftest import ADMIN_IP, TEST_PASSWORD, TEST_USER, csrf_post
from oas_waf_control import audit
from oas_waf_control.policy import WRITES, PolicyFile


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


def test_every_form_has_a_word_or_is_left_out_on_purpose(with_services, client):
    found = set(posts(client.app.router))
    assert len(found) > 50
    known = set(audit.ACTIONS) | audit.NOTHING_CHANGES
    assert found - known == set() and not [path for path in found if "{" in path]
    assert known - found == {"/login/oidc/callback"}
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

    monkeypatch.setattr("oas_waf_control.web.routes_settings.set_on", broken)
    with pytest.raises(RuntimeError):
        csrf_post(client, "/settings/asking", {"on": "1"})
    assert [(x.action, x.details, x.result) for x in lines(client)] == [("Finding outages switched", "on", "failed")]


def test_sign_ins_and_no_password(make_client, settings, caplog):
    c = make_client()
    c.cookies.clear()
    caplog.set_level("INFO")
    c.get("/login")
    for name, password in ((TEST_USER, "wrong-secret-1"), ("typed-password-2", "wrong-secret-3")):
        assert csrf_login(c, name, password).status_code == 401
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
    for text in (str(found), caplog.text):
        assert "secret" not in text and "typed-password" not in text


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


def test_control_characters_and_long_texts(client, caplog):
    caplog.set_level("INFO")
    csrf_post(client, "/settings/admin/delete", {"network": "a\nb\x1b[31m" + "c" * 500})
    (line,) = lines(client)
    assert "\n" not in line.details and "\x1b" not in line.details and len(line.details) == audit.VALUE_MAX
    assert "\x1b" not in caplog.text and "a b" in caplog.text


def test_old_lines_go(client):
    store, now = client.app.state.store, datetime.now(UTC)
    store.add_audit("a", "", "Site added", "", "done", now - timedelta(days=366))
    store.add_audit("b", "", "Site added", "", "done", now - timedelta(days=364))
    assert store.purge_audit_older_than(365) == 1 and [x.user for x in store.audit(9)] == ["b"]


def test_requests_without_a_session_do_not_fill_it(make_client):
    c = make_client()
    c.cookies.clear()
    for _n in range(5):
        c.get("/login/oidc/callback?code=x&state=y")  # no sign-in with OpenID is set up, and none was begun
        c.post("/login", data={"username": TEST_USER, "password": "x"}, headers={"Origin": str(c.base_url)})
        c.post("/settings/asking", data={"on": "1"})
    assert lines(c) == []
    for _n in range(audit.REFUSED_AN_HOUR + 5):
        c.app.state.auth.limiter.success(ADMIN_IP, TEST_USER)  # as if they came slowly
        csrf_login(c, TEST_USER, "wrong")
    found = lines(c)
    assert len(found) == audit.REFUSED_AN_HOUR and "are not listed" in found[0].details
    assert not any("not listed" in x.details for x in found[1:])


def test_a_locked_sign_in_is_said(make_client):
    c = make_client()
    c.cookies.clear()
    for _n in range(30):
        if csrf_login(c, TEST_USER, "wrong").status_code == 429:
            break
    first, second = lines(c)[:2]
    assert (first.user, first.result) == (TEST_USER, "refused") and "locked for a while" in first.details
    assert (second.user, second.result, second.details) == (TEST_USER, "refused", "")


def test_only_what_this_request_wrote_is_in_its_line(client, policy, monkeypatch):
    """Somebody else writes between the change and its line."""
    from oas_waf_control.web import routes_switch

    file = PolicyFile(str(policy), client.app.state.settings.data_dir + "/policy-backups")
    kept = routes_switch.mark_written

    def and_somebody_else(request):
        kept(request)
        token = WRITES.set(None)  # another request has a list of its own
        file.set_mode("shop.example.com", "inactive", file.sha256())
        WRITES.reset(token)

    monkeypatch.setattr(routes_switch, "mark_written", and_somebody_else)
    data = {"host": "app.example.com", "mode": "prevent-learn", "sha256": sha(policy), "confirmed": "1"}
    csrf_post(client, "/rules/mode", data)
    assert [x.details for x in lines(client)] == ["app.example.com set to “Block attacks”"]


def test_a_form_with_what_is_there_already_changes_nothing(client, policy):
    data = {"host": "app.example.com", "mode": "detect-learn", "sha256": sha(policy), "confirmed": "1"}
    assert csrf_post(client, "/rules/mode", data).status_code == 303
    assert lines(client) == []


def test_the_length_of_texts_names_the_site(client, policy):
    data = {"host": "app.example.com", "up_to": "4096", "longer": "check-start", "sha256": sha(policy)}
    r = csrf_post(client, "/sites/protection/texts", data)
    found = [(x.details, x.result) for x in lines(client)]
    assert found == [("long texts at app.example.com", "done")], (r.status_code, found)


def test_a_rule_that_could_not_be_written_is_a_failure(client, policy):
    policy.write_text("policies: [unclosed\n")
    assert csrf_post(client, "/rules/own").status_code == 303
    assert [(x.action, x.result) for x in lines(client)] == [("This interface is never checked", "failed")]


def test_a_refused_user_name_is_not_kept(client):
    data = {
        "current": TEST_PASSWORD,
        "as_user": TEST_USER,
        "name": "pasted!Secret 1",
        "new": "abcdefgh-1234",
        "confirm": "abcdefgh-1234",
    }
    assert csrf_post(client, "/account/users/add", data).status_code == 400
    assert [(x.action, x.details, x.result) for x in lines(client)] == [("User added", "", "refused")]


def test_a_test_by_nginx_is_no_change(client):
    class State:
        audit_form = {"test": ["1"]}

    request = SimpleNamespace(url=SimpleNamespace(path="/nginx/edit"), method="POST", state=State())
    assert [audit.result_of(request, status, False) for status in (200, 400, 409, 502)] == [""] * 4
    request.state = SimpleNamespace(audit_form={"test": [""]})
    assert audit.result_of(request, 400, False) == "refused"
