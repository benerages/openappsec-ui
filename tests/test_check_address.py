"""The check address of a site: where it is entered, and what the pages say about it."""

import re
from datetime import UTC, datetime
from html import unescape

import pytest

from conftest import csrf_post
from oas_waf_control.site_asker import check_paths, set_on
from oas_waf_control.site_health import PREFIX, Answers
from test_site_form import dirs, facts, full, saved, site  # noqa: F401 - the fixtures
from test_site_states_web import hclient  # noqa: F401 - the fixture

HOST, FILE = "cloud.example.com", "git.example.com"
ADDRESS = "https://oas-nginx"


def text(html):
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", html)).split())


@pytest.fixture
def asking(full):  # noqa: F811
    object.__setattr__(full.app.state.settings, "nginx_address", ADDRESS)
    return full


def form(c, host=HOST):
    return c.get(f"/nginx/edit?host={host}").text


def about(html):
    """What stands at the field."""
    return text(re.search(r'<div class="sf[^"]*" id="f-check_path">.*?</div>\s*</div>', html, re.S)[0])


def edited(c, **kw):
    version = re.search(r'name="version" value="([^"]*)"', form(c))[1]
    return csrf_post(c, "/nginx/edit", site(version=version, **kw))


def test_it_is_kept_with_a_new_site_and_stands_in_its_form(asking, dirs):  # noqa: F811
    saved(asking, dirs, check_path="/health")
    assert check_paths(asking.app.state.store) == {HOST: "/health"}
    html = form(asking)
    assert 'name="check_path" value="/health"' in html
    assert "checked at /health" in text(html).lower()
    assert "/health" not in (dirs / "proxy" / f"{HOST}.conf").read_text()


def test_a_change_of_it_alone_does_not_load_nginx_again(asking, dirs):  # noqa: F811
    saved(asking, dirs)
    file, reloader = dirs / "proxy" / f"{HOST}.conf", asking.app.state.reloader
    before, calls = file.read_text(), reloader.calls
    r = edited(asking, check_path="/health")
    assert r.status_code == 303 and "done=check-address" in r.headers["location"]
    assert "nginx was not loaded again" in asking.get(r.headers["location"]).text
    assert (file.read_text(), reloader.calls) == (before, calls)
    assert check_paths(asking.app.state.store) == {HOST: "/health"}
    row = asking.app.state.store.audit(1)[0]
    assert "Site changed" in str(row) and HOST in str(row)
    assert edited(asking, check_path="", max_body="20m").status_code == 303  # with another change nginx is loaded
    assert reloader.calls > calls and check_paths(asking.app.state.store) == {}


def test_a_wrong_one_is_refused_at_its_field_and_a_test_keeps_nothing(asking, dirs):  # noqa: F811
    saved(asking, dirs)
    r = edited(asking, check_path="https://other.example.org/health")
    assert r.status_code == 400 and 'id="e-check_path"' in r.text
    assert 'name="check_path" value="https://other.example.org/health"' in r.text
    assert re.search(r'<details class="set-row" data-group="app" open', r.text)
    r = edited(asking, check_path="/health", test="1")
    assert r.status_code == 200 and 'name="check_path" value="/health"' in r.text and "data-unsaved>" in r.text
    assert check_paths(asking.app.state.store) == {}


def test_a_form_without_the_field_changes_nothing_about_it(asking, dirs):  # noqa: F811
    saved(asking, dirs, check_path="/health")
    assert edited(asking).status_code == 303
    assert check_paths(asking.app.state.store) == {HOST: "/health"}


def test_the_form_says_what_the_last_question_brought(asking, dirs):  # noqa: F811
    saved(asking, dirs, check_path="/health", custom_server="location = /health { return 200; }")
    assert "nginx answers /health by itself, without the app" in about(form(asking))
    assert edited(asking, check_path="/ready").status_code == 303
    assert "by itself" not in about(form(asking))
    a = Answers()
    a.note_asked(datetime.now(UTC), 200)
    asking.app.state.store.set_state(PREFIX + HOST, a.dump())
    assert "Last question: the app answered" in about(form(asking))
    a.note_asked(datetime.now(UTC), 403, by_nginx=True)
    asking.app.state.store.set_state(PREFIX + HOST, a.dump())
    said = about(form(asking))
    assert "Last question: nginx itself answered (403), which says nothing about the app" in said
    a.note_asked(datetime.now(UTC), 502)
    asking.app.state.store.set_state(PREFIX + HOST, a.dump())
    assert "Last question: the app did not answer (502)" in about(form(asking))
    assert edited(asking, check_path="/ready", sign_in="login", access="public").status_code == 303
    assert "nginx asks for a sign-in at /ready" in about(form(asking))
    set_on(asking.app.state.store, False)
    assert "asks no sites" in about(form(asking)) and 'href="/settings/outages"' in form(asking)


def test_a_site_from_a_file_has_it_on_the_page_of_the_file(asking, dirs):  # noqa: F811
    page = "/nginx/files/edit?name=git.conf"
    assert 'name="check_path" value=""' in asking.get(page).text
    send = {"name": "git.conf", "check_path": "/api/healthz"}
    assert asking.post("/nginx/files/check", data=send, headers={"Origin": "https://x"}).status_code == 403
    calls, before = asking.app.state.reloader.calls, (dirs / "conf.d" / "git.conf").read_text()
    r = csrf_post(asking, "/nginx/files/check", send)
    assert r.status_code == 303 and check_paths(asking.app.state.store) == {FILE: "/api/healthz"}
    assert asking.app.state.reloader.calls == calls
    assert (dirs / "conf.d" / "git.conf").read_text() == before
    assert 'name="check_path" value="/api/healthz"' in asking.get(page).text
    r = csrf_post(asking, "/nginx/files/check", {**send, "check_path": "//x"})
    assert r.status_code == 400 and 'id="e-check_path"' in r.text and check_paths(asking.app.state.store)
    assert csrf_post(asking, "/nginx/files/check", {**send, "name": "none.conf"}).status_code == 404


def test_only_a_site_that_can_be_asked_has_it(asking, dirs):  # noqa: F811
    for name, names in (("any", "_"), ("wild", "*.example.org"), ("ui", "appsec.example.com")):
        (dirs / "conf.d" / f"{name}.conf").write_text(
            f"server {{ listen 443 ssl; server_name {names}; location / {{ proxy_pass http://a:1; }} }}\n"
        )
        assert "check_path" not in asking.get(f"/nginx/files/edit?name={name}.conf").text
        send = {"name": f"{name}.conf", "check_path": "/health"}
        assert csrf_post(asking, "/nginx/files/check", send).status_code == 400
    assert check_paths(asking.app.state.store) == {}


def test_a_site_that_nobody_asked_names_the_way_out(hclient):  # noqa: F811
    def why():
        return hclient.get("/sites").text.split('data-manual="quiet.conf"')[1].split("</tr>")[0]

    assert "a check address of the site helps" not in why()  # nobody knows where nginx is
    object.__setattr__(hclient.app.state.settings, "nginx_address", ADDRESS)
    assert "a check address of the site helps" in why()
    set_on(hclient.app.state.store, False)
    assert "a check address of the site helps" not in why()
