"""Security headers, the Content-Security-Policy the templates must fit, error pages."""

import asyncio
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import ADMIN_IP, BASE_URL
from oas_waf_control.web.security import CONTENT_SECURITY_POLICY

WEB = Path(__file__).parent.parent / "src" / "oas_waf_control" / "web"


@pytest.mark.parametrize("path", ["/dashboard", "/settings", "/static/style.css", "/login"])
def test_every_answer_has_the_security_headers(client, path):
    r = client.get(path, follow_redirects=False)
    assert r.headers["content-security-policy"] == CONTENT_SECURITY_POLICY
    assert "frame-ancestors 'none'" in CONTENT_SECURITY_POLICY
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "same-origin"


def test_pages_are_not_cached_static_files_may_be(client):
    assert client.get("/settings").headers["cache-control"] == "no-store"
    assert "no-store" not in client.get("/static/style.css").headers.get("cache-control", "")


def test_the_forbidden_page_has_the_headers_too(make_client):
    r = make_client("198.51.100.9").get("/")
    assert r.status_code == 403 and r.headers["x-frame-options"] == "DENY"


@pytest.mark.parametrize("template", sorted((WEB / "templates").glob("*.html")), ids=lambda p: p.name)
def test_templates_need_no_inline_script_or_style(template):
    """script-src 'self' and style-src 'self': no style attribute, no inline script or handler."""
    text = template.read_text()
    assert not re.search(r"\sstyle\s*=", text)
    assert not re.search(r"<style", text)
    assert not re.search(r"\son[a-z]+\s*=", text)
    assert not re.search(r"\shx-on", text)
    for script in re.findall(r"<script[^>]*>", text):
        assert "src=" in script


def test_htmx_runs_without_eval(client):
    html = client.get("/dashboard").text
    config = re.search(r'<meta name="htmx-config" content=\'([^\']+)\'>', html).group(1)
    assert '"allowEval": false' in config and '"allowScriptTags": false' in config
    assert '"includeIndicatorStyles": false' in config


def test_unknown_page_gets_an_error_page_in_the_layout(client):
    r = client.get("/no-such-page")
    assert r.status_code == 404
    assert r.headers["content-type"].startswith("text/html")
    assert "<h1>Not found</h1>" in r.text and 'aria-label="Main"' in r.text  # the menu is there
    assert "Back" in r.text


@pytest.mark.parametrize(
    "referer, back",
    [
        ("/settings", "/settings"),
        ("//evil.example/x", "/"),  # same start as the UI, but a link to another site
        ("/\\evil.example/x", "/"),
    ],
)
def test_the_back_link_stays_in_the_ui(client, referer, back):
    r = client.get("/no-such-page", headers={"Referer": BASE_URL + referer})
    assert f'href="{back}"' in r.text


def test_csrf_failure_gets_an_html_page(client):
    client.get("/settings")
    r = client.post("/settings/admin", data={"network": "198.51.100.1", "csrf": "wrong"}, headers={"Origin": BASE_URL})
    assert r.status_code == 403 and "CSRF token missing or wrong" in r.text and "<h1>" in r.text


def test_error_for_a_part_of_a_page_is_short_text(client):
    r = client.get("/no-such-page", headers={"HX-Request": "true"})
    assert r.status_code == 404 and r.headers["content-type"].startswith("text/plain")


def test_incomplete_form_gets_a_page_not_json(client):
    r = client.get("/events/abc")
    assert r.status_code == 400 and r.headers["content-type"].startswith("text/html")


def test_unexpected_error_gets_a_page(client, monkeypatch):
    from oas_waf_control.web import routes_settings

    def broken(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(routes_settings, "settings_page", broken)
    quiet = TestClient(client.app, base_url=BASE_URL, client=(ADMIN_IP, 50000), raise_server_exceptions=False)
    quiet.cookies = client.cookies
    r = quiet.get("/settings")
    assert r.status_code == 500 and "Something went wrong" in r.text and "boom" not in r.text
    assert r.headers["x-frame-options"] == "DENY"


def test_form_sent_after_the_session_ended_gets_a_page_with_sign_in(make_client):
    c = make_client(signed_in=False)
    c.get("/login")
    r = c.post(
        "/settings/admin",
        data={"network": "198.51.100.1"},
        headers={"Origin": BASE_URL, "Referer": f"{BASE_URL}/settings"},
    )
    assert r.status_code == 401 and r.headers["content-type"].startswith("text/html")
    assert "Your session has ended" in r.text
    assert 'href="/login?next=%2Fsettings"' in r.text


def test_part_of_a_page_after_the_session_ended_gets_a_short_text(make_client):
    r = make_client(signed_in=False).get("/_status/open-count", headers={"HX-Request": "true"})
    assert r.status_code == 401 and r.headers["content-type"].startswith("text/plain")


def test_access_checks_do_not_run_on_the_event_loop(client, monkeypatch):
    from oas_waf_control import access

    seen = []
    real = access.effective_allow

    def recording(*args):
        try:
            asyncio.get_running_loop()
            seen.append("loop")
        except RuntimeError:
            seen.append("thread")
        return real(*args)

    monkeypatch.setattr(access, "effective_allow", recording)
    assert client.get("/settings").status_code == 200
    assert seen and seen[0] == "thread"


def test_double_submit_and_request_errors_are_handled_in_app_js():
    script = (WEB / "static" / "app.js").read_text()
    assert "form.dataset.sending" in script and "pageshow" in script
    assert 'addEventListener("htmx:responseError", showRequestError)' in script
    assert 'role", "alert"' in script


def test_the_note_about_a_failed_request_goes_when_the_next_one_succeeds():
    script = (WEB / "static" / "app.js").read_text()
    handler = script[script.index('addEventListener("htmx:afterRequest"') :]
    assert "event.detail.successful" in handler[:600] and "requestError" in handler[:600]


def test_static_files_named_by_their_content_are_kept_by_the_browser(client):
    from oas_waf_control.web.common import asset

    kept = "public, max-age=31536000, immutable"
    r = client.get(asset("style.css"))
    assert r.status_code == 200 and r.headers["cache-control"] == kept
    again = client.get(asset("style.css"), headers={"If-None-Match": r.headers["etag"]})
    assert again.status_code == 304 and again.headers["cache-control"] == kept
    # another version's address must not pin this version's content
    for url in ("/static/style.css", "/static/style.css?v=0123456789", "/static/missing.css?v=0123456789"):
        assert client.get(url).headers.get("cache-control") != kept


def test_a_long_query_does_not_hold_up_the_access_check(client):
    """Every request reads the admin list and the state: not on the connection the queries use."""
    import threading

    store = client.app.state.store
    client.get("/settings")  # the first request fills the admin list
    store.set_state("k", "v")
    seen = []
    with store._lock:  # as while a query runs
        reader = threading.Thread(target=lambda: seen.append((store.get_state("k"), store.admin_list())), daemon=True)
        reader.start()
        reader.join(5)
    assert seen and seen[0][0] == "v" and seen[0][1]


@pytest.mark.parametrize("template", ["exception_new.html", "exception_edit.html", "proxy_host_form.html"])
def test_preview_buttons_wait_for_their_answer(template):
    text = (WEB / "templates" / template).read_text()
    assert re.search(r'hx-post="[^"]+preview"[^>]*hx-disabled-elt="this"', text)
