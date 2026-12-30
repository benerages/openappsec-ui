import asyncio
import json
import os
import time
from html import unescape

import httpx
import pytest

from oas_waf_control.db import Store
from oas_waf_control.nginx_version import (
    DOWNLOAD_PAGE,
    STATE,
    VERSION_FILE,
    UpdateCheck,
    releases,
    running,
    updates,
)
from oas_waf_control.releases import MAX_PAGE

PAGE = """<h4>Mainline version</h4><a href="/download/nginx-1.31.11.tar.gz">nginx-1.31.11</a>
<a href="/download/nginx-1.31.11.tar.gz.asc">pgp</a> <a href="/download/nginx-1.31.11.zip">zip</a>
<h4>Stable version</h4><a href="/download/nginx-1.30.10.tar.gz">nginx-1.30.10</a>
<h4>Legacy versions</h4><a href="/download/nginx-1.28.3.tar.gz">nginx-1.28.3</a>"""


def found(current, page=PAGE):
    return [(u.version, u.branch, u.changes.rsplit("/", 1)[1]) for u in updates(current, releases(page))]


def test_newer_releases_of_the_same_kind():
    assert found((1, 30, 9)) == [("1.30.10", False, "CHANGES-1.30")]  # compared as numbers, not as text
    assert found((1, 30, 10)) == [] == found((1, 30, 11))
    assert found((1, 28, 1)) == [("1.28.3", False, "CHANGES-1.28"), ("1.30.10", True, "CHANGES-1.30")]
    assert found((1, 31, 10)) == [("1.31.11", False, "CHANGES")]
    assert found((1, 29, 5)) == [("1.31.11", True, "CHANGES")]
    assert found((1, 30, 9), "<p>something else</p>") == []


@pytest.mark.parametrize(
    "text, name, version",
    [
        ("nginx/1.30.9\n", "nginx/1.30.9", (1, 30, 9)),
        ("nginx/1.24.0 (Ubuntu)\n", "nginx/1.24.0 (Ubuntu)", None),
        ("openresty/1.27.1.2\n", "openresty/1.27.1.2", None),
        ("", "", None),
    ],
)
def test_the_running_version(tmp_path, text, name, version):
    assert running(str(tmp_path)) == ("", None)
    (tmp_path / VERSION_FILE).write_text(text)
    assert running(str(tmp_path)) == (name, version)


def test_a_link_is_not_read(tmp_path):
    (tmp_path / "x").write_text("nginx/1.30.9\n")
    os.symlink(tmp_path / "x", tmp_path / VERSION_FILE)
    assert running(str(tmp_path)) == ("", None)


@pytest.fixture
def site(make_client, tmp_path):
    """The app with the nginx tab; .answer is what the download page says."""

    class Site:
        answer = httpx.Response(200, text=PAGE)
        requests = []

        def __init__(self):
            self.dir = tmp_path / "proxy"
            self.dir.mkdir()
            (self.dir / VERSION_FILE).write_text("nginx/1.30.9\n")
            self.client = make_client(proxy_conf_dir=str(self.dir))
            self.store: Store = self.client.app.state.store
            self.check = UpdateCheck(self.client.app.state.settings, httpx.MockTransport(self.reply))
            self.client.app.state.nginx_updates = self.check

        def reply(self, request):
            self.requests.append(request)
            if isinstance(self.answer, Exception):
                raise self.answer
            return self.answer

        def fetch(self):
            asyncio.run(self.check.fetch(self.store))

        def page(self):
            return " ".join(unescape(self.client.get("/nginx").text).split())

    Site.requests = []
    return Site()


def test_the_page_says_that_a_newer_version_is_out(site):
    assert "Running: nginx 1.30.9." in site.page() and "is available" not in site.page()
    assert site.check.due(site.store)
    site.fetch()
    html = site.page()
    assert "nginx 1.30.10 is available" in html and "You run 1.30.9" in html and "Last checked" in html
    assert "1.31.11" not in html and "CHANGES-1.30" in html
    assert not site.check.due(site.store)
    request = site.requests[0]
    assert str(request.url) == DOWNLOAD_PAGE
    assert request.headers["user-agent"] == "oas-waf-control"  # nothing about this installation
    (site.dir / VERSION_FILE).write_text("nginx/1.30.10\n")  # the new container has started
    html = site.page()
    assert "is available" not in html and "This is the newest stable version." in html


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (httpx.ConnectError("no network"), "has no way to the internet"),
        (httpx.Response(503), "HTTP 503"),
        (httpx.Response(200, text=""), "the page names no releases"),
        (httpx.Response(200, text=PAGE + " " * MAX_PAGE), "the page is larger than expected"),
    ],
)
def test_without_an_answer_the_page_works_and_the_last_one_stays(site, answer, reason, caplog):
    good, site.answer = site.answer, answer
    site.fetch()
    said = text(site, "/settings/version").split("Could not look for a newer nginx: ")[1]
    assert reason in said and "Could not look" not in site.page()
    assert "ConnectError" not in said
    assert (reason if "HTTP" in reason or "page" in reason else "no network") in caplog.text  # the cause is there
    assert not site.check.due(site.store)  # not again at once
    site.answer = good
    site.fetch()
    assert "the latest check failed" not in site.page()
    site.answer = answer
    site.fetch()
    assert "1.30.10 is available" in site.page() and "the latest check failed: " in site.page()


def test_when_to_ask_again(site):
    for age, due in ((3600, False), (13 * 3600, True), (-3600, True)):
        site.store.set_state(STATE, json.dumps({"checked": time.time() - age, "releases": [[1, 30, 9]]}))
        assert site.check.due(site.store) is due
    site.store.set_state(STATE, "{broken")
    assert site.check.due(site.store) and "Running: nginx 1.30.9." in site.page()
    (site.dir / VERSION_FILE).write_text("nginx/1.24.0 (Ubuntu)\n")
    html = site.page()
    assert not site.check.due(site.store) and "Running: nginx 1.24.0 (Ubuntu). The UI does not check for" in html


def test_the_stable_branch_has_moved_on(site):
    site.answer = httpx.Response(200, text=PAGE + ' <a href="/download/nginx-1.32.0.tar.gz">nginx-1.32.0</a>')
    site.fetch()
    html = site.page()
    assert "The stable branch has moved on: nginx 1.32.0 is available" in html and "CHANGES-1.32" in html
    assert "nginx 1.30.10 is available" in html  # the last release of the old one is still said


def text(site, path):
    return " ".join(unescape(site.client.get(path).text).split())


@pytest.mark.parametrize(
    ("running", "menu", "pages"),
    [
        ("1.30.10", "newest stable", "This is the newest stable version."),
        ("1.30.11", "newest stable", "This is the newest stable version."),  # newer than the last answer
        ("1.30.9", ">1.30.10 is available</a>", "Newest stable version: 1.30.10."),
        ("1.28.1", ">1.30.10 is available</a>", "Newest stable version: 1.30.10."),
        ("1.31.10", ">1.31.11 is available</a>", "Newest stable version: 1.30.10."),
        ("1.31.11", "stable is 1.30.10", "Newest stable version: 1.30.10. No newer version of the running branch."),
        ("1.24.0 (Ubuntu)", "nginx 1.24.0 (Ubuntu)</a>", "The UI does not check for updates of this build."),
    ],
)
def test_the_newest_stable_version_is_shown_everywhere(site, running, menu, pages):
    site.fetch()
    (site.dir / VERSION_FILE).write_text(f"nginx/{running}\n")
    assert menu in text(site, "/events")
    for path in ("/sites", "/settings/version"):
        assert pages in text(site, path)
        assert ("newest stable version." in text(site, path)) is (menu == "newest stable")
    assert ("is available" in text(site, "/settings/version")) is ("is available" in menu)


def test_before_the_first_check_and_after_a_failed_one(site):
    assert "nginx 1.30.9</a>" in text(site, "/events") and "newest stable" not in text(site, "/events")
    site.answer = httpx.Response(503)
    site.fetch()
    assert "Could not look for a newer nginx: HTTP 503." in text(site, "/settings/version")
    (site.dir / VERSION_FILE).write_text("nginx/1.24.0 (Ubuntu)\n")
    assert "HTTP 503" not in text(site, "/settings/version")  # this build is not checked


def test_switched_off(make_client, tmp_path):
    (tmp_path / VERSION_FILE).write_text("nginx/1.30.9\n")
    c = make_client(proxy_conf_dir=str(tmp_path), nginx_update_check=False)
    assert not c.app.state.nginx_updates.enabled and not c.app.state.nginx_updates.due(c.app.state.store)
    assert "Running:" not in c.get("/nginx").text and "nginx 1.30.9" not in c.get("/events").text
