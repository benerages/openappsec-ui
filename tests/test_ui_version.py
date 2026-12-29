"""The version of the UI in the menu, and whether GitHub has a newer release."""

import asyncio
import json
import re
import time
from html import unescape

import httpx
import pytest

import oas_waf_control
from oas_waf_control.config import Settings
from oas_waf_control.ui_version import RELEASES as ASKED
from oas_waf_control.ui_version import STATE, UiUpdateCheck

RELEASES = "https://github.com/oas-waf/oas-waf/releases/tag/"


def releases(*tags):
    return httpx.Response(200, json=[{"tag_name": tag, "html_url": "https://evil.example.com/"} for tag in tags])


@pytest.fixture
def ui(make_client, monkeypatch):
    """The app as version 0.20.0; .answer is what GitHub says."""
    monkeypatch.setattr(oas_waf_control, "__version__", "0.20.0")

    class Ui:
        answer = releases("v0.21.0", "v0.20.0", "v0.22.0-rc.1", "nightly")

        def __init__(self):
            self.requests = []
            self.client = make_client()
            self.store = self.client.app.state.store
            self.check = UiUpdateCheck(self.client.app.state.settings, httpx.MockTransport(self.reply))
            self.client.app.state.ui_updates = self.check

        def reply(self, request):
            self.requests.append(request)
            if isinstance(self.answer, Exception):
                raise self.answer
            return self.answer

        def fetch(self):
            asyncio.run(self.check.fetch(self.store))

        def page(self, path="/exceptions"):
            return " ".join(unescape(self.client.get(path).text).split())

    return Ui()


def test_the_menu_shows_the_version(ui):
    html = ui.page()
    assert f'<a href="{RELEASES}v0.20.0"' in html and "Version 0.20.0" in html
    assert "is available" not in html


def test_the_version_is_the_one_of_the_package():
    from pathlib import Path

    assert re.fullmatch(r"\d+\.\d+\.\d+(-rc\.\d+)?", oas_waf_control.__version__)
    project = (Path(__file__).parent.parent / "pyproject.toml").read_text()
    assert 'version = { attr = "oas_waf_control.__version__" }' in project


def test_a_newer_release_is_announced(ui):
    assert ui.check.due(ui.store)
    ui.fetch()
    html = ui.page()
    assert f'href="{RELEASES}v0.21.0"' in html and "0.21.0 is available" in html
    assert "evil.example.com" not in html  # the address is not taken from the answer
    assert "0.21.0 is available" in ui.page("/settings") and "Last checked" in ui.page("/settings")
    assert not ui.check.due(ui.store)
    assert str(ui.requests[0].url) == ASKED
    assert ui.requests[0].headers["user-agent"] == "oas-waf-control"  # nothing about this installation


@pytest.mark.parametrize("tag", ["v0.20.0", "v0.19.9", "v0.9.0"])
def test_no_notice_without_a_newer_release(ui, tag):
    ui.answer = releases(tag)
    ui.fetch()
    assert "is available" not in ui.page() and "This is the newest version." in ui.page("/settings")


@pytest.mark.parametrize(
    ("running", "tags", "newest"),
    [
        ("1.0.0-rc.1", ["v1.0.0-rc.2", "v1.0.0-rc.1"], "1.0.0-rc.2"),
        ("1.0.0-rc.9", ["v1.0.0-rc.10", "v1.0.0-rc.9"], "1.0.0-rc.10"),
        ("1.0.0-rc.2", ["v1.0.0", "v1.0.0-rc.2"], "1.0.0"),
        ("1.0.0-rc.1", ["v1.0.0-rc.1"], ""),
        ("1.0.0", ["v1.1.0-rc.1", "v1.0.0", "v1.0.0-rc.2"], ""),  # who runs a release gets no candidates
        ("1.0.0", ["v1.0.1"], "1.0.1"),
    ],
)
def test_release_candidates(ui, monkeypatch, running, tags, newest):
    monkeypatch.setattr(oas_waf_control, "__version__", running)
    ui.answer = releases(*tags)
    ui.fetch()
    html = ui.page()
    assert f"Version {running}" in html
    assert (f"{newest} is available" in html) if newest else ("is available" not in html)


def test_the_notice_goes_with_the_update(ui, monkeypatch):
    ui.fetch()
    monkeypatch.setattr(oas_waf_control, "__version__", "0.21.0")
    assert "is available" not in ui.page()


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (httpx.ConnectError("no network"), "ConnectError: no network"),
        (httpx.Response(403), "HTTP 403"),
        (httpx.Response(200, text="<html>"), "names no releases"),
        (httpx.Response(200, json=["v0.21.0"]), "names no releases"),
        (httpx.Response(200, json={"message": "Not Found"}), "names no releases"),
        (httpx.Response(200, json=[]), "names no releases"),
        (httpx.Response(200, json=[{"tag_name": 21}]), "names no releases"),
        (httpx.Response(200, json=[{"tag_name": "v0.21.0", "draft": True}]), "names no releases"),
    ],
)
def test_without_an_answer_only_the_settings_page_says_so(ui, answer, reason, caplog):
    ui.answer = answer
    ui.fetch()
    assert "Version 0.20.0" in ui.page() and "could not check" not in ui.page()
    html = ui.page("/settings")
    assert "could not check GitHub for a newer version" in html and reason in html
    assert reason in caplog.text
    caplog.clear()
    ui.fetch()
    assert reason not in caplog.text  # the same reason is logged once, not every hour


def test_a_broken_stored_answer_does_no_harm(ui):
    for stored in ("{broken", "[]", json.dumps({"checked": time.time(), "releases": [["x", 1, 2]]})):
        ui.store.set_state(STATE, stored)
        assert "Version 0.20.0" in ui.page() and ui.check.due(ui.store)


def test_the_check_can_be_switched_off(make_client):
    assert Settings.from_env({"OAS_CONTROL_BASE_URL": "https://a.example.com"}).update_check
    assert not Settings.from_env(
        {"OAS_CONTROL_BASE_URL": "https://a.example.com", "OAS_CONTROL_UPDATE_CHECK": "0"}
    ).update_check
    c = make_client(update_check=False)
    check = c.app.state.ui_updates
    assert not check.enabled and not check.due(c.app.state.store)
    html = c.get("/settings").text
    assert "Version" in html and "OAS_CONTROL_UPDATE_CHECK" in html


def test_strangers_do_not_see_the_version(make_client):
    c = make_client(signed_in=False)
    assert "Version" not in c.get("/login").text and oas_waf_control.__version__ not in c.get("/login").text


def test_the_menu_links_to_buy_me_a_coffee(client):
    html = client.get("/exceptions").text
    link = re.search(r'<a class="coffee"[^>]*>', html)
    assert link and 'href="https://buymeacoffee.com/benerages"' in link[0] and "noreferrer" in link[0]
    assert "Buy me a coffee" in html
    assert not re.search(r"<(img|script|link)[^>]+buymeacoffee", html)  # nothing is loaded from there
