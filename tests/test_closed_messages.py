"""Closing the bars at the top of a page: for how long, until what, and never the red ones."""

import re
from datetime import UTC, datetime, timedelta
from html import unescape

import pytest

from conftest import BASE_URL, csrf_post
from oas_waf_control import closed_messages
from oas_waf_control.agents import STATS
from oas_waf_control.closed_messages import MESSAGES, Closed, close, forget_gone, reopen
from oas_waf_control.timefmt import to_agent_ts
from test_site_states_web import hclient, text  # noqa: F401 - the fixture
from test_switching import POLICY, SHOP, sha

NOW = datetime(2026, 12, 29, 19, 0, tzinfo=UTC)
GEO = '{"state": "ready", "connections": 4, "why": ["geo"], "decisions": {"requests": 10, "passed": 10}}'
WARN, HINT, BAD = "alarm-countries", "nginx-update", "alarm-refused"


@pytest.fixture
def store(hclient):  # noqa: F811
    return hclient.app.state.store


def shown(store, key, cause, user="anna", now=NOW):
    view = Closed(store, user, now)
    standing = view.standing(key, cause)
    view.settle()
    return standing is not None and not standing.closed


def mark(cause):
    return closed_messages.mark(cause)


def test_a_warning_stays_away_for_seven_days_and_a_hint_for_thirty(store):
    for key, days in ((WARN, 7), (HINT, 30)):
        close(store, "anna", key, mark("x"), NOW)
        assert not shown(store, key, "x", now=NOW + timedelta(days=days, minutes=-1))
        assert shown(store, key, "x", now=NOW + timedelta(days=days, minutes=1))


def test_only_for_the_user_who_closed_it(store):
    close(store, "anna", WARN, mark("x"), NOW)
    assert not shown(store, WARN, "x") and shown(store, WARN, "x", user="bert")


def test_another_reason_shows_it_again_for_good(store):
    close(store, "anna", WARN, mark("x"), NOW)
    assert shown(store, WARN, "y") and shown(store, WARN, "x")


def test_it_comes_back_after_it_was_gone(store):
    close(store, "anna", WARN, mark("x"), NOW)
    assert not shown(store, WARN, "")  # nothing to say
    assert shown(store, WARN, "x")


def test_it_comes_back_also_if_nobody_looked_while_it_was_gone(store):
    close(store, "anna", WARN, mark("x"), NOW)
    close(store, "anna", "events-gap", mark("x"), NOW)
    forget_gone(store, {WARN: mark("x")}, NOW)
    assert not shown(store, WARN, "x")
    forget_gone(store, {}, NOW)
    assert shown(store, WARN, "x")
    assert not shown(store, "events-gap", "x")  # only its page knows whether that one is gone


def test_a_red_one_is_only_small_and_for_an_hour(store):
    close(store, "anna", BAD, mark("x"), NOW)
    standing = Closed(store, "anna", NOW).standing(BAD, "x")
    assert standing.small and not standing.closed
    assert not Closed(store, "anna", NOW + timedelta(minutes=61)).standing(BAD, "x").small


def test_show_again(store):
    close(store, "anna", WARN, mark("x"), NOW)
    assert [c.title for c in Closed(store, "anna", NOW).listed()] == [MESSAGES[WARN].title]
    reopen(store, "anna", WARN)
    assert shown(store, WARN, "x") and Closed(store, "anna", NOW).listed() == []


def test_a_broken_entry_does_no_harm(store):
    for value in ("no json", "[1]", '{"alarm-countries": 5}', '{"gone-in-this-version": ["x", 1e99]}'):
        store.set_state("closed:anna", value)
        assert shown(store, WARN, "x")
        forget_gone(store, {}, NOW)


# ---------- pages ----------


def countries(client):
    client.app.state.store.set_state(STATS, f"{to_agent_ts(datetime.now(UTC))} {GEO}")


def close_form(html, key):
    """What the form behind the cross of this message sends."""
    form = next(f for f in re.findall(r"<form.*?</form>", html, re.S) if f'value="{key}"' in f)
    return {k: unescape(v) for k, v in re.findall(r'name="(\w+)" value="([^"]*)"', form)}


def test_the_cross_closes_a_bar_on_every_page(hclient):  # noqa: F811
    countries(hclient)
    html = hclient.get("/events?view=list").text
    assert "Countries may not be in force" in html
    assert 'aria-label="Close: Countries may not be in force"' in html
    came = {"Referer": BASE_URL + "/events?view=list"}
    r = csrf_post(hclient, "/settings/messages/close", close_form(html, WARN), headers=came)
    assert r.status_code == 303 and r.headers["location"] == "/events?view=list"
    for page in ("/dashboard", "/sites", "/agent"):
        assert "Countries may not be in force" not in re.sub(
            r'<section id="closed".*', "", hclient.get(page).text, flags=re.S
        )
    settings = hclient.get("/settings").text
    part = text(re.search(r'<section id="closed".*?</section>', settings, re.S)[0])
    assert "Countries may not be in force" in part and "Show again" in part
    assert csrf_post(hclient, "/settings/messages/show", {"key": WARN}).headers["location"] == "/settings#closed"
    assert "Countries may not be in force" in hclient.get("/dashboard").text


def test_a_red_bar_stays_as_a_line(hclient):  # noqa: F811
    hclient.app.state.store.set_state("agent_running", "stopped")
    html = hclient.get("/dashboard").text
    assert 'aria-label="Close: OAS WAF is stopped"' not in html
    csrf_post(hclient, "/settings/messages/close", close_form(html, "alarm-stopped"))
    html = hclient.get("/dashboard").text
    line = re.search(r'<div class="alarm bad small".*?</form>', html, re.S)[0]
    assert "OAS WAF is stopped" in line and "Show" in text(line) and "No request is examined" not in line
    assert "Requests are not examined" in html  # the menu says it as before


def test_an_open_page_gets_the_bar_in_its_place(hclient):  # noqa: F811
    countries(hclient)
    form = close_form(hclient.get("/dashboard").text, WARN)
    r = csrf_post(hclient, "/settings/messages/close", form, headers={"HX-Request": "true"})
    assert r.status_code == 200 and 'id="protection-bar"' in r.text and "Countries" not in r.text
    known = re.search(r"known=(\w+)", r.text)[1]
    assert hclient.get(f"/_status/protection?known={known}").status_code == 204
    csrf_post(hclient, "/settings/messages/show", {"key": WARN})
    assert "Countries may not be in force" in hclient.get(f"/_status/protection?known={known}").text


def test_nothing_is_closed_without_the_token_or_with_an_unknown_name(hclient):  # noqa: F811
    good = {"key": WARN, "mark": mark("x"), "back": "/dashboard"}
    assert hclient.post("/settings/messages/close", data=good).status_code == 403
    assert hclient.post("/settings/messages/show", data={"key": WARN}).status_code == 403
    for wrong in ({"key": "<b>"}, {"mark": "x" * 5000}, {"mark": "é" * 16}):
        assert csrf_post(hclient, "/settings/messages/close", {**good, **wrong}).status_code == 400
    assert not hclient.app.state.store.states("closed:")


@pytest.mark.parametrize(
    "back",
    ["//evil.example", "https://evil.example/", "/\\evil.example", "\\\\evil", "", "/a\r\nX: y", "/\t/evil.example"],
)
def test_the_way_back_stays_here(hclient, back):  # noqa: F811
    r = csrf_post(hclient, "/settings/messages/close", {"key": WARN, "mark": mark("x"), "back": back})
    assert r.headers["location"] == "/dashboard"


def test_a_note_of_a_page_closes_until_there_is_a_new_reason(make_client, policy):
    client = make_client(admin_allow=("192.0.2.0/24", "0.0.0.0/0"))
    csrf_post(client, "/settings/messages/close", close_form(client.get("/settings").text, "open-to-everybody"))
    assert "can be reached from everywhere" not in client.get("/sites").text
    assert "Can be reached from everywhere" not in client.get("/dashboard").text


def test_the_missing_trusted_address_can_be_closed_and_the_question_stays(client, policy):
    policy.write_text(POLICY)

    def question():
        return csrf_post(client, "/rules/mode", {"host": SHOP, "mode": "prevent-learn", "sha256": sha(client)}).text

    html = question()
    assert "No trusted address is entered" in html
    r = csrf_post(client, "/settings/messages/close", close_form(html, "no-trusted"), headers={"HX-Request": "true"})
    assert r.status_code == 200 and r.text == ""  # only the message goes from the open page
    html = question()
    assert "No trusted address is entered" not in html and 'name="confirmed"' in html


def test_every_message_has_a_title_and_a_level():
    assert all(m.title and m.level in ("bad", "warn", "hint") for m in MESSAGES.values())
