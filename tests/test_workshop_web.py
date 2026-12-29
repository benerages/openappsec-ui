"""The page of the workshop: how it shows an event, and how long it may take."""

import asyncio
import re
import threading
from datetime import UTC, datetime

import pytest

import workshop_support
from oas_waf_control.protection_state import EXAMINED, Inspection, Numbers
from oas_waf_control.web import workshop_view
from oas_waf_control.web.workshop_view import Workshop
from workshop_support import BLOG, SHOP, again, flag, write_policy

ATTACK_TEXT = '<script>alert("x")</script>'


@pytest.fixture(autouse=True)
def today(monkeypatch):
    """The page goes by the clock."""
    monkeypatch.setattr(workshop_support, "NOW", datetime.now(UTC).replace(hour=23, minute=0))
    monkeypatch.setattr(workshop_view, "PATIENCE", 10)


@pytest.fixture
def client(make_client, tmp_path):
    write_policy(tmp_path / "policy" / "local_policy.yaml")
    return make_client()


@pytest.fixture
def store(client):
    return client.app.state.store


def text_of(client):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", client.get("/workshop").text.split("<main")[1]))


def test_without_data_it_says_what_will_be_here(client):
    text = text_of(client)
    assert "Nothing was reported on more than one day" in text and "on a second day" in text
    assert f"Nothing was reported in the last 30 days for {BLOG}, {SHOP}" in text or f"{BLOG} It is not known" in text


def test_it_is_in_the_menu(client):
    assert '<a href="/workshop"' in client.get("/dashboard").text


def test_a_switch_in_the_code_takes_it_away(make_client, monkeypatch, tmp_path):
    monkeypatch.setattr("oas_waf_control.features.WORKSHOP", False)
    write_policy(tmp_path / "policy" / "local_policy.yaml")
    client = make_client()
    assert client.get("/workshop").status_code == 404
    assert "/workshop" not in client.get("/dashboard").text and "/workshop" not in client.get("/sites").text


def test_a_finding_with_its_numbers(client, store):
    again(store)
    flag(store, "198.51.100.7", 1, action="Prevent", severity="Critical")
    text = text_of(client)
    assert "Field body (body)" in text and f"POST /notes/save on {BLOG}" in text
    assert "Reported on 3 days by 3 senders, 10 requests: 1 Critical, 9 High. 1 of them blocked." in text


def test_an_event_is_shown_as_text(client, store):
    again(store, matched_sample=ATTACK_TEXT, field='b"><script>1</script>', path="/n/<img src=x>")
    page = client.get("/workshop").text
    assert ATTACK_TEXT not in page and "<img src=x>" not in page and "<script>1" not in page
    assert "&lt;script&gt;alert" in page


def test_nobody_without_a_session_sees_it(make_client, tmp_path):
    write_policy(tmp_path / "policy" / "local_policy.yaml")
    assert make_client(signed_in=False).get("/workshop", follow_redirects=False).status_code in (302, 303, 401)


def test_the_list_of_sites_leads_to_it(client):
    assert f'href="/workshop#site-{BLOG}"' in client.get("/sites").text


@pytest.mark.parametrize("known", [True, False])
def test_every_link_from_the_list_of_sites_has_its_place(client, store, monkeypatch, known):
    """Also for all other sites, and for a site where nothing was reported."""
    state = Inspection(EXAMINED) if known else Inspection("unknown", "no log")
    monkeypatch.setattr(workshop_view, "inspection", lambda _store: state)
    again(store)
    leads = re.findall(r'href="/workshop#([^"]+)"', client.get("/sites").text)
    places = re.findall(r' id="([^"]+)"', client.get("/workshop").text)
    assert len(leads) == 3 and set(leads) <= set(places)


def test_a_policy_that_cannot_be_read_is_said(client, tmp_path):
    (tmp_path / "policy" / "local_policy.yaml").write_text("policies: [")
    page = client.get("/workshop")
    assert page.status_code == 200 and "could not be read" in page.text


def test_no_script_and_no_style_in_the_page(client, store):
    again(store)
    main = client.get("/workshop").text.split("<main")[1]
    assert "<script" not in main and "style=" not in main and "onclick" not in main


def test_what_the_agent_did_not_examine_is_said(client, store, monkeypatch):
    numbers = Numbers("", not_judged=7, events_lost=2)
    monkeypatch.setattr(workshop_view, "inspection", lambda store: Inspection(EXAMINED, "", numbers))
    text = text_of(client)
    assert "7 requests since the start of the agent" in text and "2 events since the start" in text


def test_all_server_blocks_of_a_site_count():
    """One for http, which only leads to the other, and one for https."""
    whole = Inspection(EXAMINED)
    said = workshop_view._site_notes([BLOG, SHOP], {BLOG: {"on", "off"}, SHOP: {"on"}}, {}, whole, set())
    assert said[SHOP] == [] and len(said[BLOG]) == 1
    assert said[BLOG][0].startswith("One of its server blocks in nginx: Requests are not examined")


# --- how long it takes ------------------------------------------------------------------------------
def test_a_long_look_does_not_hold_the_page(client, store, monkeypatch):
    again(store)
    go, real = threading.Event(), workshop_view.look
    monkeypatch.setattr(workshop_view, "look", lambda *a: (go.wait(10), real(*a))[1])
    monkeypatch.setattr(workshop_view, "PATIENCE", 0.01)
    waiting = client.get("/workshop").text
    assert "Looking at the events" in waiting and 'hx-get="/workshop"' in waiting
    go.set()
    monkeypatch.setattr(workshop_view, "PATIENCE", 10)
    assert "Field <code>body</code>" in client.get("/workshop").text


def test_the_result_is_kept_for_a_while(client, monkeypatch):
    calls, real = [], workshop_view.look
    monkeypatch.setattr(workshop_view, "look", lambda *a: (calls.append(1), real(*a))[1])
    for _ in range(3):
        client.get("/workshop")
    assert len(calls) == 1


def waits(gate, result):
    def work():
        assert gate.wait(5)
        return result

    return work


def test_an_older_look_never_replaces_a_newer_one():
    async def run():
        workshop, slow, fast = Workshop(), threading.Event(), threading.Event()
        first = asyncio.create_task(workshop.result("a", waits(slow, "old"), 5))
        await asyncio.sleep(0.05)
        other = asyncio.create_task(workshop.result("b", waits(fast, "other"), 5))
        await asyncio.sleep(0.05)
        fast.set()
        assert await other == "other"
        assert await workshop.result("a", lambda: "new", 5) == "new"
        slow.set()
        assert await first == "old"  # who asked for it gets it, and not an error
        assert await workshop.result("a", lambda: "newest", 5) == "new"

    asyncio.run(run())


def test_the_last_result_is_there_while_a_new_one_is_made(monkeypatch):
    async def run():
        workshop, gate = Workshop(), threading.Event()
        assert await workshop.result("a", lambda: 1, 5) == 1
        monkeypatch.setattr(workshop_view, "FRESH_SECONDS", -1)
        assert await workshop.result("a", waits(gate, 2), 0.01) == 1
        assert await workshop.result("b", waits(gate, 3), 0.01) is None  # it is about something else
        gate.set()

    asyncio.run(run())


def test_a_failure_is_told_once_and_then_tried_again():
    async def run():
        workshop = Workshop()
        with pytest.raises(ZeroDivisionError):
            await workshop.result("a", lambda: 1 // 0, 5)
        assert await workshop.result("a", lambda: 1, 5) == 1

    asyncio.run(run())
