"""The page of the workshop: what it shows of an event, and what its buttons do."""

import re
import threading
from datetime import UTC, datetime

import pytest

import workshop_support
from conftest import BASE_URL
from oas_waf_control.csrf import COOKIE as CSRF_COOKIE
from oas_waf_control.policy import PolicyFile
from oas_waf_control.protection_state import EXAMINED, Inspection
from oas_waf_control.web import workshop_view
from workshop_support import BLOG, POLICY, flag, ordinary_use, visit, write_policy

ATTACK_TEXT = '<script>alert("x")</script>'


@pytest.fixture(autouse=True)
def today(monkeypatch):
    """The page goes by the clock."""
    now = datetime.now(UTC).replace(hour=23, minute=0)
    monkeypatch.setattr(workshop_support, "NOW", now)
    monkeypatch.setattr(workshop_view, "PATIENCE", 10)


@pytest.fixture
def client(make_client, settings, tmp_path):
    write_policy(tmp_path / "policy" / "local_policy.yaml")
    return make_client()


@pytest.fixture
def store(client):
    return client.app.state.store


def values(html, action):
    """The hidden fields of the first form with this address."""
    form = re.search(rf'<form[^>]*action="{action}".*?</form>', html, re.S)[0]
    return dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', form))


def send(client, address, data, **kw):
    return client.post(address, data=data, headers={"Origin": BASE_URL}, follow_redirects=False, **kw)


def policy_of(settings):
    return PolicyFile(settings.policy_path, str(settings.data_dir) + "/backups").read()


def test_without_data_it_says_what_will_be_here(client):
    page = client.get("/workshop")
    assert page.status_code == 200
    assert "Nothing to suggest" in page.text and "3 days" in page.text


def test_it_does_not_say_that_a_site_does_not_learn_when_nobody_knows(client):
    page = client.get("/workshop").text
    assert ">Not known</span>" in page and "Does not learn" not in page


def test_it_is_in_the_menu(client):
    assert '<a href="/workshop"' in client.get("/dashboard").text


def test_a_switch_in_the_code_takes_it_away(make_client, monkeypatch, tmp_path):
    monkeypatch.setattr("oas_waf_control.features.WORKSHOP", False)
    write_policy(tmp_path / "policy" / "local_policy.yaml")
    client = make_client()
    assert client.get("/workshop").status_code == 404
    assert "/workshop" not in client.get("/dashboard").text and "/workshop" not in client.get("/sites").text


def test_a_suggestion_with_its_reasons(client, store):
    ordinary_use(store)
    page = client.get("/workshop").text
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", page))
    assert "Field body on blog.example.com under /notes/save" in text
    assert "3 days by 4 senders" in text and "Probably a false alarm" in text


def test_an_event_is_shown_as_text(client, store):
    ordinary_use(store, matched_sample=ATTACK_TEXT, field='b"><script>1</script>', path="/n/<img src=x>")
    page = client.get("/workshop").text
    assert ATTACK_TEXT not in page and "<img src=x>" not in page and "<script>1" not in page
    assert "&lt;script&gt;alert" in page


def test_the_button_writes_the_narrow_exception(client, store, settings):
    ordinary_use(store)
    form = values(client.get("/workshop").text, "/workshop/exception")
    answer = send(client, "/workshop/exception", form)
    assert answer.status_code == 303 and answer.headers["location"].startswith("/workshop?saved=")
    [made] = policy_of(settings).exceptions
    assert made.action == "skip" and made.hosts == [BLOG]
    assert made.conditions["url"] == ["^/notes/save$"] and made.conditions["paramName"] == ["^body$"]
    after = client.get(answer.headers["location"]).text
    assert "Exception saved" in after and 'action="/workshop/exception"' not in after


@pytest.mark.parametrize("address", ["/workshop/exception", "/workshop/decide", "/workshop/back"])
def test_every_change_needs_the_token(client, store, settings, address):
    ordinary_use(store)
    form = values(client.get("/workshop").text, "/workshop/exception") | {"what": "attack", "csrf": "wrong"}
    assert send(client, address, form).status_code == 403
    assert policy_of(settings).exceptions == [] and store.states("workshop:") == {}


def test_nobody_without_a_session_sees_or_changes_it(make_client, tmp_path):
    write_policy(tmp_path / "policy" / "local_policy.yaml")
    client = make_client(signed_in=False)
    assert client.get("/workshop", follow_redirects=False).status_code in (302, 303, 401)
    client.get("/login")
    data = {"csrf": client.cookies.get(CSRF_COOKIE) or "x", "key": "a" * 32, "what": "attack"}
    assert send(client, "/workshop/decide", data).status_code in (302, 303, 401, 403)


def test_an_older_policy_is_not_overwritten(client, store, settings, tmp_path):
    ordinary_use(store)
    form = values(client.get("/workshop").text, "/workshop/exception")
    write_policy(tmp_path / "policy" / "local_policy.yaml", POLICY + "# changed\n")
    assert send(client, "/workshop/exception", form).status_code == 409
    assert policy_of(settings).exceptions == []


def test_a_suggestion_that_changed_meanwhile_has_to_be_read_again(client, store, settings):
    """What somebody saw was harmless; then a critical finding came in."""
    ordinary_use(store)
    form = values(client.get("/workshop").text, "/workshop/exception")
    flag(store, "100.64.7.7", 1, severity="Critical")
    client.app.state.workshop.forget()
    answer = send(client, "/workshop/exception", form)
    assert answer.status_code == 409 and "critical" in answer.text
    assert policy_of(settings).exceptions == []


def test_a_critical_one_needs_a_second_consent(client, store, settings):
    ordinary_use(store)
    flag(store, "100.64.7.7", 1, severity="Critical")
    page = client.get("/workshop").text
    assert "Probably a false alarm" not in page
    form = values(page, "/workshop/exception")
    answer = send(client, "/workshop/exception", form)
    assert answer.status_code == 400 and policy_of(settings).exceptions == []
    assert send(client, "/workshop/exception", form | {"sure": "1"}).status_code == 303
    assert len(policy_of(settings).exceptions) == 1


def test_a_key_that_is_none_is_refused(client, store, settings):
    form = {"csrf": client.get("/workshop") and client.cookies.get(CSRF_COOKIE), "sha256": policy_of(settings).sha256}
    assert send(client, "/workshop/exception", form | {"key": "f" * 32, "seen": "x"}).status_code == 409


@pytest.mark.parametrize(("what", "said"), [("attack", "an attack"), ("later", "later")])
def test_a_decision_and_the_way_back(client, store, settings, what, said):
    ordinary_use(store)
    form = values(client.get("/workshop").text, "/workshop/decide") | {"what": what}
    assert send(client, "/workshop/decide", form).status_code == 303
    page = client.get("/workshop").text
    assert 'action="/workshop/exception"' not in page and said in page and "admin" in page
    assert policy_of(settings).exceptions == []
    assert send(client, "/workshop/back", values(page, "/workshop/back")).status_code == 303
    assert 'action="/workshop/exception"' in client.get("/workshop").text


def test_another_word_is_no_decision(client, store):
    ordinary_use(store)
    form = values(client.get("/workshop").text, "/workshop/decide") | {"what": "allow"}
    assert send(client, "/workshop/decide", form).status_code == 400
    assert store.states("workshop:") == {}


def test_only_a_decision_can_be_taken_back(client, store):
    """The store takes patterns."""
    store.set_state("policy_written_at", "x")
    client.get("/workshop")
    send(client, "/workshop/back", {"csrf": client.cookies.get(CSRF_COOKIE), "key": "*"})
    assert store.get_state("policy_written_at") == "x"


def test_each_site_says_what_blocking_would_have_done(client, store):
    ordinary_use(store)
    flag(store, "203.0.113.99", 1, path="/.env", field="", signature="base-env")
    page = client.get("/workshop").text
    assert f'id="site-{BLOG}"' in page
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page))
    assert "Had this site blocked" in text and "/.env" in text


def test_the_list_of_sites_leads_to_the_preview(client):
    page = client.get("/sites").text
    assert f'href="/workshop#site-{BLOG}"' in page
    assert 'href="/workshop#site-shop.example.com"' not in page  # it blocks already


def test_a_policy_that_cannot_be_read_is_said(client, tmp_path):
    (tmp_path / "policy" / "local_policy.yaml").write_text("policies: [")
    page = client.get("/workshop")
    assert page.status_code == 200 and "could not be read" in page.text


def test_no_script_and_no_style_in_the_page(client, store):
    ordinary_use(store)
    main = client.get("/workshop").text.split("<main")[1]
    assert "<script" not in main and "style=" not in main and "onclick" not in main


def test_visits_alone_are_no_suggestion(client, store):
    visit(store, "192.0.2.1", 1)
    assert 'action="/workshop/exception"' not in client.get("/workshop").text


def test_a_long_look_does_not_hold_the_page(client, store, monkeypatch):
    ordinary_use(store)
    go, real = threading.Event(), workshop_view.look
    monkeypatch.setattr(workshop_view, "look", lambda *a: (go.wait(10), real(*a))[1])
    monkeypatch.setattr(workshop_view, "PATIENCE", 0.01)
    waiting = client.get("/workshop").text
    assert "Looking at the events" in waiting and 'hx-get="/workshop"' in waiting
    go.set()
    monkeypatch.setattr(workshop_view, "PATIENCE", 10)
    assert 'action="/workshop/exception"' in client.get("/workshop").text


def test_the_result_is_kept_for_a_while(client, store, monkeypatch):
    calls, real = [], workshop_view.look
    monkeypatch.setattr(workshop_view, "look", lambda *a: (calls.append(1), real(*a))[1])
    for _ in range(3):
        client.get("/workshop")
    assert len(calls) == 1


def test_a_site_that_can_block_has_a_button_that_asks_first(client, store, settings, monkeypatch):
    monkeypatch.setattr(workshop_view, "inspection", lambda store: Inspection(EXAMINED))
    for day in range(9):
        for n in range(20):
            visit(store, f"100.64.0.{n}", day)
    page = client.get("/workshop").text
    assert "Can block" in page
    answer = send(client, "/rules/mode", values(page, "/rules/mode"))
    assert answer.status_code == 200 and "Set blog.example.com to Prevent?" in answer.text
    assert 'href="/workshop#sites"' in answer.text
    assert {r.host: r.mode for r in policy_of(settings).rules}[BLOG] == "detect-learn"
