"""The choices of each user, what is set once for all, and what the pages say about it."""

import re
import time
from html import unescape

import pytest

from conftest import TEST_PASSWORD, TEST_USER, csrf_post
from oas_waf_control.notify.prefs import LIFE, MAIL_PASSWORD, NTFY_TOKEN, STATE, Common, Prefs, Rule, webhook_of
from oas_waf_control.web import notifications

FORM = {
    "as_user": TEST_USER,
    "lang": "de",
    "topic": "alerts",
    "mail": "me@example.com",
    "webhook": "https://hook.example.com/in/s3cret",
    "tick": ["gone:ntfy", "site:mail", "nonsense:ntfy", "gone:nonsense"],
    "through": ["gone", "site"],
    "which": "chosen",
    "site": ["app.example.com"],
    "quiet": "1",
    "quiet_from": "23:00",
    "quiet_to": "06:30",
    "summary": "weekly",
    "summary_time": "07:15",
    "summary_day": "4",
    "addresses": "1",
}
SENDING = {
    "ntfy": "https://ntfy.example.com",
    "ntfy_token": "tk-s3cret",
    "mail_host": "mail.example.com",
    "mail_port": "465",
    "mail_tls": "tls",
    "mail_user": "waf",
    "mail_password": "pw-s3cret",
    "mail_sender": "waf@example.com",
    "webhooks": "1",
    "life": "https://push.example.com/k-s3cret",
}


def text(response):
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", response.text)).split())


@pytest.fixture
def notifier(client):
    return client.app.state.notifier


def test_a_user_chooses_everything_on_one_page(client, notifier):
    assert "Notifications" in client.get("/settings/notifications").text
    r = csrf_post(client, "/account/notify", FORM)
    assert r.status_code == 303 and re.fullmatch(
        r"/settings/notifications\?saved=own&at=\d+#notify", r.headers["location"]
    )
    chosen = notifier.people.of(TEST_USER)
    assert chosen == Prefs(
        lang="de",
        topic="alerts",
        mail="me@example.com",
        ticks={"gone": frozenset({"ntfy"}), "site": frozenset({"mail"})},
        sites=("app.example.com",),
        quiet=True,
        quiet_from="23:00",
        quiet_to="06:30",
        through=frozenset({"gone", "site"}),
        summary="weekly",
        summary_time="07:15",
        summary_day=4,
        addresses=True,
    )
    assert notifier.secrets.get(webhook_of(TEST_USER)) == FORM["webhook"]
    page = client.get(r.headers["location"]).text
    assert "s3cret" not in page and "https://hook.example.com" in page and 'value="alerts"' in page
    assert re.search(r'value="site:mail"[^>]*checked', page) and not re.search(r'value="site:ntfy"[^>]*checked', page)


def test_the_address_of_the_webhook_stays_until_it_is_replaced_or_removed(client, notifier):
    csrf_post(client, "/account/notify", FORM)
    csrf_post(client, "/account/notify", {**FORM, "webhook": ""})
    assert notifier.secrets.get(webhook_of(TEST_USER)) == FORM["webhook"]
    csrf_post(client, "/account/notify", {**FORM, "webhook": "", "webhook_remove": "1"})
    assert not notifier.secrets.get(webhook_of(TEST_USER))


@pytest.mark.parametrize(
    ("wrong", "says"),
    [
        ({"topic": "a/b"}, "topic"),
        ({"mail": "a@b@c"}, "mail address"),
        ({"webhook": "ftp://example.com"}, "web address"),
        ({"site": []}, "at least one site"),
        ({"quiet_from": "25:00"}, "time"),
    ],
)
def test_a_mistake_is_said_and_nothing_is_stored(client, notifier, wrong, says):
    r = csrf_post(client, "/account/notify", {**FORM, **wrong})
    assert r.status_code == 400 and says in text(r) and "s3cret" not in r.text
    assert notifier.people.of(TEST_USER) == Prefs() and not notifier.secrets.get(webhook_of(TEST_USER))


@pytest.mark.parametrize(
    ("summary", "tick", "says"),
    [
        ("daily", [], "No summary will come: tick a channel in its row."),
        ("weekly", ["gone:mail"], "No summary will come: tick a channel in its row."),
        ("off", ["summary:mail"], "No summary will come: choose every day or every week."),
        ("daily", ["summary:mail"], ""),
        ("off", ["gone:mail"], ""),
    ],
)
def test_half_a_choice_of_a_summary_is_said_after_saving(client, summary, tick, says):
    r = csrf_post(client, "/account/notify", {**FORM, "summary": summary, "tick": tick})
    page = text(client.get(r.headers["location"]))
    assert says in page if says else "No summary will come" not in page
    assert "No summary will come" not in text(client.get("/settings/notifications"))


def test_only_for_the_account_that_the_page_was_opened_for(client, notifier):
    assert csrf_post(client, "/account/notify", {**FORM, "as_user": "bob"}).status_code == 409
    assert client.post("/account/notify", data=FORM).status_code == 403
    assert not notifier.people.all()


def test_a_test_message_for_each_channel(client, notifier):
    csrf_post(client, "/settings/notifications", SENDING)
    csrf_post(client, "/account/notify", FORM)
    for channel in ("ntfy", "mail", "webhook"):
        r = csrf_post(client, "/account/notify/test", {"as_user": TEST_USER, "channel": channel})
        assert r.status_code == 303
        assert notifier.outbox.take(channel, time.time()).occasion == "test"
    assert csrf_post(client, "/account/notify/test", {"as_user": TEST_USER, "channel": "x"}).status_code == 400
    csrf_post(client, "/account/notify", {**FORM, "topic": ""})
    r = csrf_post(client, "/account/notify/test", {"as_user": TEST_USER, "channel": "ntfy"})
    assert r.status_code == 409


def test_a_channel_that_fails_is_shown(client, notifier):
    csrf_post(client, "/settings/notifications", SENDING)
    csrf_post(client, "/account/notify", FORM)
    now = time.time()
    notifier.test(TEST_USER, "ntfy", now)
    row = notifier.outbox.take("ntfy", now)
    notifier.outbox.failed(row, "The server answered with HTTP 403.", now)
    assert "HTTP 403" in text(client.get("/settings/notifications")) and "HTTP 403" in text(
        client.get("/account/notify/state")
    )


def test_what_sending_needs_is_set_once_and_secrets_are_never_shown(client, notifier):
    assert csrf_post(client, "/settings/notifications", SENDING).status_code == 303
    common = notifier.common()
    assert (common.ntfy, common.mail_host, common.mail_port, common.mail_tls) == (
        "https://ntfy.example.com",
        "mail.example.com",
        465,
        "tls",
    )
    assert common.webhooks and common.mail_sender == "waf@example.com" and common.mail_user == "waf"
    assert notifier.secrets.get(NTFY_TOKEN) == "tk-s3cret" and notifier.secrets.get(MAIL_PASSWORD) == "pw-s3cret"
    page = client.get("/settings/notifications").text
    assert "s3cret" not in page and "https://push.example.com" in page
    assert "s3cret" not in (notifier.store.get_state(STATE) or "")
    csrf_post(client, "/settings/notifications", {**SENDING, "ntfy_token": "", "mail_password": "", "life": ""})
    assert notifier.secrets.get(NTFY_TOKEN) and notifier.secrets.get(MAIL_PASSWORD) and notifier.secrets.get(LIFE)


@pytest.mark.parametrize(
    ("change", "secret"),
    [
        ({"ntfy": "https://elsewhere.example.com"}, NTFY_TOKEN),
        ({"mail_host": "elsewhere.example.com"}, MAIL_PASSWORD),
        ({"mail_port": "2525"}, MAIL_PASSWORD),
        ({"mail_tls": "starttls"}, MAIL_PASSWORD),
        ({"mail_user": "other"}, MAIL_PASSWORD),
    ],
)
def test_a_secret_does_not_go_along_to_another_server(client, notifier, change, secret):
    csrf_post(client, "/settings/notifications", SENDING)
    r = csrf_post(client, "/settings/notifications", {**SENDING, "ntfy_token": "", "mail_password": "", **change})
    assert r.status_code == 303 and not notifier.secrets.get(secret)


def test_mistakes_in_the_settings(client, notifier):
    for wrong in (
        {"ntfy": "ntfy.example.com"},
        {"mail_host": "http://x"},
        {"mail_port": "0"},
        {"mail_tls": "maybe"},
        {"mail_sender": ""},
        {"mail_tls": "none"},  # with a password
        {"life": "x"},
    ):
        r = csrf_post(client, "/settings/notifications", {**SENDING, **wrong})
        assert r.status_code == 400 and "s3cret" not in r.text, wrong
    assert notifier.common() == Common() and not notifier.secrets.get(NTFY_TOKEN)


def test_thresholds_for_all_and_for_a_site(client, notifier):
    post = lambda **d: csrf_post(client, "/settings/notifications/rule", d)  # noqa: E731
    assert post(site="", events="50", factor="3", senders="10").status_code == 303
    assert post(site="App.example.com", events="100", factor="4", senders="20").status_code == 303
    common = notifier.common()
    assert common.rule == Rule(50, 3, 10) and common.rules == {"app.example.com": Rule(100, 4, 20)}
    refused = post(site="", events="20", factor="5", senders="5")
    assert refused.status_code == 400 and "at least 25" in text(refused)
    assert "app.example.com" in client.get("/settings/notifications").text
    csrf_post(client, "/settings/notifications/rule/remove", {"site": "app.example.com"})
    assert not notifier.common().rules
    csrf_post(client, "/settings/notifications", SENDING)
    assert notifier.common().rule == Rule(50, 3, 10)  # the other form leaves them


def test_the_pages_say_why_nothing_can_be_sent(client, monkeypatch):
    monkeypatch.setattr(notifications, "has_way_out", lambda: False)
    assert "compose.notify.yaml" in client.get("/settings/notifications").text
    monkeypatch.setattr(notifications, "has_way_out", lambda: True)
    assert "compose.notify.yaml" not in client.get("/settings/notifications").text


def test_the_overview_says_that_nobody_hears_until_somebody_does_or_closes_it(client, notifier):
    said = "Nobody gets a message when the protection is gone"
    assert said in text(client.get("/dashboard"))
    csrf_post(client, "/settings/notifications", SENDING)
    csrf_post(client, "/account/notify", FORM)
    assert said not in text(client.get("/dashboard"))
    csrf_post(client, "/account/notify", {**FORM, "tick": []})
    page = client.get("/dashboard").text
    mark = re.search(r'name="key" value="nobody-told"><input type="hidden" name="mark" value="([0-9a-f]+)"', page)[1]
    csrf_post(client, "/settings/messages/close", {"key": "nobody-told", "mark": mark, "back": "/dashboard"})
    assert said not in text(client.get("/dashboard"))


def test_the_choice_goes_with_the_account(client, notifier):
    csrf_post(client, "/account/notify", FORM)
    current = {"current": TEST_PASSWORD, "as_user": TEST_USER}
    csrf_post(client, "/account/name", {**current, "name": "maria"})
    assert notifier.people.of("maria").topic == "alerts" and notifier.people.of(TEST_USER) == Prefs()
    new = "another-pass-2?"
    csrf_post(client, "/account/users/add", {**current, "as_user": "maria", "name": "bob", "new": new, "confirm": new})
    notifier.people.save("bob", Prefs(topic="b"), 0)
    version = re.search(r'name="version" value="([0-9a-f]+)"', client.get("/settings/users").text)[1]
    r = csrf_post(client, "/account/users/remove", {**current, "as_user": "maria", "name": "bob", "version": version})
    assert r.status_code == 303 and notifier.people.of("bob") == Prefs()


def test_who_may_still_get_messages(client, notifier, make_client):
    assert notifier.exists(TEST_USER) and not notifier.exists("bob") and not notifier.exists("oidc:anna")


def test_signing_in_is_noticed_as_an_address_of_our_own(client, notifier):
    client.get("/settings/notifications")
    assert "192.0.2.10" in notifier.seen


def test_the_certificates_with_their_whole_life(client, settings, make_client):
    from test_proxy_hosts import CERTS

    other = make_client(proxy_cert_dir=str(CERTS))
    found = {name: (sites, start, end) for name, sites, start, end in notifications.certificates_of(other.app)}
    assert found["wild"][0] == ("example.com", "*.example.com") and found["wild"][1] < found["wild"][2]


def test_while_the_file_of_the_users_cannot_be_read_they_still_hear(client, notifier, monkeypatch):
    auth = client.app.state.auth
    assert notifier.exists(TEST_USER) and not notifier.exists("somebody")
    monkeypatch.setattr(auth, "_users", {})
    assert notifier.exists(TEST_USER)
