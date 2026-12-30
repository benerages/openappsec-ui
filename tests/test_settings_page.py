"""The settings: a tile for each topic, and a page for each of them."""

import re
import time
from html import unescape

import pytest

from conftest import ADMIN_IP, TEST_USER, csrf_post
from oas_waf_control.access import SEED_LABEL
from oas_waf_control.notify.prefs import Prefs
from oas_waf_control.notify.service import Life
from oas_waf_control.policy import PolicyFile
from oas_waf_control.site_asker import set_on
from oas_waf_control.web import notifications
from test_notify_web import FORM, SENDING

TOPICS = ("devices", "notifications", "outages", "countries", "users", "version", "backups", "audit", "learning")
DEVICES = "/settings/devices"
MESSAGES = "/settings/notifications"
LAPTOP = [(ADMIN_IP, "Laptop"), ("2001:db8:10::50", "Laptop")]


def plain(html):
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", html)).split())


def tiles(client):
    """Topic -> (look, words, words at the foot)."""
    found = {}
    for css, key, inside in re.findall(
        r'<a class="ov-tile ([^"]*)" data-tile="(\w+)"[^>]*>(.*?)</a>', client.get("/settings").text, re.S
    ):
        found[key] = (css, plain(inside), plain(inside.split('class="foot"')[1].split(">", 1)[1]))
    return found


def rows(html):
    """The rows of a page that fold out: key -> the row."""
    parts = re.split(r'(?=<details class="set-row)', html)[1:]
    return {re.search(r'data-row="([^"]*)"', part)[1]: part.split("</section>")[0] for part in parts}


def without_help(html):
    main = html.split("<main")[1].split("</main>")[0]
    return plain(re.sub(r'<details class="help">.*?</details>', "", main, flags=re.S))


@pytest.fixture
def list_of(client):
    store = client.app.state.store

    def put(items):
        store.replace_admin_list(items)

    return put


@pytest.fixture
def notifier(client):
    return client.app.state.notifier


@pytest.fixture
def outside(monkeypatch):
    monkeypatch.setattr(notifications, "has_way_out", lambda: True)


# --- tiles ------------------------------------------------------------------------------------------


def test_eight_tiles_lead_to_their_pages_and_none_is_green(client, policy, told, outside):
    found = tiles(client)
    assert tuple(found) == TOPICS and {look for look, _w, _f in found.values()} == {"calm"}
    html = client.get("/settings").text
    for topic in TOPICS:
        assert f'href="/settings/{topic}"' in html
        page = client.get(f"/settings/{topic}")
        assert page.status_code == 200
        strip = page.text.split('<nav class="strip"')[1].split("</nav>")[0]
        assert re.findall(r'href="/settings/(\w+)"[^>]*aria-current="page"', strip) == [topic]
        assert page.text.count("<h1") == 1
        menu = page.text.split('<nav aria-label="Main">')[1].split("</nav>")[0]
        assert re.findall(r'href="([^"]*)" aria-current="page"', menu) == ["/settings"], topic


def test_a_tile_is_amber_with_a_reason_only_if_an_admin_has_to_do_something(make_client, monkeypatch, told, outside):
    client = make_client(admin_allow=("0.0.0.0/0",))
    app = client.app.state
    app.backup_error = "no space left"
    monkeypatch.setattr(app.ui_updates, "status", lambda store: UPDATE)
    found = tiles(client)
    assert {key for key, (look, _w, _f) in found.items() if look == "warn"} == {"devices", "version", "backups"}
    assert found["devices"][2] == "Open to everybody"
    assert found["version"][2] == "9.9.9 is available"
    assert found["backups"][2] == "Database copy failed"
    for topic in ("devices", "version", "backups"):
        tile = client.get("/settings").text.split(f'data-tile="{topic}"')[1].split("</a>")[0]
        assert 'class="sg warn"' in tile  # a sign, not the color alone


UPDATE = {
    "running": "1.0.0",
    "notes": "https://example.com/1",
    "newest": "9.9.9",
    "newest_notes": "https://example.com/9",
    "enabled": True,
    "checked": time.time(),
    "error": "",
}


def test_the_tile_of_the_notifications(client, notifier, monkeypatch, outside):
    foot = lambda: tiles(client)["notifications"][::2]  # noqa: E731
    assert foot() == ("warn", "Nobody is told")
    csrf_post(client, MESSAGES, SENDING)
    csrf_post(client, "/account/notify", FORM)
    assert foot() == ("calm", "Nothing sent yet") and "3 ways" in tiles(client)["notifications"][1]
    now = time.time()
    notifier.test(TEST_USER, "ntfy", now)
    notifier.outbox.failed(notifier.outbox.take("ntfy", now), "HTTP 403", now)
    assert foot() == ("warn", "Last one failed")
    monkeypatch.setattr(notifications, "has_way_out", lambda: False)
    assert foot() == ("warn", "Nothing can be sent")


def test_a_failure_of_another_user_is_not_told(client, notifier, outside):
    csrf_post(client, MESSAGES, SENDING)
    csrf_post(client, "/account/notify", FORM)
    notifier.people.save("oidc:anna", Prefs(topic="annas-topic"), 0)
    now = time.time()
    notifier.test("oidc:anna", "ntfy", now)
    notifier.outbox.failed(notifier.outbox.take("ntfy", now), "HTTP 403", now)
    assert tiles(client)["notifications"][0] == "calm"
    assert "annas-topic" not in client.get(MESSAGES).text


def test_a_sign_of_life_that_fails_is_on_the_tile(client, notifier, told, outside):
    csrf_post(client, MESSAGES, SENDING)
    notifier.life = Life(0, "HTTP 500")
    assert tiles(client)["notifications"][::2] == ("warn", "Sign of life failed")


# --- admin devices ----------------------------------------------------------------------------------


def test_a_device_is_a_row_with_both_addresses_and_the_own_one_is_marked(client, list_of):
    list_of([*LAPTOP, ("198.51.100.0/24", "Office"), ("203.0.113.7", SEED_LABEL)])
    html = client.get(DEVICES).text
    laptop, office, unnamed = (plain(row) for row in rows(html).values() if "Add" not in plain(row)[:4])
    assert "This device" in laptop and ADMIN_IP in laptop and "2001:db8:10::50" in laptop
    assert "This device" not in office and "Remove" in office and "Remove" not in laptop
    assert "Give it a name" in unnamed
    shown = without_help(html)
    assert "Without a name" in shown and "OAS_CONTROL" not in shown and "OAS_CONTROL_ADMIN_ALLOW" in html
    assert "3" in tiles(client)["devices"][1]


def test_a_change_of_a_device_keeps_the_other_address_and_says_when_it_was_saved(client, list_of):
    list_of([*LAPTOP, ("198.51.100.7", "Phone"), ("2001:db8:10::61", "Phone")])
    data = {"was": ["198.51.100.7", "2001:db8:10::61"], "network": ["198.51.100.8", "2001:db8:10::61"]}
    r = csrf_post(client, "/settings/admin/update", {**data, "label": " Tablet "})
    assert r.status_code == 303
    assert client.app.state.store.admin_list() == [
        *LAPTOP,
        ("198.51.100.8", "Tablet"),
        ("2001:db8:10::61", "Tablet"),
    ]
    html = client.get(r.headers["location"]).text
    (saved,) = [row for row in rows(html).values() if "data-saved" in row]
    assert "Tablet" in saved and re.search(r"Saved \d\d:\d\d", plain(saved))
    again = csrf_post(client, "/settings/admin/update", {**data, "label": "Tablet"})
    assert again.status_code == 409 and "changed in the meantime" in again.text


def test_nobody_locks_themselves_out_with_a_change_of_one_address(client, list_of):
    list_of(LAPTOP)
    was = [ADMIN_IP, "2001:db8:10::50"]
    for left in (["", "2001:db8:10::50"], ["198.51.100.1", "2001:db8:10::50"]):
        r = csrf_post(client, "/settings/admin/update", {"was": was, "network": left, "label": "Laptop"})
        assert r.status_code == 400 and "lock you out" in r.text
        (row,) = [row for row in rows(r.text).values() if "data-refused" in row]
        assert " open" in row.split(">")[0] and "Not saved" in plain(row)
    assert client.app.state.store.admin_list() == LAPTOP


def test_the_own_device_cannot_be_removed_even_if_another_entry_covers_it(client, list_of):
    everybody = ("0.0.0.0/0", "Everybody")
    list_of([*LAPTOP, everybody])
    r = csrf_post(client, "/settings/admin/delete", {"network": [n for n, _l in LAPTOP]})
    assert r.status_code == 400 and "This is the device that you use now" in r.text
    # but the entry for everybody goes
    assert csrf_post(client, "/settings/admin/delete", {"network": ["0.0.0.0/0"]}).status_code == 303
    assert client.app.state.store.admin_list() == LAPTOP


def test_two_addresses_of_a_new_device_need_a_name(client, list_of):
    list_of(LAPTOP)
    new = {"network": ["198.51.100.7", "2001:db8:10::61"], "label": ""}
    r = csrf_post(client, "/settings/admin", new)
    assert r.status_code == 400 and "Give the device a name" in r.text and 'value="198.51.100.7"' in r.text
    assert csrf_post(client, "/settings/admin", {**new, "label": "Phone"}).status_code == 303
    assert client.app.state.store.admin_list()[2:] == [("198.51.100.7", "Phone"), ("2001:db8:10::61", "Phone")]
    assert csrf_post(client, "/settings/admin", {"network": ["", ""], "label": "x"}).status_code == 400


# --- saved or not -----------------------------------------------------------------------------------


@pytest.mark.parametrize("at", ["", "x", "1", "99999999999", "-5", "²"])
def test_only_a_moment_ago_counts_as_saved(client, at):
    assert "data-saved" not in client.get(MESSAGES, params={"saved": "mail", "at": at}).text


def test_a_part_of_what_sending_needs_is_saved_alone(client, notifier):
    csrf_post(client, MESSAGES, SENDING)
    r = csrf_post(client, MESSAGES, {"part": "mail", **{k: v for k, v in SENDING.items() if k[:4] == "mail"}})
    assert r.status_code == 303
    row = rows(client.get(r.headers["location"]).text)["mail"]
    assert re.search(r"Saved \d\d:\d\d", plain(row))
    assert notifier.common().ntfy == SENDING["ntfy"] and notifier.common().webhooks
    csrf_post(client, MESSAGES, {"part": "webhooks", "webhooks": ""})
    common = notifier.common()
    assert not common.webhooks and common.mail_host == "mail.example.com" and common.ntfy == SENDING["ntfy"]
    assert csrf_post(client, MESSAGES, {"part": "nonsense"}).status_code == 400


def test_a_mistake_opens_its_row_and_says_that_it_is_not_saved(client):
    r = csrf_post(client, MESSAGES, {"part": "mail", "mail_host": "http://x", "mail_sender": "a@example.com"})
    assert r.status_code == 400
    refused = {key for key, row in rows(r.text).items() if "data-refused" in row}
    assert refused == {"mail"} and 'value="http://x"' in rows(r.text)["mail"]


def test_a_part_of_the_own_notifications_is_saved_alone(client, notifier):
    csrf_post(client, "/account/notify", FORM)
    before = notifier.people.of(TEST_USER)
    data = {"as_user": TEST_USER, "part": "quiet", "quiet": "1", "quiet_from": "20:00", "quiet_to": "05:00"}
    r = csrf_post(client, "/account/notify", data)
    after = notifier.people.of(TEST_USER)
    assert r.status_code == 303 and r.headers["location"].startswith(f"{MESSAGES}?saved=quiet&")
    assert (after.quiet_from, after.quiet_to) == ("20:00", "05:00")
    assert (after.topic, after.ticks, after.sites, after.lang) == (
        before.topic,
        before.ticks,
        before.sites,
        before.lang,
    )


# --- the pages that moved here ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("/account", "/settings/users"),
        ("/account?done=password", "/settings/users"),
        ("/account?done=notify", MESSAGES),
        ("/account?done=test", MESSAGES),
    ],
)
def test_old_addresses_lead_to_the_right_place(client, old, new):
    r = client.get(old, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == new


def test_a_link_to_the_notifications_of_the_old_page_is_answered_on_the_page_of_the_users(client):
    """A server does not see what stands after the #."""
    part = client.get("/settings/users").text.split('id="notify"')[1].split("</a>")[0]
    assert f'href="{MESSAGES}#notify"' in part


def test_links_of_other_pages_and_messages(client, notifier):
    assert f'href="{MESSAGES}#notify"' in client.get("/dashboard").text
    now = time.time()
    csrf_post(client, MESSAGES, SENDING)
    csrf_post(client, "/account/notify", FORM)
    notifier.test(TEST_USER, "webhook", now)
    ((body,),) = notifier.store.short("SELECT body FROM notify_queue", ())
    assert f"{MESSAGES}#channels" in body


# --- the other topics -------------------------------------------------------------------------------


def test_the_words_on_the_pages_name_no_variable(client, policy, monkeypatch):
    monkeypatch.setattr(client.app.state, "settings", client.app.state.settings)
    for topic in ("", *(f"/{t}" for t in TOPICS)):
        assert "OAS_CONTROL_" not in without_help(client.get(f"/settings{topic}").text), topic


def test_find_outages_says_what_is_missing_without_a_color(client, told, outside):
    store = client.app.state.store
    assert tiles(client)["outages"][::2] == ("calm", "nginx is not found")
    store.set_state("nginx_peer", "172.30.80.1")
    assert tiles(client)["outages"][2] == "Every 5 minutes"
    client.app.state.site_asker.trouble = "nginx refused the name."
    assert tiles(client)["outages"][::2] == ("calm", "nginx does not answer")
    assert "nginx refused the name." in client.get("/settings/outages").text
    set_on(store, False)
    assert tiles(client)["outages"][1:] == ("Find outages Off Sites stay unknown", "Sites stay unknown")


def test_hidden_notices_are_below_the_tiles(client):
    client.app.state.backup_error = "no space left"
    html = client.get("/settings/backups").text
    mark = re.search(r'name="key" value="backup-failed"><input type="hidden" name="mark" value="([0-9a-f]+)"', html)[1]
    csrf_post(client, "/settings/messages/close", {"key": "backup-failed", "mark": mark, "back": "/settings/backups"})
    part = client.get("/settings").text.split('id="closed"')[1]
    assert "The daily copy of the database failed" in part and "Show again" in part
    client.app.state.backup_error = ""
    assert "The daily copy of the database failed" not in client.get("/settings").text


def test_users_from_a_file_of_the_operator(make_client, tmp_path):
    from support import login, write_htpasswd

    c = make_client(auth_file=str(write_htpasswd(tmp_path / "external")))
    login(c)
    assert tiles(c)["users"][1] == "Users 1 Signed in: admin"
    assert 'type="password"' not in c.get("/settings/users").text


def test_copies_that_cannot_be_listed_do_not_close_the_other_pages(client, monkeypatch):
    def refuse(self):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(PolicyFile, "backups", refuse)
    assert client.get(DEVICES).status_code == 200
    assert tiles(client)["backups"][2] == "Not known"
