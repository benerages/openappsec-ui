"""The place, the method and the end of an exception on the pages, and the way back to a version without them."""

import json
import re
from datetime import UTC, datetime, timedelta
from html import unescape

import pytest

from conftest import csrf_post
from oas_waf_control.agents import STATS
from oas_waf_control.policy import PolicyFile
from oas_waf_control.timefmt import to_agent_ts
from support import add, ev

KEYS = ["url", "hostName", "method", "paramLocation", "paramName", "expires"]
OVER, LATER = "2020-01-01T00:00:00+01:00", "2099-01-01T00:00:00+01:00"
BODY = dict(path="/notes/save", matched_parameter="comment", matched_location="body", method="POST", severity="High")


def tell(client, keys=KEYS, minutes_ago=0):
    """OAS WAF has written its numbers."""
    line = {"connections": 1, **({} if keys is None else {"exception_keys": keys})}
    at = to_agent_ts(datetime.now(UTC) - timedelta(minutes=minutes_ago))
    client.app.state.store.set_state(STATS, f"{at} {json.dumps(line)}")


@pytest.fixture
def knowing(client, policy):
    tell(client)
    return client


def words(html):
    return " ".join(unescape(re.sub(r"<[^>]+>", "", html)).split())


def exceptions(client):
    return PolicyFile(client.app.state.settings.policy_path, "").read().exceptions


def sha(client):
    return re.search(r'name="sha256" value="(\w+)"', client.get("/exceptions/plain").text)[1]


def one(client, **more):
    return add(client, ev(**{**BODY, **more}))[0]


def fields_of(html, action="/exceptions"):
    """What a browser would send for the form, without a change."""
    form = re.search(rf'<form[^>]*action="{action}"[^>]*>.*?</form>', html, re.S)[0]
    sent = {}
    for tag in re.findall(r"<input[^>]*>", form):
        name, value = re.search(r'name="([^"]+)"', tag), re.search(r'value="([^"]*)"', tag)
        kind = re.search(r'type="(\w+)"', tag)
        if (
            name
            and (kind is None or kind[1] not in ("checkbox", "radio") or " checked" in tag)
            and "disabled" not in tag
        ):
            sent.setdefault(name[1], []).append(unescape(value[1]) if value else "")
    for name, body in re.findall(r'<textarea[^>]*name="([^"]+)"[^>]*>(.*?)</textarea>', form, re.S):
        sent[name] = [unescape(body)]
    for name, body in re.findall(r'<select[^>]*name="([^"]+)"[^>]*>(.*?)</select>', form, re.S):
        chosen = re.search(r'value="([^"]*)" selected', body) or re.search(r'value="([^"]*)"', body)
        sent[name] = [chosen[1]]
    return sent


def by_hand(policy, *items):
    """Exceptions in the file, for app.example.com."""
    text = policy.read_text().replace(
        '- host: "app.example.com"\n',
        f'- host: "app.example.com"\n      exceptions: [{", ".join(i["name"] for i in items)}]\n',
    )
    policy.write_text(text + "\nexceptions:\n" + "".join(f"  - {json.dumps(i)}\n" for i in items))


def item(name, action="skip", **conditions):
    return {"name": name, "action": action, **{k: v if k == "expires" else [v] for k, v in conditions.items()}}


# --- from an event -------------------------------------------------------------------------------
def test_the_usual_exception_gets_the_place_by_itself(knowing):
    event = one(knowing)
    for page in (f"/events/{event}", f"/exceptions/new?event={event}"):
        html = knowing.get(page).text
        assert "Whatever is sent as comment in the fields of the body to /notes/save" in words(html)
        sent = fields_of(html)
        assert sent["cond_paramLocation"] == ["body"] and "cond_method" not in sent
        assert sent.get("lasts", ["no"]) == ["no"]
        assert csrf_post(knowing, "/exceptions", sent).status_code == 303
    first, second = exceptions(knowing)
    assert first.conditions == second.conditions and first.action == second.action == "skip"
    assert first.conditions["paramLocation"] == ["body"] and "method" not in first.conditions


@pytest.mark.parametrize(
    ("event", "place"),
    [
        (dict(matched_location="body", matched_parameter=""), "raw-body"),
        (dict(matched_location="url", matched_parameter="", matched_sample=""), "path"),
        (dict(matched_location="url", matched_parameter="", signature="base-env"), "path"),
        (dict(matched_location="cookie", matched_parameter="cart"), "cookie"),
    ],
)
def test_the_exception_covers_the_event_that_it_is_from(knowing, event, place):
    event = one(knowing, **event)
    sent = fields_of(knowing.get(f"/events/{event}").text)
    assert csrf_post(knowing, "/exceptions", sent).status_code == 303
    (saved,) = exceptions(knowing)
    assert saved.conditions["paramLocation"] == [place] and saved.action == "skip"
    assert ("paramName" in saved.conditions) == (place == "cookie")
    assert "With an exception" in words(knowing.get(f"/events/{event}").text)


@pytest.mark.parametrize("keys", [None, "nothing said"])
def test_without_a_word_of_oas_waf_the_form_is_as_before(client, policy, keys):
    if keys is None:
        tell(client, None)
    event = one(client)
    for page in (f"/events/{event}/pane", f"/exceptions/new?event={event}", "/exceptions/plain", "/exceptions"):
        html = client.get(page).text
        assert "cond_paramLocation" not in html and 'name="lasts"' not in html and 'name="place"' not in html
    sent = {"event": event, "fields": ["hostName", "url", "paramName"], "action": "auto", "sha256": sha(client)}
    for more in ({"cond_paramLocation": "body"}, {"cond_method": "POST"}, {"lasts": "1"}):
        r = csrf_post(client, "/exceptions", {**sent, **more})
        assert r.status_code == 400 and "OAS WAF" in words(r.text)
    assert exceptions(client) == []
    said = words(client.get("/exceptions/plain").text)
    assert ("after an update" if keys is None else "about a minute after its start") in said


def test_numbers_from_before_a_new_start_say_nothing(client, policy):
    tell(client, minutes_ago=5)
    client.app.state.store.set_state("agent_started_at", to_agent_ts(datetime.now(UTC)))
    assert 'name="lasts"' not in client.get("/exceptions/plain").text


def test_a_temporary_exception_has_its_own_button_beside_the_lasting_one(knowing):
    event = one(knowing)
    page = knowing.get(f"/events/{event}").text
    actions = page[page.index("Create exception</button>") :].split("</form>")[0]
    assert "Temporary</summary>" in actions.split("More options")[0]
    assert "How long should the exception be valid?" in actions and '<select name="lasts"' not in page
    buttons = re.findall(r'<button type="submit" name="lasts" value="(\w+)"', actions)
    assert buttons == ["1", "4", "24", "until"] and "lasts" not in fields_of(page)
    sent = fields_of(page)
    assert csrf_post(knowing, "/exceptions", {**sent, "lasts": "4"}).status_code == 303
    sent |= {"sha256": sha(knowing), "lasts": "until", "until": "2099-07-01T08:00"}
    assert csrf_post(knowing, "/exceptions", sent).status_code == 303
    hours, until = (e.conditions["expires"][0] for e in exceptions(knowing))
    assert timedelta(hours=3, minutes=59) < datetime.fromisoformat(hours) - datetime.now(UTC) <= timedelta(hours=4)
    assert until == "2099-07-01T08:00:00+02:00"


def test_a_day_without_its_button_makes_no_lasting_exception(knowing):
    """Enter in the field for the day presses the first button of the form."""
    event = one(knowing)
    sent = {**fields_of(knowing.get(f"/events/{event}").text), "until": "2099-07-01T08:00"}
    r = csrf_post(knowing, "/exceptions", sent)
    assert r.status_code == 400 and "Choose how long" in words(r.text) and exceptions(knowing) == []
    again = fields_of(r.text)
    assert again["lasts"] == ["until"] and again["until"] == ["2099-07-01T08:00"]


def test_a_method_and_an_end_from_an_event(knowing):
    event = one(knowing)
    sent = fields_of(knowing.get(f"/exceptions/new?event={event}").text)
    r = csrf_post(knowing, "/exceptions", {**sent, "cond_method": ["POST", "PUT"], "lasts": "4"})
    assert r.status_code == 303
    (saved,) = exceptions(knowing)
    end = datetime.fromisoformat(saved.conditions["expires"][0])
    assert timedelta(hours=3, minutes=59) < end - datetime.now(UTC) <= timedelta(hours=4)
    assert saved.conditions["method"] == ["POST", "PUT"]


@pytest.mark.parametrize(
    ("more", "said"),
    [
        ({"lasts": "until", "until": ""}, "Enter a day and a time"),
        ({"lasts": "until", "until": "2020-01-01T10:00"}, "over already"),
        ({"lasts": "", "until": "2099-01-01T10:00"}, "Choose how long"),
        ({"lasts": "for ever"}, "Choose how long"),
        ({"lasts": "1", "fields": ["url", "paramName"]}, "has to name a site or an address"),
        ({"cond_paramLocation": ["path"]}, "there is no name there"),
    ],
)
def test_what_cannot_be_is_said_before_it_is_saved_and_the_input_stays(knowing, more, said):
    event = one(knowing)
    sent = fields_of(knowing.get(f"/exceptions/new?event={event}").text)
    r = csrf_post(knowing, "/exceptions", {**sent, **more})
    assert r.status_code == 400 and said in words(r.text) and exceptions(knowing) == []
    again = fields_of(r.text)
    if more.get("until"):
        assert again["until"] == [more["until"]]
    if "cond_paramLocation" in more:
        assert again["cond_paramLocation"] == ["path"]
    live = csrf_post(knowing, "/exceptions/meaning", {**sent, **more})
    assert said in words(live.text)


def test_a_critical_finding_is_confirmed_also_with_an_end_in_some_hours(knowing, monkeypatch):
    event = one(knowing, severity="Critical")
    sent = {**fields_of(knowing.get(f"/events/{event}").text), "lasts": "1"}
    keys = re.findall(r'name="sure" value="(\w+)"', csrf_post(knowing, "/exceptions/meaning", sent).text)
    assert keys
    real = datetime

    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return real.now(tz) + timedelta(seconds=30)

    monkeypatch.setattr("oas_waf_control.web.routes_exceptions.datetime", Later)
    monkeypatch.setattr("oas_waf_control.web.limit_form.datetime", Later)
    assert csrf_post(knowing, "/exceptions", {**sent, "sure": keys}).status_code == 303


# --- without an event ----------------------------------------------------------------------------
def test_plain_words_with_all_three(knowing):
    data = {
        "action": "skip",
        "site": "app.example.com",
        "path": "/notes/save",
        "parameter": "body",
        "sha256": sha(knowing),
    }
    more = {"place": ["body", "url"], "method": "POST", "lasts": "until", "until": "2099-07-01T08:00"}
    r = csrf_post(knowing, "/exceptions/plain", {**data, **more})
    assert r.status_code == 303
    (saved,) = exceptions(knowing)
    assert saved.conditions["paramLocation"] == ["body", "url"] and saved.conditions["method"] == ["POST"]
    assert saved.conditions["expires"] == ["2099-07-01T08:00:00+02:00"] and saved.hosts == ["app.example.com"]
    listed = words(knowing.get("/exceptions").text)
    assert "until 01.07.2099 08:00" in listed and "Ends in" in listed
    r = csrf_post(knowing, "/exceptions/plain", {**data, **more, "site": "", "sha256": sha(knowing)})
    assert r.status_code == 400 and "has to name a site" in r.text
    assert fields_of(r.text, "/exceptions/plain")["place"] == ["url", "body"]


@pytest.mark.parametrize("entered", [{"site": "app.example.com", "place": "header"}, {"method": "GET"}])
def test_everything_is_let_through_only_after_a_confirmation(knowing, entered):
    data = {"action": "accept", **entered, "sha256": sha(knowing)}
    r = csrf_post(knowing, "/exceptions/plain", data)
    assert r.status_code == 400 and "not checked for attacks any more" in words(r.text) and not exceptions(knowing)
    sure = re.findall(r'name="sure" value="(\w+)"', r.text)
    assert csrf_post(knowing, "/exceptions/plain", {**data, "sure": sure}).status_code == 303
    assert re.search(r'class="warn-text">Every request', knowing.get("/exceptions").text)


def test_a_place_for_a_name_with_num_has_to_be_confirmed(knowing, policy):
    by_hand(policy, item("one", hostName="^app$", paramName="^items\\[_num\\]$"))
    sent = fields_of(knowing.get("/exceptions/edit?name=one").text, "/exceptions/edit")
    r = csrf_post(knowing, "/exceptions/edit", {**sent, "cond_paramLocation": "body"})
    assert r.status_code == 400 and "_num stands for no number" in words(r.text)
    assert "paramLocation" not in exceptions(knowing)[0].conditions


def test_every_method_can_be_chosen(knowing):
    event = one(knowing, method="PROPFIND")
    page = knowing.get(f"/exceptions/new?event={event}").text
    first = page[page.index('id="picks-cond_method"') :].split("<details")[0]
    assert 'value="PROPFIND">' in first and page.count('value="PROPFIND"') == 1
    assert "cond_method" not in fields_of(page)
    more = knowing.get("/exceptions/plain").text.split("Other methods")[1]
    assert 'value="REPORT"' in more and 'value="POST"' not in more


# --- the list ------------------------------------------------------------------------------------
def soon(hours=3):
    return (datetime.now(UTC) + timedelta(hours=hours)).isoformat(timespec="seconds")


def test_the_list_says_what_ends_and_what_has_ended(knowing, policy):
    by_hand(
        policy,
        item("runs", hostName="^app$", url="^/a$", expires=soon()),
        item("over", hostName="^app$", url="^/b$", expires=OVER),
        item("stays", url="^/c$", paramLocation="path", method="GET"),
    )
    page = knowing.get("/exceptions").text
    said = words(page)
    assert "Ends in 3 hours" in said and "Ended, has no effect" in said
    assert "in the path on /c with GET" in said
    ends = re.findall(r'action="/exceptions/end".*?</form>', page, re.S)
    assert len(ends) == 1 and 'value="runs"' in ends[0]
    for value, shown in (("yes", ["runs", "over"]), ("no", ["stays"])):
        only = knowing.get(f"/exceptions?ends={value}").text
        assert [n for n in ("runs", "over", "stays") if f"<code>{n}</code>" in only] == shown
    order = re.findall(r"<code>(runs|over|stays)</code>", knowing.get("/exceptions?sort=ends").text)
    assert order == ["over", "runs", "stays"]


def test_end_now(knowing, policy):
    by_hand(policy, item("runs", hostName="^app$", url="^/a$", expires=LATER), item("stays", url="^/c$"))
    assert csrf_post(knowing, "/exceptions/end", {"name": "runs", "sha256": "old"}).status_code == 409
    r = csrf_post(knowing, "/exceptions/end", {"name": "runs", "sha256": sha(knowing)})
    assert r.status_code == 303
    after = knowing.get(r.headers["location"]).text
    assert "Exception ended and deleted: allow only the finding on /a." in words(after)
    assert [e.name for e in exceptions(knowing)] == ["stays"]
    for name, status, why in (("runs", 409, "is not there any more"), ("stays", 400, "has no end")):
        r = csrf_post(knowing, "/exceptions/end", {"name": name, "sha256": sha(knowing)})
        assert r.status_code == status and why in r.text
    assert knowing.post("/exceptions/end", data={"name": "runs"}, follow_redirects=False).status_code == 403


def test_what_an_ended_exception_covered_is_open_again(knowing, policy):
    end = datetime.now(UTC) + timedelta(hours=1)
    host = "(?i)^app\\.example\\.com$"
    by_hand(policy, item("runs", hostName=host, paramName="^comment$", expires=end.isoformat(timespec="seconds")))
    one(knowing)
    assert "/notes/save" not in knowing.get("/events?open=1").text
    import oas_waf_control.exception_limits as limits

    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + timedelta(hours=2)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(limits, "datetime", Later)
        assert "/notes/save" in knowing.get("/events?open=1").text  # the same policy, and no new event


def test_open_events_differ_by_place_and_method(knowing, policy):
    by_hand(policy, item("one", paramName="^comment$", paramLocation="body", method="POST"))
    one(knowing)
    assert "/notes/save" not in knowing.get("/events?open=1").text
    older = to_agent_ts(datetime.now(UTC) - timedelta(minutes=30))
    add(knowing, ev(**{**BODY, "matched_location": "cookie", "ref_id": "r2", "event_time": older}))
    assert "/notes/save" in knowing.get("/events?open=1").text


# --- edit ----------------------------------------------------------------------------------------
def test_edit_keeps_and_changes_them(knowing, policy):
    by_hand(policy, item("one", hostName="^app$", paramName="^a$", paramLocation="body", method="MKCOL", expires=LATER))
    page = knowing.get("/exceptions/edit?name=one").text
    sent = fields_of(page, "/exceptions/edit")
    assert sent["cond_paramLocation"] == ["body"] and sent["cond_method"] == ["MKCOL"] and sent["lasts"] == ["keep"]
    assert csrf_post(knowing, "/exceptions/edit", {**sent, "comment": "new"}).status_code == 303
    (kept,) = exceptions(knowing)
    assert kept.conditions["expires"] == [LATER] and kept.conditions["method"] == ["MKCOL"] and kept.comment == "new"
    sent = {**fields_of(knowing.get("/exceptions/edit?name=one").text, "/exceptions/edit"), "lasts": "no"}
    del sent["cond_method"]
    assert csrf_post(knowing, "/exceptions/edit", {**sent, "cond_paramLocation": ["body", "url"]}).status_code == 303
    (changed,) = exceptions(knowing)
    assert set(changed.conditions) == {"hostName", "paramName", "paramLocation"}
    assert sorted(changed.conditions["paramLocation"]) == ["body", "url"]


def test_a_change_of_another_exception_does_not_lose_what_was_entered(knowing, policy):
    """Control deletes a temporary exception at its end, also while somebody edits another one."""
    by_hand(policy, item("one", hostName="^app$", url="^/a$"), item("over", hostName="^app$", url="^/b$"))
    sent = {
        **fields_of(knowing.get("/exceptions/edit?name=one").text, "/exceptions/edit"),
        "cond_url": "^/new$",
        "cond_paramLocation": "body",
        "comment": "entered",
        "action": "accept",
        "lasts": "4",
    }
    assert csrf_post(knowing, "/exceptions/delete", {"name": "over", "sha256": sha(knowing)}).status_code == 303
    before = policy.read_text()
    r = csrf_post(knowing, "/exceptions/edit", sent)
    assert r.status_code == 409 and policy.read_text() == before
    assert "but not this exception. What you entered is still here" in words(r.text)
    again = fields_of(r.text, "/exceptions/edit")
    assert again["sha256"] == [sha(knowing)]
    for key in ("cond_url", "cond_paramLocation", "comment", "action", "lasts"):
        assert again[key] == [sent[key]]
    assert "Every request to /new on app" in words(r.text)
    assert csrf_post(knowing, "/exceptions/edit", again).status_code == 303
    (changed,) = exceptions(knowing)
    assert changed.conditions["url"] == ["^/new$"] and changed.comment == "entered"


@pytest.mark.parametrize("change", [("^/a$", "^/other$"), ('"action": "skip"', '"action": "drop"'), ("[one, ", "[")])
def test_a_change_of_the_same_exception_is_not_overwritten(knowing, policy, change):
    by_hand(policy, item("one", hostName="^app$", url="^/a$"), item("two", hostName="^app$", url="^/b$"))
    sent = fields_of(knowing.get("/exceptions/edit?name=one").text, "/exceptions/edit")
    text = policy.read_text()
    assert change[0] in text
    policy.write_text(text.replace(*change, 1))
    r = csrf_post(knowing, "/exceptions/edit", {**sent, "comment": "entered"})
    assert r.status_code == 409 and "This is the exception as it is now" in r.text and "entered" not in r.text


def test_an_end_for_an_exception_of_a_site_names_the_site(knowing, policy):
    by_hand(policy, item("one", url="^/a$"))
    sent = fields_of(knowing.get("/exceptions/edit?name=one").text, "/exceptions/edit")
    assert csrf_post(knowing, "/exceptions/edit", {**sent, "lasts": "24"}).status_code == 303
    assert exceptions(knowing)[0].conditions["hostName"][0].startswith("(?i)^app")


# --- trusted addresses ---------------------------------------------------------------------------
def test_a_trusted_address_for_some_hours(knowing, policy):
    data = {"address": "198.51.100.7", "site": "", "comment": "guest", "sha256": sha(knowing), "lasts": "1"}
    assert csrf_post(knowing, "/exceptions/trusted", data).status_code == 303
    page = knowing.get("/exceptions").text
    part = page[page.index('id="trusted"') :]
    assert "198.51.100.7" in part and "Ends in 1 hour" in words(part) and 'action="/exceptions/end"' in part
    wrong = csrf_post(knowing, "/exceptions/trusted", {**data, "lasts": "until", "until": "x", "sha256": sha(knowing)})
    assert wrong.status_code == 400 and "Enter a day and a time" in wrong.text


# --- an older OAS WAF ----------------------------------------------------------------------------
def three(policy):
    by_hand(
        policy,
        item("placed", paramName="^a$", paramLocation="body"),
        item("ends", hostName="^app$", url="^/a$", expires=LATER),
        item("nameless", url="^/c$", paramLocation="raw-body"),
        item("old", url="^/d$"),
    )


def test_the_way_back_to_an_older_version(knowing, policy):
    three(policy)
    page = knowing.get("/exceptions").text
    assert "Going back to an older version" in words(page) and 'role="alert"' not in page
    r = csrf_post(knowing, "/exceptions/older", {"sha256": sha(knowing)})
    assert r.status_code == 303
    left = {e.name: e.conditions for e in exceptions(knowing)}
    assert left == {"placed": {"paramName": ["^a$"]}, "old": {"url": ["^/d$"]}}
    after = knowing.get(r.headers["location"]).text
    assert "An older version of OAS WAF can read" in words(after) and "Going back to" not in words(after)
    assert csrf_post(knowing, "/exceptions/older", {"sha256": sha(knowing)}).status_code == 400


def test_the_way_back_says_what_is_blocked_no_more(knowing, policy):
    by_hand(
        policy,
        item("blk", "drop", hostName="^app$", url="^/admin$", method="POST"),
        item("over", hostName="^app$", url="^/b$", expires=OVER),
        item("wide", paramName="^.*$", paramLocation="cookie"),
    )
    page = knowing.get("/exceptions").text
    part = page[page.index("Going back to an older version") :]
    blocks, wider, ended = (
        words(re.search(rf"<p>{start}.*?</ul>", part, re.S)[0])
        for start in ("These block something", "These are deleted, because", "These have ended")
    )
    assert "such requests get through again" in blocks and "always block on /admin" in blocks
    assert "/admin" not in wider and "in a cookie" in wider and "/b" in ended
    confirm = unescape(re.search(r'action="/exceptions/older" data-confirm="([^"]*)"', part)[1])
    assert "delete 3 exceptions?" in confirm and "1 of them blocks something" in confirm


def test_the_way_back_says_beforehand_what_counts_again(knowing, policy):
    by_hand(policy, item("own", url="^/c$", paramLocation="raw-body"), item("wide", "accept", url="^/secret$"))
    text = policy.read_text().replace("exceptions: [own, wide]", "exceptions: [own]")
    policy.write_text(re.sub(r"(  default:\n)", r"\1    exceptions: [wide]\n", text, count=1))
    assert {e.name: e.hosts for e in exceptions(knowing)} == {"own": ["app.example.com"], "wide": ["Any"]}
    page = knowing.get("/exceptions").text
    part = page[page.index("Going back to an older version") :]
    again = (
        "app.example.com then has none of its own, so those of the default count there: allow whole request on /secret"
    )
    assert again in words(part) and again in unescape(re.search(r'data-confirm="([^"]*)"', part)[1])


def test_an_older_version_that_runs_already_is_said_where_it_matters(client, policy):
    three(policy)
    assert "refuses" not in words(client.get("/exceptions").text)  # it has not said yet what it reads
    tell(client, None)
    said = words(client.get("/exceptions").text)
    assert "cannot read 3 exceptions" in said and "refuses all protection settings" in said
    # nothing with these keys can be added, but they can be taken out
    sent = fields_of(client.get("/exceptions/edit?name=ends").text, "/exceptions/edit")
    assert sent["lasts"] == ["keep"]
    assert csrf_post(client, "/exceptions/edit", {**sent, "lasts": "no"}).status_code == 303
    assert "cannot read 2 exceptions" in words(client.get("/exceptions").text)


def test_a_copy_that_this_version_cannot_read_is_not_restored(knowing, policy):
    three(policy)
    csrf_post(knowing, "/exceptions/delete", {"name": "old", "sha256": sha(knowing)})
    assert "cannot read" not in words(knowing.get("/settings/backups").text)
    csrf_post(knowing, "/exceptions/older", {"sha256": sha(knowing)})
    tell(knowing, None)
    page = knowing.get("/settings/backups").text
    assert "This version of OAS WAF cannot read" in words(page)
    before = policy.read_bytes()
    name = re.search(r'data-backup="([^"]+)"', page)[1]
    r = csrf_post(knowing, "/settings/backups/restore", {"name": name, "sha256": sha(knowing)})
    assert r.status_code == 400 and "Not restored" in r.text and policy.read_bytes() == before
    tell(knowing)
    assert csrf_post(knowing, "/settings/backups/restore", {"name": name, "sha256": sha(knowing)}).status_code == 303


def test_the_way_back_deletes_what_lets_a_whole_request_through_for_a_header(knowing, policy):
    by_hand(policy, item("app", "accept", paramName="^x-app$", paramLocation="header"))
    page = knowing.get("/exceptions").text
    part = page[page.index("Going back to an older version") :]
    wider = words(re.search(r"<p>These are deleted, because.*?</ul>", part, re.S)[0])
    assert "count for more requests than they should" in wider and "parameter x-app in a header" in wider
    assert csrf_post(knowing, "/exceptions/older", {"sha256": sha(knowing)}).status_code == 303
    assert exceptions(knowing) == []


def test_the_pages_show_an_end_in_their_time_zone(knowing, policy):
    """23:30 in UTC is the next day here."""
    end = "2098-12-31T23:30:00Z"
    by_hand(
        policy, item("one", hostName=r"^app\.example\.com$", url="^/notes/save$", expires=end), item("two", url="^/b$")
    )
    event = one(knowing)
    said = "until 01.01.2099 00:30"
    assert said in unescape(knowing.get("/exceptions").text)
    assert said in words(knowing.get(f"/events/{event}/pane").text)
    sent = fields_of(knowing.get("/exceptions/edit?name=one").text, "/exceptions/edit")
    assert csrf_post(knowing, "/exceptions/edit", {**sent, "cond_url": "^/c$"}).status_code == 303
    assert said in words(knowing.get("/settings/audit").text)
    assert said in words(knowing.get("/settings/backups").text)
