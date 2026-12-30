"""The words about an exception on the pages, and what has to be confirmed there before it is saved."""

import re
from html import unescape

import pytest

from conftest import csrf_post
from support import add, ev

SAID = (
    "Whatever is sent as comment to /notes/save on app.example.com is not checked any more, attacks included. "
    "Rules, countries and the request limit still count."
)
NOTE = dict(path="/notes/save", matched_parameter="comment", matched_location="body", method="POST", severity="High")


def words(html):
    return " ".join(unescape(re.sub(r"<[^>]+>", "", html)).split())


def keys(html):
    return re.findall(r'name="sure" value="([0-9a-f]+)"', html)


def one(client, **more):
    return add(client, ev(**{**NOTE, **more}))[0]


def sha(client):
    return re.search(r'name="sha256" value="(\w+)"', client.get("/exceptions/plain").text)[1]


def save(client, event, fields=("hostName", "url", "paramName"), **more):
    data = {"event": event, "fields": list(fields), "action": "auto", "sha256": sha(client), **more}
    return csrf_post(client, "/exceptions", data)


def typed(client, event, name, **more):
    return save(client, event, cond_paramName=name, **more)


def test_the_words_are_the_same_everywhere(client, policy):
    event = one(client)
    for page in (f"/events/{event}/pane", f"/events/{event}", f"/exceptions/new?event={event}"):
        html = client.get(page).text
        said = words(html)
        assert SAID in said and "This counts for everybody." in said
        assert html.index("not checked any more") < re.search("(Create|Save) exception</button>", html).start()
        assert "Exact conditions" in said and "^/notes/save$" in said
        assert keys(html) == []
    saved = save(client, event)
    assert saved.status_code == 303
    after = words(client.get(saved.headers["location"]).text)
    assert after.index("Saved:") < after.index(SAID) < after.index("With an exception")
    assert SAID in after[after.index("With an exception") :]
    listed = words(client.get("/exceptions").text)
    assert SAID in listed and "This counts for everybody." in listed
    name = re.search(r"ui-[\w-]+", policy.read_text())[0]
    assert SAID in words(client.get(f"/exceptions/edit?name={name}").text)


def test_the_words_follow_what_is_entered(client, policy):
    event = one(client)
    data = {"event": event, "fields": ["url", "sourceIp"], "action": "auto", "cond_url": "^/notes/.*$"}
    said = words(csrf_post(client, "/exceptions/meaning", data).text)
    assert "Every request to paths like ^/notes/.*$ on app.example.com passes, attacks included." in said
    assert "This counts only for 192.0.2.7." in said
    broken = csrf_post(client, "/exceptions/meaning", {**data, "cond_url": "^(/a$"})
    assert broken.status_code == 200 and "Not a valid regular expression" in broken.text
    assert client.post("/exceptions/meaning", data=data).status_code == 403


def test_a_name_with_markup_is_text(client, policy):
    event = one(client, matched_parameter="<b>x</b>")
    page = client.get(f"/events/{event}").text
    assert "<b>x</b>" not in page and "sent as <code>&lt;b&gt;x&lt;/b&gt;</code>" in page


# --- names that stand for more ----------------------------------------------------------------
@pytest.mark.parametrize("name", ["/notes/save", "items[_num]", "a\u200bb"])
def test_no_exception_is_offered_for_a_name_that_covers_more(client, policy, name):
    event = one(client, matched_parameter=name, matched_sample="***")
    pane = client.get(f"/events/{event}/pane").text
    assert 'action="/exceptions"' not in pane and "Create exception" not in pane
    assert "No exception is offered for the parameter" in words(pane)
    assert f'href="/exceptions/new?event={event}' in pane
    form = client.get(f"/exceptions/new?event={event}").text
    assert "No exception is offered for the parameter" in words(form)
    assert re.search(r'<textarea name="cond_paramName"[^>]*></textarea>', form)
    checked = re.findall(r'name="fields" value="(\w+)"[^>]* checked', form)
    assert checked == ["hostName", "url", "sourceIp"]
    assert save(client, event).status_code == 400
    assert "ui-" not in policy.read_text()


def test_exactly_this_text_is_filled_in_for_such_a_name(client, policy):
    event = one(client, matched_parameter="items[_num]", matched_sample="1 or 1")
    form = client.get(f"/exceptions/new?event={event}").text
    checked = re.findall(r'name="fields" value="(\w+)"[^>]* checked', form)
    assert checked == ["hostName", "url", "paramValue"] and 'value="skip" checked' in form
    assert "The text 1 or 1 is not checked any more, wherever it is sent" in words(form)


def test_the_rule_is_offered_without_such_a_name(client, policy):
    event = one(client, matched_parameter="/notes/save", signature="base-env")
    pane = client.get(f"/events/{event}/pane").text
    assert "What the rule base-env finds in requests to /notes/save" in words(pane)
    assert "cond_paramName" not in pane and "Create exception" in pane


@pytest.mark.parametrize(
    ("name", "said"),
    [
        ("^/notes/save$", "It also counts for the path itself and for a body without parameter names."),
        ("^items\\[_num\\]$", "_num in the name stands for every number there."),
    ],
)
def test_such_a_name_by_hand_has_to_be_confirmed(client, policy, name, said):
    event = one(client)
    for action in ("skip", "accept"):
        asked = typed(client, event, name, action=action)
        assert asked.status_code == 400 and said in words(asked.text) and "Not saved yet" in asked.text
    assert "ui-" not in policy.read_text()
    (key,) = keys(csrf_post(client, "/exceptions/meaning", _data(event, name)).text)
    assert typed(client, event, "^other/.*$|" + name, sure=key).status_code == 400  # it was for something else
    assert typed(client, event, name, sure=key).status_code == 303
    listed = words(client.get("/exceptions").text)
    assert said in listed or "in a body without parameter names" in listed


def _data(event, name, action="skip"):
    fields = ["hostName", "url", "paramName"]
    return {"event": event, "fields": fields, "action": action, "cond_paramName": name}


def test_a_name_that_cannot_be_seen_is_refused_by_hand(client, policy):
    event = one(client)
    assert "cannot be seen: U+200B" in typed(client, event, "^a\u200bb$").text
    data = {"action": "skip", "site": "", "path": "/a", "parameter": "a\u200bb", "sha256": sha(client)}
    assert "cannot be seen: U+200B" in csrf_post(client, "/exceptions/plain", data).text


def test_such_a_name_in_an_exception_without_an_event(client, policy):
    data = {"action": "skip", "site": "app.example.com", "path": "/a", "parameter": "/a", "sha256": sha(client)}
    asked = csrf_post(client, "/exceptions/plain", data)
    assert asked.status_code == 400
    assert "It also counts for the path itself and for a body without parameter names." in words(asked.text)
    assert 'value="/a"' in asked.text  # what was entered is still there
    (key,) = keys(asked.text)
    assert keys(csrf_post(client, "/exceptions/plain/meaning", data).text) == [key]
    assert csrf_post(client, "/exceptions/plain", {**data, "sure": key}).status_code == 303


def test_a_change_to_such_a_name_has_to_be_confirmed(client, policy):
    assert save(client, one(client)).status_code == 303
    name = re.search(r"ui-[\w-]+", policy.read_text())[0]
    sha256 = re.search(r'name="sha256" value="(\w+)"', client.get(f"/exceptions/edit?name={name}").text)[1]
    data = {"name": name, "action": "skip", "comment": "", "sha256": sha256}
    data |= {"cond_url": "^/notes/save$", "cond_paramName": "^items\\[_num\\]$"}
    asked = csrf_post(client, "/exceptions/edit", data)
    assert asked.status_code == 400
    (key,) = keys(asked.text)
    assert keys(csrf_post(client, "/exceptions/edit/meaning", data).text) == [key]
    saved = csrf_post(client, "/exceptions/edit", {**data, "sure": key})
    assert saved.status_code == 303
    # another comment changes nothing about it
    data["sha256"] = re.search(r'name="sha256" value="(\w+)"', client.get(f"/exceptions/edit?name={name}").text)[1]
    assert keys(client.get(f"/exceptions/edit?name={name}").text) == []
    assert csrf_post(client, "/exceptions/edit", {**data, "comment": "new"}).status_code == 303


# --- the place, and critical findings -----------------------------------------------------------
@pytest.mark.parametrize(
    ("events", "said"),
    [
        ([dict(matched_location="header")], "It was found in a header, but it also counts for a parameter comment in"),
        ([dict(matched_location="cookie")], "It was found in a cookie, but it also counts for a parameter comment in"),
        (
            [dict(matched_location="referer parameter")],
            "It was found in the referer, but it also counts for a parameter",
        ),
        ([dict(severity="Critical")], "The finding was rated Critical. I have looked at it, and it is a false alarm."),
        (
            [dict(severity="Critical", minutes_ago=90), {}],
            "Another finding in this parameter was rated Critical.",
        ),
        (
            [dict(path="/other", minutes_ago=90), dict(matched_location="url parameter", method="GET")],
            "This site also gets comment in bodies: the exception counts for every place and every method.",
        ),
    ],
)
def test_what_has_to_be_confirmed(client, policy, events, said):
    event = add(client, *(ev(**{**NOTE, **e, "ref_id": f"r{n}"}) for n, e in enumerate(events)))[0]  # the newest
    for page in (f"/events/{event}/pane", f"/exceptions/new?event={event}"):
        html = client.get(page).text
        assert said in words(html)
        assert re.search(r'<input type="checkbox" name="sure" value="\w+"[^>]* required', html)
    asked = save(client, event)
    assert asked.status_code == 400 and "Not saved yet" in asked.text
    assert "ui-" not in policy.read_text()
    assert save(client, event, sure=keys(asked.text)).status_code == 303


def test_no_confirmation_for_what_other_sites_or_bodies_got(client, policy):
    away = dict(http_host="shop.example.com", host="shop.example.com", minutes_ago=90, severity="Critical")
    event = add(client, ev(**{**NOTE, **away}), ev(**{**NOTE, "matched_location": "url parameter", "ref_id": "b"}))[0]
    assert keys(client.get(f"/events/{event}/pane").text) == []


def test_ticks_stay_while_other_things_are_entered(client, policy):
    event = one(client, severity="Critical")
    data = {**_data(event, "^comment$"), "action": "skip"}
    (key,) = keys(csrf_post(client, "/exceptions/meaning", data).text)
    again = csrf_post(client, "/exceptions/meaning", {**data, "sure": key}).text
    assert re.search(rf'value="{key}"[^>]* checked', again)


# --- a body without names -----------------------------------------------------------------------
def test_a_body_without_names_does_not_need_the_whole_request(client, policy):
    event = one(client, matched_parameter="", matched_sample="a\nb union select")
    pane = client.get(f"/events/{event}/pane").text
    said = (
        "Whatever is sent in a body without parameter names to /notes/save on app.example.com is not checked any more"
    )
    assert said in words(pane) and keys(pane) == []
    assert save(client, event).status_code == 303
    assert "paramName:\n      - ^/notes/save$" in policy.read_text() and "action: skip" in policy.read_text()
    after = words(client.get(f"/events/{event}").text)
    assert "With an exception" in after and said in after
    assert "allow only the finding in a body without names on /notes/save: Whatever" in after
    assert "Allow only the finding in a body without names on /notes/save app.example.com" in words(
        client.get("/exceptions").text
    )


@pytest.mark.parametrize(
    ("event", "paths", "suggested"),
    [
        (dict(matched_parameter=""), ["/notes/12/save", "/notes/13/save"], True),  # the name of both is the same
        (dict(matched_parameter=""), ["/notes/ab/save", "/notes/cd/save"], False),
        (dict(matched_parameter="", matched_location="url"), ["/notes/12/save", "/notes/13/save"], False),
        (dict(matched_parameter="", matched_location="url", signature="base-env"), ["/a/x/.env", "/a/y/.env"], True),
        ({}, ["/notes/ab/save", "/notes/cd/save"], True),
    ],
)
def test_paths_are_only_put_together_if_the_rest_fits_them(client, policy, event, paths, suggested):
    newest = add(client, *(ev(**{**NOTE, **event, "path": path, "ref_id": path}) for path in paths))[0]
    assert ("Similar events found" in client.get(f"/exceptions/new?event={newest}").text) is suggested
    assert ("Create one for all of them" in client.get(f"/events/{newest}/pane").text) is suggested


def test_a_path_with_two_patterns_keeps_both_in_the_short_form(client, policy):
    """A field of one line would lose the line break in the browser, and then neither pattern matches."""
    event = one(client, path="/a%3Bb/c")
    pane = client.get(f"/events/{event}/pane").text
    assert re.search(r'<textarea name="cond_url"[^>]*>\^/a%3Bb/c\$\n\^/a\$</textarea>', pane)
    assert '<code class="plain">/a%3Bb/c or /a</code>' in pane


def test_a_path_with_signs_that_cannot_be_seen(client, policy):
    event = one(client, matched_parameter="", path="/notes\u202e/a")
    for page in (f"/events/{event}/pane", f"/events/{event}", f"/exceptions/new?event={event}"):
        assert client.get(page).status_code == 200
    pane = client.get(f"/events/{event}/pane").text
    assert '<code class="plain">/notes‹U+202E›/a</code>' in pane
    assert save(client, event, ("hostName", "url", "paramValue")).status_code == 303
    after = client.get(f"/events/{event}").text
    assert "‹U+202E›" in after[after.index("With an exception") : after.index("any more")]


def test_the_full_form_says_that_no_exception_works_for_a_path_with_dots(client, policy):
    event = one(client, path="/a/../b")
    assert "OAS WAF never applies an exception with a path to it" in words(
        client.get(f"/exceptions/new?event={event}").text
    )
    assert "never applies" not in client.get(f"/exceptions/new?event={one(client)}").text


def test_what_the_event_shows_has_no_hidden_signs(client, policy):
    """A sign that turns the direction of writing would show another path or text than the one that came."""
    turned = "\u202eevas"
    event = one(client, path=f"/notes/{turned}", matched_parameter=f"a{turned}", matched_sample=f"x\ny{turned}")
    for page in (f"/events/{event}/pane", f"/events/{event}", "/events", "/events?view=list"):
        html = client.get(page).text
        html = html[: html.find("Raw event")] if "Raw event" in html else html
        assert "/notes/‹U+202E›evas" in html
        assert "\u202e" not in re.sub(r'(href|title|value|data-[\w-]+)="[^"]*"', "", html)
    assert "<mark>x\ny‹U+202E›evas</mark>" in client.get(f"/events/{event}").text  # line breaks stay
