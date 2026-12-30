"""Whether another program is behind a site now: what its address was, and what it is."""

import pytest

from oas_waf_control import programs
from oas_waf_control.db import Store

WIKI, SHOP = "wiki.example.com", "shop.example.com"
SITE = "server {{ listen 443 ssl; server_name {names}; location / {{ proxy_pass {to}; }} {more} }}\n"


def conf(to, names=WIKI, more=""):
    return SITE.format(names=names, to=to, more=more)


@pytest.fixture
def store(tmp_path):
    store = Store(str(tmp_path / "x.db"))
    yield store
    store.close()


# where a file sends requests


def test_the_address_of_each_name_and_place():
    text = conf("http://192.0.2.1:80", f"{WIKI} {SHOP}", "location /api { if ($x) { proxy_pass http://api:9; } }")
    want = {"/": ["http://192.0.2.1:80"], "/api": ["http://api:9"]}
    assert programs.of_text("http {" + text + "}") == {WIKI: want, SHOP: want}


def test_a_block_that_only_redirects_says_nothing():
    text = f"server {{ listen 80; server_name {WIKI}; return 301 https://$host$request_uri; }}\n" + conf("http://a")
    assert programs.of_text(text) == {WIKI: {"/": ["http://a"]}}


def test_an_upstream_of_the_same_file_is_looked_up():
    text = "upstream app { server 192.0.2.1:80 weight=2; server 192.0.2.2; }" + conf("http://app/x")
    assert programs.of_text(text) == {WIKI: {"/": ["http://192.0.2.1:80/x", "http://192.0.2.2/x"]}}


def test_an_upstream_of_another_file_is_looked_up():
    shared = programs.groups("upstream app { server 192.0.2.1; }")
    assert programs.of_text(conf("http://app/x"), shared) == {WIKI: {"/": ["http://192.0.2.1/x"]}}
    own = "upstream app { server 192.0.2.2; }"  # the one of the file itself counts
    assert programs.of_text(own + conf("http://app"), shared) == {WIKI: {"/": ["http://192.0.2.2"]}}
    assert programs.groups("upstream app {") == {}


def test_the_own_lines_of_a_site_have_places_too():
    lines = """location /api { proxy_pass http://app; }
        location /check { proxy_pass http://sso:9000; }"""
    asked = "auth_request /check/nginx; if ($x) { proxy_pass http://b; }"
    shared = {"app": ["192.0.2.1"]}
    assert programs.of_site(WIKI, "http://app", lines, asked, shared) == {
        "/": ["http://192.0.2.1"],
        "/api": ["http://192.0.2.1"],
    }
    assert programs.of_site(WIKI, "http://a", "location {", "") == {"/": ["http://a"]}


def test_a_variable_with_one_value_is_looked_up():
    text = f"server {{ server_name {WIKI}; set $to wiki; location / {{ set $port 80; proxy_pass http://$to:$port; }} }}"
    assert programs.of_text(text) == {WIKI: {"/": ["http://wiki:80"]}}
    assert programs.of_text(conf("http://a$request_uri")) == {WIKI: {"/": ["http://a"]}}


@pytest.mark.parametrize(
    "text",
    [
        conf("http://$to"),
        conf("$to", more="set $to http://a; set $to http://b;"),
        conf("http://$http_x"),
        conf("http://a$b/"),  # may be a longer name
        "server { listen 1; location / { proxy_pass http://a; } }",  # nobody knows for which name
        "server { server_name a; ",
        "",
    ],
)
def test_what_cannot_be_seen_is_not_guessed(text):
    assert programs.of_text(text) == {}


def test_a_sign_in_service_is_no_program_of_the_site():
    auth = """auth_request /check/nginx;
        location = /auth { internal; proxy_pass http://sso-1:9091/verify; }
        location /check { proxy_pass http://sso-1:9000; }"""
    assert programs.of_text(conf("http://a", more=auth)) == {WIKI: {"/": ["http://a"]}}
    # what answers for the whole site stays
    assert programs.of_text(conf("http://a", more="auth_request /verify;")) == {WIKI: {"/": ["http://a"]}}


# what is another program


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("http://192.0.2.1:3000", "http://192.0.2.1:3001"),
        ("http://192.0.2.1:3000", "https://192.0.2.1"),
        ("http://wiki", "http://WIKI./"),
        ("http://localhost:1", "http://127.0.0.1:2"),
        ("http://[::1]:1", "http://localhost"),
        ("http://[2001:db8::1]", "https://[2001:DB8:0::1]:8443/"),
        ("http://unix:/run/a.sock", "http://unix:/run/a.sock:/"),
    ],
)
def test_no_other_program(old, new):
    assert not programs.is_another({"/": [old]}, {"/": [new]})


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("http://192.0.2.1", "http://192.0.2.2"),
        ("http://a", "http://b"),
        ("http://a/one", "http://a/two"),
        ("http://unix:/run/a.sock", "http://unix:/run/b.sock"),
    ],
)
def test_another_program(old, new):
    assert programs.is_another({"/": [old]}, {"/": [new]})


def test_one_more_server_or_one_more_place_is_no_other_program():
    assert not programs.is_another({"/": ["http://a", "http://b"]}, {"/": ["http://b", "http://c"]})
    assert not programs.is_another({"/": ["http://a"]}, {"/": ["http://a"], "/api": ["http://b"]})
    assert not programs.is_another({"/": ["http://a"], "/api": ["http://b"]}, {"/": ["http://a"]})
    assert programs.is_another({"/": ["http://a"], "/api": ["http://b"]}, {"/": ["http://a"], "/api": ["http://c"]})


# the question


def look(store, **sites):
    programs.look(store, {name.replace("_", "."): {"/": [to]} for name, to in sites.items()}, 1000)
    return programs.questions(store)


def test_the_first_look_asks_nothing_and_a_change_asks_once(store):
    assert look(store, a="http://x") == []
    [asked] = look(store, a="http://y")
    assert (asked.names, asked.old, asked.new) == (("a",), "http://x", "http://y")
    assert look(store, a="http://y") == [asked]
    assert programs.is_asked(store, asked.names, asked.mark)
    programs.settle(store, asked.names)
    assert look(store, a="http://y") == [] and look(store, a="https://y:8443") == []
    assert len(look(store, a="http://z")) == 1


def test_a_change_that_is_taken_back_is_no_question_any_more(store):
    look(store, a="http://x")
    look(store, a="http://y")
    assert look(store, a="http://x:81") == []


def test_a_place_that_is_away_for_a_while_is_compared_with_what_it_was(store):
    def look(**places):
        programs.look(store, {"a": {f"/{place}".rstrip("_"): [to] for place, to in places.items()}}, 1000)
        return [(q.place, q.old, q.new) for q in programs.questions(store)]

    assert look(_="http://x", api="http://b") == []
    assert look(api="http://b") == []
    asked = [("/", "http://x", "http://y")]
    assert look(_="http://y", api="http://b") == asked
    assert look(api="http://b") == asked  # nobody has answered it
    assert look(_="http://y", api="http://b") == asked
    assert look(api="http://b") == asked
    assert look(_="http://x", api="http://b") == []


def test_a_place_that_came_later_is_asked_about_too(store):
    def look(**places):
        programs.look(store, {"a": {f"/{place}".rstrip("_"): [to] for place, to in places.items()}}, 1000)
        return [(q.place, q.old, q.new) for q in programs.questions(store)]

    look(_="http://x")
    look(_="http://y", api="http://b")
    look(_="http://y", api="http://c")
    assert look(_="http://x", api="http://c") == [("/api", "http://b", "http://c")]


def test_a_second_change_asks_about_both(store):
    look(store, a="http://x")
    [first] = look(store, a="http://y")
    [second] = look(store, a="http://z")
    assert (second.old, second.new) == ("http://x", "http://z")
    assert not programs.is_asked(store, first.names, first.mark)  # an answer to what is no longer asked
    assert programs.questions(store) == [second]


def test_names_that_changed_alike_are_one_question(store):
    look(store, a="http://x", b="http://x", c="http://x")
    found = look(store, a="http://y", b="http://y", c="http://z")
    assert [q.names for q in found] == [("a", "b"), ("c",)]


def test_a_site_that_is_away_for_a_while_is_compared_with_what_it_was(store):
    look(store, a="http://x", b="http://b")
    assert look(store, b="http://b") == []
    assert len(look(store, a="http://y", b="http://b")) == 1
    assert look(store, b="http://b") == []  # nothing to ask about a site that is not there
    programs.forget(store, ["a"])
    assert look(store, a="http://z", b="http://b") == []


def test_what_is_long_gone_is_not_kept(store):
    look(store, a="http://x")
    programs.look(store, {}, 1000)
    programs.look(store, {}, 1000 + programs.KEPT + 1)
    assert look(store, a="http://y") == []


def test_a_damaged_note_is_begun_anew(store):
    store.set_state(programs.STATE, "[1")
    assert look(store, a="http://x") == [] and len(look(store, a="http://y")) == 1
