"""How far an exception reaches, in words, and what has to be confirmed. That oas-agent does what stands here was
compared with its docs/behaviour/exceptions.md and with a running one."""

import json
from dataclasses import replace
from datetime import datetime

import pytest

from oas_waf_control.exception_builder import (
    MatchBudget,
    build_exception,
    default_condition_text,
    matches,
    suggest_param_patterns,
    validate_conditions,
)
from oas_waf_control.exception_width import Seen, plain, width
from oas_waf_control.field_names import hidden_sign, normalised_name, normalised_path, why_not_offered
from oas_waf_control.policy import PolicyException
from oas_waf_control.web.exception_views import preselected
from support import ev

HOST = "^blog\\.example\\.com$"
NOW = datetime(2026, 12, 29)


def exc(action="skip", hosts=("Any",), **conditions):
    return PolicyException("x", action, "", {k: [v] if isinstance(v, str) else v for k, v in conditions.items()}, hosts)


def note(action="skip", **more):
    return exc(action, hostName=HOST, url="^/notes/save$", **more)


# seen with a running agent: a field that is skipped is still compared with the rules
STILL = " Rules, countries and limits still count."


def doubts(e, exception=None, seen=None):
    if exception is None:
        exception = build_exception(e, set(preselected(e)), "skip", "", NOW)
    return [plain(doubt.text) for doubt in width(exception, e, seen).doubts]


# --- names of parameters --------------------------------------------------------------------
@pytest.mark.parametrize("name", ["/notes/save", "/", "items[_num]", "_num", "user._num.id", "a__num"])
def test_names_that_stand_for_more_than_one_parameter_are_not_offered(name):
    assert why_not_offered(name)
    assert default_condition_text(ev(matched_parameter=name), "paramName") == ""


@pytest.mark.parametrize(
    "name", ["comment", "order_num", "phone_number", "items[0]", "a/b", "user.name", "Größe", "q "]
)
def test_names_that_stand_for_themselves_are_offered(name):
    assert why_not_offered(name) == ""
    assert default_condition_text(ev(matched_parameter=name), "paramName").startswith("^")


@pytest.mark.parametrize(
    "sign", ["\x01", "\n", "\x7f", "\u200b", "\u202e", "\ufeff", "\u00a0", "\u3164", "\ufe0f", "\ufffd"]
)
def test_a_name_with_a_sign_that_cannot_be_seen_is_refused(sign):
    assert hidden_sign(f"a{sign}b") == f"U+{ord(sign):04X}"
    assert "cannot be seen" in why_not_offered(f"a{sign}b")
    if sign != "\n":  # it ends a line of the form
        with pytest.raises(ValueError, match="cannot be seen"):
            validate_conditions({"paramName": [f"^a{sign}b$"]})


def test_an_exception_for_such_a_name_is_not_made_without_it():
    """Without the name, the rest of the conditions would let the whole request through."""
    with pytest.raises(ValueError, match="numbers"):
        build_exception(ev(matched_parameter="items[_num]"), {"url", "paramName"}, "skip", "", NOW)


@pytest.mark.parametrize(
    ("name", "wanted"),
    [
        ("items[17]", "items[_num]"),
        ("a_deadbe", "a__num"),
        ("a_deadb", "a_deadb"),
        ("order5", "order5"),
        ("order_num", "order_num"),
    ],
)
def test_the_name_that_the_agent_compares_too(name, wanted):
    assert normalised_name(name) == wanted


@pytest.mark.parametrize(
    ("path", "wanted"),
    [
        ("/a/12/b", "/a/_num/b"),
        ("/a/dead-beef1/", "/a/_num/"),
        ("/a/deadbeef", "/a/deadbeef"),
        ("/a/ab1", "/a/ab1"),
        ("/12", "/_num"),
    ],
)
def test_the_name_of_a_path(path, wanted):
    assert normalised_path(path) == wanted


def test_several_parameters_together_leave_these_names_out():
    counts = [("a", 1), ("/search", 5), ("items[_num]", 2), ("b\u200b", 1), ("b", 1)]
    (found,) = suggest_param_patterns(ev(matched_parameter="a"), counts)
    assert found.value == "^a$\n^b$"
    assert suggest_param_patterns(ev(matched_parameter="/search"), [("/search", 1), ("a", 1), ("b", 1)]) == []


# --- what is filled in ------------------------------------------------------------------------
BODY = dict(matched_location="body", matched_parameter="", path="/notes/12/save", matched_sample="a\nb union select")


def test_a_body_without_names_is_a_field_of_its_own():
    """The whole request is not needed for it: the agent calls such a body by the path."""
    e = ev(**BODY)
    assert default_condition_text(e, "paramName") == "^/notes/_num/save$"
    made = build_exception(e, set(preselected(e)), "skip", "", NOW)
    assert matches(e, made) and not matches(ev(path="/notes/12/save"), made)
    assert doubts(ev(**BODY, severity="High")) == []  # what it says is all of it


@pytest.mark.parametrize("path", ["/a;b/c", "/a%3Bb/c", "/a/***/c", "", "/a/../b"])
def test_no_name_is_made_of_a_path_with_two_readings(path):
    assert default_condition_text(ev(**{**BODY, "path": path}), "paramName") == ""


@pytest.mark.parametrize(
    "more", [dict(matched_location="url"), dict(matched_location="referer"), dict(matched_parameter="/x")]
)
def test_the_exact_text_is_filled_in_where_no_name_is(more):
    e = ev(**{"matched_parameter": "", **more})
    assert set(preselected(e)) == {"hostName", "url", "paramValue"}


@pytest.mark.parametrize("sample", ["", "a *** b", "x" * 1536, "é" * 768])
def test_only_the_address_is_left_if_the_event_has_not_all_of_the_text(sample):
    e = ev(matched_parameter="/x", matched_sample=sample)
    assert set(preselected(e)) == {"hostName", "url", "sourceIp"}


def test_the_rule_is_enough_if_one_was_found():
    e = ev(matched_parameter="/x", signature="base-env")
    assert set(preselected(e)) == {"hostName", "url", "protectionName"}


def test_the_value_of_the_only_field_of_a_form():
    """The event has the form as a whole, and the agent compares the value."""
    e = ev(matched_location="body", matched_parameter="Note", matched_sample="note=1' or 1=1")
    assert default_condition_text(e, "paramValue") == "^1' or 1=1$"
    assert default_condition_text(ev(matched_sample="id=1"), "paramValue") == "^id=1$"  # in the address it is the value
    assert default_condition_text(ev(matched_sample="x" * 1536), "paramValue") == ""  # cut off


LONG = ("/" + "/".join(map(str, range(1000))))[:1536]


def test_a_name_that_the_event_has_only_in_part_is_not_offered():
    assert why_not_offered("a" * 1500) == ""
    assert "longer" in why_not_offered("a" * 1536)


@pytest.mark.parametrize(
    ("path", "pattern"),
    [
        (LONG, f"^{LONG}.*$"),
        (LONG[:-2] + "%2", f"^{LONG[:-2]}.*$"),  # half of an escape stands for nothing
        ("/s\ufffd/a.b", "^/s.{1,3}/a\\.b$"),  # up to three bytes that are no text
    ],
)
def test_a_path_that_the_event_has_only_in_part(path, pattern):
    e = ev(path=path)
    assert default_condition_text(e, "url") == pattern
    assert matches(e, build_exception(e, {"url", "paramName"}, "skip", "", NOW))


@pytest.mark.parametrize("path", ["/a\u200b", "/a\u202eb", "/a\ufffd", "/" + "b" * 1535])
def test_a_body_on_such_a_path_has_no_name(path):
    assert default_condition_text(ev(**{**BODY, "path": path}), "paramName") == ""


# --- what the agent leaves out counts as covered ----------------------------------------------
@pytest.mark.parametrize(
    ("pattern", "event", "covered"),
    [
        ("^items\\[_num\\]$", dict(matched_parameter="items[17]"), True),
        ("^items\\[_num\\]$", dict(matched_parameter="items[ab]"), False),
        ("^/search$", dict(matched_parameter="", matched_location="body"), True),
        ("^/search$", dict(matched_parameter="", matched_location="url"), True),
        ("^/search$", dict(matched_parameter="id", matched_location="body"), False),
        ("^/search$", dict(matched_parameter="", matched_location="referer"), False),
    ],
)
def test_events_that_an_exception_covers(pattern, event, covered):
    assert matches(ev(**event), exc(paramName=pattern), MatchBudget()) is covered


# --- the words --------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("exception", "passes"),
    [
        (
            note(paramName="^comment$"),
            "Whatever is sent as comment to /notes/save on blog.example.com is not examined any more, attacks included."
            + STILL,
        ),
        (
            exc(paramName=["^a$", "^b$"], hosts=("https://shop.example.com",)),
            "Whatever is sent as a or b to https://shop.example.com is not examined any more, attacks included."
            + STILL,
        ),
        (
            exc(paramName="^item.*$", url="^/a/.*$"),
            "Whatever is sent as a parameter like ^item.*$ to paths like ^/a/.*$ on every site is not examined any more, "
            "attacks included." + STILL,
        ),
        (
            exc(paramName="^.*$", url="^.*$"),
            "Whatever is sent as any parameter to any path on every site is not examined any more, attacks included."
            + STILL,
        ),
        (
            note(paramName="^/notes/save$"),
            "Whatever is sent in a body without parameter names to /notes/save on blog.example.com is not examined any "
            "more, attacks included. Neither is this path itself, nor a parameter named like it." + STILL,
        ),
        (
            note(paramName="^/notes/save$", paramValue="^1' or 1$"),
            "The text 1' or 1 is not examined any more when it is sent in a body without parameter names, as the path or "
            "as a parameter named like it to /notes/save on blog.example.com." + STILL,
        ),
        (
            note(paramName="^/notes/save$", protectionName="^base-env$"),
            "What the rule base-env finds in a body without parameter names, the path or a parameter named like it in "
            "requests to /notes/save on blog.example.com is ignored.",
        ),
        (
            note(paramName="^q$", paramValue="^1' or 1$"),
            "The text 1' or 1 is not examined any more when it is sent as q to /notes/save on blog.example.com."
            + STILL,
        ),
        (
            note(paramValue="^1' or 1$"),
            "The text 1' or 1 is not examined any more, wherever it is sent to /notes/save on blog.example.com."
            + STILL,
        ),
        (
            note(protectionName="^base-env$"),
            "What the rule base-env finds in requests to /notes/save on blog.example.com is ignored.",
        ),
        (
            note(protectionName="^base-env$", paramName="^q$"),
            "What the rule base-env finds in q in requests to /notes/save on blog.example.com is ignored.",
        ),
        (
            note(),
            "Nothing that is sent to /notes/save on blog.example.com is examined for attacks any more. "
            "Rules, countries and limits still count.",
        ),
        (
            note("accept"),
            "Every request to /notes/save on blog.example.com passes, attacks included.",
        ),
        (
            note("accept", paramName="^q$"),
            "Every request to /notes/save on blog.example.com with the parameter q passes, attacks in other parameters "
            "included. Countries and limits still count.",
        ),
        (
            note("accept", protectionName="^base-env$"),
            "Every request to /notes/save on blog.example.com with a finding of the rule base-env passes, attacks "
            "included. Countries and limits still count.",
        ),
        (
            note("suppressLog"),
            "Requests to /notes/save on blog.example.com are not logged any more. Whether they are blocked does not change.",
        ),
        (
            note("drop"),
            "Every request to /notes/save on blog.example.com is blocked, harmless ones included.",
        ),
    ],
)
def test_what_passes(exception, passes):
    assert plain(width(exception).passes) == passes


@pytest.mark.parametrize(
    ("conditions", "who"),
    [
        ({}, "This counts for everybody."),
        ({"sourceIp": ["192.0.2.7", "198.51.100.0/24"]}, "This counts only for 192.0.2.7 or 198.51.100.0/24."),
        ({"countryCode": "CH"}, "This counts only for visitors from CH."),
    ],
)
def test_for_whom(conditions, who):
    assert plain(width(note(paramName="^q$", **conditions)).who) == who


def test_long_and_hidden_text_in_a_sentence():
    said = plain(width(note(paramValue="^" + "x" * 500 + "$")).passes)
    assert len(said) < 300 and "x…" in said
    assert "\u202e" not in plain(width(exc(url="^/a\u202eb$")).passes)


@pytest.mark.parametrize(
    ("name", "shown"), [(" comment", "‹U+0020›comment"), ("a ", "a‹U+0020›"), (" ", "‹U+0020›"), ("a b", "a b")]
)
def test_a_blank_at_the_end_of_a_name_is_shown(name, shown):
    assert f"sent as {shown} to" in plain(width(note(paramName=f"^{name}$")).passes)


@pytest.mark.parametrize(
    ("hosts", "site"),
    [
        (["http://blog.example.com"], "http://blog.example.com"),
        (["blog.example.com"], "blog.example.com"),
        (["Any"], "blog.example.com"),
        (["*.example.com"], "blog.example.com"),
        (
            ["http://blog.example.com", "https://blog.example.com"],
            "http://blog.example.com or https://blog.example.com",
        ),
    ],
)
def test_a_rule_for_one_scheme_or_port_is_named(hosts, site):
    """The exception counts only there."""
    made = replace(note(paramName="^q$"), hosts=hosts)
    assert f"to /notes/save on {site} is not" in plain(width(made).passes)


def test_the_exact_conditions():
    exact = dict(width(note(paramName="^comment$")).exact)
    assert exact == {
        "Site": (HOST,),
        "Path": ("^/notes/save$",),
        "Parameter": ("^comment$",),
        "Place": ("address, body, headers and cookies, with every method",),
    }
    assert "Place" not in dict(width(note()).exact)
    assert "Place" not in dict(width(note(paramName="^/notes/save$")).exact)  # it is a place


# --- what has to be confirmed -------------------------------------------------------------------
@pytest.mark.parametrize(
    "pattern",
    ["^/notes/save$", "/notes/save", "(?i)^/notes/save$", "^(?:/a|b)$", "^.*$", "^\\/notes/save$", "^[/]a$", "^b|/a$"],
)
@pytest.mark.parametrize("action", ["skip", "accept"])
def test_a_name_that_is_also_a_path_has_to_be_confirmed(pattern, action):
    (doubt,) = doubts(ev(severity="High"), note(action, paramName=pattern))
    assert doubt == "It also counts for the path itself and for a body without parameter names."


def test_a_name_like_another_path_is_only_a_name():
    assert doubts(ev(severity="High"), note(paramName="^/other$")) == []


@pytest.mark.parametrize("pattern", ["^items\\[_num\\]$", "^_num$", "(?i)^a\\._NUM$"])
def test_a_name_with_every_number_has_to_be_confirmed(pattern):
    (doubt,) = doubts(ev(severity="High"), note(paramName=pattern))
    assert doubt == "_num in the name stands for every number there."


@pytest.mark.parametrize("action", ["drop", "suppressLog"])
def test_what_lets_nothing_through_needs_no_confirmation(action):
    e = ev(matched_location="header", matched_parameter="x-note")
    assert doubts(e, note(action, paramName="^/x$")) == []


@pytest.mark.parametrize("location", ["header", "cookie", "referer parameter"])
def test_a_finding_outside_of_address_and_body(location):
    e = ev(matched_location=location, matched_parameter="x-note", severity="High")
    assert doubts(e) == [
        f"It was found in {'the referer' if 'referer' in location else 'a ' + location}, but it also counts for a "
        "parameter x-note in the address and in the body, with every method."
    ]
    assert doubts(e, note()) == []  # the whole request: no parameter is named


def test_a_finding_in_the_address_that_bodies_have_too():
    e = ev(severity="High")
    assert doubts(e) == []
    assert doubts(e, seen=Seen(in_bodies=True)) == [
        "This site also gets id in bodies: the exception counts for every place and every method."
    ]


def test_a_critical_finding():
    assert doubts(ev(severity="Critical")) == [
        "The finding was rated Critical. I have looked at it, and it is a false alarm."
    ]
    assert doubts(ev(severity="High"), seen=Seen(critical=True)) == [
        "Another finding in this parameter was rated Critical. I have looked at it, and it is a false alarm."
    ]


@pytest.mark.parametrize("more", [dict(protectionName="^base-env$"), dict(paramValue="^x$")])
def test_another_critical_finding_is_no_question_if_the_exception_leaves_it_as_it_is(more):
    made, seen = dict(paramName="^id$", **more), Seen(critical=True)
    assert doubts(ev(severity="High"), note(**made), seen) == []
    assert len(doubts(ev(severity="High"), note("accept", **made), seen)) == 1  # the whole request passes


def _from(source_id, **more):
    return ev(severity="High", raw=json.dumps({"eventData": {"httpSourceId": source_id}}), **more)


def test_the_address_of_a_server_in_front_stands_for_everybody_behind_it():
    """With x-forwarded-for the agent knows the visitor, but a condition on the address is about the connection."""
    made = note(paramName="^q$", sourceIp="192.0.2.0/24")
    assert doubts(_from("203.0.113.9"), made) == [
        "192.0.2.7 is a server in front of this one: the exception counts for everybody who comes through it."
    ]
    for same in ("192.0.2.7", "::ffff:192.0.2.7", "***", "", None, 5, "somebody"):
        assert doubts(_from(same), made) == []
    assert doubts(_from("203.0.113.9"), note(paramName="^q$")) == []
    assert doubts(_from("203.0.113.9"), note(paramName="^q$", sourceIp="198.51.100.1")) == []


def test_a_confirmation_is_for_what_was_shown():
    e = ev()
    (one,), (other,) = (width(note(paramName=p), e).doubts for p in ("^a$", "^b$"))
    assert one.text == other.text and one.key != other.key


def test_the_list_shows_what_a_name_covers_too():
    notes = [plain(one) for one in width(note(paramName="^items\\[_num\\]$")).notes]
    assert notes == ["_num in the name stands for every number there."]
    assert width(note(paramName="^/notes/save$")).notes == ()  # the sentence says it already
