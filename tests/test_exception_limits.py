"""The place, the method and the end of an exception: what is written, what is refused, and what they cover."""

import json
from datetime import UTC, datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from oas_waf_control.exception_builder import (
    build_exception,
    default_action,
    default_condition_text,
    matches,
    validate_conditions,
)
from oas_waf_control.exception_limits import (
    end_of,
    end_text,
    has_ended,
    known_keys,
    place_of,
    read_end,
    time_left,
    unknown_keys,
)
from oas_waf_control.exception_width import is_for_all, plain, width
from oas_waf_control.older_version import way_back
from oas_waf_control.plain_exception import build_plain
from oas_waf_control.policy import PolicyException, PolicyFile
from oas_waf_control.policy_changes import exception_title, what_changed
from oas_waf_control.protection_state import read_numbers
from oas_waf_control.trusted import build_trusted, covered_by, is_trusted, read_network, trusts
from support import ev

ZURICH = "Europe/Zurich"
NOW = datetime(2026, 12, 30, 17, 0, 0, tzinfo=UTC)
LATER = "2099-01-01T00:00:00+01:00"
OVER = "2020-01-01T00:00:00+01:00"
HOST = {"hostName": ["^app\\.example\\.com$"]}


def exc(action="skip", hosts=("app.example.com",), **conditions):
    return PolicyException(
        "one", action, "", {k: [v] if isinstance(v, str) else v for k, v in conditions.items()}, [*hosts]
    )


# --- the end -------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("lasts", "until", "wanted"),
    [
        ("", "", ""),
        ("no", "2026-12-31T08:00", ""),  # left over from another choice
        ("1", "", "2026-12-30T19:00:00+01:00"),
        ("4", "", "2026-12-30T22:00:00+01:00"),
        ("24", "", "2026-12-31T18:00:00+01:00"),
        ("until", "2027-07-01T08:30", "2027-07-01T08:30:00+02:00"),
        ("until", "2027-07-01T08:30:15", "2027-07-01T08:30:15+02:00"),
        ("until", "2027-10-31T02:30", "2027-10-31T02:30:00+02:00"),  # twice that night: the first one
    ],
)
def test_the_end_is_written_with_its_zone(lasts, until, wanted):
    assert read_end(lasts, until, NOW, ZURICH) == wanted


@pytest.mark.parametrize(
    ("lasts", "until", "why"),
    [
        ("until", "", "day and a time"),
        ("until", "  ", "day and a time"),
        ("until", "tomorrow", "day and a time"),
        ("until", "2027-02-30T08:00", "day and a time"),
        ("until", "2027-07-01", "day and a time"),
        ("until", "2027-07-01T08:30+02:00", "day and a time"),
        ("until", "2027-03-28T02:30", "clock"),  # the hour that is left out that night
        ("until", "2026-12-30T17:59", "over"),
        ("until", "9999-12-31T23:59", ""),
        ("", "2027-07-01T08:30", "how long"),
        ("5", "", "how long"),
        ("forever", "", "how long"),
    ],
)
def test_an_end_that_cannot_be_read_is_never_none(lasts, until, why):
    if not why:
        assert read_end(lasts, until, NOW, ZURICH)
        return
    with pytest.raises(ValueError, match=why):
        read_end(lasts, until, NOW, ZURICH)


@pytest.mark.parametrize(
    ("seconds", "said"),
    [(20, "less than a minute"), (60, "1 minute"), (59 * 60, "59 minutes"), (3599, "1 hour"), (3 * 3600 - 5, "3 hours")]
    + [(24 * 3600, "24 hours"), (47 * 3600, "47 hours"), (48 * 3600, "2 days"), (10 * 86400, "10 days")],
)
def test_the_time_that_is_left(seconds, said):
    one = exc(expires=(NOW + timedelta(seconds=seconds)).isoformat())
    assert time_left(one, NOW) == said


def test_an_exception_ends_at_its_time():
    one = exc(expires="2026-12-30T18:00:00+01:00")
    assert not has_ended(one, NOW - timedelta(seconds=1)) and has_ended(one, NOW) and end_of(one) == NOW
    assert end_of(exc(url="/a")) is None and not has_ended(exc(url="/a"), NOW)
    assert has_ended(exc(expires="soon"), NOW)  # by hand: OAS WAF refuses it, so it is in force nowhere
    assert end_text(one, ZURICH) == "30.12.2026 18:00"


@pytest.mark.parametrize("zone", [ZoneInfo(ZURICH), timezone(timedelta(hours=1)), UTC])
def test_an_end_in_the_second_of_two_equal_hours(zone):
    now = datetime(2026, 10, 25, 1, 15, tzinfo=UTC).astimezone(zone)  # 02:15 for the second time that night
    assert read_end("until", "2026-10-25T02:45", now, ZURICH) == "2026-10-25T02:45:00+01:00"
    with pytest.raises(ValueError, match="over already"):
        read_end("until", "2026-10-25T02:10", now, ZURICH)


# --- what is refused -----------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("conditions", "why"),
    [
        ({"paramLocation": ["query"]}, "place"),
        ({"method": ["get"]}, "method"),
        ({"method": ["FETCH"]}, "method"),
        ({"paramLocation": ["path"], "paramName": ["^a$"]}, "no name"),
        ({"paramLocation": ["body", "raw-body"], "paramName": ["^a$"]}, "no name"),
        ({"expires": [LATER]}, "site or an address"),
        ({"url": ["^/a$"], "expires": [LATER]}, "site or an address"),
        ({"hostName": [".*"], "expires": [LATER]}, "site or an address"),
        ({"hostName": [r"[a-z.]+\.[a-z]{2,6}"], "expires": [LATER]}, "site or an address"),
        ({"hostName": ["^app$", ".+"], "expires": [LATER]}, "site or an address"),
        ({"sourceIp": ["0.0.0.0/0"], "expires": [LATER]}, "site or an address"),
        ({"sourceIp": ["192.0.2.0/24", "::/0"], "expires": [LATER]}, "site or an address"),
        ({"sourceIp": ["::ffff:0:0/96"], "expires": [LATER]}, "site or an address"),
        ({"sourceIp": ["::ffff:0:0/80"], "expires": [LATER]}, "site or an address"),
        ({"sourceIp": ["::/1"], "expires": [LATER]}, "site or an address"),
        ({**HOST, "expires": ["2099-01-01T00:00:00"]}, "zone"),
        ({**HOST, "expires": ["2099-01-01"]}, "zone"),
        ({**HOST, "expires": ["nothing"]}, "zone"),
        ({**HOST, "expires": [LATER, LATER]}, "one end"),
    ],
)
def test_what_oas_waf_would_refuse(conditions, why):
    with pytest.raises(ValueError, match=why):
        validate_conditions(conditions)


def test_what_is_taken():
    for some in (
        HOST,
        {"sourceIp": ["192.0.2.0/24"]},
        {"hostName": [".*"], "sourceIp": ["2001:db8::/32", "::ffff:192.0.2.0/120"]},
    ):
        assert validate_conditions({**some, "expires": [LATER]})["expires"] == [LATER]
    taken = {"method": ["POST", "PROPFIND"], "paramLocation": ["body", "cookie"], "paramName": ["^a$"]}
    assert validate_conditions(taken) == taken
    assert validate_conditions({"paramLocation": ["raw-body"]}) == {"paramLocation": ["raw-body"]}


# --- from an event -------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("location", "name", "place"),
    [
        ("url parameter", "q", "url"),
        ("url", "", "path"),
        ("body", "note", "body"),
        ("body", "", "raw-body"),
        ("cookie", "cart", "cookie"),
        ("header", "x-note", "header"),
        ("referer", "", "referer"),
        ("referer parameter", "q", "referer"),
        ("", "", ""),
        ("elsewhere", "a", ""),
    ],
)
def test_the_place_of_an_event(location, name, place):
    assert place_of(ev(matched_location=location, matched_parameter=name)) == place


def test_a_body_without_names_needs_no_name_with_a_place():
    event = ev(matched_location="body", matched_parameter="", path="/notes")
    assert default_condition_text(event, "paramName") == "^/notes$"
    built = build_exception(
        event, {"hostName", "url", "paramLocation"}, "skip", "", NOW, overrides={"paramLocation": ["raw-body"]}
    )
    assert built.conditions["paramLocation"] == ["raw-body"] and "paramName" not in built.conditions
    assert default_action(event, {"url", "paramLocation"}) == "skip"


# --- what an exception covers --------------------------------------------------------------------
def test_an_exception_covers_only_its_place():
    cookie = ev(matched_location="cookie")
    in_query = ev()
    one = exc(paramName="^id$", paramLocation="cookie")
    assert matches(cookie, one) and not matches(in_query, one)
    assert matches(in_query, exc(paramName="^id$", paramLocation=["url", "cookie"]))
    assert not matches(ev(matched_location=""), one)


def test_with_a_place_the_name_counts_as_it_was_sent():
    event = ev(matched_location="body", matched_parameter="order.77")
    assert matches(event, exc(paramName=r"order\._num"))
    assert not matches(event, exc(paramName=r"order\._num", paramLocation="body"))
    nameless = ev(matched_location="body", matched_parameter="", path="/notes")
    assert matches(nameless, exc(paramName="^/notes$"))
    assert matches(nameless, exc(url="^/notes$", paramLocation="raw-body"))
    assert not matches(nameless, exc(url="^/notes$", paramLocation="body"))


def test_an_exception_covers_only_its_method():
    assert matches(ev(method="POST"), exc(paramName="^id$", method=["PUT", "POST"]))
    assert not matches(ev(method="GET"), exc(paramName="^id$", method="POST"))
    assert not matches(ev(method=""), exc(paramName="^id$", method="POST"))


def test_an_exception_that_has_ended_covers_nothing():
    assert matches(ev(), exc(paramName="^id$", **HOST, expires=LATER))
    assert not matches(ev(), exc(paramName="^id$", **HOST, expires=OVER))


# --- in words ------------------------------------------------------------------------------------
def said(one, event=None):
    found = width(one, event)
    return plain(found.passes) + " " + plain(found.who)


@pytest.mark.parametrize(
    ("one", "words"),
    [
        (exc(paramName="^a$", paramLocation="body"), "Whatever is sent as a in the fields of the body to"),
        (exc(paramName="^a$", paramLocation=["url", "cookie"]), "as a in the URL parameters or in a cookie to"),
        (exc(url="^/n$", paramLocation="raw-body"), "Whatever is sent in a body without fields to /n on"),
        (exc(url="^/n$", paramLocation="path"), "Whatever is sent in the path to /n on"),
        (exc(protectionName="^r$", paramLocation="path"), "What the rule r finds in the path in requests to"),
        (
            exc(paramValue="^v$", paramLocation="header"),
            "The text v is not checked any more when it is sent in a header",
        ),
        (exc("accept", paramName="^a$", paramLocation="cookie"), "with the parameter a in a cookie passes"),
        (exc("accept", paramLocation="cookie"), "with something in a cookie passes"),
        (
            exc("accept", url="^/n$", method=["POST", "PUT"]),
            "to /n on app.example.com with the method POST or PUT passes",
        ),
        (exc("drop", url="^/n$", method="GET"), "with the method GET is blocked"),
    ],
)
def test_the_words_name_the_place_and_the_method(one, words):
    assert words in said(one)


def test_the_words_name_the_end():
    assert "This counts for everybody, until " + LATER in said(exc(**HOST, expires=LATER))
    over = said(exc(**HOST, expires=OVER))
    assert "It has ended" in over and "no effect" in over


def test_a_place_leaves_no_doubt_about_other_places():
    cookie = ev(matched_location="cookie", severity="High")
    assert width(exc(paramName="^id$"), cookie).doubts
    assert not width(exc(paramName="^id$", paramLocation="cookie"), cookie).doubts
    assert not width(exc(paramName=r"^\d+$", paramLocation="cookie")).notes
    exact = dict(width(exc(paramName="^id$", paramLocation="cookie", method="GET")).exact)
    assert exact["Place"] == ("Cookie",) and exact["Method"] == ("GET",)
    old = dict(width(exc(paramName="^id$")).exact)
    assert "URL, body, headers and cookies" in old["Place"][0]


def asked(one, event=None):
    return " ".join(plain(d.text) for d in width(one, event).doubts)


@pytest.mark.parametrize(
    ("one", "words"),
    [
        (
            exc("accept", paramLocation="header"),
            "Every request has headers, so requests to app.example.com are not checked",
        ),
        (exc("accept", paramLocation=["cookie", "path"]), "Every request has a path, so requests"),
        (
            exc("accept", paramLocation="cookie", **HOST),
            "Anybody can send something in a cookie, so attacks can get through unchecked",
        ),
        (exc("accept", paramLocation="header", paramName="^.*$"), "Every request has headers"),
        (exc("accept", ["Any"], method="GET"), "Only the method limits this, so requests to every site with"),
        (exc("accept", url="^/.*$", method="GET"), "Only the method limits this"),
        (exc("skip", method="GET"), "Only the method limits this"),
        (
            exc("skip", paramLocation="cookie", **HOST),
            "Only the place limits this, so requests to app.example.com are not checked for attacks in a cookie any more.",
        ),
        (
            exc("skip", ["Any"], paramLocation=["url", "body"]),
            "so requests to every site are not checked for attacks in the URL parameters or in",
        ),
        (exc("skip", paramLocation="raw-body", expires=LATER, **HOST), "attacks in a body without fields"),
        (exc("skip", paramLocation="cookie", paramName="^.*$"), "Only the place limits this"),
        (
            exc("skip", paramLocation="cookie", method="GET"),
            "Only the place and the method limit this, so requests to app.example.com with",
        ),
    ],
)
def test_nothing_but_a_place_or_a_method_has_to_be_confirmed(one, words):
    assert words in asked(one) and is_for_all(one)


@pytest.mark.parametrize(
    "one",
    [
        exc("accept", paramLocation="header", url="^/a$"),
        exc("accept", paramLocation="header", paramName="^x-app$"),
        exc("accept", method="GET", sourceIp="192.0.2.7"),
        exc("accept", method="GET", protectionName="^r$"),
        exc("skip", paramLocation="cookie", url="^/a$"),
        exc("skip", paramLocation="cookie", paramName="^a$"),
        exc("skip", paramLocation="cookie", paramValue="^a$"),
        exc("skip", paramLocation="cookie", protectionName="^r$"),
        exc("skip", paramLocation="cookie", sourceIp="192.0.2.7"),
        exc("skip", paramLocation="cookie", countryCode="CH"),
        exc("accept", **HOST),
        exc("drop", method="TRACE"),
        exc("suppressLog", method="GET"),
    ],
)
def test_what_is_limited_needs_no_confirmation(one):
    assert not asked(one) and not is_for_all(one)


@pytest.mark.parametrize("action", ["skip", "accept", "drop"])
@pytest.mark.parametrize(
    ("name", "why"),
    [("^items\\[_num\\]$", "_num stands for no number"), ("^/notes/save$", "a name is never the path")],
)
def test_a_name_that_a_place_makes_useless_is_said(action, name, why):
    one = exc(action, paramName=name, paramLocation="body")
    assert why in asked(one) and why in " ".join(map(plain, width(one).notes))
    assert why not in asked(exc(action, paramName=name))
    if action == "skip":
        assert "Whatever is sent under exactly the name" in said(one)


def test_a_name_that_an_event_has_like_this_is_no_mistake():
    event = ev(matched_location="body", matched_parameter="/a/b", severity="High")
    assert not asked(exc(paramName="^/a/b$", paramLocation="body"), event)


def test_a_confirmation_holds_although_an_end_in_some_hours_moves_on():
    critical = ev(severity="Critical")
    first, second = (
        width(exc(url="/a", **HOST, expires=at), critical).doubts for at in (LATER, "2099-01-01T00:00:01Z")
    )
    assert first and [d.key for d in first] == [d.key for d in second]


def test_the_title_names_them():
    title = exception_title(exc(paramName="^a$", paramLocation="body", url="^/n$", method="POST", expires=LATER))
    assert title == "allow only the finding in parameter a in the body on /n with POST until 2099-01-01 00:00:00+01:00"
    assert exception_title(exc(url="^/n$", expires="2026-12-31T23:30:00Z"), ZURICH).endswith("until 01.01.2027 00:30")
    assert exception_title(exc(paramLocation="path", url="^/n$")) == "allow only the finding in the path on /n"


# --- the file ------------------------------------------------------------------------------------
V1 = """policies:
  default: {mode: detect-learn}
  specific-rules:
    - host: app.example.com
      mode: detect-learn
      exceptions: [one]
exceptions:
  - name: one
    action: skip
    hostName: [app]
    expires: 2030-01-31T18:00:00+01:00
"""


def test_an_end_by_hand_is_read_and_stays_as_it_is(tmp_path):
    path = tmp_path / "local_policy.yaml"
    path.write_text(V1)
    file = PolicyFile(str(path), str(tmp_path / "b"))
    snap = file.read()
    assert snap.exceptions[0].conditions["expires"] == ["2030-01-31T18:00:00+01:00"]
    new = exc(url="/a", **HOST, expires=LATER, method="GET")
    new.name = "two"
    file.add_exception("app.example.com", new, snap.sha256)
    text = path.read_text()
    assert "    expires: 2030-01-31T18:00:00+01:00\n" in text
    assert file.read().exceptions[1].conditions == new.conditions


def test_a_change_of_the_end_is_named():
    said = what_changed(V1, V1.replace("2030-01-31T18:00:00+01:00", "2030-01-31T12:00:00Z"), ZURICH)
    assert said == ["exception changed: allow only the finding hostName app until 31.01.2030 13:00"]


# --- plain words ---------------------------------------------------------------------------------
def build(**kw):
    base = {"action": "skip", "site": "", "path": "", "parameter": "", "rule": "", "address": "", "comment": ""}
    return build_plain(**{**base, **kw}, rules=["Any", "app.example.com", "*.example.org", "*"], now=NOW)


def test_plain_words_with_an_end_name_the_site_in_the_exception():
    one = build(site="app.example.com", path="/a", end=LATER, places=["body"], methods=["POST"])
    assert one.hosts == ["app.example.com"] and one.conditions["hostName"][0].startswith("(?i)^app")
    assert one.conditions["expires"] == [LATER] and one.conditions["paramLocation"] == ["body"]
    assert "hostName" not in build(site="app.example.com", path="/a").conditions
    wild = build(site="*.example.org", path="/a", end=LATER)
    assert matches(ev(host="*.example.org", http_host="b.example.org", path="/a", matched_location="body"), wild)
    assert not matches(ev(host="*.example.org", http_host="b.example.net", path="/a", matched_location="body"), wild)
    assert build(address="192.0.2.7", end=LATER).conditions == {"sourceIp": ["192.0.2.7"], "expires": [LATER]}
    for wide in ({"path": "/a"}, {"site": "*", "path": "/a"}):
        with pytest.raises(ValueError, match="site or an address"):
            build(**wide, end=LATER)
    assert build(places=["cookie"]).conditions == {"paramLocation": ["cookie"]}


# --- trusted addresses ---------------------------------------------------------------------------
def test_a_trusted_address_can_have_an_end():
    one = build_trusted(read_network("192.0.2.7"), "", "", ["Any"], NOW, end=LATER)
    assert is_trusted(one) and one.conditions == {"sourceIp": ["192.0.2.7"], "expires": [LATER]}
    assert trusts([one], "192.0.2.7")
    over = exc("accept", ["Any"], sourceIp="192.0.2.7", expires=OVER)
    assert is_trusted(over) and not trusts([over], "192.0.2.7")


def test_an_entry_that_ends_earlier_does_not_stand_for_a_new_one():
    short = exc("accept", ["Any"], sourceIp="192.0.2.0/24", expires=LATER)
    forever = exc("accept", ["Any"], sourceIp="192.0.2.0/24")
    new = build_trusted(read_network("192.0.2.7"), "", "", ["Any"], NOW)
    until = build_trusted(read_network("192.0.2.7"), "", "", ["Any"], NOW, end="2098-01-01T00:00:00Z")
    assert covered_by(new, [short]) is None and covered_by(new, [forever]) is forever
    assert covered_by(until, [short]) is short


# --- what this OAS WAF reads ---------------------------------------------------------------------
def test_the_keys_that_oas_waf_knows():
    line = {"connections": 1, "exception_keys": ["url", "expires"]}
    numbers = read_numbers("2026-12-30T17:00:00.000", json.dumps(line))
    assert known_keys(numbers) == {"expires"}
    older = read_numbers("2026-12-30T17:00:00.000", '{"connections": 1}')
    assert known_keys(older) == set() and known_keys(None) is None
    one = exc(url="/a", method="GET", expires=LATER)
    assert unknown_keys([one], {"expires"}) == {"one": ["method"]}
    assert unknown_keys([one], None) == {}


# --- the way back to an older version ------------------------------------------------------------
@pytest.mark.parametrize("name", ["^a$", "a", "^user\\.name$", "^items\\[\\]$"])
def test_only_the_place_beside_a_plain_name_goes(name):
    back = way_back([exc(paramName=name, paramLocation="cookie")])
    assert [e.conditions for e in back.changed] == [{"paramName": [name]}] and not back.gone


@pytest.mark.parametrize(
    "conditions",
    [
        {"paramName": "^.*$", "paramLocation": "cookie"},
        {"paramName": ["^a$", "^b.*$"], "paramLocation": "cookie"},
        {"paramName": "^items\\[_num\\]$", "paramLocation": "body"},
        {"paramName": "^/a$", "paramLocation": "body"},
        {"paramName": "^a$", "paramLocation": "body", "method": "POST"},
        {"paramValue": "^a$", "paramLocation": "body"},
    ],
)
def test_what_would_count_for_more_goes_as_a_whole(conditions):
    one = exc(**conditions)
    back = way_back([one, exc(url="^/a$")])
    assert back.wider == [one] and back.gone == {"one"} and not back.changed


@pytest.mark.parametrize(("action", "part"), [("accept", "wider"), ("suppressLog", "wider"), ("drop", "blocks")])
def test_what_is_for_the_whole_request_does_not_lose_its_place(action, part):
    """The name of a header would then count for a parameter in the address too, which anybody can add."""
    one = exc(action, paramName="^x-app$", paramLocation="header")
    back = way_back([one])
    assert getattr(back, part) == [one] and back.gone == {"one"} and not back.changed


def test_blocks_and_what_has_ended_stand_apart():
    block, over = exc("drop", url="^/admin$", method="POST"), exc("drop", **HOST, expires=OVER)
    back = way_back([block, over])
    assert back.blocks == [block] and back.ended == [over] and not back.wider
