"""Exceptions for one free-text field on one route: the conditions, and what may be offered."""

import time

import pytest
import regex

from oas_waf_control.policy import PolicyException
from oas_waf_control.service_exception import (
    active,
    conditions,
    deciding_rule,
    from_profile,
    is_gone,
    make_offer,
    may_meet,
    spellings,
    url_pattern,
)
from support import answer, group, parse, route, text_field

SITE = "app.example.com"
EDIT = "/{username}/{reponame}/_edit/{path*}"
COMMENTS = "/{username}/{reponame}/issues/{index}/comments"


def test_pattern():
    assert url_pattern(EDIT, True) == (
        r"^(?!.*(?:^|/)\.{1,2}(?:/|$))(?!.*(?://|[;#\\]|%2[eEfF35]|%5[cC]|%3[bBfF]|%[01]|%7[fF]))/[^/]+/[^/]+/_edit/.+$"
    )
    assert url_pattern("/a.b/{x}", False).startswith("(?i)^(?!")
    assert url_pattern("/a.b/{x}", False).endswith(r"/a\.b/[^/]+$")


@pytest.mark.parametrize(
    "path", ["/o/r/_edit/main/a.yaml", "/o/r/_edit/a%20b", "/o/r/_edit/a..b", "/o/r/_edit/.github/x"]
)
def test_ordinary_paths_match(path):
    assert regex.fullmatch(url_pattern(EDIT, True), path)


@pytest.mark.parametrize(
    "path",
    [
        "/o/r/_edit/../issues/1",
        "/o/r/_edit/x/..",
        "/o/r/_edit/./x",
        "/o/r/_edit/%2e%2e/x",
        "/o/r/_edit/%2E./x",
        "/o/r/_edit//x",
        "/o/r/_edit/a;b",
        "/o/r/_edit/a\\b",
        "/o/r/_edit/%5cx",
        "/o/r/_edit/%2fx",
        "/o/r/_edit/%252e",
        "/o/r/_edit/%3bx",
        "/o/r/_edit/%23x",
        "/o/r/_edit/a#b",
        "/o/r/_edit/x/.",
        "/o/r/_edit/%2Fx",
        "/o/%2e%2e/_edit/x",
        "/o/r/_edit/%3fx",
        "/o/r/_edit/%0ax",
        "/o/r/_edit/%1fx",
        "/o/r/_edit/%7Fx",
        "/o/r/_edit/",
        "/o/_edit/x",
        "/o/r/issues/1/comments",
        "/o/r/_EDIT/x",
    ],
)
def test_other_paths_never_match(path):
    assert not regex.fullmatch(url_pattern(EDIT, True), path)


def test_prefixes():
    assert spellings("/xwiki/bin/save/{s*}", "/w", ("", "/xwiki"), True) == [
        "/w/xwiki/xwiki/bin/save/{s*}",
        "/w/xwiki/bin/save/{s*}",
        "/w/bin/save/{s*}",
    ]
    assert spellings("/a/{x}", "", ("",), True) == ["/a/{x}"]
    assert spellings("/a/{x}", "", (), True) == ["/a/{x}"]
    # the profile has the prefix of this installation in its routes
    assert spellings("/app/a/{x}", "/app", ("",), True) == ["/app/app/a/{x}", "/app/a/{x}"]
    assert "/app/a/{x}" in spellings("/app/v1/a/{x}", "/app", ("", "/v1"), True)


def test_prefixes_in_another_case():
    assert "/a/{x}" in spellings("/XWiki/a/{x}", "", ("", "/xwiki"), False)
    assert "/a/{x}" not in spellings("/XWiki/a/{x}", "", ("", "/xwiki"), True)


@pytest.mark.parametrize(
    ("a", "b", "meet"),
    [
        ("/a/{x*}", "/a/b/c", True),
        ("/{x}/b", "/a/{y}", True),
        ("/f-{x}", "/{y}.txt", True),
        ("/{x*}/end", "/a/{y}/end", True),
        ("/a/b", "/a/c", False),
        ("/a/{x}", "/a/b/c", False),
        ("/a/{x*}", "/a", False),
        ("/f-{x}", "/g-{y}", False),
        ("/{x*}.md", "/a/b.txt", True),  # in doubt
    ],
)
def test_may_meet(a, b, meet):
    assert may_meet(a, b) is meet and may_meet(b, a) is meet


def test_hostile_routes_do_not_slow_the_comparison_down():
    start = time.monotonic()
    may_meet("/{a*}" * 100, "/{b*}/x" * 80)
    assert time.monotonic() - start < 1


# the offer


def profile(*paths, name="content", admin=(), kind="code", case_sensitive=True, prefixes=("",)):
    paths = paths or (EDIT, COMMENTS)
    return parse(
        answer(
            *(route(p, ["POST"], admin=p in admin) for p in paths),
            fields=[text_field(name, p, "POST", type=kind) for p in paths],
            matching={"case_sensitive": case_sensitive, "prefixes": list(prefixes)},
        )
    )


def offer(groups, *paths, at=EDIT, param="content", outer="", **kw):
    return make_offer(profile(*paths, **kw), outer, SITE, at, param, groups)


def test_offer_names_the_events_it_covers():
    edit = group("/o/r/_edit/a")
    found = offer([edit, group("/o/r/issues/1/comments"), group("/o/r/_edit/a", "other")])
    assert (found.urls, found.groups, found.refused) == ((url_pattern(EDIT, True),), (edit,), "")
    assert (found.type, found.also) == ("code", ())


def test_only_prefixes_in_use():
    found = offer([group("/app/o/r/_edit/a")], outer="/app")
    assert found.urls == (url_pattern("/app" + EDIT, True),)
    assert offer([group("/o/r/_edit/a")], outer="/app").refused  # another service of the site
    both = offer([group("/x/o/r/_edit/a"), group("/o/r/_edit/a")], prefixes=["", "/x"])
    assert len(both.urls) == 2 and len(both.groups) == 2


def test_the_reported_name_counts():
    named = group("/o/r/_edit/a", "a[0].content")
    found = offer([group("/o/r/_edit/a"), named], param="a[0].content")
    assert found.groups == (named,) and not found.refused
    assert conditions(SITE, found.param, found.urls) == {
        "hostName": [r"^app\.example\.com$"],
        "url": [url_pattern(EDIT, True)],
        "paramName": [r"^a\[0\]\.content$"],
    }


@pytest.mark.parametrize(
    ("groups", "paths", "kw", "says"),
    [
        (["/o/r/_edit/a"], [EDIT], {"admin": [EDIT]}, "admin"),
        (["/a/b"], ["/{a}/{b}"], {"at": "/{a}/{b}"}, "fixed part"),
        ([], [], {}, "No event"),
        (["/o/r/_edit/../a"], [], {}, "No event"),
        (["/o/r/_edit/a"], [COMMENTS], {}, "no such"),
        (["/o/r/_edit/a"], [], {"param": "title"}, "no such"),
        (["/o/r/_edit/a"], [EDIT], {"param": "password", "name": "password"}, "no such"),
        (["/a/x/y/b/z"], ["/a/{x*}/b/{y*}"], {"at": "/a/{x*}/b/{y*}"}, "more than one"),
        (["/a/b"], ["/a/{x}", "/a/admin"], {"at": "/a/{x}", "admin": ["/a/admin"]}, "admin route"),
        (
            ["/v1/x/save"],
            ["/v1/{x}/save", "/a/save"],
            {"at": "/v1/{x}/save", "admin": ["/a/save"], "prefixes": ["", "/v1"]},
            "admin route",
        ),
        (["/x/a/b"], ["/x/{a}/{b}"], {"at": "/x/{a}/{b}", "prefixes": ["", "/x"]}, "fixed part"),
        (["/app/a"], ["/app/{x*}"], {"at": "/app/{x*}", "outer": "/app"}, "fixed part"),
        (
            ["/app/v1/a"],
            ["/app/v1/{x*}"],
            {"at": "/app/v1/{x*}", "outer": "/app", "prefixes": ["", "/v1"]},
            "fixed part",
        ),
        (["/a/b/"], ["/a/{x}/", "/a/admin"], {"at": "/a/{x}/", "admin": ["/a/admin"]}, "admin route"),
        (["/a/b"], ["/a/{x}", "/a/admin/"], {"at": "/a/{x}", "admin": ["/a/admin/"]}, "admin route"),
        (["/app/a"], ["/v1/app/{x*}"], {"at": "/v1/app/{x*}", "outer": "/app", "prefixes": ["", "/v1"]}, "fixed part"),
        (["/v1/a"], ["/v1/v1/{x*}"], {"at": "/v1/v1/{x*}", "prefixes": ["", "/v1"]}, "fixed part"),
        (["/b/a"], ["/a/b/{x*}"], {"at": "/a/b/{x*}", "prefixes": ["", "/a", "/b"]}, "fixed part"),
        (
            ["/a/foo"],
            ["/a/{x}", "/v1/a/admin"],
            {"at": "/a/{x}", "admin": ["/v1/a/admin"], "prefixes": ["/v1"]},
            "admin route",
        ),
        (["/a/bc"], ["/a/{x}{y}"], {"at": "/a/{x}{y}"}, "next to each other"),
        (["/a/b-c-d"], ["/a/{x}-{y}-{z}"], {"at": "/a/{x}-{y}-{z}"}, "too many placeholders"),
        (["/o/r/_edit/a"], [], {"param": "a\u202eb.content"}, "cannot be shown"),
        (["/o/r/_edit/a"], [], {"param": "a" * 200 + ".content"}, "cannot be shown"),
    ],
)
def test_not_offered(groups, paths, kw, says):
    param = kw.get("param", "content")
    found = offer([group(path, param) for path in groups], *paths, **kw)
    assert says in found.refused


def test_two_separate_placeholders_are_offered():
    assert offer([group("/a/b-c")], "/a/{x}-{y}", at="/a/{x}-{y}").urls


def test_no_offer_without_time():
    for seconds in (0, -1):
        found = make_offer(profile(), "", SITE, EDIT, "content", [group("/o/r/_edit/a")], seconds)
        assert "too long" in found.refused and not found.urls


def test_events_of_another_host_name_do_not_count():
    assert offer([group("/o/r/_edit/a", http_host="")]).refused
    assert offer([group("/o/r/_edit/a", http_host="b.example.com")]).refused


def test_an_admin_route_counts_whatever_its_fields_are():
    value = answer(
        route("/{a}/{b}/settings", ["POST"]),
        route("/admin/{x}/settings", ["POST"], admin=True),
        fields=[text_field("content", "/{a}/{b}/settings", "POST")],
    )
    found = make_offer(parse(value), "", SITE, "/{a}/{b}/settings", "content", [group("/o/r/settings")])
    assert "admin route" in found.refused


@pytest.mark.parametrize("types", [("code", "text"), ("text", "code")])
def test_the_most_dangerous_type_counts(types):
    fields = [text_field("content", EDIT, m, type=t) for m, t in zip(("POST", "PUT"), types, strict=True)]
    value = parse(answer(route(EDIT, ["POST", "PUT"]), fields=fields))
    assert make_offer(value, "", SITE, EDIT, "content", [group("/o/r/_edit/a")]).type == "code"


def test_other_routes_are_named():
    paths = ("/org/{org}/settings", "/{user}/{repo}/settings", "/api/x")
    found = offer(
        [group("/org/a/settings", "description")], *paths, at=paths[0], param="description", name="description"
    )
    assert found.also == (paths[1],) and not found.refused


def test_prefixes_count_for_other_routes_too():
    paths = ("/{a}/{b}/edit", "/users/edit")
    found = offer([group("/x/y/edit")], *paths, at=paths[0], prefixes=["", "/app"])
    assert found.also == (paths[1],)  # /app/users/edit


# in the policy


@pytest.mark.parametrize(
    ("rules", "seen", "expected"),
    [
        (["Any"], [], "Any"),
        (["Any", "b.example.com"], [], "Any"),
        (["*.example.com", SITE], ["*.example.com"], SITE),
        (["*.example.com"], ["Any"], "*.example.com"),
        (["*.com", "*.example.com"], ["*.example.com"], "*.example.com"),
        (["*.com", "*.example.com"], ["Any"], "*.example.com"),  # the longer one decides in the agent
        ([SITE, SITE + "/api"], [], None),
        (["*.example.com/api"], [], None),
        (["*/api"], [], None),
        (["/api"], [], None),
        ([SITE + ":8443"], [], None),
        ([SITE + ":8443/api"], [], None),
        (["https://" + SITE + "/api"], [], None),
        (["https://" + SITE], [], None),
        (["https://" + SITE + "/a://b"], [], None),
        ([SITE + "/a://b"], [], None),
        (["Any", "*"], ["*"], None),
        (["https://*.example.com"], [], None),
        (["https://*"], [], None),
        (["https://b.example.com"], [], "Any"),
        (["https://b.example.com/api", "b.example.com:8443"], [], "Any"),
    ],
)
def test_deciding_rule(rules, seen, expected):
    assert deciding_rule(rules, SITE, seen) == expected


def exc(name="e", action="skip", hosts=("Any",), site=SITE, param="content", urls=None, **more):
    urls = [url_pattern(EDIT, True)] if urls is None else urls
    return PolicyException(name, action, "", {**conditions(site, param, urls), **more}, list(hosts))


def test_active_needs_the_same_conditions():
    wanted = conditions(SITE, "content", [url_pattern(EDIT, True)])
    wide = exc(urls=[url_pattern(COMMENTS, True), url_pattern(EDIT, True)])
    assert active(wanted, "Any", [exc()]) and active(wanted, "Any", [wide])
    others = [
        exc(action="accept"),
        exc(sourceIp=["192.0.2.1"]),
        exc(urls=[url_pattern(COMMENTS, True)]),
        exc(param="other"),
        exc(site="b.example.com"),
    ]
    assert active(wanted, "Any", others) is None


def test_active_only_where_the_agent_reads_it():
    wanted = conditions(SITE, "content", [url_pattern(EDIT, True)])
    own = PolicyException("own", "accept", "", {"url": ["/x"]}, [SITE])
    assert active(wanted, SITE, [exc()])
    assert active(wanted, SITE, [exc(), own]) is None
    assert active(wanted, SITE, [exc(hosts=["Any", SITE]), own])
    assert active(wanted, SITE, [exc(hosts=[])]) is None


def test_from_profile_knows_its_own():
    by_hand = exc("hand", urls=["^/o/r/_edit/.*$"])
    ours, folded = exc("ours"), exc("folded", urls=[url_pattern(EDIT, False)])
    any_name = exc("any")
    any_name.conditions["paramName"] = [".*"]
    assert from_profile(SITE, [by_hand, any_name, ours, exc("b", site="b.example.com"), folded]) == [ours, folded]


def test_gone():
    assert not is_gone(exc(), profile(), "") and not is_gone(exc(), profile(case_sensitive=False), "")
    assert not is_gone(exc(param="a[0].content"), profile(), "")
    assert is_gone(exc(), profile(COMMENTS), "") and is_gone(exc(), profile(name="body"), "")
    assert is_gone(exc(), profile(admin=[EDIT]), "")
    two = exc(urls=[url_pattern(EDIT, True), url_pattern("/x" + EDIT, True)])
    assert not is_gone(two, profile(prefixes=["", "/x"]), "") and is_gone(two, profile(), "")


def test_not_called_gone_without_time_to_tell():
    assert not is_gone(exc(), profile(COMMENTS), "", deadline=time.monotonic() - 1)
    assert is_gone(exc(), profile(COMMENTS), "", deadline=time.monotonic() + 60)
