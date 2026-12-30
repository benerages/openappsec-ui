import re
import time
from dataclasses import replace
from datetime import datetime

import pytest

from oas_waf_control.events import Event
from oas_waf_control.exception_builder import (
    FIELDS,
    REGEX_KEYS,
    allows_whole_request,
    build_exception,
    covering,
    default_action,
    every_spelling,
    matches,
    one_spelling,
    path_readings,
    regex_literal,
    validate_conditions,
)
from oas_waf_control.policy import PolicyException

NOW = datetime(2026, 12, 14, 9, 12, 0)


@pytest.fixture
def ev():
    return Event(
        ref_id="11111111-2222-3333-4444-555555555555",
        event_time="2026-12-13T21:44:34.718",
        host="app.example.com",
        http_host="app.example.com",
        method="GET",
        path="/search.php",
        query="q=test&id=1%27%20OR%201=1--",
        source_ip="192.0.2.7",
        incident_type="SQL Injection",
        severity="Critical",
        action="Prevent",
        confidence="Very High",
        matched_location="url parameter",
        matched_parameter="id",
        matched_sample="1' or 1=1--",
        raw="{}",
    )


def _value(ev, key):
    getter = {k: g for k, _label, g in FIELDS}[key]
    return getter(ev)


def test_fields_order_and_labels():
    assert [(k, label) for k, label, _ in FIELDS] == [
        ("hostName", "Site"),
        ("url", "Path"),
        ("paramName", "Parameter"),
        ("paramValue", "Value"),
        ("protectionName", "Rule"),
        ("sourceIp", "Address"),
        ("countryCode", "Country"),
    ]


def test_build_selected_only(ev):
    x = build_exception(ev, {"hostName", "url", "paramName"}, "skip", "FP search", NOW)
    assert set(x.conditions) == {"hostName", "url", "paramName"}
    assert x.hosts == ["app.example.com"]
    assert x.action == "skip"
    assert x.comment == "FP search"


def test_regex_keys_escaped(ev):
    keys = {k for k, _l, _g in FIELDS}
    ev = replace(ev, signature="base-env")
    x = build_exception(ev, keys, "skip", "", NOW)
    for k in REGEX_KEYS:
        v = _value(ev, k)
        assert x.conditions[k] == ["^" + regex_literal(v) + "$"]
        assert re.fullmatch(x.conditions[k][0], v)


def test_non_regex_keys_verbatim(ev):
    keys = {k for k, _l, _g in FIELDS} - REGEX_KEYS
    ev = replace(ev, country="CH")
    x = build_exception(ev, keys, "accept", "", NOW)
    for k in keys:
        assert x.conditions[k] == [_value(ev, k)]


def test_regex_literal_escapes_only_metacharacters():
    assert regex_literal("/search.php") == r"/search\.php"
    assert regex_literal("a+b*(c)?[d]{e}|f^g$h\\i") == r"a\+b\*\(c\)\?\[d\]\{e\}\|f\^g\$h\\i"
    # characters the agent takes literally stay as they are
    assert regex_literal("1' or 1=1--") == "1' or 1=1--"


def test_name_slug(ev):
    x = build_exception(ev, {"url"}, "accept", "", NOW)
    assert x.name == "ui-20261214-091200-sql-injection"


def test_name_is_limited(ev):
    ev = replace(ev, incident_type="Cross Site Scripting / Very Long <Type> Name With Many Words Here")
    x = build_exception(ev, {"url"}, "accept", "", NOW)
    assert len(x.name) <= 60
    assert re.fullmatch(r"[a-z0-9-]+", x.name)
    assert not x.name.endswith("-")


def test_name_taken_gets_counter(ev):
    x = build_exception(
        ev, {"url"}, "accept", "", NOW, taken={"ui-20261214-091200-sql-injection", "ui-20261214-091200-sql-injection-2"}
    )
    assert x.name == "ui-20261214-091200-sql-injection-3"


def test_name_taken_stays_limited(ev):
    ev = replace(ev, incident_type="Cross Site Scripting / Very Long <Type> Name With Many Words Here")
    first = build_exception(ev, {"url"}, "accept", "", NOW)
    x = build_exception(ev, {"url"}, "accept", "", NOW, taken={first.name})
    assert x.name != first.name and len(x.name) <= 60 and x.name.endswith("-2")


def test_name_without_incident(ev):
    ev = replace(ev, incident_type="")
    x = build_exception(ev, {"url"}, "accept", "", NOW)
    assert x.name == "ui-20261214-091200-event"


def test_any_host(ev):
    ev = replace(ev, host="")
    x = build_exception(ev, {"url"}, "accept", "", NOW)
    assert x.hosts == ["Any"]


def test_empty_values_skipped(ev):
    ev = replace(ev, matched_parameter="", matched_sample="")
    x = build_exception(ev, {"url", "paramName", "paramValue"}, "accept", "", NOW)
    assert set(x.conditions) == {"url"}


def test_unknown_key_rejected(ev):
    with pytest.raises(ValueError):
        build_exception(ev, {"url", "color"}, "accept", "", NOW)


def test_action_must_be_offered(ev):
    for bad in ("bogus", "", "Skip"):
        with pytest.raises(ValueError):
            build_exception(ev, {"url"}, bad, "", NOW)
    assert build_exception(ev, {"url"}, "suppressLog", "", NOW).action == "suppressLog"


def test_nothing_selected_rejected(ev):
    with pytest.raises(ValueError):
        build_exception(ev, set(), "accept", "", NOW)


def test_validate_conditions_ok():
    assert validate_conditions(
        {"url": ["^/api/containers/[0-9a-f]+/logs/stream$"], "sourceIp": ["192.0.2.0/24"], "paramName": []}
    ) == {"url": ["^/api/containers/[0-9a-f]+/logs/stream$"], "sourceIp": ["192.0.2.0/24"]}


def test_validate_bad_ip():
    with pytest.raises(ValueError, match="192.0.2.300"):
        validate_conditions({"sourceIp": ["192.0.2.300"]})


def test_validate_an_address_with_a_zone():
    with pytest.raises(ValueError, match="not an IP address"):  # it means something on one machine only
        validate_conditions({"sourceIp": ["fe80::1%eth0"]})


def test_validate_bad_regex():
    with pytest.raises(ValueError, match=r"\^\(/x\$"):
        validate_conditions({"url": ["^(/x$"]})


def test_validate_empty():
    with pytest.raises(ValueError, match="Enter at least one value."):
        validate_conditions({"url": ["", "  "]})


def test_validate_drops_blank_lines():
    assert validate_conditions({"url": ["^/a$", "", "  ", "^/b$"]}) == {"url": ["^/a$", "^/b$"]}


def test_validate_unknown_key():
    with pytest.raises(ValueError, match="unknown"):
        validate_conditions({"cookie": ["x"]})


def test_validate_keeps_regex_whitespace_and_trims_addresses():
    assert validate_conditions({"paramValue": [" admin ", "  "], "sourceIp": [" 192.0.2.1 "]}) == {
        "paramValue": [" admin "],
        "sourceIp": ["192.0.2.1"],
    }


def _exc(conditions, hosts=("app.example.com",)):
    from oas_waf_control.policy import PolicyException

    return PolicyException("x", "accept", "", conditions, list(hosts))


def test_matches_built_exception(ev):
    keys = {k for k, _l, _g in FIELDS}
    x = build_exception(ev, keys, "skip", "", NOW)
    assert matches(ev, x)
    assert covering(ev, [x]) == [x.name]


def test_matches_needs_all_keys_any_value(ev):
    assert matches(ev, _exc({"url": ["^/other$", r"^/search\.php$"], "paramName": ["id"]}))
    assert not matches(ev, _exc({"url": [r"^/search\.php$"], "paramName": ["q"]}))
    assert not matches(ev, _exc({"url": ["/sea"]}))  # whole value, as the agent does


def test_matches_rule_attachment(ev):
    assert matches(ev, _exc({"url": ["/search.php"]}, hosts=["Any"]))
    assert not matches(ev, _exc({"url": ["/search.php"]}, hosts=["shop.example.com"]))
    assert not matches(ev, _exc({"url": ["/search.php"]}, hosts=[]))


def test_matches_source_network(ev):
    assert matches(ev, _exc({"sourceIp": ["192.0.2.0/24"]}))
    assert not matches(ev, _exc({"sourceIp": ["198.51.100.0/24"]}))


def test_matches_unknown_key_or_bad_regex_is_no_match(ev):
    assert not matches(ev, _exc({"url": ["/search.php"], "countryCode": ["CH"]}))
    assert not matches(ev, _exc({"url": ["^(/search"]}))
    assert not matches(ev, _exc({}))


def test_matching_time_is_bounded(ev):
    import time

    slow = replace(ev, path="/" + "a" * 60 + "!")
    started = time.monotonic()
    assert not matches(slow, _exc({"url": ["^/(a|aa)+$"]}))
    assert time.monotonic() - started < 2


def test_budget_bounds_total_matching(ev):
    import time

    from oas_waf_control.exception_builder import MatchBudget

    slow = replace(ev, path="/" + "a" * 60 + "!")
    costly = [_exc({"url": [f"^/(a|aa{'a' * i})+$" for i in range(10)]})]
    budget = MatchBudget(0.2)
    started = time.monotonic()
    for _ in range(50):
        covering(slow, costly, budget)
    assert time.monotonic() - started < 1
    assert budget.exhausted
    # once the budget is spent nothing more is checked, so nothing is marked
    assert covering(ev, [_exc({"url": [r"^/search\.php$"]})], budget) == []
    assert covering(ev, [_exc({"url": [r"^/search\.php$"]})], MatchBudget(1)) == ["x"]


def test_budget_expiring_mid_loop_stops_compiling(ev, monkeypatch):
    from oas_waf_control import exception_builder
    from oas_waf_control.exception_builder import MatchBudget

    class TwoChecks(MatchBudget):
        """Has time for two checks, then none."""

        def __init__(self):
            self.calls = 0

        def remaining(self):
            self.calls += 1
            return 1.0 if self.calls <= 2 else 0.0

    compiled = []
    real = exception_builder._compiled.__wrapped__
    monkeypatch.setattr(exception_builder, "_compiled", lambda p: compiled.append(p) or real(p))
    patterns = [f"^/nope{i}$" for i in range(100)]
    assert not matches(ev, _exc({"url": patterns}), TwoChecks())
    assert len(compiled) <= 2
    ips = [f"198.51.100.{i}" for i in range(100)] + ["192.0.2.7"]
    assert not matches(ev, _exc({"sourceIp": ips}), TwoChecks())  # out of time before the matching one


def test_single_pattern_timeout_marks_check_incomplete(ev):
    from oas_waf_control.exception_builder import MatchBudget

    slow = replace(ev, path="/" + "a" * 60 + "!")
    budget = MatchBudget(10)
    assert covering(slow, [_exc({"url": ["^/(a|aa)+$"]})], budget) == []
    assert not budget.exhausted
    assert budget.incomplete  # the pattern could not be decided


def test_clean_check_is_complete(ev):
    from oas_waf_control.exception_builder import MatchBudget

    budget = MatchBudget(10)
    covering(ev, [_exc({"url": ["^/nothing$"]})], budget)
    assert not budget.incomplete


def test_default_action_skip_with_parameter(ev):
    assert default_action(ev, {"hostName", "url", "paramName"}) == "skip"


def test_default_action_allow_without_parameter(ev):
    assert default_action(ev, {"hostName", "url"}) == "accept"
    assert default_action(replace(ev, matched_parameter=""), {"hostName", "url", "paramName"}) == "accept"


@pytest.mark.parametrize("action", ["skip", "drop"])
def test_build_exception_accepts_skip_and_drop(ev, action):
    exc = build_exception(ev, {"url", "paramName"}, action, "c", NOW)
    assert exc.action == action


def test_allows_whole_request():
    from oas_waf_control.policy import PolicyException

    def exc(action, **conditions):
        return PolicyException("x", action, "", conditions, ["Any"])

    assert allows_whole_request(exc("accept", paramName=["^id$"]))
    assert allows_whole_request(exc("accept", url=["^/a$"], paramValue=["x"]))
    assert allows_whole_request(exc("accept", url=["^/a$"], paramLocation=["cookie"]))
    assert not allows_whole_request(exc("accept", url=["^/a$"]))
    assert not allows_whole_request(exc("skip", paramName=["^id$"]))


def test_drop_that_would_block_the_ui():
    from oas_waf_control.exception_builder import blocks_ui
    from oas_waf_control.policy import PolicyException

    def exc(action, hosts, **conditions):
        return PolicyException("x", action, "", conditions, hosts)

    ui = "appsec.example.com"
    assert blocks_ui(exc("drop", ["Any"], url=["^/search$"]), ui)
    assert blocks_ui(exc("drop", [ui], paramName=["^id$"]), ui)
    assert blocks_ui(exc("drop", ["Any"], hostName=["^appsec\\.example\\.com$"]), ui)
    assert not blocks_ui(exc("drop", ["Any"], hostName=["^app\\.example\\.com$"]), ui)
    assert not blocks_ui(exc("drop", ["app.example.com"], url=["^/search$"]), ui)
    assert not blocks_ui(exc("accept", ["Any"], url=["^/search$"]), ui)


def test_default_condition_text(ev):
    from oas_waf_control.exception_builder import default_condition_text

    assert default_condition_text(ev, "url") == r"^/search\.php$"
    assert default_condition_text(ev, "sourceIp") == "192.0.2.7"
    assert default_condition_text(replace(ev, matched_parameter=""), "paramName") == ""
    with pytest.raises(ValueError, match="unknown"):
        default_condition_text(ev, "nope")


def test_build_exception_with_overrides(ev):
    x = build_exception(
        ev,
        {"hostName", "url", "paramName"},
        "skip",
        "gitea",
        NOW,
        overrides={"url": [r"^/org/repo/_edit/.*$"], "paramName": ["^content$", "^title$"], "sourceIp": ["bad-ip"]},
    )
    assert x.conditions == {
        "hostName": [r"^app\.example\.com$"],
        "url": [r"^/org/repo/_edit/.*$"],
        "paramName": ["^content$", "^title$"],
    }


def test_build_exception_rejects_empty_or_invalid_override(ev):
    with pytest.raises(ValueError, match="Path is ticked but has no value"):
        build_exception(ev, {"url"}, "accept", "", NOW, overrides={"url": ["", "  "]})
    with pytest.raises(ValueError, match="not a valid regular expression"):
        build_exception(ev, {"url"}, "accept", "", NOW, overrides={"url": ["^(/bad$"]})
    with pytest.raises(ValueError, match="not an IP address"):
        build_exception(ev, {"sourceIp"}, "accept", "", NOW, overrides={"sourceIp": ["999.0.0.1"]})


def test_suggest_url_patterns_none_for_single_or_root_path(ev):
    from oas_waf_control.exception_builder import suggest_url_patterns

    assert suggest_url_patterns(ev, [(ev.path, 3)]) == []
    assert suggest_url_patterns(replace(ev, path="/"), [("/", 2), ("/other", 1)]) == []
    assert suggest_url_patterns(replace(ev, path=""), [("/a", 1), ("/b", 1)]) == []


def test_suggest_url_patterns_segment_wildcards(ev):
    from oas_waf_control.exception_builder import suggest_url_patterns

    # Hex container IDs
    e_hex = replace(ev, path="/api/containers/0123456789abcdef/logs/stream")
    sugs = suggest_url_patterns(
        e_hex,
        [
            ("/api/containers/0123456789abcdef/logs/stream", 2),
            ("/api/containers/fedcba9876543210/logs/stream", 3),
            ("/api/users/42/profile/avatar", 1),  # unrelated same-depth path must not pollute cohort
        ],
    )
    assert sugs[0].value == r"^/api/containers/[0-9a-f]+/logs/stream$"
    assert sugs[0].matched_count == 2
    assert sugs[0].event_count == 5
    assert not sugs[0].broad
    assert "<hex ID>" in sugs[0].explanation

    # Numeric IDs
    e_num = replace(ev, path="/projects/12/issues/45")
    sugs_num = suggest_url_patterns(e_num, [("/projects/12/issues/45", 1), ("/projects/12/issues/89", 2)])
    assert [s.value for s in sugs_num] == [r"^/projects/12/issues/[0-9]+$"]

    # UUIDs
    e_uuid = replace(ev, path="/items/11111111-2222-3333-4444-555555555555/edit")
    sugs_uuid = suggest_url_patterns(
        e_uuid,
        [
            (e_uuid.path, 1),
            ("/items/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/edit", 1),
        ],
    )
    assert [s.value for s in sugs_uuid] == [r"^/items/[0-9a-fA-F-]+/edit$"]


def test_regex_literal_escapes_line_breaks(ev):
    from oas_waf_control.exception_builder import default_condition_text, suggest_param_patterns

    assert regex_literal("first\nsecond\rthird\x0bfourth") == r"first\nsecond\rthird\x0bfourth"
    sample_ev = replace(ev, matched_sample="first\nsecond")
    text = default_condition_text(sample_ev, "paramValue")
    assert text == r"^first\nsecond$"
    assert "\n" not in text
    assert re.fullmatch(text, "first\nsecond")

    param_ev = replace(ev, matched_parameter="a|b", path="/form")
    (found,) = suggest_param_patterns(param_ev, [("a|b", 1), ("a\nb", 1), ("other", 1)])
    assert found.value.split("\n") == [r"^a\|b$", "^other$"]  # one name in each line


def test_a_masked_path_gives_a_pattern(ev):
    """The agent writes *** where a path has a credential, and compares the exception with the path as it came."""
    from oas_waf_control.exception_builder import default_condition_text, suggest_url_patterns

    masked = replace(ev, path="/a.b/x;token=***/list")
    text = default_condition_text(masked, "url")
    assert text == "^/a\\.b/x;token=[^/]*/list$\n^/a\\.b/x$"  # what follows a ; is a parameter for some servers
    exc = build_exception(masked, {"url"}, "accept", "", NOW)
    assert exc.conditions == {"url": text.split("\n")}
    assert matches(masked, exc) and matches(replace(ev, path="/a.b/x;token=1234/list"), exc)
    assert not matches(replace(ev, path="/a.b/x;token=1234/more/list"), exc)
    # only the path is masked this way: in a value the stars can be what the client sent
    assert default_condition_text(replace(ev, matched_sample="a***"), "paramValue") == r"^a\*\*\*$"

    paths = [(masked.path, 1), ("/a.b/x;token=***/other", 1), ("/a.b/x;token=***/deep/er", 1)]
    assert [s.value for s in suggest_url_patterns(masked, paths)] == [
        r"^/a\.b/x;token=[^/]*/[^/]+$",
        r"^/a\.b/x;token=[^/]*/.*$",
    ]


def test_suggest_url_patterns_variable_depth_prefixes(ev):
    from oas_waf_control.exception_builder import suggest_url_patterns

    e_git = replace(
        ev,
        host="git.example.com",
        http_host="git.example.com",
        path="/acme/infra/_edit/main/proxy/nginx/compose.yaml",
        matched_parameter="content",
    )
    paths = [
        ("/acme/infra/_edit/main/proxy/nginx/compose.yaml", 2),
        ("/acme/infra/_edit/main/proxy/nginx/nginx-image/Dockerfile", 1),
        ("/acme/infra/_new/main/proxy/nginx", 1),
    ]
    sugs = suggest_url_patterns(e_git, paths)
    assert [s.value for s in sugs] == [
        r"^/acme/infra/_edit/main/proxy/nginx/.*$",
        r"^/acme/infra/.*$",
    ]
    assert sugs[0].matched_count == 2 and sugs[0].event_count == 3 and not sugs[0].broad
    assert sugs[1].matched_count == 3 and sugs[1].event_count == 4 and not sugs[1].broad
    assert "git.example.com" in sugs[1].explanation and "content" in sugs[1].explanation
    # Every suggested pattern matches the event's own path as a whole-value regex.
    for s in sugs:
        assert re.fullmatch(s.value, e_git.path)


def test_suggest_url_patterns_never_suggests_root_wildcard_and_flags_broad(ev):
    from oas_waf_control.exception_builder import suggest_url_patterns

    e1 = replace(ev, path="/a/one")
    sugs = suggest_url_patterns(e1, [("/a/one", 1), ("/b/two", 1)])
    assert sugs == []

    sugs2 = suggest_url_patterns(e1, [("/a/one", 1), ("/a/sub/two", 1)])
    assert [s.value for s in sugs2] == [r"^/a/.*$"]
    assert sugs2[0].broad
    assert "Broad pattern" in sugs2[0].explanation


def test_suggest_param_patterns(ev):
    from oas_waf_control.exception_builder import suggest_param_patterns

    e_tree = replace(ev, path="/org/repo/tree-view/branch/main/", matched_parameter="sub_path")
    assert suggest_param_patterns(e_tree, [("sub_path", 2)]) == []
    sugs = suggest_param_patterns(e_tree, [("sub_path", 2), ("tree_path", 3)])
    assert len(sugs) == 1
    assert sugs[0].field == "paramName"
    assert sugs[0].value == "^sub_path$\n^tree_path$"
    assert sugs[0].matched_count == 2 and sugs[0].event_count == 5
    # Too many distinct parameters -> do not suggest
    many = [(f"p{i}", 1) for i in range(6)]
    assert suggest_param_patterns(e_tree, many) == []


def test_suggestions_for_very_deep_paths_are_quick(ev):
    """The short form asks for them whenever an event is opened; the paths come from outside."""
    from oas_waf_control.exception_builder import suggest_url_patterns

    deep = "/" + "a/" * 2000
    started = time.monotonic()
    suggestions = suggest_url_patterns(replace(ev, path=deep + "x"), [(deep + "x", 1), (deep + "y/z", 1), ("/a/b", 2)])
    assert time.monotonic() - started < 1.5
    values = [s.value for s in suggestions]
    assert values == ["^" + deep + ".*$", "^/a/.*$"]


def test_every_way_to_write_a_host_name():
    """nginx serves all of these as app.example.com, and the agent compares the header as it was sent."""
    pattern = every_spelling("app.example.com")
    assert one_spelling(pattern) == r"^app\.example\.com$"
    assert one_spelling(r"(?i)^(a|b)\.?(:[0-9]*)?$") == r"(?i)^(a|b)\.?(:[0-9]*)?$"
    found = re.compile(pattern)
    for host in (
        "app.example.com",
        "app.example.com:443",
        "APP.Example.com",
        "app.example.com.",
        "app.example.com.:443",
        "app.example.com:",
        "app.example.com.:",
    ):
        assert found.fullmatch(host), host
    for host in ("xapp.example.com", "app.example.com.evil.example", "appXexample.com", "app.example.com:443x"):
        assert not found.fullmatch(host), host


def test_an_event_without_a_host_name_is_not_covered_by_a_host_condition(ev):
    event = replace(ev, http_host="")
    for pattern in (r"^app\.example\.com$", ".*"):
        exc = PolicyException("x", "accept", "", {"hostName": [pattern]}, [event.host])
        assert not matches(event, exc)


# --- what the agent reads ------------------------------------------------------------------
@pytest.mark.parametrize("action", ["accept", "drop", "suppressLog", "skip"])
def test_all_fields_and_values_count(ev, action):
    fields = {"hostName", "url", "sourceIp", "paramName"}
    exc = build_exception(ev, fields, action, "", NOW, overrides={"url": ["^/a$", "^/b$", r"^/search\.php$"]})
    assert set(exc.conditions) == fields and len(exc.conditions["url"]) == 3
    assert matches(ev, exc) and not matches(replace(ev, source_ip="192.0.2.8"), exc)
    assert not matches(replace(ev, path="/c"), exc)


def test_the_rule_that_was_the_reason(ev):
    """Skip then ignores only this rule; the rest of the request is still inspected."""
    found = replace(ev, signature="base-env", matched_parameter="", matched_sample="", path="/docs/.env")
    fields = {"hostName", "url", "protectionName"}
    assert default_action(found, fields) == "skip" and default_action(found, {"hostName", "url"}) == "accept"
    exc = build_exception(found, fields, "skip", "", NOW)
    assert exc.conditions["protectionName"] == ["^base-env$"]
    assert matches(found, exc) and not matches(replace(found, signature="base-git"), exc)
    assert not matches(replace(found, signature=""), exc)


def test_a_country(ev):
    found = replace(ev, country="CH")
    exc = build_exception(found, {"countryCode", "hostName"}, "accept", "", NOW)
    assert exc.conditions["countryCode"] == ["CH"]
    assert matches(found, exc) and not matches(replace(found, country="FR"), exc) and not matches(ev, exc)
    assert validate_conditions({"countryCode": ["de", "XK"]}) == {"countryCode": ["DE", "XK"]}
    for wrong in ("UK", "Switzerland", "C"):
        with pytest.raises(ValueError, match="country code"):
            validate_conditions({"countryCode": [wrong]})


def test_a_pattern_the_agent_refuses_is_not_saved(ev):
    """The agent would refuse the whole policy with it."""
    for key in ("url", "hostName", "paramName", "paramValue", "protectionName"):
        with pytest.raises(ValueError, match="looks ahead"):
            validate_conditions({key: ["^(?!a).*$"]})


@pytest.mark.parametrize(
    ("path", "readings"),
    [
        ("/open/a", ["/open/a"]),
        ("/open;x/admin", ["/open;x/admin", "/open"]),
        ("/open;x=1", ["/open"]),
        ("/open;x", ["/open;x"]),
        ("/open/a%3Bb/c", ["/open/a%3Bb/c", "/open/a"]),  # nginx decodes it, and the agent looks at that as well
        ("/open/a%3bx=1", ["/open/a%3bx=1", "/open/a"]),
        ("/open/a%3bb;c/d", ["/open/a%3bb;c/d", "/open/a%3bb", "/open/a"]),
        ("/open/a%3b%25", ["/open/a%3b%25", "/open/a"]),
        ("/open/a%3bb", ["/open/a%3bb"]),
        ("/open//a%23b%3Fc", ["/open//a%23b%3Fc"]),
        ("/open/../other", []),
        ("/open/%2e%2E/other", []),
        ("/open/..;v=1/other", []),
        ("/open/.", []),
        ("/open/report..pdf", ["/open/report..pdf"]),
        ("/.well-known/a", ["/.well-known/a"]),
    ],
)
def test_how_the_agent_reads_a_path(ev, path, readings):
    assert list(path_readings(path)) == readings
    exact = PolicyException("x", "accept", "", {"url": ["^" + regex_literal(path) + "$"]}, [ev.host])
    assert matches(replace(ev, path=path), exact) is (readings == [path])
    built = build_exception(replace(ev, path=path), {"url"}, "accept", "", NOW)
    assert matches(replace(ev, path=path), built) is bool(readings)
    assert matches(replace(ev, path=path), replace(exact, action="drop"))


def test_patterns_are_checked_by_the_module_that_matches_them():
    """A pattern is accepted exactly when the engine that marks covered events can read it."""
    from oas_waf_control import exception_builder
    from oas_waf_control.exception_builder import validate_conditions

    assert validate_conditions({"url": [r"^/\p{L}+$"]}) == {"url": [r"^/\p{L}+$"]}  # Python's re refuses \p
    assert exception_builder._compiled(r"^/\p{L}+$") is not None
    with pytest.raises(ValueError, match=r"not a valid regular expression: \^\(/bad\$"):
        validate_conditions({"url": ["^(/bad$"]})


def test_a_drop_on_the_wildcard_rule_that_decides_for_the_ui_blocks_it():
    from oas_waf_control.exception_builder import blocks_ui
    from oas_waf_control.policy import PolicyException

    def exc(hosts, **conditions):
        return PolicyException("x", "drop", "", conditions or {"url": ["^/a$"]}, hosts)

    ui = "ui.example.com"
    rules = ["Any", "*.example.com", "app.example.com"]
    assert blocks_ui(exc(["*.example.com"]), ui, rules)
    assert blocks_ui(exc(["*.example.com"]), ui)  # rules not known: every rule that stands for the UI
    assert not blocks_ui(exc(["*.example.com"], hostName=["^app\\.example\\.com$"]), ui, rules)
    assert not blocks_ui(exc(["*.example.org"]), ui, [*rules, "*.example.org"])
    # the UI's own rule decides, not the wildcard rule
    assert not blocks_ui(exc(["*.example.com"]), ui, [*rules, "UI.example.com"])
    assert blocks_ui(exc(["UI.example.com"]), ui, [*rules, "UI.example.com"])


def test_the_rule_that_decides_for_a_host():
    from oas_waf_control.policy import rule_for_host, rules_for_host

    rules = ["Any", "*.example.com", ".example.com", "app.example.com", "shop.*"]
    assert rule_for_host(rules, "app.example.com") == "app.example.com"
    assert rules_for_host(rules, "ui.example.com") == ["*.example.com"]  # one that fits it all leaves nothing over
    assert rule_for_host(rules, "ui.example.com") == "*.example.com"
    assert rule_for_host(rules, "shop.example.org") == "shop.*"
    assert rule_for_host(rules, "example.org") == "Any"


def test_the_rule_that_decides_is_the_one_of_the_agent():
    """First the exact name, then the longest wildcard, then the port, then the path (behaviour/policy.md)."""
    from oas_waf_control.policy import rule_for_host, rules_for_host

    rules = ["Any", "*.example.com", "*.shop.example.com"]
    assert rule_for_host(rules, "a.shop.example.com") == "*.shop.example.com"
    assert rule_for_host(rules, "b.example.com") == "*.example.com"
    rules = ["Any", "app.example.com", "https://app.example.com", "app.example.com/api/"]
    assert rule_for_host(rules, "app.example.com") == "https://app.example.com"
    # a rule for a part of the site does not decide for all of it, and may still concern it
    assert rule_for_host(["Any", "app.example.com/api/"], "app.example.com") == "Any"
    assert rules_for_host(["Any", "app.example.com/api/"], "app.example.com") == ["app.example.com/api/"]
    assert rule_for_host(["Any", "app.example.com:8080"], "app.example.com") == "Any"
    assert rules_for_host(["Any", "app.example.com:8080"], "app.example.com") == ["app.example.com:8080"]
    assert rule_for_host(["Any", "app.example.com:443"], "app.example.com") == "app.example.com:443"
    # names of every host
    assert rules_for_host(["Any", "/api", "*:8443", "*.example.com"], "a.example.com") == ["*.example.com"]
    assert set(rules_for_host(["Any", "/api", "*:8443"], "a.example.com")) == {"/api", "*:8443"}
    assert rule_for_host(["Any", "[2001:db8::1]"], "[2001:db8::1]") == "[2001:db8::1]"


@pytest.mark.parametrize(
    "rule", ["https://ui.example.com", "ui.example.com:443", "ui.example.com:8443", "ui.example.com/exceptions", "/exc"]
)
def test_a_drop_for_a_part_of_this_interface_is_one_too(rule):
    from oas_waf_control.exception_builder import blocks_ui

    exc = replace(_exc({"url": ["^/exceptions.*$"]}, hosts=[rule]), action="drop")
    assert blocks_ui(exc, "ui.example.com")
    assert blocks_ui(exc, "ui.example.com", ["Any", rule])


def test_many_patterns_are_compiled_once(ev):
    """Every event is compared with the same patterns in the same order, so a cache that is too small
    would never hold the next one."""
    from oas_waf_control.exception_builder import MatchBudget, _compiled

    many = [_exc({"url": [f"^/many/{n}$"]}, hosts=["Any"]) for n in range(3000)]
    before = _compiled.cache_info().misses
    for _event in range(2):
        covering(ev, many, MatchBudget(60))
    assert _compiled.cache_info().misses - before == 3000


def test_a_network_is_written_as_the_agent_reads_it(ev):
    def cleaned(value):
        return validate_conditions({"sourceIp": [value]})["sourceIp"]

    assert cleaned("198.51.100.0/255.255.255.0") == ["198.51.100.0/24"]
    assert cleaned("198.51.100.7/24") == ["198.51.100.0/24"] and cleaned("2001:db8::/32") == ["2001:db8::/32"]
    # the agent refuses one from the policy file, so the event stays open
    mask = PolicyException("n", "skip", "", {"sourceIp": ["192.0.2.0/255.255.255.0"]}, ["Any"])
    assert not matches(ev, mask)
    assert matches(ev, replace(mask, conditions={"sourceIp": ["192.0.2.0/24"]}))


def test_a_path_is_taken_apart_once_however_many_exceptions_there_are(ev, monkeypatch):
    """With 100,000 events and 50 exceptions most of the time went there."""
    from oas_waf_control import exception_builder as module

    taken = []
    real = module.unquote
    monkeypatch.setattr(module, "unquote", lambda *args: taken.append(args) or real(*args))
    many = [_exc({"url": [f"^/n/{n}$"]}, hosts=["Any"]) for n in range(50)]
    matcher = module.Matcher(many, module.MatchBudget(60))
    for n in range(20):
        matcher.covering(replace(ev, host="Any", path="/only-in-this-test", matched_sample=str(n)))
    assert len(taken) == 1


def test_events_of_one_group_ask_only_once_what_they_have_in_common(ev):
    from oas_waf_control.exception_builder import MatchBudget, Matcher

    many = [_exc({"url": [f"^/n/{n}$"], "sourceIp": ["192.0.2.1"]}, hosts=["Any"]) for n in range(50)]
    many.append(_exc({"url": ["^/same$"], "sourceIp": ["192.0.2.7"]}, hosts=["Any"]))
    matcher = Matcher(many, MatchBudget(60))
    asked = []
    real = matcher._condition
    matcher._condition = lambda *args: asked.append(args) or real(*args)
    found = [
        matcher.covering(replace(ev, host="Any", path="/same", source_ip=f"192.0.2.{n}", matched_sample=str(n)))
        for n in range(20)
    ]
    assert [len(f) for f in found] == [0] * 7 + [1] + [0] * 12
    assert len(asked) <= 51 + 20  # each exception for the path once, and then the address


def test_a_skip_covers_only_what_the_agent_leaves_out(ev):
    """Rules, countries and the request limit still count with it, unless it names the rule (behaviour/exceptions.md)."""
    from oas_waf_control.exception_builder import matches

    def exc(action, **conditions):
        return replace(_exc(conditions, hosts=["Any"]), action=action)

    found = replace(ev, host="Any", path="/.env", matched_parameter="", signature="base-env")
    whole, named = {"url": [r"^/\.env$"]}, {"url": [r"^/\.env$"], "protectionName": ["^base-env$"]}
    assert not matches(found, exc("skip", **whole))
    assert matches(found, exc("skip", **named))
    assert matches(found, exc("accept", **whole)) and matches(found, exc("drop", **whole))
    assert matches(replace(found, signature=""), exc("skip", **whole))
    for kind in ("Geo Filter", "Request Rate Limit", "Http limit violation"):
        assert not matches(replace(found, signature="", incident_type=kind), exc("skip", **whole)), kind
