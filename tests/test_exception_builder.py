import re
import time
from dataclasses import replace
from datetime import datetime

import pytest

from openappsec_ui.events import Event
from openappsec_ui.exception_builder import (
    FIELDS,
    REGEX_KEYS,
    allows_whole_request,
    build_exception,
    covering,
    default_action,
    matches,
    regex_literal,
    validate_conditions,
)
from openappsec_ui.policy import PolicyException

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
        ("hostName", "Host"),
        ("url", "URL"),
        ("paramName", "Parameter"),
        ("paramValue", "Value"),
        ("sourceIp", "Source IP"),
    ]


def test_build_selected_only(ev):
    x = build_exception(ev, {"hostName", "url", "paramName"}, "skip", "FP search", NOW)
    assert set(x.conditions) == {"hostName", "url", "paramName"}
    assert x.hosts == ["app.example.com"]
    assert x.action == "skip"
    assert x.comment == "FP search"


def test_regex_keys_escaped(ev):
    keys = {k for k, _l, _g in FIELDS}
    x = build_exception(ev, keys, "skip", "", NOW)
    for k in REGEX_KEYS:
        v = _value(ev, k)
        assert x.conditions[k] == ["^" + regex_literal(v) + "$"]
        assert re.fullmatch(x.conditions[k][0], v)


def test_non_regex_keys_verbatim(ev):
    keys = {k for k, _l, _g in FIELDS} - REGEX_KEYS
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
        build_exception(ev, {"url", "countryCode"}, "accept", "", NOW)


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
    from openappsec_ui.policy import PolicyException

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

    from openappsec_ui.exception_builder import MatchBudget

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
    from openappsec_ui import exception_builder
    from openappsec_ui.exception_builder import MatchBudget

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
    from openappsec_ui.exception_builder import MatchBudget

    slow = replace(ev, path="/" + "a" * 60 + "!")
    budget = MatchBudget(10)
    assert covering(slow, [_exc({"url": ["^/(a|aa)+$"]})], budget) == []
    assert not budget.exhausted
    assert budget.incomplete  # the pattern could not be decided


def test_clean_check_is_complete(ev):
    from openappsec_ui.exception_builder import MatchBudget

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
    from openappsec_ui.policy import PolicyException

    def exc(action, **conditions):
        return PolicyException("x", action, "", conditions, ["Any"])

    assert allows_whole_request(exc("accept", paramName=["^id$"]))
    assert allows_whole_request(exc("accept", url=["^/a$"], paramValue=["x"]))
    assert not allows_whole_request(exc("accept", url=["^/a$"]))
    assert not allows_whole_request(exc("skip", paramName=["^id$"]))


def test_drop_that_would_block_the_ui():
    from openappsec_ui.exception_builder import blocks_ui
    from openappsec_ui.policy import PolicyException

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
    from openappsec_ui.exception_builder import default_condition_text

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
    with pytest.raises(ValueError, match="URL is checked but has no value"):
        build_exception(ev, {"url"}, "accept", "", NOW, overrides={"url": ["", "  "]})
    with pytest.raises(ValueError, match="not a valid regular expression"):
        build_exception(ev, {"url"}, "accept", "", NOW, overrides={"url": ["^(/bad$"]})
    with pytest.raises(ValueError, match="not an IP address"):
        build_exception(ev, {"sourceIp"}, "accept", "", NOW, overrides={"sourceIp": ["999.0.0.1"]})


def test_suggest_url_patterns_none_for_single_or_root_path(ev):
    from openappsec_ui.exception_builder import suggest_url_patterns

    assert suggest_url_patterns(ev, [(ev.path, 3)]) == []
    assert suggest_url_patterns(replace(ev, path="/"), [("/", 2), ("/other", 1)]) == []
    assert suggest_url_patterns(replace(ev, path=""), [("/a", 1), ("/b", 1)]) == []


def test_suggest_url_patterns_segment_wildcards(ev):
    from openappsec_ui.exception_builder import suggest_url_patterns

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
    from openappsec_ui.exception_builder import default_condition_text, suggest_param_patterns

    assert regex_literal("first\nsecond\rthird\x0bfourth") == r"first\nsecond\rthird\x0bfourth"
    sample_ev = replace(ev, matched_sample="first\nsecond")
    text = default_condition_text(sample_ev, "paramValue")
    assert text == r"^first\nsecond$"
    assert "\n" not in text
    assert re.fullmatch(text, "first\nsecond")

    param_ev = replace(ev, matched_parameter="a\nb", path="/form")
    sugs = suggest_param_patterns(param_ev, [("a\nb", 1), ("other", 1)])
    assert len(sugs) == 1
    assert sugs[0].value.split("\n") == [r"^a\nb$", "^other$"]


def test_a_masked_path_gives_a_pattern(ev):
    """The agent writes *** where a path has a credential, and compares the exception with the path as it came."""
    from openappsec_ui.exception_builder import default_condition_text, suggest_url_patterns

    masked = replace(ev, path="/a.b/x;token=***/list")
    text = default_condition_text(masked, "url")
    assert text == r"^/a\.b/x;token=[^/]*/list$"
    exc = build_exception(masked, {"url"}, "accept", "", NOW)
    assert exc.conditions == {"url": [text]}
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
    from openappsec_ui.exception_builder import suggest_url_patterns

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
    from openappsec_ui.exception_builder import suggest_url_patterns

    e1 = replace(ev, path="/a/one")
    sugs = suggest_url_patterns(e1, [("/a/one", 1), ("/b/two", 1)])
    assert sugs == []

    sugs2 = suggest_url_patterns(e1, [("/a/one", 1), ("/a/sub/two", 1)])
    assert [s.value for s in sugs2] == [r"^/a/.*$"]
    assert sugs2[0].broad
    assert "Broad pattern" in sugs2[0].explanation


def test_suggest_param_patterns(ev):
    from openappsec_ui.exception_builder import suggest_param_patterns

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
    from openappsec_ui.exception_builder import suggest_url_patterns

    deep = "/" + "a/" * 2000
    started = time.monotonic()
    suggestions = suggest_url_patterns(replace(ev, path=deep + "x"), [(deep + "x", 1), (deep + "y/z", 1), ("/a/b", 2)])
    assert time.monotonic() - started < 1.5
    values = [s.value for s in suggestions]
    assert values == ["^" + deep + ".*$", "^/a/.*$"]


@pytest.mark.parametrize(
    "pattern",
    [
        r"^app\.example\.com$",
        "app.example.com",
        r"^app\.example\.com:8443$",
        r"(?i)^app\.example\.com$",
        "app.example.com.",
        r"^app\.example\.com\.$",
        r"^app\.example\.com\.:443$",
        "app.example.com:443",
        "app.example.com:",
        r"^app\.example\.com:$",
        r"^app\.example\.com\.:$",
    ],
)
def test_a_block_matches_every_way_to_write_the_host_name(pattern):
    """Tested with the agent: nginx serves all of these as app.example.com, and the rule matches."""
    from openappsec_ui.exception_builder import any_spelling

    found = re.compile(any_spelling(pattern))
    assert any_spelling(any_spelling(pattern)) == any_spelling(pattern)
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


@pytest.mark.parametrize(
    "pattern",
    [
        r"^.*\.example\.com$",
        r"^(a|b)\.example\.com$",
        "",
        "^$",
        r"^app.example\.com$",
        "^app.example.com$",
        "(?i)app.example.com",
    ],
)  # a wildcard, not a dot
def test_own_host_patterns_stay_as_entered(pattern):
    from openappsec_ui.exception_builder import any_spelling

    assert any_spelling(pattern) == pattern


def test_only_a_block_gets_the_wider_host_condition(ev):
    from openappsec_ui.exception_builder import avoidable

    now = datetime(2026, 12, 14, 9, 30, 0)
    fields = {"hostName", "url"}
    block = build_exception(ev, fields, "drop", "c", now)
    assert block.conditions["hostName"] == [r"(?i)^app\.example\.com\.?(:[0-9]*)?$"] and not avoidable(block)
    allow = build_exception(ev, fields, "accept", "c", now)
    assert allow.conditions["hostName"] == [r"^app\.example\.com$"] and not avoidable(allow)
    assert avoidable(replace(block, conditions=allow.conditions))


@pytest.mark.parametrize(
    "pattern,expected",
    [
        (r"^app\.example\.com$", True),
        (r"(?i)^app\.example\.com$", True),
        (r"(?i)^app\.example\.com\.?$", True),
        (r"(?i)^app\.example\.com(:[0-9]+)?$", True),
        (r"(?i)^.*\.example\.com$", True),
        (r"(?i)^app\.example\.com\.?(:[0-9]+)?$", True),  # "app.example.com:" is the site too
        (r"(?i)^app\.example\.com\.?(:[0-9]*)?$|other\.example\.com", True),
        (r"(?i)^app\.example\.com\.*$", True),
        (r"(?i)^app\.example\.com\.?(:[0-9]*)?$", False),
        (r"(?i)^(app|api)\.example\.com\.?(?::\d*)?$", False),
        # fits the end, but asks for one spelling before it, or for something nobody can tell
        (r"(?i)^app\.example\.com:443.*$", True),
        (r"(?i)^app\.example\.com(:443).*$", True),
        (r"(?i)^app\.example\.com\x3a443.*$", True),
        (r"(?i)^app\.example\.com[:]443.*$", True),
        (r"(?i)^(?=.*:443)app\.example\.com.*$", True),
        (r"(?i)^(?-i:app)\.example\.com\.?(:[0-9]*)?$", True),
        (r"(?i)^app\.example\.com[^x]443.*$", True),
        (r"(?i)^app\.example\.com.(443).*$", True),
        (r"(?i)^app\.example\.com.+\d+\.?(:[0-9]*)?$", True),
        (r"(?i)^10\.0\.0\.1\.?(:[0-9]*)?$", False),
        (r"(?i)^app.example.com2\.?(:[0-9]*)?$", False),
        (r"(?i)^[^.:]+\.example\.com\.?(:[0-9]*)?$", False),
        (r"(?i)^(?:app|api-\d+)\.example\.com\.?(:[0-9]*)?$", False),
        (r"(?i)^.*\.example\.com\.?(:[0-9]*)?$", False),
        (r"(?i)^[a-z0-9-]{2,9}\.example\.com\.?(:[0-9]*)?$", False),
        (r"(?i)^[|)(]app\.?(:[0-9]*)?$", False),
        (r"(?i)^app\.example\.com.*$", False),
        (".*", False),
        ("^.*$", False),
    ],
)
def test_which_blocks_can_be_avoided(pattern, expected):
    from openappsec_ui.exception_builder import avoidable

    assert avoidable(PolicyException("x", "drop", "", {"hostName": [pattern]}, ["Any"])) is expected
    assert not avoidable(PolicyException("x", "accept", "", {"hostName": [pattern]}, ["Any"]))


def test_a_block_that_becomes_an_allow_gets_the_exact_name_back():
    from openappsec_ui.exception_builder import for_action

    wide, exact = r"(?i)^app\.example\.com\.?(:[0-9]*)?$", r"^app\.example\.com$"
    own = r"(?i)^(a|b)\.?(:[0-9]*)?$"
    assert for_action("accept", {"hostName": [wide, own]}, before="drop") == {"hostName": [exact, own]}
    assert for_action("accept", {"hostName": [wide]}, before="accept") == {"hostName": [wide]}  # somebody's own
    assert for_action("drop", {"hostName": [exact]}, before="accept") == {"hostName": [wide]}


def test_an_event_without_a_host_name_is_not_covered_by_a_host_condition(ev):
    event = replace(ev, http_host="")
    for pattern in (r"^app\.example\.com$", ".*"):
        exc = PolicyException("x", "accept", "", {"hostName": [pattern]}, [event.host])
        assert not matches(event, exc)


# --- the agent reads only two fields and two values of a field, except for skip ----------------
THREE = {"hostName": [r"^app\.example\.com$"], "url": [r"^/search\.php$"], "sourceIp": ["192.0.2.7"]}


@pytest.mark.parametrize("action", ["accept", "drop", "suppressLog"])
def test_more_than_two_fields_are_refused(ev, action):
    with pytest.raises(ValueError, match="checks only two fields and would ignore URL"):
        build_exception(ev, set(THREE), action, "", NOW)
    assert len(build_exception(ev, {"hostName", "url"}, action, "", NOW).conditions) == 2
    assert len(build_exception(ev, set(THREE), "skip", "", NOW).conditions) == 3


@pytest.mark.parametrize("action", ["accept", "drop", "suppressLog"])
def test_more_than_two_values_are_refused(ev, action):
    three = {"url": ["^/a$", "^/b$", "^/c$"]}
    with pytest.raises(ValueError, match=r"first two values of URL"):
        build_exception(ev, {"url"}, action, "", NOW, overrides=three)
    assert build_exception(ev, {"url"}, "skip", "", NOW, overrides=three).conditions == three
    assert build_exception(ev, {"url"}, action, "", NOW, overrides={"url": ["^/a$", "^/b$"]}).conditions


def test_what_the_agent_overlooks():
    from openappsec_ui.exception_builder import as_applied, overlooked_fields, overlooked_values

    exc = PolicyException(name="x", action="accept", comment="", conditions=THREE, hosts=["Any"])
    assert overlooked_fields(exc) == ["url"]  # it takes them in its own order, not in the file's
    assert as_applied(exc).conditions == {k: THREE[k] for k in ("hostName", "sourceIp")}
    assert overlooked_fields(replace(exc, action="skip")) == []
    assert as_applied(replace(exc, action="skip")).conditions == THREE
    both = replace(exc, conditions={"url": ["a", "b", "c", "d"], "countryCode": ["CH"], "paramName": ["q"]})
    assert overlooked_fields(both) == ["url"] and overlooked_values(both) == {}  # not read at all
    many = replace(exc, conditions={"url": ["a", "b", "c", "d"]})
    assert overlooked_fields(many) == [] and overlooked_values(many) == {"url": ["c", "d"]}


def test_coverage_follows_what_is_written_and_what_the_agent_reads(ev):
    from openappsec_ui.exception_builder import reaching

    wide = PolicyException(name="wide", action="accept", comment="", conditions=THREE, hosts=["app.example.com"])
    other = replace(ev, path="/other")
    assert matches(ev, wide) and not matches(other, wide)  # let through by mistake: stays open
    assert reaching(other, [wide]) == ["wide"] and reaching(ev, [wide]) == []
    assert reaching(other, [replace(wide, action="skip")]) == []
    third = {"url": ["^/a$", "^/b$", r"^/search\.php$"]}
    assert not matches(ev, replace(wide, conditions=third))
    assert matches(ev, replace(wide, conditions=third, action="skip"))


def test_a_block_whose_host_condition_is_overlooked_could_hit_this_ui():
    from openappsec_ui.exception_builder import blocks_ui

    exc = PolicyException(
        name="x",
        action="drop",
        comment="",
        hosts=["Any"],
        conditions={"countryCode": ["CH"], "countryName": ["Switzerland"], "hostName": ["^shop$"]},
    )
    assert blocks_ui(exc, "appsec.example.com")


def test_default_action_with_three_fields_is_skip(ev):
    plain = replace(ev, matched_parameter="", matched_sample="")
    assert default_action(plain, ["hostName", "url"]) == "accept"
    assert default_action(plain, ["hostName", "url", "paramName"]) == "accept"  # this event has none
    assert default_action(plain, ["hostName", "url", "sourceIp"]) == "skip"


def test_reaching_reports_only_what_is_certain(ev):
    from openappsec_ui.exception_builder import MatchBudget, reaching

    wide = PolicyException(name="wide", action="accept", comment="", conditions=THREE, hosts=["app.example.com"])
    slow = replace(ev, path="/" + "a" * 60 + "!")
    assert reaching(slow, [replace(wide, conditions={**THREE, "url": ["^/(a|aa)+$"]})], MatchBudget(10)) == []
    assert reaching(replace(ev, path="/other"), [wide], MatchBudget(0)) == []
    unknown = {"hostName": THREE["hostName"], "paramName": ["^id$"], "sourceIdentifier": ["somebody"]}
    assert reaching(ev, [replace(wide, conditions=unknown)]) == []  # the UI cannot tell whether that matches
    assert reaching(replace(ev, path="/other"), [replace(wide, conditions={**unknown, "url": THREE["url"]})]) == [
        "wide"
    ]


def test_the_advice_fits_the_field(ev):
    many = ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    with pytest.raises(ValueError, match="Use a network") as err:
        build_exception(ev, {"sourceIp"}, "drop", "", NOW, overrides={"sourceIp": many})
    assert "patterns as one" not in str(err.value)
    with pytest.raises(ValueError, match=r"patterns as one.*Use a network"):
        build_exception(ev, {"sourceIp", "url"}, "drop", "", NOW, overrides={"sourceIp": many, "url": ["a", "b", "c"]})


def test_patterns_are_checked_by_the_module_that_matches_them():
    """A pattern is accepted exactly when the engine that marks covered events can read it."""
    from openappsec_ui import exception_builder
    from openappsec_ui.exception_builder import validate_conditions

    assert validate_conditions({"url": [r"^/\p{L}+$"]}) == {"url": [r"^/\p{L}+$"]}  # Python's re refuses \p
    assert exception_builder._compiled(r"^/\p{L}+$") is not None
    with pytest.raises(ValueError, match=r"not a valid regular expression: \^\(/bad\$"):
        validate_conditions({"url": ["^(/bad$"]})


def test_a_drop_on_the_wildcard_rule_that_decides_for_the_ui_blocks_it():
    from openappsec_ui.exception_builder import blocks_ui
    from openappsec_ui.policy import PolicyException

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
    from openappsec_ui.policy import rule_for_host, rules_for_host

    rules = ["Any", "*.example.com", ".example.com", "app.example.com", "shop.*"]
    assert rule_for_host(rules, "app.example.com") == "app.example.com"
    assert rules_for_host(rules, "ui.example.com") == ["*.example.com", ".example.com"]
    assert rule_for_host(rules, "ui.example.com") == "*.example.com"
    assert rule_for_host(rules, "shop.example.org") == "shop.*"
    assert rule_for_host(rules, "example.org") == "Any"


def test_many_patterns_are_compiled_once(ev):
    """Every event is compared with the same patterns in the same order, so a cache that is too small
    would never hold the next one."""
    from openappsec_ui.exception_builder import MatchBudget, _compiled

    many = [_exc({"url": [f"^/many/{n}$"]}, hosts=["Any"]) for n in range(3000)]
    before = _compiled.cache_info().misses
    for _event in range(2):
        covering(ev, many, MatchBudget(60))
    assert _compiled.cache_info().misses - before == 3000


def test_a_netmask_becomes_the_prefix_the_agent_was_tested_with(ev):
    def cleaned(value):
        return validate_conditions({"sourceIp": [value]})["sourceIp"]

    assert cleaned("198.51.100.0/255.255.255.0") == ["198.51.100.0/24"]
    assert cleaned("198.51.100.7/24") == ["198.51.100.7/24"] and cleaned("2001:db8::/32") == ["2001:db8::/32"]
    # one from the policy file is not known to work, so the event stays open
    mask = PolicyException("n", "skip", "", {"sourceIp": ["192.0.2.0/255.255.255.0"]}, ["Any"])
    assert not matches(ev, mask)
    assert matches(ev, replace(mask, conditions={"sourceIp": ["192.0.2.0/24"]}))
