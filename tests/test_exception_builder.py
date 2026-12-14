import re
from dataclasses import replace
from datetime import datetime

import pytest

from openappsec_ui.events import Event
from openappsec_ui.exception_builder import (
    FIELDS,
    REGEX_KEYS,
    allows_whole_request,
    build_exception,
    default_action,
    covering,
    matches,
    regex_literal,
    validate_conditions,
)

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
    x = build_exception(ev, {"hostName", "url", "paramName"}, "accept", "FP search", NOW)
    assert set(x.conditions) == {"hostName", "url", "paramName"}
    assert x.hosts == ["app.example.com"]
    assert x.action == "accept"
    assert x.comment == "FP search"


def test_regex_keys_escaped(ev):
    keys = {k for k, _l, _g in FIELDS}
    x = build_exception(ev, keys, "accept", "", NOW)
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
    x = build_exception(ev, {"url"}, "accept", "", NOW,
                        taken={"ui-20261214-091200-sql-injection", "ui-20261214-091200-sql-injection-2"})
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
    assert validate_conditions({"url": ["^/api/containers/[0-9a-f]+/logs/stream$"], "sourceIp": ["192.0.2.0/24"],
                                "paramName": []}) == {
        "url": ["^/api/containers/[0-9a-f]+/logs/stream$"], "sourceIp": ["192.0.2.0/24"]}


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
        "paramValue": [" admin "], "sourceIp": ["192.0.2.1"]}


def _exc(conditions, hosts=("app.example.com",)):
    from openappsec_ui.policy import PolicyException

    return PolicyException("x", "accept", "", conditions, list(hosts))


def test_matches_built_exception(ev):
    keys = {k for k, _l, _g in FIELDS}
    x = build_exception(ev, keys, "accept", "", NOW)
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
