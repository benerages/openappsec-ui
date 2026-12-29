"""What the workshop says about each site: what blocking would have done, and how far learning can be."""

import pytest

from oas_waf_control.db import Store
from oas_waf_control.protection_state import EXAMINED, NOT_EXAMINED, UNKNOWN, SiteState
from oas_waf_control.workshop import advice
from workshop_support import BLOG, POLICY, VISITORS, flag, ordinary_use, seen, visit, write_policy

OK = SiteState(EXAMINED)


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "events.db"))
    yield s
    s.close()


@pytest.fixture
def policy_path(tmp_path):
    return write_policy(tmp_path / "policy" / "local_policy.yaml")


@pytest.fixture
def site(store, policy_path):
    return lambda name=BLOG: seen(store, policy_path).sites[name]


def daily_visitors(store, count, days, **kw):
    for day in days:
        for n in range(count):
            visit(store, f"100.64.{n // 250}.{n % 250}", day, **kw)


# --- what blocking would have done ------------------------------------------------------------------
def test_it_counts_requests_and_senders_of_each_period(store, site):
    ordinary_use(store, days=(0, 3, 20))
    model = {days: found.model for days, found in site().affected.items()}
    assert {days: (m.requests, m.senders, m.visitors) for days, m in model.items()} == {
        1: (4, 4, 4),
        7: (8, 4, 4),
        30: (12, 4, 4),
    }


def test_model_and_base_rules_are_apart(store, site):
    ordinary_use(store, days=(0,))
    for n, path in enumerate(("/.env", "/.env", "/.git/config")):
        flag(store, "203.0.113.99", 0, path=path, field="", signature="base-env", minutes=n)
    found = site().affected[1]
    assert (found.model.requests, found.rules.requests, found.rules.senders) == (4, 3, 1)
    assert found.rules.visitors == 0  # a scanner
    assert found.rules.paths == [("/.env", 2), ("/.git/config", 1)]
    assert found.model.paths == [("/notes/save", 4)]


def test_many_addresses_of_one_network_are_one_visitor(store, site):
    """Otherwise one sender could make a site look as if it must not block."""
    ordinary_use(store, senders=[f"203.0.113.{n}" for n in range(10)], days=(0,))
    found = site().affected[1].model
    assert (found.senders, found.visitors) == (10, 1)


def test_what_the_confidence_does_not_block_does_not_count(store, site):
    ordinary_use(store, days=(0,), severity="Medium")
    assert site().affected[1].model.requests == 0


def test_rules_that_only_report_would_not_have_blocked(store, policy_path):
    write_policy(
        policy_path, POLICY.replace("minimum-confidence: high", "minimum-confidence: high, rule-modes: {base: detect}")
    )
    flag(store, "203.0.113.99", 0, path="/.env", field="", signature="base-env")
    assert seen(store, policy_path).sites[BLOG].affected[1].rules.requests == 0


def test_what_an_exception_lets_through_would_not_have_been_blocked(store, policy_path):
    ordinary_use(store, days=(0,))
    exception = "exceptions:\n  - {name: notes, action: skip, condition: [{key: paramName, value: ^body$}]}\n"
    rule = "- {host: blog.example.com, exceptions: [notes],"
    write_policy(policy_path, POLICY.replace("- {host: blog.example.com,", rule) + exception)
    assert seen(store, policy_path).sites[BLOG].affected[1].model.requests == 0


def test_a_suggestion_says_what_else_would_have_passed(store, policy_path):
    ordinary_use(store)
    flag(store, "100.64.7.7", 2, path="/.env", field="", signature="base-env")
    flag(store, "100.64.7.7", 2, matched_sample="<script>")
    [found] = seen(store, policy_path).suggestions
    assert (found.requests, found.let_through) == (12, 13)


# --- how far learning can be --------------------------------------------------------------------------
def test_without_requests_there_is_nothing_to_learn(site):
    said = advice(site(), OK)
    assert not said.ready and "No requests" in said.blockers[0]


def test_a_site_that_is_not_examined_does_not_learn(store, site):
    daily_visitors(store, 20, range(8))
    said = advice(site(), SiteState(NOT_EXAMINED, "switched off in nginx (waf off;)"))
    assert not said.ready and "switched off in nginx" in said.blockers[0]


def test_not_known_is_not_the_same_as_not_examined(site):
    assert advice(site(), SiteState(UNKNOWN, "the agent has not said yet")).unknown
    assert not advice(site(), SiteState(NOT_EXAMINED, "switched off")).unknown


@pytest.mark.parametrize("mode", ["inactive"])
def test_a_site_that_is_off_does_not_learn(store, policy_path, mode):
    write_policy(
        policy_path,
        POLICY.replace("host: blog.example.com, mode: detect-learn", f"host: blog.example.com, mode: {mode}"),
    )
    daily_visitors(store, 20, range(8))
    said = advice(seen(store, policy_path).sites[BLOG], SiteState(NOT_EXAMINED, "its protection is off"))
    assert not said.ready and "off" in said.blockers[0]


def test_one_address_for_all_is_said(store, site):
    for day in range(8):
        visit(store, "172.18.0.1", day, ok=200)
    said = advice(site(), OK)
    assert not said.ready and "172.18.0.1" in said.blockers[0] and "proxy" in said.blockers[0]


def test_the_visitors_that_are_missing_are_named(store, site):
    for day in range(3):
        visit(store, VISITORS[0], day)
        visit(store, "203.0.113.200", day, ok=0, refused=40)  # a scanner is no visitor
        visit(store, "203.0.114.200", day, ok=1)  # and one page is no visit
    found = site()
    assert found.visitors == 1
    assert "2 more visitors" in " ".join(advice(found, OK).missing)


def test_the_time_goes_by_the_visitors_of_a_day(store, site):
    daily_visitors(store, 20, range(4))
    said = advice(site(), OK)
    assert not said.ready and "4 more days" in " ".join(said.missing)


def test_after_the_usual_time_without_a_false_alarm_it_can_block(store, site):
    daily_visitors(store, 20, range(9))
    said = advice(site(), OK)
    assert said.ready and not said.missing and not said.blockers
    assert "no visitor" in " ".join(said.reasons)


def test_a_visitor_who_would_be_blocked_speaks_against_it(store, site):
    daily_visitors(store, 20, range(9))
    ordinary_use(store, days=(1,))
    said = advice(site(), OK)
    assert not said.ready and "4 visitors" in " ".join(said.missing)


def test_scanners_that_would_be_blocked_do_not_speak_against_it(store, site):
    daily_visitors(store, 20, range(9))
    flag(store, "203.0.113.99", 1, path="/.env", field="", signature="base-env")
    assert advice(site(), OK).ready


def test_few_visitors_take_longer(store, site):
    daily_visitors(store, 5, range(9))
    assert "13 more days" in " ".join(advice(site(), OK).missing)


def test_a_site_that_blocks_needs_no_advice_to_do_so(store, policy_path):
    daily_visitors(store, 20, range(9), site="shop.example.com")
    said = advice(seen(store, policy_path).sites["shop.example.com"], OK)
    assert said.blocks and not said.ready


def test_without_an_access_log_it_says_so(store, site):
    flag(store, VISITORS[0], 1)
    said = advice(site(), OK)
    assert not said.ready and "access log" in said.blockers[0]
    assert said.unknown  # the agent may well learn there
    count = site().affected[7].model
    assert (count.senders, count.visitors) == (1, 0)


def test_what_is_not_examined_is_known_without_an_access_log(site):
    said = advice(site(), SiteState(NOT_EXAMINED, "its protection is off"))
    assert not said.unknown and "off" in said.blockers[0]


def test_it_never_claims_to_know_the_memory_of_the_agent(store, site):
    daily_visitors(store, 20, range(9))
    said = advice(site(), OK)
    assert "%" not in " ".join([*said.reasons, *said.missing, *said.blockers])
