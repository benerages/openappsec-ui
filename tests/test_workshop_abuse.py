"""Nobody can earn an exception: who counts for a suggestion of the workshop, and what is never one.

An exception takes a field out of the inspection. So whoever wants to attack would like to get one suggested, by
sending something that looks like a false alarm. These cases stand before everything else that the workshop does."""

import re

import pytest

from oas_waf_control.db import Store
from oas_waf_control.workshop import ATTACK, LATER, decide
from workshop_support import BLOG, NOW, POLICY, VISITORS, flag, ordinary_use, seen, visit, write_policy


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "events.db"))
    yield s
    s.close()


@pytest.fixture
def policy_path(tmp_path):
    return write_policy(tmp_path / "policy" / "local_policy.yaml")


@pytest.fixture
def suggestions(store, policy_path):
    return lambda **kw: seen(store, policy_path, **kw).suggestions


def test_ordinary_use_is_probably_a_false_alarm(store, suggestions):
    ordinary_use(store)
    [found] = suggestions()
    assert (found.site, found.route, found.field) == (BLOG, "/notes/save", "body")
    assert (found.days, found.senders, found.requests) == (3, 4, 12)
    assert found.probable and not found.warnings


KINDS = ["SQL Injection", "Path Traversal", "Remote Code Execution", "LDAP Injection", "XML External Entity"]


# --- one attacker is one sender ---------------------------------------------------------------------
@pytest.mark.parametrize(
    "addresses",
    [
        ["203.0.113.4"],
        [f"203.0.113.{n}" for n in range(10, 30)],  # neighbours are rented together
        [f"2001:db8:9:1::{n:x}" for n in range(1, 30)],  # one /64 is one machine
        [f"2001:db8:9:{n:x}::1" for n in range(1, 30)],  # and one customer gets a whole /48
        [f"::ffff:203.0.113.{n}" for n in range(1, 9)],
    ],
)
def test_many_addresses_of_one_network_are_not_enough(store, suggestions, addresses):
    ordinary_use(store, senders=addresses, days=(1, 2, 3, 4, 5))
    assert suggestions() == []


def test_two_networks_are_not_enough(store, suggestions):
    ordinary_use(store, senders=VISITORS[:2], days=range(1, 20))
    assert suggestions() == []


def test_many_networks_on_two_days_are_not_enough(store, suggestions):
    ordinary_use(store, senders=[f"10{n}.0.113.4" for n in range(9)], days=(1, 2))
    assert suggestions() == []


def test_two_ways_to_write_an_address_are_one_sender(store, suggestions):
    ordinary_use(store, senders=["203.0.113.4", "::ffff:203.0.113.4", "198.51.100.7"])
    assert suggestions() == []


def test_devices_in_a_private_network_are_told_apart(store, suggestions):
    """Nobody outside has such an address."""
    ordinary_use(store, senders=["192.168.1.10", "192.168.1.11", "192.168.1.12"])
    assert [s.senders for s in suggestions()] == [3]


# --- who behaves like a scanner does not count --------------------------------------------------------
def test_who_asks_for_what_no_site_offers_does_not_count(store, suggestions):
    ordinary_use(store)
    for ip in VISITORS[:2]:
        flag(store, ip, 6, path="/.env", field="", signature="base-env", matched_location="url")
    assert suggestions() == []


def test_who_asks_for_paths_that_are_an_attack_does_not_count(store, suggestions):
    """Not every such path has a base rule. The path of a site can be a false alarm itself, so one is not enough."""
    ordinary_use(store)
    for ip in VISITORS[:2]:
        flag(store, ip, 6, path="/a.sql", field="", matched_location="url")
    assert len(suggestions()) == 1
    for ip in VISITORS[:2]:
        flag(store, ip, 6, path="/b/shell.php", field="", matched_location="url")
    assert suggestions() == []


def test_a_scanner_of_another_site_does_not_count_here(store, suggestions):
    ordinary_use(store)
    for ip in VISITORS[:2]:
        flag(store, ip, 6, path="/.env", field="", signature="base-env", site="shop.example.com")
    assert suggestions() == []


def test_a_scanner_with_another_address_of_the_same_network_does_not_count(store, suggestions):
    ordinary_use(store, senders=[*VISITORS[:2], VISITORS[3]])
    flag(store, "2001:db8:5:1::bad", 6, path="/.env", field="", signature="base-env")
    assert suggestions() == []


def test_who_asks_for_many_missing_pages_does_not_count(store, suggestions):
    ordinary_use(store)
    for ip in VISITORS[:2]:
        visit(store, ip, 5, ok=0, refused=60)
    assert suggestions() == []


def test_missing_pages_at_another_site_count_against_the_sender(store, suggestions):
    ordinary_use(store)
    for ip in VISITORS[:2]:
        visit(store, ip, 5, ok=0, refused=60, site="shop.example.com")
    assert suggestions() == []


def test_the_answers_to_blocked_requests_are_no_missing_pages(store, suggestions):
    """At a site that blocks, each false alarm is a 403 in the access log."""
    for ip in VISITORS:
        for day in (1, 2, 3):
            visit(store, ip, day, ok=8, refused=9, site="shop.example.com")
            for n in range(9):
                flag(store, ip, day, site="shop.example.com", action="Prevent", minutes=n)
    assert [s.probable for s in suggestions()] == [True]


def test_who_tries_many_kinds_of_attacks_does_not_count(store, suggestions):
    ordinary_use(store)
    for ip in VISITORS[:2]:
        for n, kind in enumerate([*KINDS, "Vulnerability Scanning"]):
            flag(store, ip, 4, incident_type=kind, minutes=n)
    assert suggestions() == []


def test_fewer_kinds_are_enough_in_several_fields(store, suggestions):
    ordinary_use(store)
    for ip in VISITORS[:2]:
        for n, kind in enumerate(KINDS):
            flag(store, ip, 4, field=("title", "body")[n % 2], incident_type=kind, minutes=n)
    assert suggestions() == []


def test_who_writes_about_programs_is_no_scanner(store, suggestions):
    """One text with code in it has several kinds at once."""
    ordinary_use(store, incident_type=", ".join(["Cross Site Scripting", *KINDS[:3], "Vulnerability Scanning"]))
    assert [s.probable for s in suggestions()] == [True]


def test_who_tries_many_fields_does_not_count(store, suggestions):
    ordinary_use(store)
    for ip in VISITORS[:2]:
        visit(store, ip, 4, ok=300)
        for n in range(6):
            flag(store, ip, 4, field=f"field{n}", minutes=n)
    assert suggestions() == []


def test_who_does_nothing_else_at_the_site_does_not_count(store, suggestions):
    """An access log is there, and it knows these senders for nothing but what was flagged."""
    visit(store, "198.18.0.1", 1)
    for ip in VISITORS:
        for day in (1, 2, 3):
            visit(store, ip, day, ok=1)
            flag(store, ip, day)
    assert suggestions() == []


@pytest.mark.parametrize("sample", ["../../etc/passwd", "/ETC/ passwd", "~/.ssh/id_rsa", "c:\\boot.ini"])
def test_who_sends_what_never_becomes_ordinary_does_not_count(store, suggestions, sample):
    ordinary_use(store)
    for ip in VISITORS[:2]:
        flag(store, ip, 4, field="file", matched_sample=sample)
    assert suggestions() == []


# --- findings that are no suggestion, however many there are ------------------------------------------
@pytest.mark.parametrize("field", ["", "body"])
def test_what_a_base_rule_found_is_never_a_suggestion(store, suggestions, field):
    ordinary_use(store, field=field, signature="base-env", days=range(1, 25))
    assert suggestions() == []


def test_a_finding_without_a_field_is_no_suggestion(store, suggestions):
    """The only exception for it would let the whole request through."""
    ordinary_use(store, field="", matched_location="url", days=range(1, 10))
    assert suggestions() == []


@pytest.mark.parametrize("kind", ["Geo Filter", "Request Rate Limit", "Inspection limit"])
def test_countries_and_limits_are_no_suggestion(store, suggestions, kind):
    ordinary_use(store, incident_type=kind)
    assert suggestions() == []


def test_what_would_not_be_blocked_needs_no_exception(store, suggestions):
    ordinary_use(store, severity="Medium")
    assert suggestions() == []


def test_it_goes_by_the_confidence_that_blocks_there(store, policy_path):
    ordinary_use(store, severity="Medium")
    write_policy(policy_path, POLICY.replace("minimum-confidence: high", "minimum-confidence: medium"))
    assert len(seen(store, policy_path).suggestions) == 1


def test_a_name_that_no_site_has_is_no_suggestion(store, suggestions):
    """Whoever sends a request chooses the host in it."""
    ordinary_use(store, site="made-up.example.net", host="Any")
    assert suggestions() == []


@pytest.mark.parametrize(
    "path",
    [
        "/notes/../admin",
        "/notes/%2e%2e/admin",
        "/notes;x/admin",
        "notes",
        "/" + "a" * 900,
        "/notes%2Fadmin",
        "/notes\\admin",
        "/notes%00/save",
        "/notes/***/save",
    ],
)
def test_a_path_that_can_mean_another_place_is_no_suggestion(store, suggestions, path):
    ordinary_use(store, path=path)
    assert suggestions() == []


def test_a_field_whose_name_was_masked_is_no_suggestion(store, suggestions):
    """The exception would never match, or match more than was seen."""
    ordinary_use(store, field="key-***")
    assert suggestions() == []


# --- what is suggested, but never called a probable false alarm ----------------------------------------
def test_a_critical_finding_comes_with_a_warning(store, suggestions):
    ordinary_use(store)
    flag(store, VISITORS[0], 1, severity="Critical", minutes=5)
    [found] = suggestions()
    assert not found.probable and found.critical == 1
    assert "critical" in found.warnings[0]


def test_the_critical_finding_is_among_the_examples(store, suggestions):
    flag(store, "100.64.7.7", 5, severity="Critical", matched_sample="the critical one")
    ordinary_use(store)
    [found] = suggestions()
    [first, *_rest] = found.examples
    assert store.get_events([first])[first].matched_sample == "the critical one"


def test_scanners_take_one_example_and_the_visitors_the_others(store, suggestions):
    for n in range(3):
        flag(store, f"100.{64 + n}.7.7", 5, severity="Critical")
    ordinary_use(store)
    [found] = suggestions()
    senders = [store.get_events([number])[number].source_ip for number in found.examples]
    assert senders[0].startswith("100.") and set(senders[1:]) < set(VISITORS)
    assert found.examples[0] not in found.counted and set(found.examples[1:]) <= found.counted


def test_each_kind_of_attack_is_named_once(store, suggestions):
    ordinary_use(store, incident_type="Cross Site Scripting, Remote Code Execution")
    flag(store, VISITORS[0], 1, incident_type="Remote Code Execution", minutes=5)
    [found] = suggestions()
    assert found.types == ["Cross Site Scripting", "Remote Code Execution"]


def test_many_who_did_nothing_else_are_said(store, suggestions):
    ordinary_use(store)
    for n in range(5):
        visit(store, f"100.64.7.{n}", 1, ok=1)
        flag(store, f"100.64.7.{n}", 1)
    [found] = suggestions()
    assert not found.probable and "hardly anything else" in " ".join(found.warnings)
    assert found.requests == 12


def test_an_attack_on_the_same_field_comes_with_a_warning(store, suggestions):
    ordinary_use(store)
    flag(store, "100.64.7.7", 2, path="/.env", field="", signature="base-env")
    flag(store, "100.64.7.7", 2, matched_sample="<script>")
    [found] = suggestions()
    assert not found.probable and found.others == 1
    assert found.requests == 12  # theirs do not count
    assert "scanner" in " ".join(found.warnings)


def test_a_critical_finding_of_a_sender_who_does_not_count_warns_too(store, suggestions):
    ordinary_use(store)
    flag(store, "100.64.7.7", 2, severity="Critical")
    [found] = suggestions()
    assert not found.probable and found.critical == 1


def test_without_an_access_log_nobody_is_known_as_a_visitor(store, suggestions):
    for ip in VISITORS:
        for day in (1, 2, 3):
            flag(store, ip, day)
    [found] = suggestions()
    assert not found.probable
    assert "access log" in found.warnings[0]


def test_visitors_who_never_came_back_are_not_enough_for_probable(store, suggestions):
    """One request from each of three rented networks, each on a day of its own."""
    for ip, day in zip(VISITORS, (1, 2, 3, 4), strict=True):
        visit(store, ip, day)
        flag(store, ip, day)
    [found] = suggestions()
    assert not found.probable and "came back" in found.warnings[0]


# --- the exception is as narrow as it can be -----------------------------------------------------------
def test_the_exception_is_for_the_site_the_path_and_the_field(store, suggestions):
    ordinary_use(store)
    [found] = suggestions()
    assert found.conditions["url"] == ["^/notes/save$"]
    assert found.conditions["paramName"] == ["^body$"]
    [host] = found.conditions["hostName"]
    assert re.fullmatch(host, BLOG) and not re.fullmatch(host, "blogXexample.com")
    assert set(found.conditions) == {"hostName", "url", "paramName"}


def test_parts_of_a_divided_value_are_the_same_field(store, suggestions):
    """The agent divides a text at | and ; and gives the parts a name of their own. An exception for `body` does not
    count for `body.pipe`."""
    for ip in VISITORS:
        for n, day in enumerate((1, 2, 3)):
            visit(store, ip, day)
            flag(store, ip, day, field=("body", "body.pipe", "body.sem")[n])
    [found] = suggestions()
    assert found.field == "body" and found.requests == 12 and found.probable
    assert found.conditions["paramName"] == ["^body$", r"^body\.pipe$", r"^body\.sem$"]


def test_the_only_field_of_a_form_has_its_name_in_the_value(store, suggestions):
    """The agent examines such a form as one text without a name, in small letters."""
    ordinary_use(store, field="", matched_sample="note=<b>a=b</b>")
    [found] = suggestions()
    assert found.field == "note" and found.conditions["paramName"] == ["(?i)^note$"]


@pytest.mark.parametrize("sample", ["<a href=x>", "=x", "no field at all", "a b=c", "x" * 70 + "=1", ".*=1"])
def test_a_body_that_is_no_form_has_no_field(store, suggestions, sample):
    ordinary_use(store, field="", matched_sample=sample)
    assert suggestions() == []


def test_signs_of_a_pattern_in_a_name_stand_for_themselves(store, suggestions):
    ordinary_use(store, field=".*", path="/a.b/(x)")
    [found] = suggestions()
    assert found.conditions["paramName"] == [r"^\.\*$"] and found.conditions["url"] == [r"^/a\.b/\(x\)$"]


def test_numbers_in_a_path_are_one_place(store, suggestions):
    for n, ip in enumerate(VISITORS):
        for day in (1, 2, 3):
            visit(store, ip, day)
            flag(store, ip, day, path=f"/notes/{n}{day}/save")
    [found] = suggestions()
    assert found.conditions["url"] == ["^/notes/[0-9]+/save$"] and found.probable


def test_one_changing_word_in_a_path_is_said(store, suggestions):
    for ip, name in zip(VISITORS, ("home", "about", "team", "news"), strict=True):
        for day in (1, 2, 3):
            visit(store, ip, day)
            flag(store, ip, day, path=f"/pages/{name}/edit")
    [found] = suggestions()
    assert found.conditions["url"] == ["^/pages/[^/]+/edit$"]
    assert not found.probable and "any" in " ".join(found.warnings)


def test_places_that_differ_in_two_words_stay_apart(store, suggestions):
    for ip, path in zip(VISITORS, ("/a/x", "/b/y", "/c/z", "/d/w"), strict=True):
        for day in (1, 2, 3):
            visit(store, ip, day)
            flag(store, ip, day, path=path)
    assert suggestions() == []


def test_a_path_of_one_changing_word_is_no_suggestion(store, suggestions):
    """The exception would be for the whole site."""
    for ip, path in zip(VISITORS, ("/home", "/about", "/team", "/news"), strict=True):
        for day in (1, 2, 3):
            visit(store, ip, day)
            flag(store, ip, day, path=path)
    assert suggestions() == []


# --- addresses that the operator trusts -----------------------------------------------------------------
TRUSTED = POLICY.replace(
    "- {host: blog.example.com,", "- {host: blog.example.com, trusted-sources: us, source-identifiers: ip,"
) + (
    "trusted-sources:\n  - {name: us, minNumOfSources: 1, sourcesIdentifiers: [192.0.2.0/28]}\n"
    "source-identifiers:\n  - {name: ip, identifiers: [{source-identifier: sourceip}]}\n"
)


def test_an_address_that_teaches_is_a_hint(store, policy_path):
    write_policy(policy_path, TRUSTED)
    ordinary_use(store, senders=["192.0.2.5"], days=(1, 2))
    [found] = seen(store, policy_path).suggestions
    assert found.trusted and not found.probable
    assert "you trust" in found.warnings[0]


def test_one_day_of_a_trusted_address_is_not_enough(store, policy_path):
    """A page elsewhere can make a browser send something once."""
    write_policy(policy_path, TRUSTED)
    ordinary_use(store, senders=["192.0.2.5"], days=(1,))
    assert seen(store, policy_path).suggestions == []


def test_a_trusted_address_that_scans_does_not_count(store, policy_path):
    write_policy(policy_path, TRUSTED)
    ordinary_use(store, senders=["192.0.2.5"], days=(1, 2))
    flag(store, "192.0.2.5", 2, path="/.env", field="", signature="base-env")
    assert seen(store, policy_path).suggestions == []


# --- what somebody has decided ---------------------------------------------------------------------------
def test_an_attack_is_not_suggested_again_and_its_senders_count_nowhere(store, suggestions):
    ordinary_use(store)
    [found] = suggestions()
    decide(store, found, ATTACK, "admin", NOW)
    ordinary_use(store, field="title", days=(1, 2, 3, 4))
    ordinary_use(store, days=(5, 6))
    assert suggestions() == []


def test_later_comes_back_after_a_week(store, suggestions):
    ordinary_use(store)
    [found] = suggestions()
    decide(store, found, LATER, "admin", NOW)
    assert suggestions() == []
    from datetime import timedelta

    assert len(suggestions(now=NOW + timedelta(days=8))) == 1


def test_what_an_exception_covers_is_not_suggested(store, policy_path):
    ordinary_use(store)
    exception = (
        "exceptions:\n  - {name: notes, action: skip, condition: [{key: url, value: ^/notes/save$}, "
        "{key: paramName, value: ^body$}]}\n"
    )
    write_policy(
        policy_path,
        POLICY.replace("- {host: blog.example.com,", "- {host: blog.example.com, exceptions: [notes],") + exception,
    )
    assert seen(store, policy_path).suggestions == []
