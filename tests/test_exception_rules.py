"""Exceptions for rules that say more than a name: a scheme, a port or a path. The agent leaves scheme and port out of
the name in its events."""

import json
import re
from pathlib import Path

import pytest

from conftest import csrf_post
from oas_waf_control.exception_builder import MatchBudget, Matcher, rules_of_event
from oas_waf_control.policy import PolicyException, asset_of
from support import add, ev

POLICY = """apiVersion: v1beta2
policies:
  default: {mode: detect-learn, threatPreventionPractices: [web], accessControlPractices: [], triggers: []}
  specificRules:
RULES
threatPreventionPractices:
  - name: web
    webAttacks: {overrideMode: inherited}
"""


def write(settings, *rules, exceptions=""):
    path = Path(settings.policy_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = "\n".join(f"    - {{host: '{rule}', mode: prevent-learn{exceptions}}}" for rule in rules)
    path.write_text(POLICY.replace("RULES", lines))
    return path


def raw(rule):
    return json.dumps({"eventName": "Web Request", "eventData": {"ruleName": rule}})


@pytest.mark.parametrize(
    ("rule", "asset"),
    [  # as oas-agent names them in an event
        ("https://Blog.example.com", "Blog.example.com"),
        ("shop.example.com:8443", "shop.example.com"),
        ("files.example.com/api", "files.example.com/api"),
        ("http://files.example.com:81/api/", "files.example.com/api/"),
        ("[2001:db8::1]:443", "[2001:db8::1]"),
        ("*.example.com", "*.example.com"),
        ("Any", "Any"),
    ],
)
def test_the_name_of_a_rule_in_events(rule, asset):
    assert asset_of(rule) == asset


def test_the_rules_that_an_event_can_be_of():
    rules = ["Any", "https://two.example.com", "http://two.example.com", "one.example.com", "https://tls.example.com"]
    event = ev(host="two.example.com", http_host="two.example.com")
    assert rules_of_event(event, rules) == ["https://two.example.com", "http://two.example.com"]
    named = ev(host="two.example.com", http_host="two.example.com", raw=raw("http://two.example.com"))
    assert rules_of_event(named, rules) == ["http://two.example.com"]
    assert rules_of_event(ev(host="gone.example.com", http_host="gone.example.com"), rules) == ["Any"]


def test_a_site_that_got_its_own_rule_after_the_event():
    rules = ["Any", "one.example.com", "https://tls.example.com", "one.example.com/api"]
    assert rules_of_event(ev(host="Any", http_host="one.example.com"), rules) == ["one.example.com"]
    # this one counts for a part of the site only, and the event may be of the other part
    assert rules_of_event(ev(host="Any", http_host="tls.example.com"), rules) == ["Any"]


def test_an_exception_of_a_rule_with_a_scheme_covers_its_events():
    skip = PolicyException("x", "skip", "", {"paramName": ["^id$"]}, ["https://blog.example.com"])
    everywhere = PolicyException("all", "skip", "", {"paramName": ["^id$"]}, ["Any"])
    found = Matcher([skip, everywhere], MatchBudget()).covering(ev(host="blog.example.com"))
    assert [exc.name for exc in found] == ["x"]  # and not the one of the default, as the rule has its own


@pytest.mark.parametrize("rule", ["https://blog.example.com", "blog.example.com:8443", "blog.example.com/notes"])
def test_the_exception_goes_to_the_rule_of_the_event(client, settings, rule):
    path = write(settings, rule)
    (event,) = add(client, ev(host=asset_of(rule), http_host="blog.example.com", raw=raw(rule), severity="High"))
    page = client.get(f"/exceptions/new?event={event}").text
    assert f"It counts only for {rule}" in page
    sha = page.split('name="sha256" value="')[1].split('"')[0]
    data = {"event": event, "fields": ["url", "paramName"], "action": "skip", "sha256": sha}
    assert csrf_post(client, "/exceptions", data).status_code == 303
    text = path.read_text()
    assert f"host: '{rule}', mode: prevent-learn, exceptions: [ui-" in text
    assert "With an exception" in client.get(f"/events/{event}").text


def test_two_rules_that_an_event_cannot_tell_apart_both_get_it(client, settings):
    path = write(settings, "https://two.example.com", "http://two.example.com")
    (event,) = add(client, ev(host="two.example.com", http_host="two.example.com", severity="High"))
    sha = client.get(f"/exceptions/new?event={event}").text.split('name="sha256" value="')[1].split('"')[0]
    data = {"event": event, "fields": ["url", "paramName"], "action": "skip", "sha256": sha}
    assert csrf_post(client, "/exceptions", data).status_code == 303
    assert path.read_text().count("exceptions: [ui-") == 2


def test_a_site_is_offered_once_if_its_rule_names_a_scheme(make_client, settings, tmp_path):
    write(settings, "https://blog.example.com", "blog.example.com:8443")
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "blog.example.com.access.log").write_text("")
    page = make_client(nginx_log_dir=str(logs)).get("/exceptions/plain").text
    assert re.findall(r'<option value="([^"]+)"', page) == ["https://blog.example.com", "blog.example.com:8443"]
