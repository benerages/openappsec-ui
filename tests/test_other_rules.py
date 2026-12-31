"""The other rules that matched, at an event."""

import json
import re

import pytest

from support import add, ev


def raw(**data):
    return json.dumps({"eventName": "Web Request", "eventData": {"httpUriPath": "/.env", **data}})


def test_an_event_names_the_other_rules(client):
    text = raw(matchedRules=["base-env", "local-one", "local-two"], matchedRulesInDetect=["local-two"])
    event = add(client, ev(raw=text, signature="base-env"))[0]
    for page in (f"/events/{event}", f"/events/{event}/pane"):
        facts = re.search(r"<dt>Also matched</dt><dd>(.*?)</dd>", client.get(page).text)[1]
        assert re.sub(r"<[^>]+>", "", facts) == "local-one, local-two (only observes)"


def test_the_rules_are_named_if_the_model_decided(client):
    event = add(client, ev(raw=raw(matchedRules=["base-env"])))[0]
    assert "Also matched</dt><dd><code>base-env</code>" in client.get(f"/events/{event}").text


@pytest.mark.parametrize("rules", [None, "base-env", [], [1, None, "<b>"], {"a": 1}])
def test_nothing_is_said_without_a_rule(client, rules):
    event = add(client, ev(raw=raw(matchedRules=rules)))[0]
    assert "Also matched" not in client.get(f"/events/{event}").text


@pytest.mark.parametrize("line", ["[]", "no JSON", '{"eventData": 1}'])
def test_a_line_of_another_form_breaks_nothing(line):
    assert ev(raw=line).other_rules == []
