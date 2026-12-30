"""What a change of the policy was, in words, from the file before and after it."""

import os
import re
from dataclasses import replace
from html import unescape

import pytest
from jinja2 import Undefined

from conftest import csrf_post
from oas_waf_control.attack_names import attack_names, attack_types
from oas_waf_control.own_site import ensure
from oas_waf_control.policy import PolicyException, PolicyFile
from oas_waf_control.policy_changes import what_changed
from oas_waf_control.protection import Limit, ProtectionFile
from oas_waf_control.timefmt import fmt_agent_time
from oas_waf_control.web.own_rule import keep_own_site

APP = "app.example.com"


@pytest.fixture
def file(policy, settings):
    return PolicyFile(str(policy), settings.data_dir + "/policy-backups")


def said(file, change):
    before = open(file.path).read()
    change(file.sha256())
    return what_changed(before, open(file.path).read())


def test_modes_and_rules(file):
    assert said(file, lambda sha: file.set_mode(APP, "prevent", sha)) == [f"{APP} set to “Block attacks”"]
    assert said(file, lambda sha: file.set_mode("Any", "inactive", sha)) == ["the default set to “Off”"]
    new = "new.example.com"
    assert said(file, lambda sha: ProtectionFile(file).add_rule(new, sha)) == [f"{new} got settings of its own"]
    assert said(file, lambda sha: ensure(file, ["appsec.example.com"])) == ["this interface is never checked"]


def test_exceptions(file):
    skip = PolicyException(
        "x", "skip", "", {"hostName": [r"^app\.example\.com$"], "url": ["^/a$"], "paramName": ["^b$"]}
    )
    assert said(file, lambda sha: file.add_exception(APP, skip, sha)) == [
        "exception added: allow only the finding in parameter b on /a"
    ]
    change = {"url": ["^/a$"]}
    assert said(file, lambda sha: file.update_exception("x", "accept", "", change, sha)) == [
        "exception changed: allow whole request on /a"
    ]
    assert said(file, lambda sha: file.remove_exception("x", sha)) == ["exception removed: allow whole request on /a"]
    trusted = PolicyException("t", "accept", "", {"sourceIp": ["192.0.2.7"]})
    assert said(file, lambda sha: file.add_exception("Any", trusted, sha)) == ["192.0.2.7 trusted"]
    assert said(file, lambda sha: file.remove_exception("t", sha)) == ["192.0.2.7 not trusted any more"]


def test_what_a_site_says_besides_its_mode(file):
    protection = ProtectionFile(file)

    def change(sections, **values):
        return lambda sha: protection.change(replace(protection.read()[APP], **values), sections, sha)

    assert said(file, change(["rules"], base="prevent")) == [f"private files and certainty of {APP}"]
    assert said(file, change(["limits"], limits=[Limit("/a", 5)])) == [f"request limit of {APP}"]
    assert said(file, change(["countries"], deny=["AQ"])) == [f"countries of {APP}"]
    assert said(file, change(["sources"], sources=["192.0.2.1"], min_sources=1)) == [
        f"addresses to learn from at {APP}"
    ]


def test_anything_else(file):
    before = open(file.path).read()
    assert what_changed(before, before) == []
    assert what_changed(before, before + "\n# a note\n") == ["something else in the file"]
    assert what_changed(before, "policies: [") == ["a version that cannot be read"]


def test_of_many_changes_at_once_the_first_ones_are_enough(client, file):
    sha = file.sha256()
    for n in range(9):
        sha = ProtectionFile(file).add_rule(f"s{n}.example.com", sha)
    first = file.backups()[-1]
    for name in file.backups()[:-1]:
        os.unlink(os.path.join(file.backup_dir, name))
    row = re.search(rf'<tr data-backup="{first}">.*?</tr>', client.get("/settings/backups").text, re.S)[0]
    shown, _, more = row.partition("<details")
    assert shown.count("got settings of its own") == 3 and more.count("got settings of its own") == 6
    assert "<summary>6 more</summary>" in more


def test_the_backups_say_what_came_after_them(client, policy, file):
    file.set_mode(APP, "prevent", file.sha256())
    file.set_mode("Any", "prevent", file.sha256())
    html = unescape(client.get("/settings/backups").text)
    rows = re.findall(r"<tr data-backup=.*?</tr>", html, re.S)
    assert "the default set to “Block attacks”" in rows[0] and f"{APP} set to “Block attacks”" in rows[1]
    # when, what was changed, and the button; nothing else to choose
    assert "What was changed" in html and "What restoring changes" not in html
    assert all(row.count("<button") == 1 and "<a " not in row for row in rows)
    oldest = file.backups()[-1]
    r = csrf_post(client, "/settings/backups/restore", {"name": oldest, "sha256": file.sha256()})
    page = client.get(r.headers["location"]).text
    assert "and every later one were undone" in page


def test_restoring_what_is_there_already_says_so(client, file):
    client.portal.call(keep_own_site, client.app)  # as a moment after the start
    file.set_mode(APP, "prevent", file.sha256())
    before = file.backups()[0]
    csrf_post(client, "/settings/backups/restore", {"name": before, "sha256": file.sha256()})
    r = csrf_post(client, "/settings/backups/restore", {"name": before, "sha256": file.sha256()})
    page = client.get(r.headers["location"]).text
    assert "Nothing was changed" in page and "were undone" not in page


def test_words_for_what_is_missing():
    for nothing in (None, "", Undefined()):
        assert attack_types(nothing) == [] and attack_names(nothing) == "" == fmt_agent_time(nothing, "UTC")
