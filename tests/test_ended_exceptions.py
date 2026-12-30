"""Control deletes a temporary exception soon after its end, and says afterwards what it was."""

import builtins
import logging
import os
import re
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import csrf_post
from oas_waf_control.app_state import app_state
from oas_waf_control.events import exception_id
from oas_waf_control.policy import PolicyFile
from oas_waf_control.web.app import create_app
from oas_waf_control.web.common import policy_of
from oas_waf_control.web.ended_exceptions import BY, WORDS, delete_ended
from support import add, ev
from test_limits_web import LATER, OVER, by_hand, exceptions, fields_of, item, one, sha, soon, tell, words

V2 = (Path(__file__).parents[1] / "deploy" / "local_policy.yaml.example").read_text()


def ago(seconds, tz=UTC):
    return (datetime.now(tz) - timedelta(seconds=seconds)).isoformat(timespec="seconds")


def look(client, now=None):
    delete_ended(app_state(client.app), now)


def names(client):
    return [e.name for e in exceptions(client)]


def copies(client):
    return policy_of(client.app.state.settings).backups()


def lines(client):
    return client.app.state.store.audit(100)


# --- what goes and what stays --------------------------------------------------------------------
def test_all_that_ended_go_in_one_write_with_one_copy(client, policy):
    by_hand(
        policy,
        item("over", hostName="^app$", url="^/a$", expires=OVER),
        item("trusted", "accept", sourceIp="198.51.100.7", expires=ago(120)),
        item("runs", hostName="^app$", url="^/b$", expires=soon()),
        item("stays", url="^/c$"),
    )
    before = policy.read_text()
    look(client)
    assert names(client) == ["runs", "stays"]
    assert exceptions(client)[0].hosts == ["app.example.com"]
    assert re.search(r"exceptions: \[runs, stays\]", policy.read_text())
    (copy,) = copies(client)
    assert policy_of(client.app.state.settings).backup_text(copy) == before
    assert client.app.state.store.get_state("policy_written_at")  # as after every other change: OAS WAF has to load it


def test_without_an_ended_one_the_file_is_not_touched(client, policy):
    by_hand(policy, item("runs", hostName="^app$", expires=LATER), item("stays", url="^/c$"))
    before = os.stat(policy)
    look(client)
    after = os.stat(policy)
    assert (before.st_ino, before.st_mtime_ns) == (after.st_ino, after.st_mtime_ns)
    assert copies(client) == [] and lines(client) == [] and not client.app.state.store.get_state("policy_written_at")


def test_there_is_a_minute_of_grace_and_the_zone_counts(client, policy):
    end = datetime(2026, 12, 30, 18, 0, tzinfo=UTC)
    by_hand(policy, item("one", hostName="^app$", expires="2026-12-30T19:00:00+01:00"))
    look(client, end + timedelta(seconds=59))
    assert names(client) == ["one"]
    look(client, end + timedelta(seconds=60))
    assert names(client) == []


def test_an_end_that_cannot_be_read_is_not_over(client, policy):
    # a mistake by hand: OAS WAF refuses it, and nobody knows when it was to end
    by_hand(
        policy,
        item("word", hostName="^app$", url="^/a$", expires="soon"),
        item("zone", hostName="^app$", url="^/b$", expires="2020-01-01T00:00:00"),
    )
    look(client)
    assert names(client) == ["word", "zone"]
    said = words(client.get("/exceptions").text)
    assert "Its end cannot be read" in said and "soon" in said and "Ended" not in said and "Before that" not in said


def test_two_with_one_name_stay(client, policy):
    # the first of them would go, whichever ended
    by_hand(policy, item("two", hostName="^app$", expires=LATER), item("two", hostName="^app$", expires=OVER))
    before = policy.read_bytes()
    look(client)
    assert policy.read_bytes() == before


def test_the_form_v1beta2_of_the_policy(client, policy):
    old = V2.rstrip() + (
        "\nexceptions:\n  # for the move\n  - name: over\n    action: skip\n    condition:\n"
        "      - {key: hostName, value: [^app$]}\n"
        f"      - {{key: expires, value: ['{OVER}']}}\n"
        "  - name: stays\n    action: skip\n    condition:\n      - {key: url, value: [^/c$]}\n"
    )
    policy.write_text(old)
    assert names(client) == ["over", "stays"]
    look(client)
    assert names(client) == ["stays"]


COMMENTED = """
exceptions:{eol}
  {top}# app
  - name: over-1
    action: skip
    hostName: ^app$
    expires: 2020-01-01T00:00:00Z
  # the move
  - name: over-2
    action: skip
    hostName: ^app$
    expires: 2020-01-01T00:00:00+01:00
  # for the editor
  - {last}
  # - name: an example
"""


@pytest.mark.parametrize("eol", ["", "  # ours"])
@pytest.mark.parametrize("top", ["", "# above\n\n  "])
def test_the_comments_in_the_file_stay(client, policy, eol, top):
    last = "{name: stays, action: skip, url: ^/c$}"
    policy.write_text(policy.read_text() + COMMENTED.format(eol=eol, top=top, last=last))
    before = policy.read_text()
    look(client)
    assert names(client) == ["stays"]
    after = policy.read_text()
    assert re.findall("#.*", after) == re.findall("#.*", before)
    assert after.index("# for the editor") < after.index("name: stays") < after.index("# - name: an example")


@pytest.mark.parametrize("eol", ["", "  # ours"])
def test_the_comments_stay_when_the_last_exception_goes(client, policy, eol):
    last = f"{{name: over-3, action: skip, hostName: ^app$, expires: '{OVER}'}}"
    policy.write_text(policy.read_text() + COMMENTED.format(eol=eol, top="", last=last))
    before = policy.read_text()
    look(client)
    assert names(client) == []
    # only the one on the line that goes is gone
    assert re.findall("#.*", policy.read_text()) == [c for c in re.findall("#.*", before) if c != "# ours"]


def test_the_hour_that_comes_twice(client, policy):
    # 02:30 in Zurich, first in summer time and an hour later in winter time
    by_hand(
        policy,
        item("first", hostName="^app$", expires="2026-10-25T02:30:00+02:00"),
        item("second", hostName="^app$", expires="2026-10-25T02:30:00+01:00"),
    )
    look(client, datetime(2026, 10, 25, 0, 40, tzinfo=UTC))
    assert names(client) == ["second"]
    look(client, datetime(2026, 10, 25, 1, 40, tzinfo=UTC))
    assert names(client) == []


# --- what must not break -------------------------------------------------------------------------
def test_a_change_of_somebody_else_wins(client, policy, monkeypatch):
    by_hand(policy, item("over", hostName="^app$", expires=OVER))
    real = PolicyFile.read

    def read(self):
        found = real(self)
        policy.write_text(policy.read_text().replace(OVER, LATER))  # just then, somebody gives it more time
        return found

    with monkeypatch.context() as patch:
        patch.setattr(PolicyFile, "read", read)
        look(client)
    assert names(client) == ["over"] and copies(client) == [] and lines(client) == []
    look(client)
    assert names(client) == ["over"]


@pytest.mark.parametrize(
    "text", ["policies: [", "exceptions: 5\npolicies: 7\n", None, "bad mode"], ids=["yaml", "shape", "gone", "refused"]
)
def test_a_file_that_cannot_be_used_is_left_alone(client, policy, caplog, text):
    if text is None:
        policy.unlink()
    elif text == "bad mode":
        by_hand(policy, item("over", hostName="^app$", expires=OVER))
        policy.write_text(re.sub(r"mode: [a-z-]+", "mode: nonsense", policy.read_text(), count=1))
    else:
        policy.write_text(text)
    before = policy.read_bytes() if policy.exists() else None
    with caplog.at_level(logging.INFO):
        for _ in range(5):
            look(client)
    assert (policy.read_bytes() if policy.exists() else None) == before
    assert copies(client) == [] and lines(client) == []
    assert len([r for r in caplog.records if r.levelno >= logging.WARNING]) <= 1


def broken_disk(monkeypatch, part):
    """Writing below a directory with this name fails after the file was made, as on a full disk."""
    real = builtins.open

    def full(path, mode="r", *args, **kwargs):
        fh = real(path, mode, *args, **kwargs)
        if "w" in mode and part in str(path):
            fh.close()
            raise OSError(28, "No space left on device", str(path))
        return fh

    monkeypatch.setattr(builtins, "open", full)


def test_a_disk_that_is_full_leaves_no_copies_behind(client, policy, monkeypatch, caplog):
    by_hand(policy, item("over", hostName="^app$", url="^/a$", expires=OVER))
    before = policy.read_bytes()
    with monkeypatch.context() as patch, caplog.at_level(logging.INFO):
        broken_disk(patch, "policy-backups")
        for _ in range(5):
            look(client)
        page = words(client.get("/exceptions").text)
    assert policy.read_bytes() == before and copies(client) == [] and lines(client) == []
    assert [p.name for p in policy.parent.iterdir()] == [policy.name]
    assert len([r for r in caplog.records if r.levelno >= logging.WARNING]) == 1
    assert "Ended, has no effect" in page
    assert "could not be deleted" in page and "No space left" in page and "tries again" in page
    look(client)
    assert names(client) == [] and "could not be deleted" not in client.get("/exceptions").text


def test_a_line_that_cannot_be_written_does_not_stop_it(client, policy, monkeypatch, caplog):
    by_hand(policy, item("over", hostName="^app$", expires=OVER))

    def broken(*_args, **_kw):
        raise RuntimeError("locked")

    monkeypatch.setattr(client.app.state.store, "add_audit", broken)
    look(client)
    assert names(client) == [] and client.app.state.store.get_state("policy_written_at")
    assert "over" in caplog.text


# --- afterwards ----------------------------------------------------------------------------------
def test_the_audit_log_says_what_it_was(client, policy):
    by_hand(
        policy,
        {**item("ui-1", hostName="^app$", url="^/notes$", method="POST", expires=OVER), "comment": "Move"},
        item("ui-2", "accept", sourceIp="198.51.100.7", expires=OVER),
    )
    look(client)
    second, first = lines(client)
    assert (first.user, first.ip, first.action, first.result) == (BY, "", WORDS, "done")
    for part in ("ui-1", "/notes", "app", "POST", "Move", "01.01.2020", "Nothing that is sent to"):
        assert part in first.details, part
    assert "It has ended" not in first.details
    assert "ui-2" in second.details and "198.51.100.7" in second.details
    page = words(client.get("/settings/audit?q=ui-2").text)
    assert BY in page and "198.51.100.7" in page and "/notes" not in page


def test_the_audit_log_says_where_those_of_the_default_count_again(client, policy):
    by_hand(policy, item("own", hostName="^app$", expires=OVER), item("wide", "accept", url="^/secret$"))
    text = policy.read_text().replace("exceptions: [own, wide]", "exceptions: [own]")
    policy.write_text(re.sub(r"(  default:\n)", r"\1    exceptions: [wide]\n", text, count=1))
    look(client)
    (line,) = lines(client)
    assert "app.example.com" in line.details and "those of the default count there" in line.details
    assert "/secret" in line.details


def settled(client, name, **more):
    return add(client, ev(override="Accept", exceptions=exception_id(name), path="/notes/save", **more))[0]


def test_an_event_still_says_that_a_temporary_exception_applied(client, policy):
    by_hand(policy, item("over", "accept", hostName="^app$", url="^/notes/save$", expires=OVER))
    look(client)
    event = settled(client, "over")
    for page in (f"/events/{event}", f"/events/{event}/pane", f"/exceptions/new?event={event}"):
        html = client.get(page).text
        said = words(html)
        assert "temporary exception" in said and "allow whole request on /notes/save" in said, page
        assert "01.01.2020" in said and "deleted" in said and "/exceptions/edit?name=" not in html, page
    other = settled(client, "never seen", ref_id="r2")
    assert "It is not there any more" in words(client.get(f"/events/{other}").text)


def test_what_is_kept_about_it_goes_with_the_events(client, policy):
    by_hand(policy, item("over", "accept", hostName="^app$", expires=OVER))
    look(client)
    store = client.app.state.store
    assert store.purge_ended_exceptions_older_than(1) == 0 and store.states("ended-exception:")
    assert store.purge_ended_exceptions_older_than(1, datetime.now(UTC) + timedelta(days=2)) == 1
    assert not store.states("ended-exception:") and store.get_state("policy_written_at")


def test_what_it_covered_is_open_if_it_comes_back(client, policy):
    host = "(?i)^app\\.example\\.com$"
    by_hand(policy, item("over", hostName=host, paramName="^comment$", expires=OVER))
    look(client)
    one(client)
    assert "/notes/save" in client.get("/events?open=1").text


def test_one_from_a_restored_copy_goes_again(client, policy):
    by_hand(policy, item("over", hostName="^app$", expires=OVER))
    look(client)
    (name,) = copies(client)
    form = {"name": name, "sha256": policy_of(client.app.state.settings).sha256()}
    assert csrf_post(client, "/settings/backups/restore", form).status_code == 303
    assert names(client) == ["over"]
    look(client)
    assert names(client) == []


# --- the pages -----------------------------------------------------------------------------------
@pytest.fixture
def knowing(client, policy):
    tell(client)
    return client


def test_the_forms_say_that_it_is_deleted(knowing, policy):
    by_hand(policy, item("runs", hostName="^app$", expires=LATER))
    event = one(knowing)
    for page in ("/exceptions/plain", f"/exceptions/new?event={event}", "/exceptions/edit?name=runs"):
        assert "At its end it is deleted" in words(knowing.get(page).text), page
    assert "At its end it is deleted" in words(knowing.get("/exceptions").text)  # trusted addresses
    assert "Then it is deleted" in words(knowing.get(f"/events/{event}").text)


def test_one_with_an_end_has_one_button(knowing, policy):
    by_hand(
        policy,
        item("runs", hostName="^app$", url="^/a$", expires=LATER),
        item("trusted", "accept", sourceIp="198.51.100.7", expires=LATER),
        item("over", hostName="^app$", url="^/b$", expires=OVER),
        item("stays", url="^/c$"),
    )
    page = knowing.get("/exceptions").text

    def named(action):
        forms = "".join(re.findall(rf'action="{action}".*?</form>', page, re.S))
        return set(re.findall(r'name="name" value="(\w+)"', forms))

    assert named("/exceptions/end") == {"runs", "trusted"} and named("/exceptions/delete") == {"over", "stays"}


def test_saving_one_that_was_deleted_meanwhile_says_why(knowing, policy):
    by_hand(policy, item("over", hostName="^app$", expires=OVER))
    sent = fields_of(knowing.get("/exceptions/edit?name=over").text, "/exceptions/edit")
    look(knowing)
    r = csrf_post(knowing, "/exceptions/edit", sent)
    assert r.status_code == 404 and "deleted at its end" in words(r.text)


@pytest.mark.parametrize("action", ["end", "delete"])
def test_a_button_for_one_that_was_deleted_meanwhile_says_why(knowing, policy, action):
    by_hand(policy, item("over", hostName="^app$", expires=OVER))
    form = {"name": "over", "sha256": sha(knowing)}
    look(knowing)
    r = csrf_post(knowing, f"/exceptions/{action}", form)
    assert r.status_code == 409 and "deleted at its end" in words(r.text) and "no exception named" not in r.text


def test_end_now_does_not_choose_between_two_with_one_name(knowing, policy):
    by_hand(policy, item("two", hostName="^app$", expires=LATER), item("two", hostName="^b$", expires=LATER))
    before = policy.read_bytes()
    r = csrf_post(knowing, "/exceptions/end", {"name": "two", "sha256": sha(knowing)})
    assert r.status_code == 400 and "two exceptions with this name" in words(r.text)
    assert policy.read_bytes() == before


def test_end_now_is_kept_too(knowing, policy):
    by_hand(policy, item("runs", "accept", hostName="^app$", url="^/notes/save$", expires=LATER))
    assert csrf_post(knowing, "/exceptions/end", {"name": "runs", "sha256": sha(knowing)}).status_code == 303
    line = lines(knowing)[0]
    assert line.user != BY and "runs" in line.details and "/notes/save" in line.details
    said = words(knowing.get(f"/events/{settled(knowing, 'runs')}").text)
    assert "temporary exception" in said and "2099" not in said


def test_it_is_looked_after_from_the_start(settings, policy):
    by_hand(policy, item("ui-move", hostName="^app$", expires=OVER))
    app = create_app(replace(settings, update_check=False, nginx_update_check=False))
    with TestClient(app):
        for _ in range(100):
            if "ui-move" not in policy.read_text():
                break
            time.sleep(0.05)
    assert "ui-move" not in policy.read_text()
