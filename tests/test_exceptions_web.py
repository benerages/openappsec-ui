import hashlib
import re
from datetime import UTC, datetime, timedelta
from html import unescape as html_unescape

import pytest

from conftest import csrf_post
from openappsec_ui.events import Event
from openappsec_ui.policy import PolicyWriteError
from openappsec_ui.timefmt import to_agent_ts
from openappsec_ui.web.exception_views import safe_back
from support import insert_event


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def add_event(client, **kw):
    base = dict(
        ref_id="r-1",
        event_time="2026-12-14T08:12:00.000",
        host="app.example.com",
        http_host="app.example.com",
        method="GET",
        path="/search.php",
        query="id=1",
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
    base.update(kw)
    store = client.app.state.store
    insert_event(
        store,
        "ts-" + base["path"],
        "h-" + base["path"] + base["host"] + base["event_time"] + base["source_ip"],
        Event(**base),
    )
    return max(e.id for e in store.query_events(_all(), per_page=500)[0])


def _all():
    from openappsec_ui.db import EventFilter

    return EventFilter(since=None, until=None)


def checkbox(html, key):
    m = re.search(r'<input type="checkbox" name="fields" value="' + key + r'"[^>]*>', html)
    assert m, key
    return m.group(0)


def test_form_prefilled(client, policy):
    eid = add_event(client)
    html = client.get(f"/exceptions/new?event={eid}").text
    for key in ("hostName", "url", "paramName"):
        assert "checked" in checkbox(html, key)
    for key in ("paramValue", "sourceIp"):
        assert "checked" not in checkbox(html, key)
    assert "/search.php" in html and "1&#39; or 1=1--" in html and "192.0.2.7" in html
    assert 'name="action" value="skip" checked' in html
    for action in ("accept", "suppressLog", "drop"):
        assert f'name="action" value="{action}"' in html
    assert f'name="sha256" value="{sha(policy)}"' in html


def test_the_forms_offer_a_pattern_for_a_masked_path(client, policy):
    eid = add_event(client, path="/x;token=***/list")
    for page in (f"/exceptions/new?event={eid}", f"/events/{eid}"):
        assert "^/x;token=[^/]*/list$" in client.get(page).text


def test_form_disables_empty_fields(client, policy):
    eid = add_event(client, matched_parameter="", matched_sample="")
    html = client.get(f"/exceptions/new?event={eid}").text
    assert "disabled" in checkbox(html, "paramName")
    assert "checked" not in checkbox(html, "paramName")


def test_form_unknown_event(client, policy):
    assert client.get("/exceptions/new?event=999").status_code == 404


def test_preview_shows_yaml(client, policy):
    eid = add_event(client)
    before = policy.read_text()
    r = csrf_post(
        client,
        "/exceptions/preview",
        {"event": eid, "fields": ["url", "paramName"], "action": "accept", "comment": "FP search"},
    )
    assert r.status_code == 200
    assert "+      exceptions: [ui-" in r.text
    assert "^/search\\.php$" in r.text
    assert "+    comment: FP search" in r.text
    assert policy.read_text() == before


def test_create_writes_policy_and_attaches_to_host(client, policy):
    eid = add_event(client)
    r = csrf_post(
        client,
        "/exceptions",
        {
            "event": eid,
            "fields": ["hostName", "url", "paramName"],
            "action": "skip",
            "comment": "FP search",
            "sha256": sha(policy),
        },
    )
    assert r.status_code == 303 and r.headers["location"].startswith("/events?saved=ui-")
    text = policy.read_text()
    name = re.search(r"- name: (ui-\d{8}-\d{6}-sql-injection)", text).group(1)
    assert '- host: "app.example.com"\n      mode: detect-learn' in text
    assert f"exceptions: [{name}]" in text
    assert "      - ^app\\.example\\.com$" in text
    assert "      - ^/search\\.php$" in text
    assert "      - ^id$" in text
    assert client.app.state.store.get_state("policy_written_at")
    assert name in client.get("/exceptions").text


def test_create_twice_in_one_second_gets_distinct_names(client, policy, monkeypatch):
    from datetime import datetime

    from openappsec_ui.web import routes_exceptions

    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 12, 14, 9, 12, 0, tzinfo=tz)

    monkeypatch.setattr(routes_exceptions, "datetime", Frozen)
    eid = add_event(client)
    for _ in range(2):
        r = csrf_post(
            client,
            "/exceptions",
            {"event": eid, "fields": ["url"], "action": "accept", "comment": "", "sha256": sha(policy)},
        )
        assert r.status_code == 303
    text = policy.read_text()
    assert "- name: ui-20261214-091200-sql-injection\n" in text
    assert "- name: ui-20261214-091200-sql-injection-2\n" in text


def test_create_on_default_rule(client, policy):
    eid = add_event(client, host="Any", http_host="other.example.com", path="/x")
    r = csrf_post(
        client,
        "/exceptions",
        {"event": eid, "fields": ["url"], "action": "suppressLog", "comment": "", "sha256": sha(policy)},
    )
    assert r.status_code == 303
    text = policy.read_text()
    assert re.search(r"  default:\n(    .*\n)*    exceptions: \[ui-", text)
    assert "action: suppressLog" in text


def test_create_for_rule_that_no_longer_exists_uses_default(client, policy):
    eid = add_event(client, host="gone.example.com", http_host="gone.example.com", path="/y")
    r = csrf_post(
        client,
        "/exceptions",
        {"event": eid, "fields": ["url"], "action": "accept", "comment": "", "sha256": sha(policy)},
    )
    assert r.status_code == 303
    assert re.search(r"  default:\n(    .*\n)*    exceptions: \[ui-", policy.read_text())


def test_create_requires_field(client, policy):
    eid = add_event(client)
    before = policy.read_text()
    r = csrf_post(client, "/exceptions", {"event": eid, "action": "accept", "comment": "", "sha256": sha(policy)})
    assert r.status_code == 400
    assert "Select at least one field" in r.text
    assert policy.read_text() == before


def test_create_rejects_unoffered_action(client, policy):
    eid = add_event(client)
    r = csrf_post(
        client,
        "/exceptions",
        {"event": eid, "fields": ["url"], "action": "block-all", "comment": "", "sha256": sha(policy)},
    )
    assert r.status_code == 400


def test_create_requires_csrf(client, policy):
    eid = add_event(client)
    r = client.post(
        "/exceptions",
        data={"event": eid, "fields": ["url"], "action": "accept", "sha256": sha(policy)},
        headers={"Origin": "https://appsec.example.com"},
    )
    assert r.status_code == 403


def test_conflict_message(client, policy):
    eid = add_event(client)
    old = sha(policy)
    policy.write_text(policy.read_text() + "\n# edited by hand\n")
    r = csrf_post(
        client, "/exceptions", {"event": eid, "fields": ["url"], "action": "accept", "comment": "", "sha256": old}
    )
    assert r.status_code == 409
    assert "The policy was changed in the meantime. Reload the page." in r.text
    assert "ui-" not in policy.read_text()


HANDWRITTEN = """
exceptions:
  - name: allow-office
    action: skip
    comment: "<b>office</b>"
    sourceIp:
      - 198.51.100.0/24
"""


def handwritten(policy):
    text = policy.read_text().replace(
        '      custom-response: appsec-default-web-user-response\n    - host: "shop',
        '      custom-response: appsec-default-web-user-response\n      exceptions: [allow-office]\n    - host: "shop',
        1,
    )
    policy.write_text(text + HANDWRITTEN)


def test_list_includes_handwritten(client, policy):
    handwritten(policy)
    html = client.get("/exceptions").text
    assert "allow-office" in html
    assert "198.51.100.0/24" in html
    assert "app.example.com" in html
    assert "&lt;b&gt;office&lt;/b&gt;" in html
    assert "skip" in html.lower()


def test_list_filter_by_host(client, policy):
    handwritten(policy)
    assert "allow-office" not in client.get("/exceptions?host=shop.example.com").text
    assert "allow-office" in client.get("/exceptions?host=app.example.com").text


def test_list_empty(client, policy):
    assert "No exceptions yet" in client.get("/exceptions").text


def test_delete_removes_references(client, policy):
    handwritten(policy)
    r = csrf_post(client, "/exceptions/delete", {"name": "allow-office", "sha256": sha(policy)})
    assert r.status_code == 303
    text = policy.read_text()
    assert "allow-office" not in text
    assert "exceptions:" not in text


def test_delete_conflict(client, policy):
    handwritten(policy)
    old = sha(policy)
    policy.write_text(policy.read_text() + "# x\n")
    r = csrf_post(client, "/exceptions/delete", {"name": "allow-office", "sha256": old})
    assert r.status_code == 409
    assert "allow-office" in policy.read_text()


def test_confirm_text_is_not_inline_script(client, policy):
    handwritten(policy)
    html = client.get("/exceptions").text
    assert "onsubmit" not in html
    assert 'data-confirm="Delete the exception allow-office?' in html


def test_create_write_error_shows_reason(client, policy):
    import os

    eid = add_event(client)
    os.chmod(policy.parent, 0o555)
    try:
        r = csrf_post(
            client,
            "/exceptions",
            {"event": eid, "fields": ["url"], "action": "accept", "comment": "", "sha256": sha(policy)},
        )
    finally:
        os.chmod(policy.parent, 0o755)
    assert r.status_code == 500
    assert "Could not write the policy" in r.text


def test_create_redirects_back_with_filters(client, policy):
    eid = add_event(client)
    back = "/events?host=app.example.com&type=SQL&saved=old"
    r = csrf_post(
        client,
        "/exceptions",
        {"event": eid, "fields": ["url"], "action": "accept", "comment": "", "sha256": sha(policy), "back": back},
    )
    assert r.status_code == 303
    assert re.fullmatch(
        r"/events\?host=app\.example\.com&type=SQL&saved=ui-\d{8}-\d{6}-sql-injection", r.headers["location"]
    ), r.headers["location"]


def test_create_without_back_goes_to_events(client, policy):
    eid = add_event(client)
    r = csrf_post(
        client,
        "/exceptions",
        {"event": eid, "fields": ["url"], "action": "accept", "comment": "", "sha256": sha(policy)},
    )
    assert r.headers["location"].startswith("/events?saved=ui-")


@pytest.mark.parametrize(
    "value",
    [
        "https://evil.example/events",
        "//evil.example/events",
        "/exceptions",
        "/events/../x",
        "/eventsx",
        "",
        "javascript:alert(1)",
        "http://[",
    ],
)
def test_safe_back_rejects_foreign(value):
    assert safe_back(value) == "/events"


def test_safe_back_keeps_list_view():
    assert safe_back("/events?view=list&param=&saved=x") == "/events?view=list&param="


def test_form_keeps_back(client, policy):
    eid = add_event(client)
    html = client.get(f"/exceptions/new?event={eid}&back=%2Fevents%3Fhost%3Dapp.example.com").text
    assert 'name="back" value="/events?host=app.example.com"' in html


# --- edit -----------------------------------------------------------------------------------
def created(client, policy):
    eid = add_event(client)
    csrf_post(
        client,
        "/exceptions",
        {"event": eid, "fields": ["url", "paramName"], "action": "accept", "comment": "FP", "sha256": sha(policy)},
    )
    return re.search(r"- name: (ui-\S+)", policy.read_text()).group(1)


def edit_data(policy, name, **kw):
    data = {
        "name": name,
        "action": "accept",
        "comment": "FP",
        "sha256": sha(policy),
        "cond_url": "^/search\\.php$",
        "cond_paramName": "^id$",
    }
    data.update(kw)
    return data


def test_edit_form_prefilled(client, policy):
    name = created(client, policy)
    html = client.get(f"/exceptions/edit?name={name}").text
    assert re.search(r'<textarea[^>]*name="cond_url"[^>]*>\^/search\\\.php\$</textarea>', html)
    assert re.search(r'<textarea[^>]*name="cond_sourceIp"[^>]*></textarea>', html)
    assert "regular expressions matched against the whole value" in html
    assert "^/api/containers/[0-9a-f]+/logs/stream$" in html
    assert f'name="sha256" value="{sha(policy)}"' in html


def test_edit_saves_regex(client, policy):
    name = created(client, policy)
    r = csrf_post(
        client,
        "/exceptions/edit",
        edit_data(
            policy,
            name,
            cond_url="^/api/containers/[0-9a-f]+/logs/stream$\n",
            cond_paramName="",
            action="suppressLog",
            comment="docker logs",
        ),
    )
    assert r.status_code == 303
    assert r.headers["location"] == f"/exceptions?host=app.example.com&updated={name}"
    text = policy.read_text()
    assert "      - ^/api/containers/[0-9a-f]+/logs/stream$\n" in text
    assert "paramName" not in text.split(f"name: {name}")[1]
    html = client.get(r.headers["location"]).text
    assert f"Exception {name} updated. The agent usually loads it within 30 to 90 seconds" in html


def test_edit_bad_regex_400_keeps_input(client, policy):
    name = created(client, policy)
    before = policy.read_text()
    r = csrf_post(client, "/exceptions/edit", edit_data(policy, name, cond_url="^(/x$"))
    assert r.status_code == 400
    assert "^(/x$" in r.text
    assert policy.read_text() == before


def test_edit_unknown_404(client, policy):
    assert client.get("/exceptions/edit?name=nope").status_code == 404


def test_edit_preview_diff(client, policy):
    name = created(client, policy)
    before = policy.read_text()
    r = csrf_post(client, "/exceptions/edit/preview", edit_data(policy, name, action="suppressLog"))
    assert r.status_code == 200
    assert "+    action: suppressLog" in r.text
    assert policy.read_text() == before


def test_edit_keeps_handwritten_action(client, policy):
    handwritten(policy)
    html = client.get("/exceptions/edit?name=allow-office").text
    assert 'value="skip" checked' in html
    data = {
        "name": "allow-office",
        "action": "skip",
        "comment": "office",
        "sha256": sha(policy),
        "cond_sourceIp": "198.51.100.0/24\n198.51.100.7",
    }
    r = csrf_post(client, "/exceptions/edit", data)
    assert r.status_code == 303
    assert "      - 198.51.100.7\n" in policy.read_text()
    data.update(action="block-all", sha256=sha(policy))
    assert csrf_post(client, "/exceptions/edit", data).status_code == 400


def test_edit_conflict(client, policy):
    name = created(client, policy)
    data = edit_data(policy, name, comment="changed")
    policy.write_text(policy.read_text() + "\n# by hand\n")
    r = csrf_post(client, "/exceptions/edit", data)
    assert r.status_code == 409
    assert "This is the exception as it is now" in r.text
    # the form shows the current exception, not the rejected input with the new checksum
    assert 'value="changed"' not in r.text and ">changed<" not in r.text
    assert f'name="sha256" value="{sha(policy)}"' in r.text


def test_edit_conflict_for_deleted_exception(client, policy):
    name = created(client, policy)
    data = edit_data(policy, name, comment="changed")
    policy.write_text(policy.read_text().split("\nexceptions:")[0] + "\n# by hand\n")
    r = csrf_post(client, "/exceptions/edit", data)
    assert r.status_code == 404  # the exception is gone, so there is nothing left to edit


def test_edit_requires_csrf(client, policy):
    name = created(client, policy)
    r = client.post("/exceptions/edit", data=edit_data(policy, name), follow_redirects=False)
    assert r.status_code == 403


def test_list_has_edit_link(client, policy):
    handwritten(policy)
    assert 'href="/exceptions/edit?name=allow-office"' in client.get("/exceptions").text


def test_create_with_malformed_back_still_redirects(client, policy):
    eid = add_event(client)
    r = csrf_post(
        client,
        "/exceptions",
        {"event": eid, "fields": ["url"], "action": "accept", "comment": "", "sha256": sha(policy), "back": "http://["},
    )
    assert r.status_code == 303
    assert r.headers["location"].startswith("/events?saved=ui-")


def handwritten_with(policy, conditions: str):
    policy.write_text(
        policy.read_text() + "\nexceptions:\n  - name: by-hand\n    action: accept\n    comment: kept\n" + conditions,
        newline="\n",
    )


def test_edit_refuses_value_with_line_break(client, policy):
    handwritten_with(policy, '    paramValue:\n      - "^first\\nsecond$"\n')
    html = client.get("/exceptions/edit?name=by-hand").text
    assert "spans several lines" in html
    before = policy.read_text()
    data = {
        "name": "by-hand",
        "action": "accept",
        "comment": "changed",
        "sha256": sha(policy),
        "cond_paramValue": "^first\nsecond$",
    }
    r = csrf_post(client, "/exceptions/edit", data)
    assert r.status_code == 400
    assert policy.read_text() == before


def test_edit_keeps_regex_whitespace(client, policy):
    handwritten_with(policy, '    paramValue:\n      - " admin "\n')
    data = {
        "name": "by-hand",
        "action": "accept",
        "comment": "changed",
        "sha256": sha(policy),
        "cond_paramValue": " admin ",
    }
    assert csrf_post(client, "/exceptions/edit", data).status_code == 303
    text = policy.read_text()
    assert '      - " admin "\n' in text and "comment: changed" in text


def _save(client, eid, fields=("url", "paramName")):
    html = client.get(f"/exceptions/new?event={eid}").text
    sha256 = re.search(r'name="sha256" value="([0-9a-f]+)"', html).group(1)
    r = csrf_post(client, "/exceptions", {"event": eid, "fields": list(fields), "action": "accept", "sha256": sha256})
    assert r.status_code == 303
    return re.search(r"saved=([^&]+)", r.headers["location"]).group(1)


def test_form_warns_when_already_covered(client, policy):
    eid = add_event(client)
    assert "already matches" not in client.get(f"/exceptions/new?event={eid}").text
    name = _save(client, eid)
    html = client.get(f"/exceptions/new?event={eid}").text
    assert "already matches" in html and name in html


def test_events_mark_covered_groups(client, policy):
    eid = add_event(client, event_time="2026-12-14T08:12:00.000")
    add_event(client, path="/other", event_time="2026-12-14T08:13:00.000")
    name = _save(client, eid)
    for view in ("", "&view=list"):
        html = client.get(f"/events?from=2026-12-01&to=2026-12-31{view}").text
        assert html.count("has-exception") == 1, view
        assert f"/exceptions/edit?name={name}" in html
    # the list opens with its newest group next to it, here the one without an exception
    html = client.get("/events?from=2026-12-01&to=2026-12-31").text
    assert "Create exception" in html and "Add another exception" not in html
    pane = client.get(f"/events/{eid}/pane").text
    assert "Covered by an exception" in pane and "Add another exception" in pane and name in pane


def test_events_fold_long_paths(client, policy):
    long_path = "/api/containers/" + "0123456789abcdef" * 4 + "/logs/stream"
    add_event(client, path=long_path)
    html = client.get("/events?from=2026-12-01&to=2026-12-31").text
    assert f'title="{long_path}' in html and "<code>/api/containers/…/logs/stream</code>" in html
    listed = client.get("/events?from=2026-12-01&to=2026-12-31&view=list").text
    assert '<details class="clip">' in listed and long_path in listed


def test_events_match_exceptions_off_the_event_loop(client, policy, monkeypatch):
    import asyncio

    from openappsec_ui.exception_builder import Matcher

    eid = add_event(client)
    _save(client, eid)
    on_loop = []
    real = Matcher.covering

    def spy(*args):
        try:
            asyncio.get_running_loop()
            on_loop.append(True)
        except RuntimeError:
            on_loop.append(False)
        return real(*args)

    monkeypatch.setattr(Matcher, "covering", spy)
    for view in ("", "&view=list"):
        client.get(f"/events?from=2026-12-01&to=2026-12-31{view}")
    assert on_loop and not any(on_loop)


def test_marker_and_warning_name_action_and_scope(client, policy):
    eid = add_event(client)
    _save(client, eid)
    text = policy.read_text().replace("    action: accept\n", "    action: suppressLog\n", 1)
    policy.write_text(text)
    html = client.get("/events?from=2026-12-01&to=2026-12-31").text
    assert "✓ Stop logging only" in html
    assert "whether the request is blocked does not change" in html
    assert "still blocked" not in html
    form = client.get(f"/exceptions/new?event={eid}").text
    assert "Stop logging only" in form and "app.example.com" in form


def test_events_page_matching_is_bounded(client, policy):
    import time

    for i in range(50):
        add_event(
            client,
            path="/" + "a" * 60 + f"!{i}",
            event_time=f"2026-12-14T08:{i:02d}:00.000",
            source_ip=f"192.0.2.{i + 1}",
        )
    alternatives = "\n".join(f"      - ^/(a|aa{'a' * i})+$" for i in range(10))
    policy.write_text(
        policy.read_text().replace(
            '      custom-response: appsec-default-web-user-response\n    - host: "shop',
            '      custom-response: appsec-default-web-user-response\n      exceptions: [slow]\n    - host: "shop',
            1,
        )
        + f"\nexceptions:\n  - name: slow\n    action: accept\n    url:\n{alternatives}\n"
    )
    started = time.monotonic()
    r = client.get("/events?from=2026-12-01&to=2026-12-31&view=list")
    assert r.status_code == 200
    assert time.monotonic() - started < 3
    assert "Not every event on this page was checked against the exceptions" in r.text


def test_exception_form_says_when_matching_was_cut_short(client, policy, monkeypatch):
    from openappsec_ui.exception_builder import MatchBudget
    from openappsec_ui.web import routes_exceptions

    eid = add_event(client)
    _save(client, eid)
    monkeypatch.setattr(routes_exceptions, "MatchBudget", lambda: MatchBudget(0))
    form = client.get(f"/exceptions/new?event={eid}").text
    assert "already matches an exception" not in form
    assert "Not every exception in the policy was checked against this event" in form


def test_events_page_warns_when_one_pattern_times_out(client, policy):
    add_event(client, path="/" + "a" * 60 + "!", event_time="2026-12-14T08:00:00.000")
    policy.write_text(
        policy.read_text().replace(
            '      custom-response: appsec-default-web-user-response\n    - host: "shop',
            '      custom-response: appsec-default-web-user-response\n      exceptions: [slow]\n    - host: "shop',
            1,
        )
        + "\nexceptions:\n  - name: slow\n    action: accept\n    url:\n      - ^/(a|aa)+$\n"
    )
    html = client.get("/events?from=2026-12-01&to=2026-12-31&view=list").text
    assert "Not every event on this page was checked against the exceptions" in html


def test_events_page_says_when_policy_could_not_be_read(client, policy):
    add_event(client)
    policy.write_text("rules: [unclosed\n")
    html = client.get("/events?from=2026-12-01&to=2026-12-31").text
    assert "were not checked against its exceptions" in html


def test_new_form_defaults_allow_without_parameter(client, policy):
    eid = add_event(client, matched_parameter="", matched_sample="")
    html = client.get(f"/exceptions/new?event={eid}").text
    assert 'name="action" value="accept" checked' in html
    assert 'value="skip" checked' not in html


def test_new_form_explains_actions(client, policy):
    eid = add_event(client)
    html = client.get(f"/exceptions/new?event={eid}").text
    assert "the checked parameter is not inspected, the rest of the request still is" in html
    assert "the whole request passes, even an attack in another parameter" in html
    assert "matching requests are always blocked, also harmless ones" in html


def test_create_skip_exception_writes_action_skip(client, policy):
    eid = add_event(client)
    r = csrf_post(
        client,
        "/exceptions",
        {"event": eid, "fields": ["url", "paramName"], "action": "skip", "comment": "", "sha256": sha(policy)},
    )
    assert r.status_code == 303
    assert "    action: skip\n" in policy.read_text()


def test_edit_offers_four_actions(client, policy):
    name = created(client, policy)
    html = client.get(f"/exceptions/edit?name={name}").text
    for action in ("skip", "accept", "suppressLog", "drop"):
        assert f'name="action" value="{action}"' in html
    assert "(set in the policy file)" not in html


def test_list_and_edit_warn_on_allow_with_parameter(client, policy):
    eid = add_event(client)
    name = _save(client, eid)  # accept with url + paramName
    assert "lets the whole request through" in client.get("/exceptions").text
    assert "lets the whole request through" in client.get(f"/exceptions/edit?name={name}").text
    eid2 = add_event(client, path="/other")
    r = csrf_post(
        client,
        "/exceptions",
        {"event": eid2, "fields": ["url", "paramName"], "action": "skip", "comment": "", "sha256": sha(policy)},
    )
    assert r.status_code == 303
    html = client.get("/exceptions").text
    assert html.count('class="warn-text"') == 1


def test_marker_effect_for_skip_parameter(client, policy):
    eid = add_event(client)
    r = csrf_post(
        client,
        "/exceptions",
        {"event": eid, "fields": ["url", "paramName"], "action": "skip", "comment": "", "sha256": sha(policy)},
    )
    assert r.status_code == 303
    html = client.get("/events?from=2026-12-01&to=2026-12-31").text
    assert "the matching parameter is not inspected; the rest of the request still is" in html


# --- only without exception (v0.5) ------------------------------------------------------------
def test_open_filter_hides_covered_groups(client, policy):
    eid = add_event(client, event_time="2026-12-14T08:12:00.000")
    add_event(client, path="/other", event_time="2026-12-14T08:13:00.000")
    _save(client, eid)
    html = client.get("/events?from=2026-12-01&to=2026-12-31&open=1").text
    assert html.count('<div class="grp') == 1 and "/other" in html and "has-exception" not in html
    assert re.search(r'aria-current="page">Open <span class="n">1</span>', html)
    assert re.search(r'">Covered <span class="n">1</span>', html) and re.search(r'">All <span class="n">2</span>', html)
    assert "1 group, 1 event" in html
    assert client.get("/events?from=2026-12-01&to=2026-12-31").text.count('<div class="grp') == 2


def test_open_filter_paginates_remaining(client, policy, monkeypatch):
    from openappsec_ui.web import routes_events

    eid = add_event(client, event_time="2026-12-14T08:15:00.000")
    add_event(client, path="/b", event_time="2026-12-14T08:14:00.000")
    add_event(client, path="/c", event_time="2026-12-14T08:13:00.000")
    _save(client, eid)
    monkeypatch.setattr(routes_events, "PER_PAGE", 1)
    first = client.get("/events?from=2026-12-01&to=2026-12-31&open=1").text
    assert first.count('<div class="grp') == 1 and "/b" in first
    nxt = html_unescape(re.search(r'href="([^"]*page=2[^"]*)"', first).group(1))
    assert "open=1" in nxt
    second = client.get(nxt).text
    assert second.count('<div class="grp') == 1 and "/c" in second
    assert "page=3" not in second


def test_open_filter_budget_exhausted_keeps_groups_and_warns(client, policy, monkeypatch):
    from openappsec_ui import open_groups

    eid = add_event(client, event_time="2026-12-14T08:12:00.000")
    add_event(client, path="/other", event_time="2026-12-14T08:13:00.000")
    _save(client, eid)
    monkeypatch.setattr(open_groups, "OPEN_BUDGET_SECONDS", 0)
    html = client.get("/events?from=2026-12-01&to=2026-12-31&open=1").text
    assert html.count('<div class="grp') == 2
    assert "Not every event on this page was checked" in html


def test_open_filter_says_when_scan_was_capped(client, policy, monkeypatch):
    from openappsec_ui import open_groups

    add_event(client, event_time="2026-12-14T08:12:00.000")
    add_event(client, path="/other", event_time="2026-12-14T08:13:00.000")
    monkeypatch.setattr(open_groups, "OPEN_SCAN_LIMIT", 1)
    html = client.get("/events?from=2026-12-01&to=2026-12-31&open=1").text
    assert "Only the newest 1 groups were checked for exceptions" in html
    assert html.count('<div class="grp') == 2  # the unchecked group stays visible


def test_covered_offers_no_older_events_where_the_check_ends_before_them(client, policy, monkeypatch):
    from openappsec_ui import open_groups

    add_event(client, event_time="2026-12-14T08:12:00.000")
    add_event(client, path="/other", event_time="2026-12-14T08:13:00.000")
    add_event(client, path="/old", event_time="2026-12-01T08:13:00.000")
    period = "/events?from=2026-12-10&to=2026-12-31"
    assert "Show older events" in client.get(f"{period}&open=0").text
    monkeypatch.setattr(open_groups, "OPEN_SCAN_LIMIT", 1)
    assert "Show older events" not in client.get(f"{period}&open=0").text
    assert "Show older events" in client.get(f"{period}&open=1").text


def test_open_filter_cap_keeps_the_newest_groups(client, policy, monkeypatch):
    from openappsec_ui import open_groups

    add_event(client, path="/old1", event_time="2026-12-07T10:00:00.000")
    add_event(client, path="/old2", event_time="2026-12-08T10:00:00.000")
    add_event(client, path="/new", event_time="2026-12-13T12:00:00.000")
    add_event(
        client, path="/b", host="shop.example.com", http_host="shop.example.com", event_time="2026-12-13T11:59:00.000"
    )
    monkeypatch.setattr(open_groups, "OPEN_SCAN_LIMIT", 3)
    html = client.get("/events?from=2026-12-01&to=2026-12-31&open=1").text
    # the three newest groups were checked and come first, by host; the fourth follows unchecked
    assert html.index("/new</code>") < html.index("/old2</code>") < html.index("/b</code>") < html.index("/old1</code>")


def test_view_switch_keeps_open_filter(client, policy):
    add_event(client)
    html = client.get("/events?from=2026-12-01&to=2026-12-31&view=list&open=1").text
    grouped = html_unescape(re.search(r'<a href="([^"]*)"[^>]*>Grouped</a>', html).group(1))
    assert "open=1" in grouped


def test_open_filter_says_when_policy_unreadable(client, policy):
    add_event(client)
    policy.write_text("policies: [unclosed\n")
    html = client.get("/events?from=2026-12-01&to=2026-12-31&open=1").text
    assert "and all groups are shown" in html


def test_grouped_row_names_site_when_rule_differs(client, policy):
    add_event(client, host="Any", http_host="blog.example.org")
    html = client.get("/events?from=2026-12-01&to=2026-12-31").text
    assert "Default rule (Any)" in html and '<span class="site">blog.example.org</span>' in html


def test_new_form_defaults_skip_for_value_only(client, policy):
    eid = add_event(client)
    from openappsec_ui.exception_builder import default_action

    event = client.app.state.store.get_event(eid)
    assert default_action(event, {"url", "paramValue"}) == "skip"


def test_edit_skip_text_names_the_exception_parameter(client, policy):
    name = created(client, policy)
    html = client.get(f"/exceptions/edit?name={name}").text
    assert "the parameter named in the exception is not inspected" in html
    assert "the checked parameter" not in html


def test_open_filter_clamps_page_after_groups_shrink(client, policy, monkeypatch):
    from openappsec_ui.web import routes_events

    add_event(client, path="/a", event_time="2026-12-14T08:13:00.000")
    add_event(client, path="/b", event_time="2026-12-14T08:12:00.000")
    monkeypatch.setattr(routes_events, "PER_PAGE", 1)
    html = client.get("/events?from=2026-12-01&to=2026-12-31&open=1&page=5").text
    assert html.count('<div class="grp') == 1 and "/b</code>" in html and "page 2 of 2" in html


def test_group_without_path_still_links(client, policy):
    add_event(client, path="")
    html = client.get("/events?from=2026-12-01&to=2026-12-31").text
    assert re.search(r'<a class="path" href="/events/\d+\?[^"]*"[^>]*><span class="muted">\(no path\)</span></a>', html)


def test_host_filter_overrides_empty_asset(client, policy):
    add_event(client)
    html = client.get("/events?from=2026-12-01&to=2026-12-31&view=list&asset=&host=app.example.com").text
    assert html.count('<tr class="event') == 1
    assert "Only path" not in html


def test_narrowed_banner_names_only_set_filters(client, policy):
    html = client.get("/events?from=2026-12-01&to=2026-12-31&view=list&asset=").text
    assert "rule (none)" in html and "path <code>any</code>" not in html


def test_list_filter_form_keeps_open(client, policy):
    html = client.get("/events?from=2026-12-01&to=2026-12-31&view=list&open=1").text
    assert '<input type="hidden" name="open" value="1">' in html


def test_edit_unoffered_action_keeps_its_own_radio(client, policy):
    handwritten(policy)
    policy.write_text(policy.read_text().replace("    action: skip\n", "    action: block-it\n", 1))
    html = client.get("/exceptions/edit?name=allow-office").text
    assert 'value="block-it" checked' in html and "block-it (set in the policy file)" in html


# --- CodeRabbit round 1 -------------------------------------------------------------------------
def test_narrowed_banner_keeps_code_markup(client, policy):
    html = client.get("/events?from=2026-12-01&to=2026-12-31&view=list&path=%2Fsearch&param=id").text
    assert "Only path <code>/search</code>, parameter <code>id</code>." in html
    escaped = client.get("/events?from=2026-12-01&to=2026-12-31&view=list&path=%3Cb%3E").text
    assert "path <code>&lt;b&gt;</code>" in escaped


def test_rejected_save_keeps_automatic_effect(client, policy):
    eid = add_event(client)
    r = csrf_post(client, "/exceptions", {"event": eid, "action": "accept", "auto": "1", "sha256": sha(policy)})
    assert r.status_code == 400 and 'data-auto="1"' in r.text
    r = csrf_post(client, "/exceptions", {"event": eid, "action": "accept", "auto": "0", "sha256": sha(policy)})
    assert r.status_code == 400 and 'data-auto="1"' not in r.text


def test_open_filter_keeps_group_with_an_uncovered_older_event(client, policy):
    add_event(client, source_ip="198.51.100.1", event_time="2026-12-14T08:10:00.000")
    eid = add_event(
        client, path="/search.php", source_ip="198.51.100.2", event_time="2026-12-14T08:12:00.000", ref_id="r-2"
    )
    r = csrf_post(
        client, "/exceptions", {"event": eid, "fields": ["url", "sourceIp"], "action": "accept", "sha256": sha(policy)}
    )
    assert r.status_code == 303
    html = client.get("/events?from=2026-12-01&to=2026-12-31&open=1").text
    assert html.count('<div class="grp') == 1
    r = csrf_post(client, "/exceptions", {"event": eid, "fields": ["url"], "action": "accept", "sha256": sha(policy)})
    assert r.status_code == 303
    html = client.get("/events?from=2026-12-01&to=2026-12-31&open=1").text
    assert html.count('<div class="grp') == 0


def test_default_rule_scope_is_described_correctly(client, policy):
    eid = add_event(client, host="blog.example.org", http_host="blog.example.org")
    html = client.get(f"/exceptions/new?event={eid}").text
    assert "applies to every host, also to hosts with their own rule" in html
    assert "all hosts without their own rule" not in html
    r = csrf_post(client, "/exceptions/preview", {"event": eid, "fields": ["url"], "action": "accept"})
    assert "This exception applies to every host" in r.text
    r = csrf_post(client, "/exceptions/preview", {"event": eid, "fields": ["hostName", "url"], "action": "accept"})
    assert "This exception applies to every host" not in r.text


def test_drop_that_would_block_the_ui_is_refused(client, policy):
    eid = add_event(client, host="blog.example.org", http_host="blog.example.org")
    before = policy.read_text()
    r = csrf_post(client, "/exceptions", {"event": eid, "fields": ["url"], "action": "drop", "sha256": sha(policy)})
    assert r.status_code == 400 and "would also block this UI" in r.text
    assert policy.read_text() == before
    r = csrf_post(
        client, "/exceptions", {"event": eid, "fields": ["hostName", "url"], "action": "drop", "sha256": sha(policy)}
    )
    assert r.status_code == 303
    dropped = re.search(r"- name: (ui-\S+)", policy.read_text()).group(1)
    # editing that one so it no longer names a host is refused as well
    r = csrf_post(client, "/exceptions/edit", edit_data(policy, dropped, action="drop", cond_hostName=""))
    assert r.status_code == 400 and "would also block this UI" in r.text
    names = set(re.findall(r"- name: (ui-\S+)", policy.read_text()))
    created(client, policy)  # app.example.com rule: does not cover the UI
    (name,) = set(re.findall(r"- name: (ui-\S+)", policy.read_text())) - names
    r = csrf_post(client, "/exceptions/edit", edit_data(policy, name, action="drop"))
    assert r.status_code == 303


# --- CodeRabbit round 2 -------------------------------------------------------------------------
def test_open_filter_shows_unchecked_groups_after_checked_ones(client, policy, monkeypatch):
    from openappsec_ui import open_groups
    from openappsec_ui.web import routes_events

    eid = add_event(client, path="/new", event_time="2026-12-14T08:13:00.000")
    add_event(client, path="/old", event_time="2026-12-14T08:12:00.000")
    r = csrf_post(
        client, "/exceptions", {"event": eid, "fields": ["hostName"], "action": "accept", "sha256": sha(policy)}
    )
    assert r.status_code == 303  # covers both groups
    monkeypatch.setattr(open_groups, "OPEN_SCAN_LIMIT", 1)
    monkeypatch.setattr(routes_events, "PER_PAGE", 1)
    html = client.get("/events?from=2026-12-01&to=2026-12-31&open=1").text
    assert html.count('<div class="grp') == 1 and "/old</code>" in html  # not checked, so not hidden
    assert "1 group, 1 event" in html and "page=2" not in html


def test_open_filter_keeps_groups_with_more_variants_than_checked(client, policy, monkeypatch):
    from openappsec_ui import open_groups

    add_event(client, source_ip="198.51.100.1", event_time="2026-12-14T08:10:00.000")
    eid = add_event(client, source_ip="198.51.100.2", event_time="2026-12-14T08:12:00.000")
    # the site can differ within a group, so each variant has to be looked at
    r = csrf_post(
        client, "/exceptions", {"event": eid, "fields": ["hostName"], "action": "accept", "sha256": sha(policy)}
    )
    assert r.status_code == 303  # covers both variants
    assert client.get("/events?from=2026-12-01&to=2026-12-31&open=1").text.count('<div class="grp') == 0
    monkeypatch.setattr(open_groups, "VARIANT_LIMIT", 1)
    html = client.get("/events?from=2026-12-01&to=2026-12-31&open=1").text
    assert html.count('<div class="grp') == 1
    assert "count as open" in html


def test_open_filter_unchecked_groups_survive_new_events(client, policy, monkeypatch):
    """An event that arrives between the scan and the fetch of the unchecked groups must not swap
    an unchecked group for a scanned one."""
    from openappsec_ui import open_groups
    from openappsec_ui.db import Store

    eid = add_event(client, path="/new", event_time="2026-12-14T08:13:00.000")
    add_event(client, path="/old", event_time="2026-12-14T08:12:00.000")
    r = csrf_post(
        client, "/exceptions", {"event": eid, "fields": ["hostName"], "action": "accept", "sha256": sha(policy)}
    )
    assert r.status_code == 303
    monkeypatch.setattr(open_groups, "OPEN_SCAN_LIMIT", 1)
    real_variants = Store.group_variants

    def variants_then_ingest(self, *args, **kwargs):
        result = real_variants(self, *args, **kwargs)
        add_event(client, path="/old", event_time="2026-12-14T08:20:00.000")  # /old is now the newest
        return result

    monkeypatch.setattr(Store, "group_variants", variants_then_ingest)
    html = client.get("/events?from=2026-12-01&to=2026-12-31&open=1").text
    assert html.count('<div class="grp') == 1 and "/old</code>" in html and "/new</code>" not in html


def test_create_checks_the_version_it_writes(client, policy, monkeypatch):
    """The checks must read the version that is written, not one changed in between."""
    from dataclasses import replace as dc_replace

    from openappsec_ui.policy import PolicyFile

    eid = add_event(client)
    before = policy.read_text()
    real_read = PolicyFile.read
    monkeypatch.setattr(PolicyFile, "read", lambda self: dc_replace(real_read(self), sha256="0" * 64))
    r = csrf_post(
        client, "/exceptions", {"event": eid, "fields": ["url", "paramName"], "action": "skip", "sha256": sha(policy)}
    )
    assert r.status_code == 409
    assert policy.read_text() == before


def test_edit_checks_the_version_it_writes(client, policy, monkeypatch):
    from openappsec_ui.web import routes_exceptions

    name = created(client, policy)
    before = policy.read_text()
    real_existing = routes_exceptions._existing
    monkeypatch.setattr(routes_exceptions, "_existing", lambda request, n: (real_existing(request, n)[0], "0" * 64))
    r = csrf_post(client, "/exceptions/edit", edit_data(policy, name, action="skip"))
    assert r.status_code == 409
    assert policy.read_text() == before


def test_open_filter_says_when_the_agent_has_not_loaded_the_policy(client, policy):
    """The filter judges by the policy file; until the agent loads it, a hidden group may still be blocked."""
    add_event(client)
    store = client.app.state.store
    store.set_state("policy_loaded_at", "2026-12-14T08:00:00.000")
    assert "not loaded the newest policy yet" not in client.get("/events?from=2026-12-01&to=2026-12-31&open=1").text
    store.set_state("policy_written_at", "2026-12-14T09:00:00.000")
    html = client.get("/events?from=2026-12-01&to=2026-12-31&open=1").text
    assert "not loaded the newest policy yet" in html
    assert "not loaded the newest policy yet" not in client.get("/events?from=2026-12-01&to=2026-12-31").text


def test_open_filter_policy_note_follows_the_agent(client, policy):
    """While the agent is loading, the note asks for updates and disappears once it has loaded."""
    store = client.app.state.store
    store.set_state("policy_loaded_at", "2026-12-14T08:00:00.000")
    store.set_state("policy_written_at", to_agent_ts(datetime.now(UTC)))
    html = client.get("/events?from=2026-12-01&to=2026-12-31&open=1").text
    assert 'id="open-policy-note"' in html and 'hx-get="/_status/open-note"' in html
    assert "not loaded the newest policy yet" in client.get("/_status/open-note").text
    store.set_state("policy_loaded_at", to_agent_ts(datetime.now(UTC) + timedelta(seconds=1)))
    fragment = client.get("/_status/open-note").text
    assert "not loaded the newest policy yet" not in fragment and 'id="open-policy-note"' in fragment
    assert "hx-get" not in fragment


def test_open_filter_leaves_groups_that_arrive_after_the_scan_to_the_next_one(client, policy, monkeypatch):
    """A new group arriving between the scan and the fetch must not push an unchecked group off the last page."""
    from openappsec_ui import open_groups
    from openappsec_ui.db import Store
    from openappsec_ui.web import routes_events

    eid = add_event(client, path="/new", event_time="2026-12-14T08:13:00.000")
    add_event(client, path="/old", event_time="2026-12-14T08:12:00.000")
    r = csrf_post(client, "/exceptions", {"event": eid, "fields": ["url"], "action": "accept", "sha256": sha(policy)})
    assert r.status_code == 303  # covers /new only
    monkeypatch.setattr(open_groups, "OPEN_SCAN_LIMIT", 1)
    monkeypatch.setattr(routes_events, "PER_PAGE", 1)
    real_variants = Store.group_variants

    def variants_then_ingest(self, *args, **kwargs):
        result = real_variants(self, *args, **kwargs)
        add_event(client, path="/newer", event_time="2026-12-14T08:20:00.000")  # a new group
        return result

    monkeypatch.setattr(Store, "group_variants", variants_then_ingest)
    html = html_unescape(client.get("/events?from=2026-12-01&to=2026-12-31&open=1").text)
    assert "/old</code>" in html and "/newer</code>" not in html and "page=2" not in html


def test_open_filter_policy_note_keeps_polling_while_unconfirmed(client, policy):
    """The header may still turn to "loaded" after the note saw "unconfirmed"; the note must follow."""
    store = client.app.state.store
    store.set_state("policy_loaded_at", "2026-12-14T08:00:00.000")
    store.set_state("policy_written_at", to_agent_ts(datetime.now(UTC) - timedelta(minutes=10)))
    fragment = client.get("/_status/open-note").text
    assert "not loaded the newest policy yet" in fragment and 'hx-get="/_status/open-note"' in fragment


def test_open_filter_host_totals_skip_events_of_hidden_groups(client, policy, monkeypatch):
    """An event added to a hidden (checked and covered) group during matching must not count
    towards the host's unchecked groups."""
    from openappsec_ui import open_groups
    from openappsec_ui.db import Store

    eid = add_event(client, path="/new", event_time="2026-12-14T08:13:00.000")
    add_event(client, path="/old", event_time="2026-12-14T08:12:00.000")
    r = csrf_post(client, "/exceptions", {"event": eid, "fields": ["url"], "action": "accept", "sha256": sha(policy)})
    assert r.status_code == 303  # covers /new only
    monkeypatch.setattr(open_groups, "OPEN_SCAN_LIMIT", 1)
    real_variants = Store.group_variants

    def variants_then_ingest(self, *args, **kwargs):
        result = real_variants(self, *args, **kwargs)
        add_event(client, path="/new", event_time="2026-12-14T08:14:00.000")  # into the hidden group
        return result

    monkeypatch.setattr(Store, "group_variants", variants_then_ingest)
    html = html_unescape(client.get("/events?from=2026-12-01&to=2026-12-31&open=1").text)
    assert "/old</code>" in html and "/new</code>" not in html
    assert "1 group, 1 event" in html


# --- editable conditions on create, pattern suggestions, delete host filter ---------------------
def test_new_form_has_editable_condition_inputs(client, policy):
    eid = add_event(client)
    html = client.get(f"/exceptions/new?event={eid}").text
    assert re.search(r'<textarea[^>]*name="cond_url"[^>]*>\^/search\\\.php\$</textarea>', html)
    assert re.search(r'<textarea[^>]*name="cond_paramName"[^>]*>\^id\$</textarea>', html)
    assert re.search(r'<textarea[^>]*name="cond_sourceIp"[^>]*>192\.0\.2\.7</textarea>', html)
    assert "Similar events found" not in html


def test_create_saves_edited_regex_and_multiline_conditions(client, policy):
    eid = add_event(client, path="/org/repo/_edit/main/compose.yaml", matched_parameter="content")
    r = csrf_post(
        client,
        "/exceptions",
        {
            "event": eid,
            "fields": ["hostName", "url", "paramName"],
            "cond_hostName": r"^app\.example\.com$",
            "cond_url": r"^/org/repo/_(edit|new)/.*$",
            "cond_paramName": "^content$\n^title$",
            "cond_sourceIp": "not-an-ip-but-unchecked",
            "action": "skip",
            "comment": "gitea editor",
            "sha256": sha(policy),
        },
    )
    assert r.status_code == 303
    text = policy.read_text()
    assert "      - ^/org/repo/_(edit|new)/.*$\n" in text
    assert "      - ^content$\n      - ^title$\n" in text
    assert "not-an-ip-but-unchecked" not in text
    assert "    action: skip\n" in text


def test_create_rejects_bad_regex_and_empty_checked_field_keeping_input(client, policy):
    eid = add_event(client)
    before = policy.read_text()
    r = csrf_post(
        client,
        "/exceptions",
        {
            "event": eid,
            "fields": ["url"],
            "cond_url": "^(/broken$",
            "action": "accept",
            "sha256": sha(policy),
        },
    )
    assert r.status_code == 400
    assert "^(/broken$" in r.text
    assert policy.read_text() == before

    r2 = csrf_post(
        client,
        "/exceptions",
        {
            "event": eid,
            "fields": ["url"],
            "cond_url": "   ",
            "action": "accept",
            "sha256": sha(policy),
        },
    )
    assert r2.status_code == 400
    assert "URL is checked but has no value" in r2.text
    assert policy.read_text() == before

    # Explicitly cleared textarea sends "" (empty string, not whitespace); must not restore default
    r3 = csrf_post(
        client,
        "/exceptions",
        {
            "event": eid,
            "fields": ["url"],
            "cond_url": "",
            "action": "accept",
            "sha256": sha(policy),
        },
    )
    assert r3.status_code == 400
    assert "URL is checked but has no value" in r3.text
    assert policy.read_text() == before

    p3 = csrf_post(
        client,
        "/exceptions/preview",
        {
            "event": eid,
            "fields": ["url"],
            "cond_url": "",
            "action": "accept",
        },
    )
    assert p3.status_code == 200
    assert "URL is checked but has no value" in p3.text


def test_preview_uses_edited_regex_and_warns_when_event_not_matched(client, policy):
    eid = add_event(client, path="/org/repo/_edit/main/compose.yaml", matched_parameter="content")
    ok = csrf_post(
        client,
        "/exceptions/preview",
        {
            "event": eid,
            "fields": ["url", "paramName"],
            "cond_url": r"^/org/repo/_edit/.*$",
            "cond_paramName": "^content$",
            "action": "skip",
        },
    )
    assert ok.status_code == 200
    assert r"^/org/repo/_edit/.*$" in ok.text
    assert "do not match this event" not in ok.text

    # Missing .*$ -> whole-value match fails for this event
    miss = csrf_post(
        client,
        "/exceptions/preview",
        {
            "event": eid,
            "fields": ["url", "paramName"],
            "cond_url": r"^/org/repo/_edit/",
            "cond_paramName": "^content$",
            "action": "skip",
        },
    )
    assert miss.status_code == 200
    assert "do not match this event" in miss.text


def test_new_form_suggests_broader_url_and_param_patterns(client, policy):
    eid = add_event(
        client,
        path="/acme/infra/_edit/main/proxy/compose.yaml",
        matched_parameter="content",
        event_time="2026-12-14T08:10:00.000",
    )
    add_event(
        client,
        path="/acme/infra/_edit/main/proxy/sub/Dockerfile",
        matched_parameter="content",
        event_time="2026-12-14T08:11:00.000",
    )
    add_event(
        client, path="/acme/infra/_new/main/proxy", matched_parameter="content", event_time="2026-12-14T08:12:00.000"
    )
    html = client.get(f"/exceptions/new?event={eid}").text
    assert "Similar events found" in html
    assert 'data-apply-field="url"' in html
    assert "^/acme/infra/_edit/main/proxy/.*$" in html
    assert "^/acme/infra/.*$" in html
    assert "Matches any URL under /acme/infra/" in html
    assert "Use in URL" in html

    # Parameter suggestion when multiple parameters hit the exact same path
    p_eid = add_event(
        client,
        path="/acme/infra/tree-view/branch/main/",
        matched_parameter="sub_path",
        event_time="2026-12-14T09:00:00.000",
    )
    add_event(
        client,
        path="/acme/infra/tree-view/branch/main/",
        matched_parameter="tree_path",
        event_time="2026-12-14T09:01:00.000",
    )
    p_html = client.get(f"/exceptions/new?event={p_eid}").text
    assert 'data-apply-field="paramName"' in p_html
    assert "Use in Parameter" in p_html
    assert "^sub_path$" in p_html and "^tree_path$" in p_html


def test_create_preserves_multiline_event_sample_as_single_condition(client, policy):
    from openappsec_ui.exception_builder import matches
    from openappsec_ui.policy import PolicyFile

    eid = add_event(client, matched_sample="first\nsecond")
    html = client.get(f"/exceptions/new?event={eid}").text
    val = html_unescape(re.search(r'<textarea[^>]*name="cond_paramValue"[^>]*>([^<]*)</textarea>', html).group(1))
    assert val == r"^first\nsecond$"
    r = csrf_post(
        client,
        "/exceptions",
        {
            "event": eid,
            "fields": ["url", "paramValue"],
            "cond_url": r"^/search\.php$",
            "cond_paramValue": val,
            "action": "skip",
            "sha256": sha(policy),
        },
    )
    assert r.status_code == 303
    exc = PolicyFile(str(policy), str(policy.parent / "backups")).read().exceptions[-1]
    assert exc.conditions["paramValue"] == [r"^first\nsecond$"]
    assert matches(client.app.state.store.get_event(eid), exc)


def test_suggestions_do_not_mix_empty_http_host_with_named_site(client, policy):
    eid = add_event(
        client, host="Any", http_host="", path="/api/one", matched_parameter="id", event_time="2026-12-14T08:10:00.000"
    )
    add_event(
        client,
        host="Any",
        http_host="other.example.com",
        path="/api/two",
        matched_parameter="id",
        event_time="2026-12-14T08:11:00.000",
    )
    html = client.get(f"/exceptions/new?event={eid}").text
    assert "Similar events found" not in html

    # Same empty http_host under Any does match
    add_event(
        client,
        host="Any",
        http_host="",
        path="/api/three",
        matched_parameter="id",
        event_time="2026-12-14T08:12:00.000",
    )
    html2 = client.get(f"/exceptions/new?event={eid}").text
    assert "Similar events found" in html2
    assert "/api/two" not in html2


def test_preview_warns_when_default_rule_host_condition_is_broadened(client, policy):
    eid = add_event(client, host="blog.example.org", http_host="blog.example.org")
    r = csrf_post(
        client,
        "/exceptions/preview",
        {
            "event": eid,
            "fields": ["hostName", "url"],
            "cond_hostName": r"^.*\.example\.org$",
            "cond_url": r"^/search\.php$",
            "action": "accept",
        },
    )
    assert r.status_code == 200
    assert "can match more than this host alone" in r.text


def test_delete_keeps_host_filter(client, policy):
    handwritten(policy)
    html = client.get("/exceptions?host=app.example.com").text
    assert '<input type="hidden" name="host" value="app.example.com">' in html

    # Conflict preserves the selected host filter
    old = sha(policy)
    policy.write_text(policy.read_text() + "# x\n")
    conflict = csrf_post(
        client,
        "/exceptions/delete",
        {
            "name": "allow-office",
            "sha256": old,
            "host": "app.example.com",
        },
    )
    assert conflict.status_code == 409
    assert '<option value="app.example.com" selected>' in conflict.text

    # Successful delete redirects back with ?host=app.example.com
    r = csrf_post(
        client,
        "/exceptions/delete",
        {
            "name": "allow-office",
            "sha256": sha(policy),
            "host": "app.example.com",
        },
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/exceptions?host=app.example.com"

    # Without a host filter, redirects to /exceptions
    name = created(client, policy)
    r2 = csrf_post(client, "/exceptions/delete", {"name": name, "sha256": sha(policy), "host": ""})
    assert r2.status_code == 303
    assert r2.headers["location"] == "/exceptions"


# --- short form next to the event list (v0.12) ------------------------------------------------
def test_short_form_skips_only_the_parameter(client, policy):
    eid = add_event(client)
    pane = client.get(f"/events/{eid}/pane?n=4&back=%2Fevents%3Fopen%3D1").text
    assert "<html" not in pane and 'name="action" value="auto"' in pane and 'name="n" value="4"' in pane
    for key in ("hostName", "url", "paramName"):
        assert re.search(rf'value="{key}" id="f-{key}" checked', pane), key
    assert re.search(r'value="sourceIp" id="f-sourceIp">', pane)
    r = csrf_post(
        client,
        "/exceptions",
        {
            "event": eid,
            "fields": ["hostName", "url", "paramName"],
            "action": "auto",
            "back": "/events?open=1",
            "sha256": sha(policy),
        },
    )
    assert r.status_code == 303 and r.headers["location"].startswith("/events?open=1&saved=ui-")
    assert "    action: skip\n" in policy.read_text()


def test_short_form_without_parameter_allows_the_request(client, policy):
    eid = add_event(client)
    r = csrf_post(
        client, "/exceptions", {"event": eid, "fields": ["hostName", "url"], "action": "auto", "sha256": sha(policy)}
    )
    assert r.status_code == 303 and "    action: accept\n" in policy.read_text()


def test_rejected_short_form_opens_the_full_one_with_its_input(client, policy):
    eid = add_event(client)
    r = csrf_post(
        client,
        "/exceptions",
        {
            "event": eid,
            "fields": ["url", "paramName"],
            "action": "auto",
            "auto": "1",
            "cond_url": "^(/broken$",
            "sha256": sha(policy),
        },
    )
    assert r.status_code == 400 and "^(/broken$" in r.text
    assert 'name="action" value="skip" checked' in r.text and 'data-auto="1"' in r.text


def test_short_form_warns_for_the_default_rule_only(client, policy):
    own = add_event(client)
    other = add_event(client, host="blog.example.org", http_host="blog.example.org")
    assert "this counts for every site" not in client.get(f"/events/{own}/pane").text
    assert "this counts for every site" in client.get(f"/events/{other}/pane").text


def test_short_form_needs_the_policy(client, policy):
    eid = add_event(client)
    policy.write_text("policies: [unclosed\n")
    page = client.get(f"/events/{eid}")
    assert page.status_code == 200 and "no exception can be added now" in page.text
    assert '<form class="quick"' not in page.text
    assert client.get("/events/999/pane").status_code == 404


def test_covered_segment_lists_only_covered_groups(client, policy):
    eid = add_event(client, event_time="2026-12-14T08:12:00.000")
    add_event(client, path="/other", event_time="2026-12-14T08:13:00.000")
    _save(client, eid)
    html = client.get("/events?from=2026-12-01&to=2026-12-31&open=0").text
    assert html.count('<div class="grp') == 1 and "/other</code>" not in html and "has-exception" in html
    assert 'aria-current="page">Covered <span class="n">1</span>' in html
    assert '<input type="hidden" name="open" value="0">' in html


def test_exception_list_says_it_in_words(client, policy):
    eid = add_event(client)
    r = csrf_post(
        client,
        "/exceptions",
        {"event": eid, "fields": ["url", "paramName"], "action": "skip", "comment": "", "sha256": sha(policy)},
    )
    assert r.status_code == 303
    html = client.get("/exceptions").text
    words = " ".join(
        re.sub(r"<[^>]+>", "", re.search(r'<article class="exc">.*?<h2>(.*?)</h2>', html, re.S).group(1)).split()
    )
    assert words == "Skip parameter id on /search.php"
    assert "^/search\\.php$" in html  # the pattern itself is still there


def _with_exceptions(policy, hosts_rule, *items):
    """Append exceptions as text; `hosts_rule` maps a rule's host to the names attached to it."""
    text = policy.read_text()
    for host, names in hosts_rule.items():
        text = re.sub(
            rf'(- host: "{re.escape(host)}"\n)', rf"\1      exceptions: [{', '.join(names)}]\n", text, count=1
        )
    policy.write_text(text + "exceptions:\n" + "".join(items))


def _scopes(html):
    html = html.split("</section>")[-1]  # after the trusted addresses
    return {
        m.group(2): html_unescape(re.sub(r"<[^>]+>", "", m.group(1)))
        for m in re.finditer(r'<p class="muted">(.*?)</p>.*?<p><code>([^<]+)</code>', html, re.S)
    }


def test_list_says_which_rule_limits_an_exception(client, policy):
    item = "  - name: {0}\n    action: accept\n    hostName: ['{1}']\n    url: ['^/{0}$']\n"
    _with_exceptions(
        policy,
        {"app.example.com": ["same", "broad"]},
        item.format("orphan", r"^app\.example\.com$"),
        item.format("same", r"^app\.example\.com$"),
        item.format("broad", r"^.*\.example\.com$"),
    )
    scopes = _scopes(client.get("/exceptions").text)
    assert "not attached to a rule" in scopes["orphan"]
    assert scopes["same"] == "app.example.com"
    assert "only in the rule app.example.com" in scopes["broad"] and r"^.*\.example\.com$" in scopes["broad"]


def test_short_form_names_the_rule_when_the_site_is_left_out(client, policy):
    text = policy.read_text()
    policy.write_text(text.replace('- host: "app.example.com"', '- host: "*.wild.example.com"', 1))
    eid = add_event(client, host="*.wild.example.com", http_host="sub.wild.example.com")
    pane = client.get(f"/events/{eid}/pane").text
    assert re.search(r'every-site">Without the site, this counts for every site of the rule <code>\*\.wild', pane)


def test_short_form_heading_follows_the_parameter(client, policy):
    pane = client.get(f"/events/{add_event(client)}/pane").text
    heading = re.search(r"<h2>False alarm\?.*?</h2>", pane, re.S).group(0)
    assert re.search(r'class="only-parameter">Stop inspecting <code>id</code> here<', heading)
    assert 'class="whole-request">Let the whole request through<' in heading


def test_a_saved_block_with_an_exact_host_name_is_reported_and_fixed_by_saving(client, policy):
    """Until 0.12.0 the UI wrote a pattern that a port or a capital letter in the Host header avoids."""
    item = "  - name: {0}\n    action: drop\n    hostName: ['{1}']\n    url: ['^/x$']\n"
    _with_exceptions(
        policy,
        {"app.example.com": ["old", "own"]},
        item.format("old", r"^app\.example\.com$"),
        item.format("own", r"^(app|api)\.example\.com$"),
    )
    html = client.get("/exceptions").text
    assert html.count("avoid this block") == 2 and html.count("Open it and save it") == 1
    own = edit_data(policy, "own", action="drop", cond_hostName=r"^(app|api)\.example\.com$", cond_paramName="")
    assert "avoid this block" in csrf_post(client, "/exceptions/edit/preview", own).text
    r = csrf_post(
        client,
        "/exceptions/edit",
        edit_data(
            policy, "old", action="drop", cond_hostName=r"^app\.example\.com$", cond_url="^/x$", cond_paramName=""
        ),
    )
    assert r.status_code == 303 and r"(?i)^app\.example\.com\.?(:[0-9]*)?$" in policy.read_text()
    html = client.get("/exceptions").text
    assert html.count("avoid this block") == 1 and "Open it and save it" not in html


def test_preview_warns_for_a_block_with_an_own_host_pattern(client, policy):
    eid = add_event(client)
    data = {"event": eid, "fields": ["hostName", "url"], "action": "drop"}
    assert "avoid this block" not in csrf_post(client, "/exceptions/preview", data).text
    data["cond_hostName"] = r"^(app|api)\.example\.com$"
    assert "avoid this block" in csrf_post(client, "/exceptions/preview", data).text


def test_the_note_about_a_block_says_save_only_if_saving_works(client, policy):
    item = "  - name: {0}\n    action: drop\n    hostName: ['^app\\.example\\.com$']\n{1}"
    cases = {
        "unknown": "    protectionName: ['x']\n",
        "lines": '    paramValue: ["a\\nb"]\n',
        "regex": "    url: ['^/(']\n",
    }
    _with_exceptions(policy, {"app.example.com": list(cases)}, "".join(item.format(*c) for c in cases.items()))
    html = client.get("/exceptions").text
    assert html.count("avoid this block") == 3 and "Open it and save it" not in html


def test_the_note_does_not_advise_what_would_block_this_ui(client, policy):
    ui = "  - name: ui\n    action: drop\n    hostName: ['^APPSEC\\.example\\.com$']\n    url: ['^/x$']\n"
    policy.write_text(policy.read_text().replace("  default:\n", "  default:\n    exceptions: [ui]\n", 1))
    _with_exceptions(policy, {}, ui)  # in every spelling it would block this UI
    html = client.get("/exceptions").text
    assert "avoid this block" in html and "Open it and save it" not in html


def test_the_edit_page_says_that_a_block_can_be_avoided(client, policy):
    item = "  - name: {0}\n    action: drop\n    hostName: ['{1}']\n    url: ['^/x$']\n"
    _with_exceptions(
        policy,
        {"app.example.com": ["old", "own"]},
        item.format("old", r"^app\.example\.com$"),
        item.format("own", r"^(app|api)\.example\.com$"),
    )
    assert "Save it to fix that." in client.get("/exceptions/edit?name=old").text
    html = client.get("/exceptions/edit?name=own").text
    assert "avoid this block" in html and "Save it to fix that." not in html
    same = edit_data(
        policy,
        "own",
        action="drop",
        comment="",
        cond_hostName=r"^(app|api)\.example\.com$",
        cond_url="^/x$",
        cond_paramName="",
    )
    html = csrf_post(client, "/exceptions/edit/preview", same).text
    assert "Nothing to change" in html and "avoid this block" in html


def test_after_an_error_the_note_is_about_the_entered_host_pattern(client, policy, monkeypatch):
    _with_exceptions(
        policy,
        {"app.example.com": ["old"]},
        "  - name: old\n    action: drop\n    hostName: ['^app\\.example\\.com$']\n    url: ['^/x$']\n",
    )

    def note(host, url):
        r = csrf_post(
            client,
            "/exceptions/edit",
            edit_data(policy, "old", action="drop", cond_hostName=host, cond_url=url, cond_paramName=""),
        )
        assert r.status_code in (400, 500) and "avoid this block" in r.text
        return "Save it to fix that." in r.text

    assert not note(r"^(app|api)\.example\.com$", "^/(")

    def full(*_args):
        raise PolicyWriteError("disk full")

    monkeypatch.setattr("openappsec_ui.policy.PolicyFile.update_exception", full)
    assert not note(r"^(app|api)\.example\.com$", "^/x$")
    assert note(r"^app\.example\.com$", "^/x$")


def test_a_block_turned_into_an_allow_does_not_stay_wide(client, policy):
    wide = r"(?i)^app\.example\.com\.?(:[0-9]*)?$"
    _with_exceptions(
        policy,
        {"app.example.com": ["b"]},
        f"  - name: b\n    action: drop\n    hostName: ['{wide}']\n    url: ['^/x$']\n",
    )
    r = csrf_post(
        client,
        "/exceptions/edit",
        edit_data(policy, "b", action="accept", cond_hostName=wide, cond_url="^/x$", cond_paramName=""),
    )
    assert r.status_code == 303
    assert r"^app\.example\.com$" in policy.read_text() and "(?i)" not in policy.read_text()


# --- the agent reads only two fields and two values of a field, except for skip ----------------
WIDE = (
    "  - name: wide\n    action: accept\n    hostName: ['^app\\.example\\.com$']\n    url: ['^/x$']\n"
    "    sourceIp: [192.0.2.7]\n"
)
MANY = "  - name: many\n    action: drop\n    url: ['^/a$', '^/b$', '^/c$']\n"


def test_short_form_with_site_path_and_source_skips_the_inspection(client, policy):
    eid = add_event(client, matched_parameter="", matched_sample="")
    r = csrf_post(
        client,
        "/exceptions",
        {"event": eid, "fields": ["hostName", "url", "sourceIp"], "action": "auto", "sha256": sha(policy)},
    )
    assert r.status_code == 303 and "    action: skip\n" in policy.read_text()


def test_an_allow_with_three_fields_is_not_saved(client, policy):
    eid = add_event(client)
    before = policy.read_text()
    data = {"event": eid, "fields": ["hostName", "url", "sourceIp"], "action": "accept", "sha256": sha(policy)}
    r = csrf_post(client, "/exceptions", data)
    assert r.status_code == 400 and "would ignore URL" in r.text and "Skip inspection" in r.text
    assert "would ignore URL" in csrf_post(client, "/exceptions/preview", data).text
    assert policy.read_text() == before


def test_the_list_marks_exceptions_the_agent_reads_differently(client, policy):
    _with_exceptions(policy, {"app.example.com": ["wide", "many"]}, WIDE, MANY)
    html = client.get("/exceptions").text
    assert "One exception applies to more requests than it says" in html
    assert html.count("ignores URL") == 1 and html.count("ignores the rest") == 1
    assert "applies to more requests than it says" in client.get("/exceptions/edit?name=wide").text
    assert "ignores the rest" in client.get("/exceptions/edit?name=many").text
    assert "Edit it to fix that" not in client.get("/exceptions/edit?name=wide").text  # that is what the page is for
    assert "One exception applies to more requests than it says" in client.get("/dashboard").text
    r = csrf_post(
        client,
        "/exceptions/edit",
        {
            "name": "wide",
            "action": "skip",
            "comment": "",
            "sha256": sha(policy),
            "cond_hostName": r"^app\.example\.com$",
            "cond_url": "^/x$",
            "cond_sourceIp": "192.0.2.7",
        },
    )
    assert r.status_code == 303
    assert "more requests than it says" not in client.get("/exceptions").text
    assert "more requests than it says" not in client.get("/dashboard").text


def test_an_exception_that_is_too_wide_cannot_be_saved_again_as_it_is(client, policy):
    _with_exceptions(policy, {"app.example.com": ["wide"]}, WIDE)
    data = {
        "name": "wide",
        "action": "accept",
        "comment": "new",
        "sha256": sha(policy),
        "cond_hostName": r"^app\.example\.com$",
        "cond_url": "^/x$",
        "cond_sourceIp": "192.0.2.7",
    }
    assert csrf_post(client, "/exceptions/edit", data).status_code == 400
    assert "would ignore URL" in csrf_post(client, "/exceptions/edit/preview", data).text
    values = {**data, "cond_hostName": "", "cond_url": "^/a$\n^/b$\n^/c$"}
    assert "first two values of URL" in csrf_post(client, "/exceptions/edit/preview", values).text
    data["cond_hostName"] = ""
    assert csrf_post(client, "/exceptions/edit", data).status_code == 303


def test_the_pane_names_the_exception_that_lets_more_through(client, policy):
    _with_exceptions(policy, {"app.example.com": ["wide"]}, WIDE)
    pane = client.get(f"/events/{add_event(client)}/pane").text
    assert "also applies to this request" in pane and "/exceptions/edit?name=wide" in pane and "Covered by" not in pane
    assert "also applies" not in client.get(f"/events/{add_event(client, path='/x')}/pane").text


def test_an_exception_without_a_rule_is_not_reported_as_too_wide(client, policy):
    _with_exceptions(policy, {}, WIDE)
    assert "more requests than it says" not in client.get("/dashboard").text


def test_several_exceptions_that_reach_a_request_by_mistake(client, policy):
    _with_exceptions(policy, {"app.example.com": ["wide", "wide2"]}, WIDE, WIDE.replace("name: wide", "name: wide2"))
    pane = client.get(f"/events/{add_event(client)}/pane").text
    assert "also apply to this request" in pane and "Edit them" in pane


def test_only_an_allow_is_said_to_let_attacks_through(client, policy):
    _with_exceptions(policy, {"app.example.com": ["wide"]}, WIDE.replace("accept", "drop"))
    html = client.get("/exceptions").text
    assert "One exception applies to more requests than it says" in html and "may let attacks through" not in html
    policy.write_text(policy.read_text().replace("action: drop", "action: accept"))
    assert "may let attacks through" in client.get("/exceptions").text


def test_drop_on_a_wildcard_rule_that_covers_the_ui_is_refused(client, policy):
    """The UI runs at appsec.example.com, which has no rule of its own: *.example.com decides for it."""
    policy.write_text(policy.read_text().replace('    - host: "app.example.com"', '    - host: "*.example.com"', 1))
    eid = add_event(client, host="*.example.com", http_host="blog.example.com")
    before = policy.read_text()
    r = csrf_post(client, "/exceptions", {"event": eid, "fields": ["url"], "action": "drop", "sha256": sha(policy)})
    assert r.status_code == 400 and "would also block this UI" in r.text
    assert policy.read_text() == before


def test_a_drop_exception_is_listed_as_drop():
    from openappsec_ui.policy import PolicyException
    from openappsec_ui.web.routes_exceptions import sentence

    exc = PolicyException(name="x", action="drop", comment="", hosts=["Any"], conditions={"sourceIp": ["192.0.2.1"]})
    assert sentence(exc)["verb"] == "Drop"


def test_a_policy_that_cannot_be_read_is_reported_on_every_page(client, policy):
    eid, before = add_event(client), sha(policy)
    policy.write_text("policies: [\n")
    form = {"event": eid, "fields": ["url"], "action": "accept", "sha256": before}
    r = csrf_post(client, "/exceptions", form)
    assert r.status_code == 400 and "Policy file could not be read" in r.text
    r = csrf_post(client, "/exceptions/preview", form)
    assert r.status_code == 200 and "Policy file could not be read" in r.text
    r = client.get("/exceptions/edit?name=x")
    assert r.status_code == 500 and "Policy file could not be read" in r.text
    edit = {"name": "x", "action": "skip", "cond_url": "^/a$", "sha256": before}
    r = csrf_post(client, "/exceptions/edit", edit)
    assert r.status_code == 500 and "Policy file could not be read" in r.text
    assert "Policy file could not be read" in csrf_post(client, "/exceptions/edit/preview", edit).text


@pytest.mark.parametrize("content", [b"policies: [\n", b"policies: \xff\n", None])
def test_a_change_of_a_policy_that_cannot_be_read_says_why(client, policy, content):
    if content is None:
        policy.unlink()
    else:
        policy.write_bytes(content)
    sha256 = hashlib.sha256(content or b"").hexdigest()
    for url, form in (
        ("/exceptions/delete", {"name": "x", "sha256": sha256}),
        ("/rules/mode", {"host": "Any", "mode": "prevent-learn", "sha256": sha256}),
    ):
        r = csrf_post(client, url, form)
        assert r.status_code == 400 and "Policy file could not be read" in r.text, url


def test_a_policy_that_breaks_while_an_exception_is_saved(client, policy, monkeypatch):
    from openappsec_ui.policy import PolicyConflict, PolicyFile

    policy.write_text(policy.read_text() + "exceptions:\n  - name: h\n    action: skip\n    url: [^/health$]\n")

    def breaks(self, *args):
        policy.write_text("policies: [\n")
        raise PolicyConflict("changed")

    monkeypatch.setattr(PolicyFile, "update_exception", breaks)
    form = {"name": "h", "action": "skip", "cond_url": "^/b$", "sha256": sha(policy)}
    r = csrf_post(client, "/exceptions/edit", form)
    assert r.status_code == 409 and "Policy file could not be read" in r.text


def test_the_exceptions_of_an_unknown_rule_are_those_of_all(client, policy):
    policy.write_text(policy.read_text() + "exceptions:\n  - name: h\n    action: skip\n    url: [^/health$]\n")
    html = client.get("/exceptions?host=gone.example.com").text
    assert "/health" in html and "No exceptions yet" not in html


def test_an_exception_the_ui_cannot_edit_is_not_offered_for_that(client, policy):
    policy.write_text(
        policy.read_text() + "exceptions:\n  - name: h\n    action: accept\n    countryCode: [CH]\n"
        "    hostName: [a.example.com]\n    url: [^/health$]\n"
    )
    html = client.get("/exceptions").text
    assert "Edit it to fix that" not in html and "Change it in the policy file" in html


def test_a_value_in_capitals_may_match_the_request_itself(client, policy):
    """The event shows the value as the agent compares it; the agent accepts the raw one as well."""
    form = {"event": add_event(client), "action": "skip"}
    raw = {**form, "fields": ["paramValue"], "cond_paramValue": "1' OR 1=1--"}
    text = html_unescape(csrf_post(client, "/exceptions/preview", raw).text)
    assert "do not match this event" in text and "also compares the value as it was sent" in text
    text = html_unescape(csrf_post(client, "/exceptions/preview", {**form, "fields": ["url"], "cond_url": "^/x$"}).text)
    assert "do not match this event" in text and "as it was sent" not in text
