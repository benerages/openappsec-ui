import hashlib
import re

import pytest

from conftest import csrf_post
from openappsec_ui.events import Event
from openappsec_ui.web.routes_exceptions import safe_back


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def add_event(client, **kw):
    base = dict(ref_id="r-1", event_time="2026-12-14T08:12:00.000", host="app.example.com",
                http_host="app.example.com", method="GET", path="/search.php", query="id=1",
                source_ip="192.0.2.7", incident_type="SQL Injection", severity="Critical", action="Prevent",
                confidence="Very High", matched_location="url parameter", matched_parameter="id",
                matched_sample="1' or 1=1--", raw="{}")
    base.update(kw)
    store = client.app.state.store
    store.insert_event("ts-" + base["path"], "h-" + base["path"] + base["host"], Event(**base))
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
    assert 'name="action" value="accept" checked' in html
    assert 'name="action" value="suppressLog"' in html
    assert f'name="sha256" value="{sha(policy)}"' in html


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
    r = csrf_post(client, "/exceptions/preview", {"event": eid, "fields": ["url", "paramName"], "action": "accept",
                                                  "comment": "FP search"})
    assert r.status_code == 200
    assert "+      exceptions: [ui-" in r.text
    assert "^/search\\.php$" in r.text
    assert "+    comment: FP search" in r.text
    assert policy.read_text() == before


def test_create_writes_policy_and_attaches_to_host(client, policy):
    eid = add_event(client)
    r = csrf_post(client, "/exceptions", {"event": eid, "fields": ["hostName", "url", "paramName"],
                                          "action": "accept", "comment": "FP search", "sha256": sha(policy)})
    assert r.status_code == 303 and r.headers["location"].startswith("/events?saved=ui-")
    text = policy.read_text()
    name = re.search(r"- name: (ui-\d{8}-\d{6}-sql-injection)", text).group(1)
    assert f'- host: "app.example.com"\n      mode: detect-learn' in text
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
        r = csrf_post(client, "/exceptions", {"event": eid, "fields": ["url"], "action": "accept",
                                              "comment": "", "sha256": sha(policy)})
        assert r.status_code == 303
    text = policy.read_text()
    assert "- name: ui-20261214-091200-sql-injection\n" in text
    assert "- name: ui-20261214-091200-sql-injection-2\n" in text


def test_create_on_default_rule(client, policy):
    eid = add_event(client, host="Any", http_host="other.example.com", path="/x")
    r = csrf_post(client, "/exceptions", {"event": eid, "fields": ["url"], "action": "suppressLog",
                                          "comment": "", "sha256": sha(policy)})
    assert r.status_code == 303
    text = policy.read_text()
    assert re.search(r"  default:\n(    .*\n)*    exceptions: \[ui-", text)
    assert "action: suppressLog" in text


def test_create_for_rule_that_no_longer_exists_uses_default(client, policy):
    eid = add_event(client, host="gone.example.com", http_host="gone.example.com", path="/y")
    r = csrf_post(client, "/exceptions", {"event": eid, "fields": ["url"], "action": "accept",
                                          "comment": "", "sha256": sha(policy)})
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
    r = csrf_post(client, "/exceptions", {"event": eid, "fields": ["url"], "action": "drop", "comment": "",
                                          "sha256": sha(policy)})
    assert r.status_code == 400


def test_create_requires_csrf(client, policy):
    eid = add_event(client)
    r = client.post("/exceptions", data={"event": eid, "fields": ["url"], "action": "accept", "sha256": sha(policy)},
                    headers={"Origin": "https://appsec.example.com"})
    assert r.status_code == 403


def test_conflict_message(client, policy):
    eid = add_event(client)
    old = sha(policy)
    policy.write_text(policy.read_text() + "\n# edited by hand\n")
    r = csrf_post(client, "/exceptions", {"event": eid, "fields": ["url"], "action": "accept", "comment": "",
                                          "sha256": old})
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
    text = policy.read_text().replace('      custom-response: appsec-default-web-user-response\n    - host: "shop',
                                      '      custom-response: appsec-default-web-user-response\n'
                                      '      exceptions: [allow-office]\n    - host: "shop', 1)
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
        r = csrf_post(client, "/exceptions", {"event": eid, "fields": ["url"], "action": "accept", "comment": "",
                                              "sha256": sha(policy)})
    finally:
        os.chmod(policy.parent, 0o755)
    assert r.status_code == 500
    assert "Could not write the policy" in r.text


def test_create_redirects_back_with_filters(client, policy):
    eid = add_event(client)
    back = "/events?host=app.example.com&type=SQL&saved=old"
    r = csrf_post(client, "/exceptions", {"event": eid, "fields": ["url"], "action": "accept", "comment": "",
                                          "sha256": sha(policy), "back": back})
    assert r.status_code == 303
    assert re.fullmatch(r"/events\?host=app\.example\.com&type=SQL&saved=ui-\d{8}-\d{6}-sql-injection",
                        r.headers["location"]), r.headers["location"]


def test_create_without_back_goes_to_events(client, policy):
    eid = add_event(client)
    r = csrf_post(client, "/exceptions", {"event": eid, "fields": ["url"], "action": "accept", "comment": "",
                                          "sha256": sha(policy)})
    assert r.headers["location"].startswith("/events?saved=ui-")


@pytest.mark.parametrize("value", ["https://evil.example/events", "//evil.example/events", "/exceptions",
                                   "/events/../x", "/eventsx", "", "javascript:alert(1)"])
def test_safe_back_rejects_foreign(value):
    assert safe_back(value) == "/events"


def test_safe_back_keeps_list_view():
    assert safe_back("/events?view=list&param=&saved=x") == "/events?view=list&param="


def test_form_keeps_back(client, policy):
    eid = add_event(client)
    html = client.get(f"/exceptions/new?event={eid}&back=%2Fevents%3Fhost%3Dapp.example.com").text
    assert 'name="back" value="/events?host=app.example.com"' in html
