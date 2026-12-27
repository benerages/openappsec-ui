"""Allowing one free-text field on one route: the review page and what it writes."""

import asyncio
import html
import json
import re
import time
from dataclasses import replace

import httpx
import pytest

from conftest import csrf_post
from openappsec_ui.agent_status import AgentMonitor, parse_container_inspect
from openappsec_ui.policy import PolicyConflict, PolicyFile, PolicyInvalid, PolicyWriteError
from openappsec_ui.service_exception import conditions, url_pattern
from openappsec_ui.tuning import TuningClient
from support import REPO, add, answer, ev, route, text_field

SITE = "app.example.com"
EDIT = "/{owner}/{repo}/_edit/{path*}"
WARNING = "The agent will not inspect this field on this path. An attack in it is not detected."
FORK = "https://github.com/benerages/openappsec-agent"
ROW = {"site": SITE, "route": EDIT, "param": "content"}


def labels(version, source=FORK):
    return {"org.opencontainers.image.source": source, "org.opencontainers.image.version": version}


def with_agent(client, version="v1.1.38-6", source=FORK, status=200):
    data = {"Id": "1", "Config": {"Labels": labels(version, source)}, "State": {"Running": True}}
    client.app.state.agent_monitor = AgentMonitor(
        client.app.state.settings, transport=httpx.MockTransport(lambda _r: httpx.Response(status, json=data))
    )


def with_decisions(client, *decisions):
    items = [{"id": "1", "eventType": kind, "eventTitle": title, "decision": d} for kind, title, d in decisions]
    client.app.state.tuning = TuningClient(
        client.app.state.settings,
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"tuningEvents": items})),
    )


def store_answer(client, *routes, site=SITE, **kw):
    routes = routes or (route(EDIT, ["POST"]),)
    kw.setdefault("fields", [text_field("content", r["path"], "POST", type="code") for r in routes])
    data = {"site": site, "text": json.dumps(answer(*routes, **kw))}
    return csrf_post(client, "/services/answer", data)


def edited(path="/o/r/_edit/main/a.yaml", **kw):
    return ev(**{"method": "POST", "path": path, "matched_parameter": "content", "source_ip": "10.0.0.5", **kw})


@pytest.fixture
def site(make_client, tmp_path, policy):
    logs = tmp_path / "logs"
    logs.mkdir()
    entry = '10.0.0.5 - - [23/Dec/2026:10:00:00 +0100] "POST /o/r/_edit/main/a.yaml HTTP/2.0" 303 1 "-" "x"\n'
    (logs / f"{SITE}.access.log").write_text(entry)
    client = make_client(nginx_log_dir=str(logs))
    csrf_post(client, "/services", {"site": SITE, "repos": REPO, "ref": "v1", "prefix": ""})
    with_agent(client)
    with_decisions(client)
    add(client, edited())
    assert store_answer(client).status_code == 303
    return client


def review(client, **kw):
    return client.get("/services/field", params={**ROW, **kw})


def form(page):
    fields = re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', page.split('id="allow"')[1])
    return {name: html.unescape(value) for name, value in fields if name != "csrf"}


def allow(client, **kw):
    return csrf_post(client, "/services/field", {**form(review(client).text), **kw})


def exceptions(client):
    settings = client.app.state.settings
    return PolicyFile(settings.policy_path, settings.data_dir).read().exceptions


def test_review_shows_what_it_opens(site, policy):
    before = policy.read_bytes()
    page = review(site)
    assert page.status_code == 200 and WARNING in page.text
    text = html.unescape(page.text)
    assert url_pattern(EDIT, False) in text and "+    action: skip" in text.replace('<span class="add">', "")
    assert 'href="/events/1"' in text and "SQL Injection" in text and "10.0.0.5" in text
    assert "This field holds code" in text and "every method" in text
    assert policy.read_bytes() == before


def test_allow_writes_one_exception(site):
    done = allow(site)
    assert done.status_code == 303 and done.headers["location"].startswith(f"/services/site?site={SITE}")
    (exc,) = exceptions(site)
    assert exc.action == "skip" and exc.hosts == [SITE] and "field-content" in exc.name
    assert exc.conditions == conditions(SITE, "content", [url_pattern(EDIT, False)])
    assert exc.comment == f"Free-text field content at {EDIT}, from the service profile"
    assert site.app.state.store.get_state("policy_written_at")


OWN = """
exceptions:
  - {name: everywhere, action: accept, url: [/public]}
"""


def test_own_rule_keeps_the_exceptions_of_the_default_rule(site, policy):
    text = policy.read_text().replace("  default:\n", "  default:\n    exceptions: [everywhere]\n")
    policy.write_text(text + OWN)
    allow(site)
    hosts = {e.name.split("-")[0]: e.hosts for e in exceptions(site)}
    assert hosts["ui"] == [SITE] and hosts["everywhere"] == ["Any", SITE]


@pytest.mark.parametrize(("rule", "expected"), [("other.example.com", "Any"), ("*.example.com", "*.example.com")])
def test_attached_where_the_agent_reads_it(site, policy, rule, expected):
    policy.write_text(policy.read_text().replace(f'"{SITE}"', f'"{rule}"'))
    assert allow(site).status_code == 303
    assert exceptions(site)[0].hosts == [expected]


def refused(client, says, **kw):
    before = open(client.app.state.settings.policy_path, "rb").read()
    page = review(client, **kw)
    assert page.status_code == 200 and says in html.unescape(page.text) and 'id="allow"' not in page.text
    sent = csrf_post(client, "/services/field", {**ROW, "sha256": "x", "seen": "x", **kw})
    assert sent.status_code == 400 and says in html.unescape(sent.text)
    assert open(client.app.state.settings.policy_path, "rb").read() == before


def test_refused_for_an_admin_route(site):
    store_answer(site, route(EDIT, ["POST"], admin=True))
    refused(site, "admin route")


def test_refused_without_an_event(site):
    refused(site, "no such free-text field", param="title")
    store_answer(site, route(EDIT, ["POST"]), fields=[text_field(n, EDIT, "POST") for n in ("content", "note")])
    refused(site, "No event", param="note")


def test_refused_with_a_poor_profile(site):
    csrf_post(site, "/services", {"site": SITE, "repos": REPO, "ref": "v2", "change": "1"})
    refused(site, "Not recommended")


def test_refused_without_a_valid_profile(site):
    stored = site.app.state.store
    stored.set_service_answer(SITE, b"{}", "admin")
    refused(site, "no valid profile")


def test_refused_if_a_part_of_the_site_has_its_own_rule(site, policy):
    policy.write_text(policy.read_text().replace('"shop.example.com"', f'"{SITE}/app"'))
    refused(site, "a rule of its own")


def test_refused_if_it_is_there_already(site):
    allow(site)
    refused(site, "already")


@pytest.mark.parametrize("version", ["v1.1.38-6", "1.1.39-1", "v1.2.0-1", "v1.1.38-10"])
def test_agent_that_does_not_learn_from_skipped_fields(site, version):
    with_agent(site, version)
    assert allow(site).status_code == 303


@pytest.mark.parametrize(
    "agent",
    [
        {"version": "v1.1.38-5"},
        {"version": "dev"},
        {"version": ""},
        {"version": "v1.1.38"},
        {"source": "https://github.com/openappsec/openappsec"},
    ],
)
def test_other_agents(site, agent):
    with_agent(site, **agent)
    refused(site, "from version 1.1.38-6 on")


def test_unknown_agent(site):
    with_agent(site, status=500)
    refused(site, "could not be read")


def test_version_is_read_from_the_labels():
    info = parse_container_inspect({"Config": {"Labels": labels("v1.1.38-6")}})
    assert info.fork_version == (1, 1, 38, 6)
    assert parse_container_inspect({}).fork_version is None


def test_nothing_unseen_is_written(site, policy):
    seen = form(review(site).text)
    store_answer(site, matching={"case_sensitive": True, "prefixes": [""]})
    before = policy.read_bytes()
    sent = csrf_post(site, "/services/field", seen)
    assert sent.status_code == 409 and "changed" in sent.text and policy.read_bytes() == before
    assert html.escape(url_pattern(EDIT, True), quote=False)[:20] in sent.text
    assert csrf_post(site, "/services/field", form(sent.text)).status_code == 303


def test_a_new_warning_is_shown_first(site, policy):
    paths = ("/{owner}/{repo}/_edit/{path*}", "/x/{repo}/_edit/{path*}")
    seen = form(review(site).text)
    store_answer(site, *(route(p, ["POST"]) for p in paths))
    before = policy.read_bytes()
    sent = csrf_post(site, "/services/field", seen)
    assert sent.status_code == 409 and policy.read_bytes() == before
    assert "may also match" in sent.text and paths[1] in html.unescape(sent.text)


def test_policy_changed_meanwhile(site, policy):
    seen = form(review(site).text)
    policy.write_text(policy.read_text() + "\n# changed\n")
    before = policy.read_bytes()
    sent = csrf_post(site, "/services/field", seen)
    assert sent.status_code == 409 and policy.read_bytes() == before


def test_a_field_learned_as_benign_warns(site):
    with_decisions(site, ("parameterName", "content", "malicious"), ("url", "content", "benign"))
    assert "Benign" not in review(site).text
    with_decisions(site, ("parametername", "content", "benign"))
    assert "Benign" in review(site).text and allow(site).status_code == 303


def test_tuning_down_is_said(site):
    site.app.state.tuning = TuningClient(
        site.app.state.settings, transport=httpx.MockTransport(lambda _r: httpx.Response(500))
    )
    assert "could not be checked" in review(site).text and allow(site).status_code == 303


def test_a_write_that_fails_is_reported(site, monkeypatch):
    def fail(*_args):
        raise PolicyWriteError("disk full")

    monkeypatch.setattr(PolicyFile, "add_exception", fail)
    sent = allow(site)
    assert sent.status_code == 500 and "disk full" in sent.text


def test_public_sources_are_pointed_out(site):
    assert "public addresses" not in review(site).text
    add(site, edited("/o/r/_edit/b", source_ip="8.8.8.8"))
    assert "public addresses" in review(site).text


def test_needs_csrf_and_a_known_site(site):
    assert site.post("/services/field", data=ROW).status_code == 403
    assert review(site, site="b.example.com").status_code == 404
    assert csrf_post(site, "/services/field", {**ROW, "site": "b.example.com"}).status_code == 404


def test_input_is_escaped(site):
    page = review(site, route="/<script>x", param="<script>y").text
    assert "<script>x" not in page and "<script>y" not in page and "&lt;script&gt;y" in page


def test_unreadable_policy(site, policy):
    policy.write_text("policies: [")
    page = review(site)
    assert page.status_code == 200 and "policy" in page.text and 'id="allow"' not in page.text


# the table on the page of the site

PAGE = "/services/site?site=app.example.com"


def page_text(client):
    return html.unescape(client.get(PAGE).text)


def test_table_links_to_the_review(site):
    page = page_text(site)
    link = re.search(r'href="(/services/field[^"]*)">Review', page).group(1)
    assert WARNING in site.get(link).text and "10.0.0.5" in page
    store_answer(site, route(EDIT, ["POST"], admin=True))
    page = page_text(site)
    assert "admin route" in page and ">Review" not in page


def test_active_until_it_is_deleted(site):
    after = site.get(allow(site).headers["location"]).text
    name = exceptions(site)[0].name
    assert "Active" in after and f"/exceptions/edit?name={name}" in after and ">Review" not in after
    settings = site.app.state.settings
    policy = PolicyFile(settings.policy_path, settings.data_dir)
    policy.remove_exception(name, policy.read().sha256)
    assert ">Review" in page_text(site) and "Active" not in page_text(site)


def test_no_longer_in_the_profile(site, policy):
    allow(site)
    assert "No longer in the profile" not in page_text(site)
    before = policy.read_bytes()
    store_answer(site, fields=[])
    page = page_text(site)
    assert "No longer in the profile" in page and exceptions(site)[0].name in page and policy.read_bytes() == before


def test_report_of_an_older_version(site):
    store = site.app.state.store
    stored = store.service_profile(SITE)
    report = json.loads(stored.report)
    report["fields"] = [{"path": EDIT, "name": "content", "type": "code", "events": 1, "attack_types": ["XSS"]}]
    store.set_service_report(SITE, json.dumps(report), stored)
    page = page_text(site)
    assert "Compare again to review these fields" in page and ">Review" not in page and "content" in page


def test_table_with_an_unreadable_policy(site, policy):
    policy.write_text("policies: [")
    page = page_text(site)
    assert ">Review" not in page and "10.0.0.5" in page and "Policy file could not be read" in page


def test_notice_only_for_an_exception_that_exists(site):
    notice = "The agent takes the new policy"
    assert notice not in site.get("/services/site", params={"site": SITE, "allowed": "no-such-exception"}).text
    allow(site)
    name = exceptions(site)[0].name
    assert notice in site.get("/services/site", params={"site": SITE, "allowed": name}).text


def test_a_row_without_a_check_links_to_the_review(site, monkeypatch):
    monkeypatch.setattr("openappsec_ui.service_report.REPORT_SECONDS", 0)
    store_answer(site)
    assert ">Review" in page_text(site) and "Compare again to review" not in page_text(site)


def test_another_type_needs_another_look(site):
    sent = form(review(site).text)
    store_answer(site, fields=[text_field("content", EDIT, "POST", type="text")])
    done = csrf_post(site, "/services/field", sent)
    assert done.status_code == 409 and exceptions(site) == []


def test_policy_changed_while_writing(site, monkeypatch):
    def conflict(*_):
        raise PolicyConflict("changed")

    monkeypatch.setattr(PolicyFile, "add_exception", conflict)
    done = allow(site)
    assert done.status_code == 409 and "check it again" in done.text


@pytest.mark.parametrize("error", [OSError("gone"), PolicyInvalid("broken")])
def test_policy_gone_before_the_preview(site, monkeypatch, error):
    def fail(*_):
        raise error

    monkeypatch.setattr(PolicyFile, "preview_exception", fail)
    page = review(site)
    assert page.status_code == 200 and str(error) in page.text and 'id="allow"' not in page.text


def test_a_slow_or_wrong_tuning_service_does_not_stop_the_page(site, monkeypatch):
    async def slow(_request):
        await asyncio.sleep(5)

    monkeypatch.setattr("openappsec_ui.web.routes_service_fields.TUNING_SECONDS", 0.01)
    site.app.state.tuning = TuningClient(site.app.state.settings, transport=httpx.MockTransport(slow))
    assert "could not be checked" in review(site).text

    def wrong(_request):
        raise httpx.InvalidURL("bad")

    site.app.state.tuning = TuningClient(site.app.state.settings, transport=httpx.MockTransport(wrong))
    assert "could not be checked" in review(site).text


def test_a_huge_profile_does_not_hold_the_page_up(site, monkeypatch):
    allow(site)
    monkeypatch.setattr("openappsec_ui.web.routes_services.CHECK_SECONDS", 0.2)
    prefixes = [f"/{c}" for c in "abcdefghij"]
    routes = [route("/a" * 240 + f"/r{i}", ["POST"]) for i in range(100)]
    assert store_answer(site, *routes, matching={"case_sensitive": True, "prefixes": prefixes}).status_code == 303
    start = time.monotonic()
    page = page_text(site)
    assert time.monotonic() - start < 1.5 and "No longer in the profile" not in page


def test_a_profile_needs_every_agent(site):
    """Each running agent decides for some site, so none of them may learn from a skipped field."""
    old, new = labels("v1.1.38-5"), labels("v1.1.38-6")
    oas = labels("0.4.0", "https://github.com/oas-waf/openappsec-rust")
    both = replace(site.app.state.settings, agent_containers=("openappsec-agent", "oas-agent"))

    def agents(cpp, other, running=True):
        def docker(request):
            found, runs = (cpp, True) if "openappsec-agent" in request.url.path else (other, running)
            if found is None:
                return httpx.Response(404)
            if found == "error":
                return httpx.Response(500)
            return httpx.Response(200, json={"Id": "1", "Config": {"Labels": found}, "State": {"Running": runs}})

        site.app.state.agent_monitor = AgentMonitor(both, transport=httpx.MockTransport(docker))
        page = html.unescape(review(site).text)
        return "allowed" if 'id="allow"' in page else page

    assert agents(new, oas) == agents(new, None) == agents(new, old, running=False) == "allowed"
    assert "from version 1.1.38-6 on" in agents(old, oas) and "from version 1.1.38-6 on" in agents(new, old)
    assert "could not be read" in agents(new, "error") and "could not be read" in agents(None, None)
