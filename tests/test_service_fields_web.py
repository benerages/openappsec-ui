"""Allowing one free-text field on one route: the review page and what it writes."""

import html
import json
import re

import httpx
import pytest

from conftest import csrf_post
from openappsec_ui.agent_status import AgentMonitor, parse_container_inspect
from openappsec_ui.policy import PolicyFile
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
