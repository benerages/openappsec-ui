import asyncio
import json

import httpx
import pytest

from conftest import csrf_post
from oas_waf_control.config import LOCAL_TENANT, Settings
from oas_waf_control.tuning import TuningClient, TuningUnavailable

STATS = {
    "status": "Ready",
    "totalRequests": 1200,
    "readinessDisplayName": "Kindergarten",
    "recommendationDisplayName": "Keep learning",
    "mitigationMode": "Learning",
}


def suggestion(id_, decision="undecided", title="/login.php"):
    return {
        "id": id_,
        "decision": decision,
        "eventType": "url",
        "eventTitle": title,
        "severity": "High",
        "logQuery": "",
        "metrics": [{"metric": "requests", "count": 17}],
        "attackTypes": ["SQL Injection"],
        "enforced": False,
        "policyVersion": 3,
    }


def envelope(items):
    """List endpoints of oas-learnd wrap the list: {"tuningEvents": [...]}."""
    return {"tuningEvents": items}


def run(coro):
    return asyncio.run(coro)


def client_for(settings, handler):
    return TuningClient(settings, transport=httpx.MockTransport(handler))


def test_stats_unwraps(settings):
    seen = {}

    def handler(request):
        seen["path"] = request.url.raw_path.decode()
        seen["tenant"] = request.headers.get("x-tenant-id")
        return httpx.Response(200, json={"statistics": STATS})

    assert run(client_for(settings, handler).stats("app.example.com")) == STATS
    assert seen["path"] == "/api/v2/assets/app.example.com/statistics"
    assert seen["tenant"] == LOCAL_TENANT


def test_tenant_header(settings):
    from dataclasses import replace

    seen = {}

    def handler(request):
        seen["tenant"] = request.headers.get("x-tenant-id")
        return httpx.Response(200, json={"statistics": STATS})

    run(client_for(replace(settings, tuning_tenant="t-1"), handler).stats("Any"))
    assert seen["tenant"] == "t-1"


def test_empty_tenant_is_the_local_one():
    """compose.yaml passes an empty value when .env has none; decisions would then not reach the agent."""
    for env in ({}, {"OAS_CONTROL_TUNING_TENANT": ""}, {"OAS_CONTROL_TUNING_TENANT": " "}):
        assert (
            Settings.from_env({"OAS_CONTROL_BASE_URL": "https://appsec.example.com", **env}).tuning_tenant
            == LOCAL_TENANT
        )
    own = Settings.from_env({"OAS_CONTROL_BASE_URL": "https://appsec.example.com", "OAS_CONTROL_TUNING_TENANT": "t-1"})
    assert own.tuning_tenant == "t-1"


def test_stats_404_none(settings):
    assert run(client_for(settings, lambda r: httpx.Response(404, text="not found")).stats("Any")) is None


def test_suggestions_filters_undecided(settings):
    body = [suggestion("a"), suggestion("b", "benign"), suggestion("c")]
    got = run(client_for(settings, lambda r: httpx.Response(200, json=envelope(body))).suggestions("Any"))
    assert [s["id"] for s in got] == ["a", "c"]


def test_suggestions_404_empty(settings):
    assert (
        run(client_for(settings, lambda r: httpx.Response(404, text="Tuning events not found")).suggestions("Any"))
        == []
    )


def test_reviewed(settings):
    body = [suggestion("b", "benign")]
    seen = {}

    def handler(request):
        seen["path"] = request.url.path
        return httpx.Response(200, json=envelope(body))

    assert run(client_for(settings, handler).reviewed("Any")) == body
    assert seen["path"] == "/api/v2/assets/Any/tuning/review"
    assert run(client_for(settings, lambda r: httpx.Response(404)).reviewed("Any")) == []


def test_decide_posts_list(settings):
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        seen["corr"] = request.headers.get("x-correlation-id")
        return httpx.Response(200, json={})

    run(client_for(settings, handler).decide("app.example.com", suggestion("a"), "benign"))
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/assets/app.example.com/tuning"
    assert len(seen["body"]) == 1
    assert seen["body"][0]["id"] == "a" and seen["body"][0]["decision"] == "benign"
    assert seen["corr"] and len(seen["corr"]) == 36


def test_list_envelope_null_is_empty(settings):
    assert (
        run(client_for(settings, lambda r: httpx.Response(200, json={"tuningEvents": None})).suggestions("Any")) == []
    )


def test_bare_list_is_rejected(settings):
    with pytest.raises(TuningUnavailable):
        run(client_for(settings, lambda r: httpx.Response(200, json=[suggestion("a")])).suggestions("Any"))


def test_decide_rejects_redirect(settings):
    redirect = httpx.Response(307, headers={"location": "http://elsewhere.example/api"})
    with pytest.raises(TuningUnavailable):
        run(client_for(settings, lambda r: redirect).decide("Any", suggestion("a"), "benign"))


def test_logs_csv_error_is_unavailable(settings):
    huge = "a\r\n" + "x" * 200_000 + "\r\n"
    with pytest.raises(TuningUnavailable):
        run(client_for(settings, lambda r: httpx.Response(200, text=huge)).logs("Any", "a"))


@pytest.mark.parametrize("decision", ["override", "bogus", ""])
def test_decide_rejects_unknown_decision(settings, decision):
    with pytest.raises(ValueError):
        run(client_for(settings, lambda r: httpx.Response(200)).decide("Any", suggestion("a"), decision))


def test_decide_can_reopen(settings):
    posted = []

    def handler(request):
        posted.append(json.loads(request.content))
        return httpx.Response(200, json={})

    run(client_for(settings, handler).decide("Any", {"id": "b"}, "undecided"))
    assert posted == [[{"id": "b", "decision": "undecided"}]]


def test_asset_quoted(settings):
    paths = []

    def handler(request):
        paths.append(request.url.raw_path.decode())
        return httpx.Response(404)

    c = client_for(settings, handler)
    run(c.stats("Any"))
    run(c.stats("app.example.com"))
    run(c.stats("app.example.com/shop"))
    assert paths == [
        "/api/v2/assets/Any/statistics",
        "/api/v2/assets/app.example.com/statistics",
        "/api/v2/assets/app.example.com%2Fshop/statistics",
    ]


def test_logs_csv(settings):
    csv_text = "time,sourceip,url\r\n2026-12-13T21:44:34Z,192.0.2.7,/login.php\r\n"
    seen = {}

    def handler(request):
        seen["id"] = request.url.params.get("id")
        return httpx.Response(200, text=csv_text, headers={"content-type": "text/csv"})

    logs = run(client_for(settings, handler).logs("Any", "a"))
    assert logs.rows == [{"time": "2026-12-13T21:44:34Z", "sourceip": "192.0.2.7", "url": "/login.php"}]
    assert not logs.cut
    assert seen["id"] == "a"


def test_logs_are_cut_after_max_rows_and_bytes(settings, monkeypatch):
    from oas_waf_control import tuning

    many = "time,url\r\n" + "".join(f"t{i},/p{i}\r\n" for i in range(tuning.MAX_LOG_ROWS + 5))
    logs = run(client_for(settings, lambda r: httpx.Response(200, text=many)).logs("Any", "a"))
    assert len(logs.rows) == tuning.MAX_LOG_ROWS and logs.cut
    monkeypatch.setattr(tuning, "MAX_LOG_BYTES", 40)
    logs = run(client_for(settings, lambda r: httpx.Response(200, text=many)).logs("Any", "a"))
    assert logs.cut and logs.rows == [{"time": f"t{i}", "url": f"/p{i}"} for i in range(len(logs.rows))]
    assert 0 < len(logs.rows) < 10


def test_one_http_client_for_all_requests(settings):
    c = client_for(settings, lambda r: httpx.Response(404))

    async def twice():
        await c.stats("Any")
        first = c._client
        await c.stats("Any")
        assert c._client is first
        await c.aclose()
        assert c._client is None

    run(twice())


@pytest.mark.parametrize(
    "handler",
    [
        lambda r: httpx.Response(500, text="boom"),
        lambda r: httpx.Response(200, text="not json"),
        lambda r: (_ for _ in ()).throw(httpx.ConnectError("refused")),
        lambda r: (_ for _ in ()).throw(httpx.ReadTimeout("slow")),
    ],
)
def test_unavailable(settings, handler):
    with pytest.raises(TuningUnavailable):
        run(client_for(settings, handler).suggestions("Any"))


# --- page -----------------------------------------------------------------


def with_tuning(client, handler):
    client.app.state.tuning = TuningClient(client.app.state.settings, transport=httpx.MockTransport(handler))


def test_tuning_page_lists_hosts_and_suggestions(client, policy):
    def handler(request):
        if request.url.path.endswith("/statistics"):
            return httpx.Response(200, json={"statistics": STATS})
        if request.url.path.endswith("/review"):
            return httpx.Response(200, json=envelope([suggestion("old", "malicious", "/admin")]))
        return httpx.Response(200, json=envelope([suggestion("a", title="<b>/login.php</b>")]))

    with_tuning(client, handler)
    r = client.get("/tuning?host=app.example.com")
    assert r.status_code == 200
    assert "app.example.com" in r.text and "shop.example.com" in r.text
    assert "&lt;b&gt;/login.php&lt;/b&gt;" in r.text
    assert "SQL Injection" in r.text
    assert "Kindergarten" in r.text
    assert "/admin" in r.text and ">Attack</button>" in r.text


def test_tuning_page_empty(client, policy):
    with_tuning(client, lambda r: httpx.Response(404))
    r = client.get("/tuning?host=app.example.com")
    assert r.status_code == 200
    assert "No questions yet. The learning service evaluates traffic once a day." in r.text


def test_tuning_page_service_down(client, policy):
    def handler(request):
        raise httpx.ConnectError("connection refused")

    with_tuning(client, handler)
    r = client.get("/tuning?host=app.example.com")
    assert r.status_code == 200
    assert "Learning service unreachable" in r.text


def test_tuning_page_unknown_host_falls_back(client, policy):
    with_tuning(client, lambda r: httpx.Response(404))
    r = client.get("/tuning?host=evil.example.net")
    assert r.status_code == 200
    assert "evil.example.net" not in r.text


def test_tuning_logs_page(client, policy):
    with_tuning(client, lambda r: httpx.Response(200, text="url,sourceip\r\n/login.php,192.0.2.7\r\n"))
    r = client.get("/tuning/logs?host=app.example.com&id=a")
    assert r.status_code == 200
    assert "192.0.2.7" in r.text and "sourceip" in r.text
    assert "has more requests" not in r.text


def test_tuning_logs_page_says_when_the_list_was_cut(client, policy):
    from oas_waf_control import tuning

    many = "url\r\n" + "".join(f"/p{i}\r\n" for i in range(tuning.MAX_LOG_ROWS + 1))
    with_tuning(client, lambda r: httpx.Response(200, text=many))
    r = client.get("/tuning/logs?host=app.example.com&id=a")
    assert f"the first {tuning.MAX_LOG_ROWS} are shown" in r.text


def test_decide_requires_csrf(client, policy):
    calls = []
    with_tuning(client, lambda r: calls.append(r) or httpx.Response(200, json=envelope([])))
    r = client.post(
        "/tuning/decide",
        data={"host": "app.example.com", "id": "a", "decision": "benign"},
        headers={"Origin": "https://appsec.example.com"},
    )
    assert r.status_code == 403
    assert calls == []


def test_decide_posts_decision(client, policy):
    posted = []

    def handler(request):
        if request.method == "POST":
            posted.append(json.loads(request.content))
            return httpx.Response(200, json={})
        return httpx.Response(200, json=envelope([suggestion("a"), suggestion("b")]))

    with_tuning(client, handler)
    r = csrf_post(client, "/tuning/decide", {"host": "app.example.com", "id": "b", "decision": "dismiss"})
    assert r.status_code == 303
    assert r.headers["location"] == "/tuning?host=app.example.com"
    assert posted == [[{**suggestion("b"), "decision": "dismiss"}]]


def test_decide_unknown_suggestion(client, policy):
    with_tuning(client, lambda r: httpx.Response(200, json=envelope([suggestion("a")])))
    r = csrf_post(client, "/tuning/decide", {"host": "app.example.com", "id": "zzz", "decision": "benign"})
    assert r.status_code == 404


def test_tuning_overview_lists_hosts_with_open_suggestions(client, policy):
    def handler(request):
        path = request.url.path
        if path.endswith("/statistics"):
            return httpx.Response(200, json={"statistics": STATS})
        if path.endswith("/review"):
            return httpx.Response(200, json=envelope([]))
        if "/shop.example.com/" in path:
            return httpx.Response(200, json=envelope([suggestion("a"), suggestion("b", title="/cart")]))
        return httpx.Response(200, json=envelope([]))

    with_tuning(client, handler)
    html = client.get("/tuning").text
    overview = html.split('<ul class="overview">')[1].split("</ul>")[0]
    assert "shop.example.com" in overview and '<span class="count">2</span>' in overview
    assert "app.example.com" not in overview
    # without a chosen host, the page opens the first host with open suggestions
    assert '<option value="shop.example.com" selected>shop.example.com (2 open)</option>' in html
    assert "/cart" in html


def test_tuning_overview_none_open(client, policy):
    with_tuning(client, lambda r: httpx.Response(404))
    assert "No open questions about any site." in client.get("/tuning").text


def test_tuning_overview_survives_one_failing_host(client, policy):
    def handler(request):
        if "/intern.example.com/" in request.url.path:
            raise httpx.ConnectError("refused")
        if request.url.path.endswith("/tuning"):
            return httpx.Response(200, json=envelope([suggestion("a")]))
        return httpx.Response(404)

    with_tuning(client, handler)
    html = client.get("/tuning?host=app.example.com").text
    assert "Not every site could be asked about." in html
    assert "/login.php" in html
    html = client.get("/tuning?host=intern.example.com").text
    assert "Learning service unreachable" in html


def test_tuning_overview_stays_when_selected_host_fails(client, policy):
    def handler(request):
        if "/intern.example.com/" in request.url.path:
            raise httpx.ConnectError("refused")
        if "/app.example.com/" in request.url.path and request.url.path.endswith("/tuning"):
            return httpx.Response(200, json=envelope([suggestion("a")]))
        return httpx.Response(404)

    with_tuning(client, handler)
    html = client.get("/tuning?host=intern.example.com").text
    assert "Learning service unreachable" in html
    overview = html.split('<ul class="overview">')[1].split("</ul>")[0]
    assert "app.example.com" in overview


def test_tuning_overview_stays_when_selected_host_details_fail(client, policy):
    def handler(request):
        path = request.url.path
        if path.endswith("/statistics") and "/app.example.com/" in path:
            raise httpx.ConnectError("refused")
        if path.endswith("/tuning"):
            return httpx.Response(200, json=envelope([suggestion("a")]))
        return httpx.Response(404)

    with_tuning(client, handler)
    html = client.get("/tuning?host=app.example.com").text
    assert "Learning service unreachable" in html
    assert '<ul class="overview">' in html


def test_tuning_empty_overview_says_not_every_host_checked(client, policy):
    def handler(request):
        if "/intern.example.com/" in request.url.path:
            raise httpx.ConnectError("refused")
        return httpx.Response(404)

    with_tuning(client, handler)
    html = client.get("/tuning?host=intern.example.com").text
    assert "Learning service unreachable" in html
    assert "No open questions about any site that could be asked about." in html


def slow_shop(delay):
    """Suggestions for every host; shop.example.com answers only after `delay` seconds."""

    async def handler(request):
        path = request.url.path
        if "/shop.example.com/" in path:
            await asyncio.sleep(delay)
        if path.endswith("/statistics"):
            return httpx.Response(200, json={"statistics": STATS})
        if path.endswith("/tuning"):
            return httpx.Response(200, json=envelope([suggestion("a")]))
        return httpx.Response(404)

    return handler


def test_slow_host_does_not_delay_selected_host(client, policy, monkeypatch):
    import time

    from oas_waf_control.web import routes_tuning

    monkeypatch.setattr(routes_tuning, "OVERVIEW_SECONDS", 0.3)
    with_tuning(client, slow_shop(3))
    started = time.monotonic()
    html = client.get("/tuning?host=app.example.com").text
    assert time.monotonic() - started < 2
    assert "/login.php" in html and "Kindergarten" in html
    assert "Not every site could be asked about." in html


def test_overview_wait_is_bounded_without_selected_host(client, policy, monkeypatch):
    import time

    from oas_waf_control.web import routes_tuning

    monkeypatch.setattr(routes_tuning, "OVERVIEW_SECONDS", 0.3)
    with_tuning(client, slow_shop(3))
    started = time.monotonic()
    html = client.get("/tuning").text
    assert time.monotonic() - started < 2
    assert "Not every site could be asked about." in html
    assert "/login.php" in html


def test_selected_host_keeps_suggestions_when_details_fail(client, policy):
    def handler(request):
        path = request.url.path
        if path.endswith("/statistics") and "/app.example.com/" in path:
            raise httpx.ConnectError("refused")
        if path.endswith("/tuning") and "/app.example.com/" in path:
            return httpx.Response(200, json=envelope([suggestion("a")]))
        return httpx.Response(404)

    with_tuning(client, handler)
    html = client.get("/tuning?host=app.example.com").text
    assert "Learning service unreachable" in html
    assert "/login.php" in html
    overview = html.split('<ul class="overview">')[1].split("</ul>")[0]
    assert "app.example.com" in overview


def test_overview_suggestions_are_not_fetched_twice(client, policy):
    asked = []

    def handler(request):
        path = request.url.path
        if path.endswith("/tuning"):
            asked.append(path)
            return httpx.Response(200, json=envelope([suggestion("a")]))
        if path.endswith("/statistics"):
            return httpx.Response(200, json={"statistics": STATS})
        return httpx.Response(404)

    with_tuning(client, handler)
    html = client.get("/tuning").text
    assert "/login.php" in html
    assert len(asked) == len(set(asked))


def test_overview_limits_parallel_requests(client, policy, monkeypatch):
    from oas_waf_control.web import routes_tuning

    monkeypatch.setattr(routes_tuning, "OVERVIEW_PARALLEL", 2)
    running, peak = 0, 0

    async def handler(request):
        nonlocal running, peak
        if request.url.path.endswith("/tuning"):
            running += 1
            peak = max(peak, running)
            await asyncio.sleep(0.05)
            running -= 1
            return httpx.Response(200, json=envelope([]))
        return httpx.Response(404)

    with_tuning(client, handler)
    assert client.get("/tuning").status_code == 200
    assert 1 <= peak <= 2


def test_requests_of_a_rule_not_in_the_policy_are_not_taken_from_another(client, policy):
    calls = []
    with_tuning(client, lambda r: calls.append(r) or httpx.Response(200, text="url\r\n/x\r\n"))
    r = client.get("/tuning/logs?host=gone.example.net&id=a")
    assert r.status_code == 404 and "The rule gone.example.net has no protection settings." in r.text
    assert calls == []


def test_decision_for_a_rule_not_in_the_policy_says_why(client, policy):
    calls = []
    with_tuning(client, lambda r: calls.append(r) or httpx.Response(200, json=envelope([suggestion("a")])))
    r = csrf_post(client, "/tuning/decide", {"host": "gone.example.net", "id": "a", "decision": "benign"})
    assert r.status_code == 404 and "has no protection settings" in r.text
    assert "no longer open" not in r.text
    assert not [c for c in calls if c.method == "POST"]


def test_unreadable_policy_is_said_on_the_requests_page(client, settings):
    with_tuning(client, lambda r: httpx.Response(200, text="url\r\n/x\r\n"))
    r = client.get("/tuning/logs?host=app.example.com&id=a")  # no policy file
    assert r.status_code == 404 and "The protection settings could not be read" in r.text


# --- changing a decision -------------------------------------------------------


def reviewed_service(items, posted, fail=None):
    """Open suggestions empty, `items` decided; POSTs are recorded. `fail` raises for "review" or "post"."""

    def handler(request):
        if request.method == "POST":
            if fail == "post":
                raise httpx.ConnectError("refused")
            posted.append(json.loads(request.content))
            return httpx.Response(200, json={})
        if request.url.path.endswith("/review"):
            if fail == "review":
                raise httpx.ConnectError("refused")
            return httpx.Response(200, json=envelope(items))
        if request.url.path.endswith("/statistics"):
            return httpx.Response(200, json={"statistics": STATS})
        return httpx.Response(200, json=envelope([]))

    return handler


def change(client, decision, id_="b", host="app.example.com"):
    return csrf_post(client, "/tuning/change", {"host": host, "id": id_, "decision": decision})


def test_change_posts_only_id_and_new_decision(client, policy):
    posted = []
    with_tuning(client, reviewed_service([suggestion("a", "benign"), suggestion("b", "benign", "/x")], posted))
    r = change(client, "malicious")
    assert r.status_code == 303
    assert r.headers["location"] == "/tuning?host=app.example.com"
    # the service takes the other fields from the stored decision; a whole item would also match an
    # open suggestion with the same type and title
    assert posted == [[{"id": "b", "decision": "malicious"}]]


def test_reopen_posts_undecided(client, policy):
    posted = []
    with_tuning(client, reviewed_service([suggestion("b", "dismiss")], posted))
    assert change(client, "undecided").status_code == 303
    assert posted == [[{"id": "b", "decision": "undecided"}]]


def test_reopen_is_sent_also_when_listed_as_undecided(client, policy):
    posted = []
    with_tuning(client, reviewed_service([suggestion("b", "undecided")], posted))
    assert change(client, "undecided").status_code == 303
    assert posted == [[{"id": "b", "decision": "undecided"}]]


def test_change_to_the_same_decision_posts_nothing(client, policy):
    posted = []
    with_tuning(client, reviewed_service([suggestion("b", "benign")], posted))
    r = change(client, "benign")
    assert r.status_code == 303 and posted == []


def test_change_of_a_decision_no_longer_listed(client, policy):
    posted = []
    with_tuning(client, reviewed_service([suggestion("a", "benign")], posted))
    r = change(client, "malicious", id_="zzz")
    assert r.status_code == 404 and "This decision is no longer listed." in r.text
    assert posted == []


@pytest.mark.parametrize("stored", [None, "", 7])
def test_change_never_matches_a_decision_without_a_text_id(client, policy, stored):
    posted = []
    item = {**suggestion("x", "benign"), "id": stored}
    with_tuning(client, reviewed_service([item], posted))
    for sent in ["", "None", "7"]:
        assert change(client, "malicious", id_=sent).status_code == 404
    assert posted == []


def test_change_without_id_field_is_not_offered(client, policy):
    item = suggestion("x", "benign", "/no-id")
    del item["id"]
    with_tuning(client, reviewed_service([item, {**suggestion("y", "dismiss", "/empty-id"), "id": ""}], []))
    r = client.get("/tuning?host=app.example.com")
    assert "/no-id" in r.text and "/empty-id" in r.text
    assert 'action="/tuning/change"' not in r.text
    assert r.text.count('<td class="wide" data-l="Change"></td>') == 2  # empty, so hidden on narrow screens


@pytest.mark.parametrize("decision", ["override", "bogus", ""])
def test_change_rejects_unknown_decision(client, policy, decision):
    calls = []
    with_tuning(client, lambda r: calls.append(r) or httpx.Response(200, json=envelope([])))
    r = change(client, decision)
    assert r.status_code == 400 and "Unknown decision" in r.text
    assert not [c for c in calls if c.method == "POST"]


def test_decide_still_rejects_reopen(client, policy):
    posted = []
    with_tuning(client, reviewed_service([], posted))
    r = csrf_post(client, "/tuning/decide", {"host": "app.example.com", "id": "a", "decision": "undecided"})
    assert r.status_code == 400 and posted == []


def test_change_requires_csrf(client, policy):
    calls = []
    with_tuning(client, lambda r: calls.append(r) or httpx.Response(200, json=envelope([])))
    r = client.post(
        "/tuning/change",
        data={"host": "app.example.com", "id": "b", "decision": "benign"},
        headers={"Origin": "https://appsec.example.com"},
    )
    assert r.status_code == 403 and calls == []


def test_change_for_a_rule_not_in_the_policy_says_why(client, policy):
    posted = []
    with_tuning(client, reviewed_service([suggestion("b", "benign")], posted))
    r = change(client, "malicious", host="gone.example.net")
    assert r.status_code == 404 and "Not changed: The rule gone.example.net has no protection settings." in r.text
    assert posted == []


@pytest.mark.parametrize("fail", ["review", "post"])
def test_change_when_the_service_fails(client, policy, fail):
    posted = []
    with_tuning(client, reviewed_service([suggestion("b", "benign")], posted, fail))
    r = change(client, "malicious")
    assert r.status_code == 502 and "Learning service unreachable" in r.text
    assert posted == []


def test_decided_rows_offer_the_other_decisions_and_reopen(client, policy):
    with_tuning(client, reviewed_service([suggestion("b", "malicious", "/admin")], []))
    r = client.get("/tuning?host=app.example.com")
    row = r.text[r.text.index("<code>/admin</code>") :]
    row = row[: row.index("</tr>")]
    assert 'action="/tuning/change"' in row and 'data-l="Change"' in row
    assert 'value="benign"' in row and 'value="dismiss"' in row and 'value="undecided"' in row
    assert 'value="malicious"' not in row


def test_decided_row_with_an_unknown_decision_offers_all(client, policy):
    with_tuning(client, reviewed_service([suggestion("b", "override", "/odd")], []))
    r = client.get("/tuning?host=app.example.com")
    row = r.text[r.text.index("<code>/odd</code>") :]
    row = row[: row.index("</tr>")]
    for value in ("benign", "malicious", "dismiss", "undecided"):
        assert f'value="{value}"' in row


def test_open_suggestion_without_id_offers_no_decision(client, policy):
    item = suggestion("x", title="/no-id")
    del item["id"]

    def handler(request):
        if request.url.path.endswith("/review"):
            return httpx.Response(200, json=envelope([]))
        if request.url.path.endswith("/statistics"):
            return httpx.Response(200, json={"statistics": STATS})
        return httpx.Response(200, json=envelope([item, {**suggestion("y", title="/ok")}]))

    with_tuning(client, handler)
    html = client.get("/tuning?host=app.example.com").text
    assert "/no-id" in html and html.count('action="/tuning/decide"') == 1 and html.count(">Requests</a>") == 1
