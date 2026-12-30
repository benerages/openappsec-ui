"""Control asks a site itself if nobody visits it."""

import asyncio
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from oas_waf_control.app_state import app_state
from oas_waf_control.config import Settings
from oas_waf_control.db import Store
from oas_waf_control.ingest import LogFollower
from oas_waf_control.site_asker import (
    Question,
    SiteAsker,
    check_paths,
    door,
    is_on,
    keep_check_path,
    note_peer,
    own_mark,
    set_on,
    wrong_path,
)
from oas_waf_control.site_health import NGINX_GONE, PREFIX, Answers, health, stored
from oas_waf_control.traffic import AccessLogFollower
from oas_waf_control.web.site_states import askable
from test_site_states_web import VHOST, answered, hclient  # noqa: F401 - the fixture

NGINX_403 = b"<html>\r\n<head><title>403 Forbidden</title></head>\r\n<hr><center>nginx</center>\r\n</html>\r\n"
SETTINGS = Settings(
    base_url="https://ui.example.com", nginx_address="https://oas-nginx", trusted_proxies=("172.30.80.0/24",)
)


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "x.db"))
    yield s
    s.close()


class Stand:
    """An asker with a clock, and what it asked."""

    def __init__(self, store, answer, sites=("app.example.com",), settings=SETTINGS):
        self.now = datetime(2026, 12, 15, 12, tzinfo=UTC)
        self.asked: list[httpx.Request] = []
        self.answer = answer
        self.store = store
        self.pauses: list[float] = []

        def handle(request):
            self.asked.append(request)
            found = self.answer(request) if callable(self.answer) else self.answer
            if isinstance(found, Exception):
                raise found
            return found

        async def pause(seconds):
            self.pauses.append(seconds)

        self.asker = SiteAsker(
            settings,
            store,
            lambda: {
                name: Question(name, *path) for name, *path in (n if isinstance(n, tuple) else (n,) for n in sites)
            },
            now=lambda: self.now,
            transport=httpx.MockTransport(handle),
            pause=pause,
        )

    def look(self, minutes=0):
        self.now += timedelta(minutes=minutes)
        asyncio.run(self.asker.look())

    def health(self, site="app.example.com"):
        return health(stored(self.store).get(site), None, self.now)


def test_it_goes_to_nginx_only_and_asks_as_a_visitor_would(store):
    s = Stand(store, httpx.Response(302, headers={"Location": "https://elsewhere.example.org/"}))
    s.look()
    (request,) = s.asked  # and does not follow the answer
    assert str(request.url) == "https://oas-nginx/" and request.method == "GET"
    assert request.headers["host"] == "app.example.com" == request.extensions["sni_hostname"]
    assert request.headers["user-agent"] == own_mark(store) and "OAS-WAF-Control" in own_mark(store)
    assert "x-forwarded-for" not in request.headers and "cookie" not in request.headers


@pytest.mark.parametrize("status", [200, 301, 401, 403, 404, 500])
def test_every_answer_of_the_service_counts_as_running(store, status):
    s = Stand(store, httpx.Response(status, content=b"mine"))
    s.look()
    assert s.health().marks[1].state == "ok"
    assert store.site_hours(s.now) == {"app.example.com": {"2026-12-15T12": (1, 0, 0)}}


@pytest.mark.parametrize("answer", [httpx.Response(502), httpx.Response(503), httpx.ReadTimeout("late")])
def test_no_usable_answer_twice_is_an_outage(store, answer):
    s = Stand(store, answer)
    s.look()
    s.look(5)
    h = s.health()
    assert h.key == "unreachable" and h.since == s.now - timedelta(minutes=5)
    assert store.site_hours(s.now) == {"app.example.com": {"2026-12-15T12": (0, 2, 1)}}


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(403, content=NGINX_403),
        httpx.Response(403, content=b"x" * 5000 + b"<dl><dt>Reference number</dt><dd>1</dd></dl>"),  # of OAS WAF
        httpx.Response(400, content=NGINX_403.replace(b"403 Forbidden", b"400 Bad Request")),
        httpx.Response(429, content=NGINX_403),
        httpx.RemoteProtocolError("closed without an answer"),
    ],
)
def test_what_nginx_refuses_by_itself_is_not_known_and_no_outage(store, answer):
    s = Stand(store, answer)
    for _ in range(4):
        s.look(5)
    assert s.health().key == "unknown" and "nginx itself" in s.health().why
    assert store.site_hours(s.now) == {}


def test_a_visited_site_is_not_asked_and_nobody_is_asked_often(store):
    s = Stand(store, httpx.Response(200))
    a = Answers()
    a.add(s.now, 200)
    store.set_state(PREFIX + "app.example.com", a.dump())
    s.look(14)
    assert not s.asked
    s.look(1)
    s.look(4)
    assert len(s.asked) == 1
    s.look(1)
    assert len(s.asked) == 2


def test_the_questions_are_spread_over_time(store):
    names = [f"s{n}.example.com" for n in range(120)]
    s = Stand(store, httpx.Response(200), names)
    for n in range(60):
        s.look(1 / 12)
        assert len(s.asked) == 2 * (n + 1)
    assert sorted(r.headers["host"] for r in s.asked) == sorted(names)  # each once in five minutes


def test_an_nginx_that_never_answered_here_proves_nothing(store):
    s = Stand(store, httpx.ConnectError("no such host"))
    s.look()
    assert s.health().key == "unknown" and "cannot be reached" in s.asker.trouble


def test_an_nginx_that_is_gone_is_an_outage_of_the_sites_but_not_its_restart(store):
    s = Stand(store, httpx.Response(200))
    s.look()
    s.answer = httpx.ConnectError("refused")
    s.look(5)
    s.look(5)
    assert s.pauses and s.health().key == "nginx-gone"
    assert stored(store)["app.example.com"].status == NGINX_GONE

    again = iter([httpx.ConnectError("refused"), httpx.Response(200)])
    s.answer = lambda request: next(again)
    s.look(5)
    assert s.health().marks[1].state == "ok"


def test_it_can_be_switched_off(store):
    s = Stand(store, httpx.Response(200))
    set_on(store, False)
    s.look()
    assert not s.asked and not is_on(store)


# --- the way to nginx -------------------------------------------------------------------------------


def test_without_a_setting_the_way_is_the_one_on_which_nginx_comes(store):
    from dataclasses import replace

    settings = replace(SETTINGS, nginx_address="", base_url="https://ui.example.com:8443")
    assert door(settings, store) is None
    note_peer(settings, store, "192.0.2.9")  # not one of the trusted proxies
    assert door(settings, store) is None
    note_peer(settings, store, "172.30.80.1")  # with nginx in the network of the host, the gateway
    found = door(settings, store)
    assert found is not None and found.url == "https://172.30.80.1:8443"
    s = Stand(store, httpx.Response(200), settings=settings)
    s.look()
    s.answer = httpx.ConnectError("another address by now")
    for _ in range(3):
        s.look(5)
    assert "error" not in s.health().label.lower() and s.health().key != "nginx-gone"


def test_a_public_address_is_never_taken_for_nginx(store):
    from dataclasses import replace

    settings = replace(SETTINGS, nginx_address="", trusted_proxies=("0.0.0.0/0",))
    note_peer(settings, store, "8.8.8.8")
    assert door(settings, store) is None


def test_the_setting_is_checked():
    env = {"OAS_CONTROL_BASE_URL": "https://ui.example.com"}
    for value, url in (("oas-nginx", "https://oas-nginx"), ("http://10.0.0.1:8080/", "http://10.0.0.1:8080")):
        assert Settings.from_env({**env, "OAS_CONTROL_NGINX_ADDRESS": value}).nginx_address == url
    with pytest.raises(ValueError, match="OAS_CONTROL_NGINX_ADDRESS"):
        Settings.from_env({**env, "OAS_CONTROL_NGINX_ADDRESS": "https://a/b?c"})


# --- the questions are no visits --------------------------------------------------------------------


def test_the_questions_are_no_visits(store, tmp_path):
    line = '172.30.80.3 - - [15/Dec/2026:11:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "{}"\n'
    (tmp_path / "app.example.com.access.log").write_text(
        line.format(own_mark(store)) + line.format("OAS-WAF-Control site check, says a stranger")
    )
    settings = Settings(base_url="https://ui.example.com", nginx_log_dir=str(tmp_path))
    AccessLogFollower(settings, store, lambda: datetime(2026, 12, 15, 12, tzinfo=UTC)).poll_once()
    assert store.traffic_slots(datetime(2026, 12, 1, tzinfo=UTC)) == {"2026-12-15T11:00": 1}


def test_the_questions_are_no_events(store):
    import json

    store.set_state("asked_from", "172.30.80.3")
    follower = LogFollower(Settings(base_url="https://ui.example.com"), store)

    def line(n, ip, path="/", headers=None):
        data = {"httpUriPath": path, "httpMethod": "GET", "httpHostName": "a.example.com", "sourceIP": ip}
        data |= {"httpRequestHeaders": headers} if headers else {}
        doc = {"eventName": "Web Request", "eventAudience": "Security", "eventData": data}
        return f"2026-12-29T10:00:0{n}.000000000Z {json.dumps(doc)}"

    follower._handle_lines(
        [
            line(1, "172.30.80.3"),
            line(2, "172.30.80.3", headers=f"[host: a; user-agent: {own_mark(store)}]"),
            line(3, "172.30.80.3", path="/login"),
            line(4, "172.30.80.9"),
            line(5, "172.30.80.3", headers="[user-agent: curl]"),
        ]
    )
    # the address that a site is asked at counts, also a while after it was changed
    for path in ("/health", "/ready"):
        keep_check_path(store, ["a.example.com"], path)
    mark = f"[host: a; user-agent: {own_mark(store)}]"
    follower._handle_lines(
        [
            line(6, "172.30.80.3", path="/health", headers=mark),
            line(7, "172.30.80.3", path="/ready"),
            line(8, "172.30.80.9", path="/ready", headers=mark),
        ]
    )
    times = [r[0][-6:-4] for r in store._q("SELECT event_time FROM events ORDER BY id")]
    assert times == ["03", "04", "05", "08"]


def test_only_names_that_nginx_serves_are_asked_and_never_this_interface(hclient, tmp_path):  # noqa: F811
    for name, names in (("ui", "appsec.example.com"), ("wild", "*.example.org"), ("rest", "_")):
        (tmp_path / "extra" / f"{name}.conf").write_text(VHOST.format(names=names, waf="on"))
    (tmp_path / "logs" / "elsewhere.example.com.access.log").write_text("")
    answered(hclient, "www.app.example.com", (20, 200))  # its log has another name
    assert askable(app_state(hclient.app)) == {
        "www.app.example.com": Question("app.example.com"),
        "git.example.org": Question("git.example.org"),
        "quiet.example.net": Question("quiet.example.net"),
    }


def test_only_sites_whose_service_the_question_reaches_are_asked(hclient, tmp_path):  # noqa: F811
    """nginx gives a question on another port to another site, and may answer "/" by itself."""
    https, passes = "listen 443 ssl;", "location / { proxy_pass http://a:1; }"
    to_https = "server { listen 80; server_name %s; return 301 https://$host$request_uri; }"
    for name, body in {
        "other-port": f"listen 8443 ssl; {passes}",
        "plain": f"listen 80; {passes}",
        "own-start": f"{https} location = / {{ return 302 /web/; }} {passes}",
        "own-always": f"{https} return 301 https://example.com; {passes}",
        "both-ports": f"listen 10.0.0.1:80; listen [::]:443 ssl; {passes}",
        "included": f"include /etc/nginx/listen.conf; {passes}",
        "in-an-if": f"{https} if ($a) {{ return 400; }} {passes}",
        "only-moved": f"{https} return 301 https://example.com;",
        "deeper": f"{https} location / {{ return 404; }} location /app/ {{ proxy_pass http://a:1; }}",
    }.items():
        host = f"{name}.example.com"
        text = f"server {{ server_name {host}; {body} }}\n" + (to_https % host if name == "in-an-if" else "")
        (tmp_path / "extra" / f"{name}.conf").write_text(text)
    app = app_state(hclient.app)

    def asked(address):
        app.store.set_state("nginx_peer", "")
        object.__setattr__(app.settings, "nginx_address", address)
        return {q.name.partition(".")[0] for q in askable(app).values()} - {"app", "git", "quiet"}

    assert asked("https://oas-nginx") == {"both-ports", "included", "in-an-if", "only-moved"}
    assert asked("http://oas-nginx") == {"plain", "both-ports", "included"}
    assert asked("https://oas-nginx:8443") == {"other-port", "included"}


# --- the check address of a site --------------------------------------------------------------------


def test_a_site_is_asked_at_its_check_address_with_the_same_care(store):
    s = Stand(store, httpx.Response(302, headers={"Location": "/login"}), [("app.example.com", "/health")])
    s.look()
    (request,) = s.asked
    assert str(request.url) == "https://oas-nginx/health" and request.headers["host"] == "app.example.com"
    assert request.headers["user-agent"] == own_mark(store) and "cookie" not in request.headers


@pytest.mark.parametrize("text", ["", "/", "/health", "/api/v1/ping.txt", "/a_b~c/(x),y;z=1:@&+$!*'"])
def test_a_path_on_this_site_is_a_check_address(text):
    assert wrong_path(text) == ""


@pytest.mark.parametrize(
    "text",
    [
        "health",
        "https://other.example.org/health",
        "//other.example.org/health",
        "/a//b",
        "/../x",
        "/a/./b",
        "/health?key=1",
        "/health#x",
        "/a b",
        "/a%2fb",
        "/a\\b",
        "/a\r\nX-Other: 1",
        "/ä",
        "/" + "a" * 200,
    ],
)
def test_anything_else_is_none(text):
    assert wrong_path(text).startswith("Check address: ")


def test_a_new_check_address_is_tried_soon(store):
    a = Answers()
    a.add(datetime(2026, 12, 15, 11, tzinfo=UTC), 200)
    a.note_asked(datetime(2026, 12, 15, 12, tzinfo=UTC), 403, by_nginx=True)
    store.set_state(PREFIX + "app.example.com", a.dump())
    keep_check_path(store, ["App.example.com", "www.app.example.com"], "/health")
    assert check_paths(store) == {"app.example.com": "/health", "www.app.example.com": "/health"}
    kept = stored(store)["app.example.com"]
    assert (kept.asked, kept.refused, kept.answer) == (0, 0, a.answer)
    keep_check_path(store, ["app.example.com", "www.app.example.com"], "")
    assert check_paths(store) == {}


def test_only_the_place_that_answers_the_check_address_counts(hclient, tmp_path):  # noqa: F811
    """nginx answers "/" by itself in some, and the check address in others."""
    passes = "proxy_pass http://a:1;"
    own_start = f"location = / {{ return 302 /web/; }} location / {{ {passes} }}"
    for name, body in {
        "start": own_start,
        "exact": f"location / {{ {passes} }} location = /health {{ return 200; }}",
        "longest": f"location / {{ return 404; }} location /he {{ {passes} }}",
        "pattern": f"location / {{ {passes} }} location ~ ^/health$ {{ return 200; }}",
        "before-patterns": f"location ^~ /health {{ {passes} }} location ~ health {{ return 200; }}",
        "own-lines": f"include /etc/nginx/x.conf; location / {{ return 404; }} location /app/ {{ {passes} }}",
    }.items():
        host = f"{name}.example.com"
        (tmp_path / "extra" / f"{name}.conf").write_text(f"server {{ listen 443 ssl; server_name {host}; {body} }}")
        keep_check_path(hclient.app.state.store, [host], "/health")
    app = app_state(hclient.app)
    object.__setattr__(app.settings, "nginx_address", "https://oas-nginx")
    asked = {q.name.partition(".")[0]: q.path for q in askable(app).values()}
    assert asked == {
        **dict.fromkeys(("app", "git", "quiet"), "/"),
        **dict.fromkeys(("start", "longest", "before-patterns", "own-lines"), "/health"),
    }


def asked_at(hclient, tmp_path, body, path="/health"):  # noqa: F811
    """What is asked for a file with these server blocks and this check address."""
    (tmp_path / "extra" / "shop.conf").write_text(body)
    app = app_state(hclient.app)
    object.__setattr__(app.settings, "nginx_address", "https://oas-nginx")
    keep_check_path(app.store, ["shop.example", "www.shop.example"], path)
    return next(((q.name, q.path) for q in askable(app).values() if "shop" in q.name), None)


SHOP = "server {{ listen 443 ssl; server_name shop.example; {} }}\n"


@pytest.mark.parametrize("ssl", ["", "include /etc/nginx/ssl.conf; "])
def test_a_name_that_only_redirects_is_not_asked_beside_one_with_an_app(hclient, tmp_path, ssl):  # noqa: F811
    www = f"server {{ listen 443 ssl; server_name www.shop.example; {ssl}location / {{ return 301 https://shop.example$uri; }} }}\n"
    app = "location / { return 302 /start; } location /health { proxy_pass http://a:1; }"
    assert asked_at(hclient, tmp_path, www + SHOP.format(app)) == ("shop.example", "/health")
    assert asked_at(hclient, tmp_path, www + SHOP.format(app), "") is None  # nginx answers "/" of both by itself
    assert asked_at(hclient, tmp_path, www, "") == ("www.shop.example", "/")  # there is nothing else


PHP = "location ~ \\.php$ { fastcgi_pass php:9000; }"
API = "location /api/ { proxy_pass http://a:1; }"


@pytest.mark.parametrize(
    ("body", "is_asked"),
    [
        (f"location / {{ root /srv/www; try_files $uri /index.html; }} {API}", False),
        (f"location / {{ root /srv/www; }} {API}", False),
        (f"location / {{ root /srv/www; try_files $uri $uri/ =404; }} {API}", False),
        (f"location / {{ index a.html b.html; try_files $uri $uri/ /x/; }} {API}", False),
        (f"error_page 404 @lost; location @lost {{ root /srv; }} location / {{ root /srv/www; }} {API}", False),
        (f"rewrite ^/health$ /api/health last; location / {{ root /srv/www; }} {API}", True),
        (f"location / {{ root /srv/www; include /etc/nginx/x.conf; }} {API}", True),
        ("location / { root /srv/www; try_files $uri @app; } location @app { proxy_pass http://a:1; }", True),
        ("root /srv/www; try_files $uri @app; location @app { proxy_pass http://a:1; }", True),
        (f"root /srv/www; location / {{ try_files $uri $uri/ /index.php?$args; }} {PHP}", True),
        ("root /srv/www; location / { error_page 404 = @app; } location @app { proxy_pass http://a:1; }", True),
        (f"root /srv/www; location / {{ rewrite ^ /api/ last; }} {API}", True),
        (f"location / {{ content_by_lua_file /x.lua; }} {API}", True),
        # the nearest location counts, also inside another one
        ("location /he { return 404; location /health { proxy_pass http://a:1; } } location / { return 404; }", True),
        ("location / { proxy_pass http://a:1; location = /health { return 200; } }", False),
        ("location /he { return 404; location ~ th$ { proxy_pass http://a:1; } }", True),
        ("location ^~ /he { proxy_pass http://a:1; } location ~ health { return 404; }", True),
        ("location /he { proxy_pass http://a:1; } location ~health { return 404; }", False),
    ],
)
def test_a_check_address_that_nginx_surely_answers_by_itself_is_not_asked(hclient, tmp_path, body, is_asked):  # noqa: F811
    assert (asked_at(hclient, tmp_path, SHOP.format(body)) is not None) == is_asked


@pytest.mark.parametrize(
    ("body", "is_asked"),
    [
        ("location / { try_files /none @go; } location @go { return 301 https://$host/web/; }", False),
        ("location / { try_files /none =404; }", False),
        ("location / { try_files $uri @go; } location @go { return 404; }", True),
        ("location / { try_files /start.html @go; } location @go { return 404; }", True),
        ("location / { try_files /none @go; } location @go { proxy_pass http://a:1; }", True),
        ("error_page 404 = @go; location / { try_files /none =404; } location @go { proxy_pass http://a:1; }", True),
    ],
)
def test_a_start_page_with_a_return_behind_try_files_is_not_asked(hclient, tmp_path, body, is_asked):  # noqa: F811
    assert (asked_at(hclient, tmp_path, SHOP.format(f"{body} {API}"), "") is not None) == is_asked


def test_a_start_page_from_files_is_asked_as_before(hclient, tmp_path):  # noqa: F811
    body = SHOP.format(f"location / {{ root /srv/www; }} {API}")
    assert asked_at(hclient, tmp_path, body, "") == ("shop.example", "/")
