"""nginx does not start if the container of an app is gone, and Control says so before that."""

import asyncio
import re
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from oas_waf_control.app_containers import ContainerWatch, app_names
from oas_waf_control.app_state import app_state
from oas_waf_control.config import Settings
from oas_waf_control.db import Store
from test_overview import good, tile, todo  # noqa: F401 - the fixture
from test_site_states_web import answered, hclient, row, text  # noqa: F401 - the fixture

SETTINGS = Settings(base_url="https://ui.example.com", nginx_address="https://oas-nginx")
START = datetime(2026, 12, 15, 12, tzinfo=UTC)
LONG = timedelta(minutes=10)


def _of(aliases, network):
    return list(aliases.get(network, ())) if isinstance(aliases, dict) else list(aliases)


def box(name, *, service="", state="running", networks=("web",), aliases=(), ip="", finished=START, **inspect):
    """A container, as Docker lists it and as it says more about it alone. The list has no aliases."""
    labels = {"com.docker.compose.service": service} if service else {}
    number = name.encode().hex().ljust(64, "0")
    return {
        "Id": number,
        "Names": [f"/{name}"],
        "Labels": labels,
        "State": state,
        "NetworkSettings": {"Networks": {n: {"Aliases": None, "IPAddress": ip} for n in networks}},
        "alone": {
            "Id": number,
            "Created": "2026-12-01T00:00:00Z",
            "State": {
                "Running": state == "running",
                "StartedAt": "2026-12-01T00:00:00Z",
                "FinishedAt": finished.isoformat() if state == "exited" else "0001-01-01T00:00:00Z",
            },
            "NetworkSettings": {"Networks": {n: {"Aliases": _of(aliases, n)} for n in networks}},
            "HostConfig": {},
            "Mounts": [],
            **inspect,
        },
    }


def nginx(**more):
    return box("oas-waf-oas-nginx-1", **{"service": "oas-nginx", **more})


class Stand:
    """The watch with a Docker of its own and a clock."""

    def __init__(self, store, *names, settings=SETTINGS):
        self.docker, self.asked, self.now = [nginx()], [], START
        self.names = names or ("app",)
        transport = httpx.MockTransport(self.answer)
        self.watch = ContainerWatch(settings, store, lambda: {"app.example.com": set(self.names)}, transport)

    def answer(self, request):
        self.asked.append(request.url.path)
        if isinstance(self.docker, httpx.Response):
            return self.docker
        if isinstance(self.docker, Exception):
            raise self.docker
        if request.url.path == "/containers/json":
            assert request.url.params["all"] == "1"
            return httpx.Response(200, json=[{k: v for k, v in c.items() if k != "alone"} for c in self.docker])
        found = [c["alone"] for c in self.docker if request.url.path == f"/containers/{c['Id']}/json"]
        return httpx.Response(200, json=found[0]) if found else httpx.Response(404)

    def look(self, *others, first=None, wait=LONG):
        """With these containers beside nginx, twice, so that it lasts. name -> whether it is only stopped."""
        self.docker = [first or nginx(), *others]
        for _ in range(2):
            asyncio.run(self.watch.look(self.now))
            self.now += wait
        return {name: gone.is_stopped for name, gone in self.watch.gone.items()}


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "x.db"))
    yield s
    s.close()


@pytest.fixture
def stand(store):
    return Stand(store)


# --- what is said


@pytest.mark.parametrize(
    "there",
    [box("app"), box("other-app-1", service="app"), box("other", aliases=["app"]), box("App")],
    ids=["name", "service", "alias", "case"],
)
def test_a_container_that_was_there_and_is_not_any_more_is_missing(stand, there):
    assert stand.look(there) == {}
    assert stand.look(box("new-name")) == {"app": False}
    assert stand.watch.gone["app"].since == START + LONG  # when it was seen last
    assert stand.look(there) == {}


@pytest.mark.parametrize("more", [{}, {"aliases": ["app"]}, {"service": "app"}])
def test_one_that_is_there_but_stopped_is_told_apart(stand, more):
    finished = START - timedelta(hours=1)
    assert stand.look(box("other" if more else "app", state="exited", finished=finished, **more)) == {"app": True}
    assert stand.watch.gone["app"].since == finished


def test_a_new_name_of_the_same_container_is_noticed(stand):
    before, after = box("app", aliases=["old"]), box("new-name")
    after["Id"] = after["alone"]["Id"] = before["Id"]
    stand.names = ("app", "nas")  # because of the second one it asks for the aliases
    before["alone"]["NetworkSettings"]["Networks"]["web"]["DNSNames"] = ["app"]
    assert stand.look(before) == {}
    assert stand.look(after) == {"app": False}


def test_it_counts_when_the_container_stopped_the_last_time(stand):
    assert stand.look(box("app", state="exited")) == {"app": True}
    stand.look(box("app"))
    first = nginx(State={"Running": True, "StartedAt": stand.now.isoformat()})
    stand.now += timedelta(hours=1)
    stand.look(box("app"), first=first)
    assert stand.look(box("app", state="exited", finished=stand.now), first=first) == {"app": True}


def test_one_that_was_never_started_is_stopped_too(stand):
    assert stand.look(box("app", state="created", Created="2026-12-14T00:00:00Z")) == {"app": True}


def test_one_that_left_the_network_of_nginx_is_not_found(stand):
    stand.look(box("app"))
    assert stand.look(box("app", networks=["elsewhere"])) == {"app": False}


def test_it_knows_the_container_also_after_a_start_of_its_own(store):
    Stand(store).look(box("app"))
    assert Stand(store).look() == {"app": False}


def test_nginx_is_known_by_its_address_too(store):
    settings = Settings(base_url="https://ui.example.com", nginx_address="https://172.30.80.2")
    stand = Stand(store, settings=settings)
    first = nginx(ip="172.30.80.2")
    stand.look(box("app"), first=first)
    assert stand.look(first=first) == {"app": False}


# --- what nothing is said about


def test_a_short_restart_or_a_new_container_is_nothing(stand):
    stand.look(box("app"))
    assert stand.look(wait=timedelta(minutes=1)) == {}


@pytest.mark.parametrize("state", ["paused", "restarting"])
def test_one_that_is_paused_or_starts_again_is_no_stopped_one(stand, state):
    assert stand.look(box("app", state=state)) == {}


def test_a_name_that_was_never_a_container_is_not_explained(stand):
    assert stand.look(box("other")) == {}  # the name server of the network can know it


@pytest.mark.parametrize(
    "first",
    [
        nginx(networks=["host"]),
        nginx(networks=["bridge"]),
        nginx(networks=[]),
        nginx(HostConfig={"ExtraHosts": ["app:192.0.2.7"]}),
        nginx(HostConfig={"ExtraHosts": ["App=192.0.2.7"]}),
        nginx(HostConfig={"Links": ["/db:/oas-waf-oas-nginx-1/app"]}),
        nginx(Mounts=[{"Destination": "/etc/hosts"}]),
        nginx(Mounts=[{"Destination": "/etc/resolv.conf"}]),
        box("another-proxy"),
    ],
    ids=["host", "bridge", "none", "extra-host", "extra-host-new", "link", "hosts-file", "resolv-conf", "unknown"],
)
def test_an_nginx_that_finds_names_in_another_way(stand, first):
    stand.look(box("app"))
    assert stand.look(box("other"), first=first) == {}
    assert stand.look(box("app", state="exited", networks=["web", "bridge", "host"]), first=first) == {}


def test_two_containers_that_can_be_nginx(stand):
    stand.look(box("app"))
    assert stand.look(box("second-nginx", service="oas-nginx")) == {}


@pytest.mark.parametrize("gone", [[], [box("app", state="exited")]], ids=["missing", "stopped"])
def test_an_nginx_that_started_since_then_finds_the_name(stand, gone):
    stand.look(box("app"))
    started = {"Running": True, "StartedAt": (stand.now + timedelta(minutes=1)).isoformat()}
    stand.now += timedelta(minutes=20)
    assert stand.look(*gone, first=nginx(State=started)) == {}


def test_a_name_from_elsewhere_stays_one_when_nginx_starts_again(stand):
    old = box("app", state="exited")  # stopped long ago, and nginx has the name from its name server
    first = nginx(State={"Running": True, "StartedAt": (START + timedelta(hours=1)).isoformat()})
    stand.now += timedelta(hours=2)
    assert stand.look(old, first=first) == {}
    stand.docker = [nginx(State={"Running": True, "StartedAt": stand.now.isoformat()}), old]
    asyncio.run(stand.watch.look(stand.now + timedelta(seconds=30)))
    assert stand.watch.gone == {}


def test_an_alias_that_moves_to_another_container_is_noticed(stand):
    stand.look(box("one", aliases=["app"]), box("two"))
    assert stand.look(box("one"), box("two", aliases=["app"])) == {}
    assert stand.look(box("two")) == {"app": False}
    assert stand.look(box("two", aliases=["app"])) == {}


def test_an_alias_counts_only_in_a_network_of_nginx(stand):
    """Docker answers for an alias only in the network that it belongs to."""
    both = {"networks": ["web", "inside"]}
    stand.look(box("first", aliases={"web": ["app"]}, **both))
    assert stand.look(box("other", aliases={"inside": ["app"]}, **both)) == {"app": False}
    # the same container, and it is nginx that comes into its other network
    assert stand.look(box("other", aliases={"inside": ["app"]}, **both), first=nginx(networks=["web", "inside"])) == {}


def test_an_alias_that_nginx_cannot_see_is_no_container_of_that_name(stand):
    away = box("other", state="exited", networks=["web", "inside"], aliases={"inside": ["app"]})
    assert stand.look(away) == {}  # nothing stopped here that nginx had found


def test_a_site_that_comes_back_waits_again(stand):
    stand.look(box("app"))
    assert stand.look() == {"app": False}
    stand.names = ("other",)
    stand.look(box("other"))
    stand.names = ("app",)
    stand.docker = [nginx(), box("app", state="exited", finished=stand.now)]
    asyncio.run(stand.watch.look(stand.now))
    assert stand.watch.gone == {}


def test_an_nginx_that_starts_again_and_again_does_not_find_it(stand):
    stand.look(box("app"))
    stand.docker = [nginx()]
    for _ in range(3):
        stand.docker = [nginx(State={"Running": True, "StartedAt": stand.now.isoformat()})]
        stand.now += timedelta(seconds=20)
        asyncio.run(stand.watch.look(stand.now))
        stand.now += LONG
    assert list(stand.watch.gone) == ["app"]


@pytest.mark.parametrize(
    "docker",
    [
        httpx.ConnectError("no socket"),
        httpx.ReadTimeout("too slow"),
        httpx.Response(403),
        httpx.Response(200, text="no JSON"),
        httpx.Response(200, json={"message": "no list"}),
        httpx.Response(200, json=[1]),
    ],
    ids=["no-socket", "timeout", "refused", "no-json", "no-list", "no-container"],
)
def test_without_an_answer_of_docker_nothing_is_said(stand, docker):
    stand.look(box("app"))
    assert stand.look() == {"app": False}
    stand.docker = docker
    asyncio.run(stand.watch.look(stand.now))
    assert stand.watch.gone == {}
    assert stand.look() == {"app": False}  # it has not forgotten the container


def test_a_good_look_is_one_question(stand):
    stand.look(box("app"), *[box(f"other-{n}") for n in range(5)])
    assert stand.asked == ["/containers/json"] * 2


def test_the_aliases_of_a_container_are_asked_for_once(store):
    stand = Stand(store, "app", "nas")  # the second one is no container
    stand.look(box("app"), box("other"))
    stand.look(box("app"), box("other"))
    assert len(stand.asked) - stand.asked.count("/containers/json") == 3  # nginx, app and other


# --- which names nginx needs for its start


def names_in(lines, more=""):
    text = f"{more}\nserver {{ server_name App.example.com; {lines} }}"
    return app_names([text], SETTINGS).get("app.example.com", set())


@pytest.mark.parametrize(
    "lines",
    [
        "location / { proxy_pass http://app:8080; }",
        "location / { proxy_pass https://App/path; }",
        "location / { if ($a) { proxy_pass http://app; } }",
        "location = /sign-in { internal; proxy_pass http://app:9091/api; }",
        "location / { fastcgi_pass app:9000; }",
        "location / { grpc_pass grpc://app:50051; }",
    ],
)
def test_the_name_of_an_app(lines):
    assert names_in(lines) == {"app"}


def test_the_servers_of_a_group_count_instead_of_its_name():
    group = "upstream apps { server one:80; server two:80 backup; server three:80 resolve; server 192.0.2.7; }"
    assert names_in("location / { proxy_pass http://apps; }", group) == {"one", "two"}


@pytest.mark.parametrize(
    "address",
    [
        "http://192.0.2.7:80",
        "http://[2001:db8::1]:80",
        "http://app.example.com",
        "http://host.docker.internal:80",
        "http://localhost:80",
        "http://unix:/run/app.sock",
        "http://$app",
        "http://app$request_uri",  # with a variable nginx looks for the name at each request
    ],
)
def test_what_is_no_name_of_a_container(address):
    assert names_in(f"set $app app; location / {{ proxy_pass {address}; }}") == set()


# --- the pages


@pytest.fixture
def broken(good, tmp_path):  # noqa: F811
    """The container of an app was removed, or is stopped: the site still answers."""
    path = tmp_path / "extra" / "quiet.conf"
    path.write_text(path.read_text().replace("http://127.0.0.1:3003", "http://notes:3003"))

    def make(state="", nginx_state="running"):
        app = app_state(good.app)
        docker = [nginx(ip="172.30.80.2"), box("notes")]

        def answer(request):
            if request.url.path == "/containers/json":
                return httpx.Response(200, json=docker)
            return httpx.Response(200, json=next(c["alone"] for c in docker if c["Id"] in request.url.path))

        app.store.set_state("nginx_peer", "172.30.80.2")
        watch = app.container_watch
        watch.transport = httpx.MockTransport(answer)
        asyncio.run(watch.look(START))
        docker[:] = [nginx(ip="172.30.80.2", state=nginx_state), *([box("notes", state=state)] if state else [])]
        for n in (1, 2):
            asyncio.run(watch.look(START + n * LONG))
        return good

    return make


@pytest.mark.parametrize(
    "state, label, why",
    [
        ("", "Container missing", "nginx does not find the container “notes” any more."),
        ("exited", "Container stopped", "The container “notes” is stopped."),
    ],
)
def test_the_pages_say_it(broken, state, label, why):
    client = broken(state)
    html = client.get("/").text
    assert tile(html, "sites")[0] == "warn" and f"3 / 3 1 {label.lower()}" in tile(html, "sites")[1]
    (line,) = todo(html)
    assert line.startswith(f"quiet.example.net nginx would not start again: {label.lower()} since ")
    said = text(client.get("/sites").text)
    assert label in said and why in said
    assert "nginx goes on running, but it would not start again, for any site." in said
    assert "Start the container, or change or remove the site." in said
    assert said.count("would not start again") == 1  # only at this site


@pytest.mark.parametrize("state", ["exited", "restarting"])
def test_an_nginx_that_does_not_run_is_not_said_to_go_on(broken, state):
    said = text(broken("exited", state).get("/sites").text)
    assert "nginx does not run either, and it would not start like this, for any site." in said
    assert "goes on running" not in said


def test_it_is_said_also_if_the_app_is_offline_or_nothing_is_checked(broken):
    client = broken()
    answered(client, "quiet.example.net", (90, 502), (10, 502))
    html = client.get("/").text
    assert "2 / 3" in tile(html, "sites")[1] and "container missing" in todo(html)[0]
    client.app.state.store.set_state("agent_running", "stopped")
    assert any("container missing" in line for line in todo(client.get("/").text))


def test_a_site_that_is_hidden_on_the_overview_is_shown_then(broken):
    client = broken()
    from oas_waf_control.web.overview_hidden import hide

    hide(client.app.state.store, {"quiet.example.net", "git.example.org"})
    html = client.get("/").text
    assert "container missing" in todo(html)[0] and 'data-site="git.example.org"' not in html


def test_it_goes_with_the_change_of_the_site(broken, tmp_path):
    client = broken()
    path = tmp_path / "extra" / "quiet.conf"
    path.write_text(path.read_text().replace("http://notes:3003", "http://192.0.2.7:3003"))
    assert todo(client.get("/").text) == []


def test_the_list_can_be_filtered_by_it(broken):
    html = broken().get("/sites?state=container-missing").text
    assert re.findall(r'<tr class="host"', html) == ['<tr class="host"']
