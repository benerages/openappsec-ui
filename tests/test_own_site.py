"""The rule for the interface itself: the agent never examines it, so nobody can lock themselves out."""

import re
from dataclasses import replace
from pathlib import Path

import pytest
from ruamel.yaml import YAML

from conftest import csrf_post
from oas_waf_control.own_site import NAME, PATHS, ensure, hosts_for, may_block, shares_its_host
from oas_waf_control.policy import PolicyException, PolicyFile, PolicyInvalid
from oas_waf_control.protection import ProtectionFile
from oas_waf_control.web.own_rule import keep_own_site

UI = "appsec.example.com"
V1 = (Path(__file__).parent / "fixtures" / "local_policy.yaml").read_text()
V2 = (Path(__file__).parents[1] / "deploy" / "local_policy.yaml.example").read_text()


@pytest.fixture(params=[V1, V2], ids=["v1beta1", "v1beta2"])
def file(tmp_path, request):
    path = tmp_path / "local_policy.yaml"
    path.write_text(request.param)
    return PolicyFile(str(path), str(tmp_path / "backups"))


def rule_of(file, host=UI):
    return next((r for r in file.read().rules if r.host == host), None)


def loaded(file):
    return YAML(typ="safe").load(Path(file.path).read_text())


def test_which_hosts():
    assert hosts_for("https://appsec.example.com") == [UI]
    # the agent goes by the port of nginx: without one, a rule is only for 80 and 443
    assert hosts_for("https://appsec.example.com:8443") == [UI, f"{UI}:8443"]
    for local in ("http://localhost:8090", "https://192.0.2.1", "https://[2001:db8::1]:8443", "http://x.localhost"):
        assert hosts_for(local) == []
    shared = hosts_for("https://appsec.example.com", shared=True)
    assert f"{UI}/exceptions" in shared and UI not in shared


def test_the_paths_are_those_of_the_app(with_services, client):
    def paths(routes):
        for route in routes:
            if hasattr(route, "original_router"):
                yield from paths(route.original_router.routes)
            elif hasattr(route, "path"):
                yield route.path

    first = {"/" + path.split("/")[1] for path in paths(client.app.routes)}
    assert first - {"/", "/healthz"} == set(PATHS)


def test_the_rule_is_written_once_and_blocks_nothing(file):
    before = file.sha256()
    assert ensure(file, [UI])
    rule = rule_of(file)
    assert rule.mode == "inactive" and rule.own
    # what the default rule says about limits, base rules and its own mode must not reach it
    doc = loaded(file)
    practices = doc.get("practices") or doc["threatPreventionPractices"]
    access = doc.get("access-control-practices") or doc["accessControlPractices"]
    practice = next(p for p in practices if p["name"] == NAME)
    assert (practice.get("web-attacks") or practice["webAttacks"]) in (
        {"override-mode": "inactive"},
        {"overrideMode": "inactive"},
    )
    limits = next(p for p in access if p["name"] == NAME)
    assert (limits.get("rate-limit") or limits["rateLimit"]) in (
        {"override-mode": "inactive"},
        {"overrideMode": "inactive"},
    )
    assert file.sha256() != before and len(file.backups()) == 1
    assert "lock" in Path(file.path).read_text()  # a comment says why it is there
    after = file.sha256()
    assert not ensure(file, [UI]) and file.sha256() == after


def test_the_rest_of_the_file_stays_as_it_is(file):
    before = Path(file.path).read_text().splitlines()
    ensure(file, [UI])
    after = Path(file.path).read_text().splitlines()
    kept = [line for line in before if "accessControlPractices" not in line]
    left = iter(after)
    assert all(line in left for line in kept)


def test_the_rule_moves_with_the_address(file):
    ensure(file, [UI])
    ensure(file, ["waf.example.com", "waf.example.com:8443"])
    assert rule_of(file) is None
    assert rule_of(file, "waf.example.com").own and rule_of(file, "waf.example.com:8443").own
    ensure(file, [])
    assert not any(r.own for r in file.read().rules)


def test_no_other_way_changes_the_rule(file):
    ensure(file, [UI])
    protection = ProtectionFile(file)
    for change in (
        lambda sha: file.set_mode(UI, "prevent-learn", sha),
        lambda sha: file.add_exception(UI, PolicyException("x", "drop", "", {"url": ["^/a$"]}), sha),
        lambda sha: protection.change(replace(protection.read()[UI], base="prevent"), ["rules"], sha),
        lambda sha: protection.change(replace(protection.read()[UI], deny=["AQ"]), ["countries"], sha),
    ):
        before = file.sha256()
        with pytest.raises(PolicyInvalid, match="lock"):
            change(before)
        assert file.sha256() == before
    # the default rule can change as before, and does not take the interface along
    file.set_mode("Any", "prevent-learn", file.sha256())
    protection.change(replace(protection.read()["Any"], base="prevent"), ["rules"], file.sha256())
    file.add_exception("Any", PolicyException("x", "drop", "", {"url": ["^/a$"]}), file.sha256())
    assert rule_of(file).mode == "inactive" and rule_of(file).exceptions == []
    assert not may_block(file, [UI])


def test_a_rule_by_hand_is_not_doubled(file):
    ProtectionFile(file).add_rule(UI, file.sha256(), "prevent-learn")
    sha = file.sha256()
    assert not ensure(file, [UI]) and file.sha256() == sha
    assert may_block(file, [UI]) == [UI]
    file.set_mode(UI, "detect-learn", file.sha256())
    assert may_block(file, [UI]) == []
    protection = ProtectionFile(file)
    protection.change(replace(protection.read()[UI], base="prevent"), ["rules"], file.sha256())
    assert may_block(file, [UI]) == [UI]
    # and on a click it becomes the rule of the interface
    ensure(file, [UI], take_over=True)
    assert rule_of(file).own and [r.host for r in file.read().rules].count(UI) == 1
    assert may_block(file, [UI]) == []


def test_a_rule_by_hand_with_a_scheme_or_port_counts_too(file):
    ProtectionFile(file).add_rule(f"https://{UI}", file.sha256(), "prevent-learn")
    assert not ensure(file, [UI])
    assert may_block(file, [UI]) == [f"https://{UI}"]


def test_a_host_that_other_programs_use_too():
    one = f"server {{ server_name {UI}; location = /login {{ proxy_pass $ui; }} location / {{ proxy_pass $ui; }} }}"
    other = f"server {{ server_name {UI}; location /git/ {{ proxy_pass http://git:3000; }} location / {{ proxy_pass $ui; }} }}"
    elsewhere = "server { server_name app.example.com; location / { proxy_pass http://app:80; } }"
    assert not shares_its_host([one, elsewhere], UI)
    assert shares_its_host([other], UI)
    assert not shares_its_host(["server {"], UI)


@pytest.fixture
def kept(client, policy):
    """The app as it is a moment after its start."""
    client.portal.call(keep_own_site, client.app)
    return client


def test_the_app_writes_it_at_the_start(kept, policy):
    client = kept
    assert re.search(rf"host: {UI} +# .*\n +mode: inactive", policy.read_text())
    assert client.app.state.store.get_state("policy_written_at")


def test_restoring_an_older_copy_does_not_take_it_away(kept, settings, policy):
    pf = PolicyFile(settings.policy_path, str(Path(settings.data_dir) / "policy-backups"))
    oldest = pf.backups()[-1]  # from before the rule was written
    r = csrf_post(kept, "/settings/backups/restore", {"name": oldest, "sha256": pf.sha256()})
    assert r.status_code == 303 and rule_of(pf).own


def test_the_list_of_sites_shows_it_first(kept, policy):
    page = kept.get("/sites").text
    rows = re.findall(r'data-host="([^"]+)"', page)
    assert rows[0] == UI
    row = page.split(f'data-host="{UI}"')[1].split("</tr>")[0]
    assert "never lock yourself out" in row and "<select" not in row and "Remove" not in row


def test_a_rule_that_may_block_the_interface_is_shown(kept, settings, policy):
    client = kept
    pf = PolicyFile(settings.policy_path, str(Path(settings.data_dir) / "policy-backups"))
    text = re.sub(rf"(host: {UI} .*\n +mode: )inactive", r"\1prevent", policy.read_text())
    policy.write_text(re.sub(rf"\[{NAME}\]", "[webapp-default-practice]", text, count=1))
    page = client.get("/sites").text
    assert "may block this interface" in page
    r = csrf_post(client, "/rules/own", {"sha256": pf.sha256()})
    assert r.status_code == 303 and rule_of(pf).own
    assert "may block this interface" not in client.get("/sites").text


def test_what_the_policy_says_about_the_interface_is_not_a_choice_elsewhere(kept, policy):
    assert f'value="{UI}"' not in kept.get("/exceptions").text
    assert f'value="{UI}"' not in kept.get("/events").text
    r = kept.get(f"/sites/protection?host={UI}", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/sites"


def test_a_policy_that_cannot_be_written_is_said(kept, settings, policy, monkeypatch):
    text = policy.read_text()
    policy.write_text(V1)

    def refuse(*args, **kwargs):
        raise PolicyInvalid("the disk is full")

    monkeypatch.setattr("oas_waf_control.web.own_rule.ensure", refuse)
    kept.portal.call(keep_own_site, kept.app)
    assert "the disk is full" in kept.get("/sites").text
    policy.write_text(text)
    monkeypatch.undo()
    kept.portal.call(keep_own_site, kept.app)
    assert "the disk is full" not in kept.get("/sites").text


def test_a_file_that_cannot_be_written_is_a_warning_and_no_crash(client, settings, policy):
    policy.write_text(V2)
    policy.parent.chmod(0o555)
    try:
        client.portal.call(keep_own_site, client.app)
        for page in ("/dashboard", "/sites", "/settings"):
            assert client.get(page).status_code == 200
        assert "could not write the protection settings" in client.get("/sites").text
    finally:
        policy.parent.chmod(0o755)
    client.portal.call(keep_own_site, client.app)
    assert "could not write the protection settings" not in client.get("/sites").text


def test_a_host_that_another_program_has_too_is_a_warning(make_client, policy, tmp_path):
    policy.write_text(V2)
    conf = tmp_path / "conf"
    conf.mkdir()
    ui = "location / { proxy_pass http://oas-waf-control:8090; }"
    (conf / "ui.conf").write_text(f"server {{ server_name {UI}; {ui} }}")
    client = make_client(proxy_conf_dir=str(tmp_path), proxy_extra_conf_dir=str(conf))
    client.portal.call(keep_own_site, client.app)
    assert "Another program" not in client.get("/sites").text
    (conf / "ui.conf").write_text(
        f"server {{ server_name {UI}; location /git/ {{ proxy_pass http://git:3000; }} {ui} }}"
    )
    client.portal.call(keep_own_site, client.app)
    page = client.get("/sites").text
    assert "Another program has paths of this host too" in page
    file = PolicyFile(str(policy), "")
    assert rule_of(file) is None and rule_of(file, f"{UI}/exceptions").own


@pytest.mark.parametrize(
    ("allowed", "warned"),
    [
        (["192.0.2.0/24"], False),
        (["10.0.0.0/8", "fd00::/8"], False),
        (["192.0.2.0/24", "0.0.0.0/0"], True),
        (["192.0.2.0/24", "::/0"], True),
        (["192.0.2.0/24", "0.0.0.0/1", "128.0.0.0/1"], True),
    ],
)
def test_an_interface_that_everybody_reaches_is_a_warning(make_client, policy, allowed, warned):
    """The agent does not examine it, so its sign-in is the only thing in the way."""
    client = make_client(admin_allow=tuple(allowed))
    for page in ("/settings/devices", "/sites", "/dashboard"):
        assert ("can be reached from everywhere" in client.get(page).text.lower()) is warned, page


def test_a_file_that_cannot_be_read_is_said_in_one_line(client, policy, caplog):
    policy.write_text("policies: [\n")
    client.portal.call(keep_own_site, client.app)
    assert "could not be read" in client.app.state.own_site_error
    assert "Traceback" not in caplog.text
