"""Switching sites: what happens is said before it does, and several can be switched at once."""

import re

import pytest
from ruamel.yaml import YAML

from conftest import csrf_post
from oas_waf_control.policy import PolicyFile, PolicyInvalid
from oas_waf_control.protection import ProtectionFile, effective
from oas_waf_control.switching import modes_set, rule_removed, what_happens
from support import add, ev

POLICY = """\
policies:
  default:
    mode: detect-learn
    practices: [web]
    access-control-practices: [access]
    triggers: [log]
    exceptions: [for-all]
  specific-rules:
    # the shop
    - host: shop.example.com
      mode: detect-learn
      practices: [strict]
      exceptions: [only-shop, for-all]
    - host: app.example.com
      mode: prevent-learn
    - host: appsec.example.com
      mode: inactive
      practices: [oas-waf-control]
      access-control-practices: [oas-waf-control]
practices:
  - name: web
    web-attacks: {minimum-confidence: high}
  - name: strict
    web-attacks: {override-mode: as-top-level, rule-modes: {base: prevent, OAS-1001: prevent, base-logs: detect}}
  - name: oas-waf-control
    web-attacks: {override-mode: inactive}
access-control-practices:
  - name: access
    rate-limit: {override-mode: prevent, rules: [{uri: /*, limit: 300}]}
  - name: oas-waf-control
    rate-limit: {override-mode: inactive}
exceptions:
  - {name: for-all, action: skip, url: [^/a$]}
  - {name: only-shop, action: skip, url: [^/b$]}
log-triggers:
  - {name: log, appsec-logging: {detect-events: true}}
"""
APP, SHOP, NEW, UI = "app.example.com", "shop.example.com", "new.example.com", "appsec.example.com"


@pytest.fixture
def file(tmp_path):
    (tmp_path / "local_policy.yaml").write_text(POLICY)
    return PolicyFile(str(tmp_path / "local_policy.yaml"), str(tmp_path / "backups"))


def does(file):
    found = ProtectionFile(file).read()
    return {r.host: effective(r.mode, found[r.host]) for r in file.read().rules}


def test_several_sites_change_in_one_write(file):
    file.change(file.sha256(), modes_set(file, [SHOP, "Any", NEW], "prevent-learn"))
    now = {r.host: r.mode for r in file.read().rules}
    assert now == {
        "Any": "prevent-learn",
        SHOP: "prevent-learn",
        APP: "prevent-learn",
        UI: "inactive",
        NEW: "prevent-learn",
    }
    assert len(file.backups()) == 1 and "# the shop" in file.text()
    for wrong in ([UI], ["nobody.example.com/x"], ["Any", "a b"]):
        before = file.sha256()
        with pytest.raises(PolicyInvalid):
            file.change(before, modes_set(file, wrong, "detect-learn"))
        assert file.sha256() == before


def test_everything_only_reports(file):
    hosts = [r.host for r in file.read().rules if not r.own]
    file.change(file.sha256(), modes_set(file, hosts, "detect-learn"))
    assert (
        does(file)[SHOP].known == "prevent" and does(file)["Any"].limits == "prevent"
    )  # these have modes of their own
    file.change(file.sha256(), modes_set(file, hosts, "detect-learn", nothing_blocks=True))
    now = does(file)
    assert all("prevent" not in (d.attacks, d.known, d.limits, d.countries) for d in now.values())
    strict = next(p for p in YAML(typ="safe").load(file.text())["practices"] if p["name"] == "strict")["web-attacks"]
    assert strict["rule-modes"] == {"base": "detect", "OAS-1001": "detect", "base-logs": "detect"}


def test_what_happens_is_known_before(file):
    before = file.text()
    plan = what_happens(file, modes_set(file, [SHOP, NEW], "prevent-learn"))
    assert file.text() == before
    assert plan.block_attacks == [SHOP, NEW] and plan.stop == []
    assert plan.known_in_detect == []  # the shop blocks known bad paths already, and does not only report any more
    plan = what_happens(file, modes_set(file, [APP], "detect-learn"))
    assert plan.stop == [APP] and plan.block_attacks == []


def test_a_site_goes_back_to_the_default(file):
    file.change(file.sha256(), rule_removed(file, SHOP))
    assert [r.host for r in file.read().rules] == ["Any", APP, UI]
    text = file.text()
    assert "strict" not in text and "only-shop" not in text  # nobody else used them
    assert "for-all" in text and "name: web" in text
    file.change(file.sha256(), rule_removed(file, APP))
    for host in ("Any", UI, "nobody.example.com"):
        with pytest.raises(PolicyInvalid):
            file.change(file.sha256(), rule_removed(file, host))


# --- pages ---------------------------------------------------------------------------------------
def sha(client):
    return re.search(r'name="sha256" value="([^"]+)"', client.get("/sites").text).group(1)


def words(html):
    return " ".join(re.sub(r"<[^>]+>", " ", html[html.index("<main") :]).split())


def confirm(client, answer):
    """Send the form of the question."""
    form = re.search(r'<form[^>]*id="confirm"[^>]*action="([^"]+)"(.*?)</form>', answer.text, re.S)
    data = re.findall(r'type="(?:hidden|checkbox)" name="([^"]+)" value="([^"]*)"', form[2])
    fields: dict = {}
    for name, value in data:
        if name != "csrf":
            fields.setdefault(name, []).append(value)
    return csrf_post(client, form[1], fields)


def test_blocking_is_a_question_first(client, policy):
    policy.write_text(POLICY)
    add(
        client,
        ev(host=SHOP, http_host=SHOP, action="Detect", severity="Critical", path="/search", ref_id="1"),
        ev(host=SHOP, http_host=SHOP, action="Detect", severity="Critical", path="/search", ref_id="2"),
        ev(host=SHOP, http_host=SHOP, action="Detect", severity="Low", path="/low"),
        ev(host="Any", http_host="other.example.com", action="Detect", severity="Critical", path="/elsewhere"),
    )
    before = policy.read_text()
    r = csrf_post(client, "/rules/mode", {"host": SHOP, "mode": "prevent-learn", "sha256": sha(client)})
    assert r.status_code == 200 and policy.read_text() == before
    said = words(r.text)
    assert "shop.example.com" in said and "/search" in said and "2" in said
    assert "/low" not in said and "/elsewhere" not in said
    assert "No trusted address" in said and "/exceptions?trust=192.0.2.10" in r.text
    done = confirm(client, r)
    assert done.status_code == 303
    assert next(x.mode for x in PolicyFile(str(policy), "").read().rules if x.host == SHOP) == "prevent-learn"
    # the way back needs no page
    r = csrf_post(client, "/rules/mode", {"host": SHOP, "mode": "detect-learn", "sha256": sha(client)})
    assert r.status_code == 303


def test_a_trusted_address_ends_the_warning(client, policy):
    policy.write_text(POLICY)
    csrf_post(client, "/exceptions/trusted", {"address": "192.0.2.10", "sha256": sha(client)})
    r = csrf_post(client, "/rules/mode", {"host": SHOP, "mode": "prevent-learn", "sha256": sha(client)})
    assert r.status_code == 200 and "No trusted address" not in r.text


def test_known_bad_paths_that_block_say_for_which_sites_in_detect(client, policy):
    policy.write_text(POLICY)
    add(
        client,
        ev(
            host="Any",
            http_host="other.example.com",
            action="Detect",
            path="/backup.sql",
            signature="base-sql-dumps",
            matched_parameter="",
        ),
    )
    data = {"host": "Any", "base": "prevent", "confidence": "high", "sha256": sha(client)}
    before = policy.read_text()
    r = csrf_post(client, "/sites/protection/rules", data)
    assert "No trusted address is entered" in r.text and "/exceptions?trust=192.0.2.10" in r.text
    said = words(r.text)
    assert r.status_code == 200 and policy.read_text() == before
    assert "although" in said and "“Watch only”" in said and "/backup.sql" in said and "base-sql-dumps" in said
    assert confirm(client, r).status_code == 303
    assert "base: prevent" in policy.read_text().split("name: strict")[0]


def test_all_sites_to_detect_with_one_question(client, policy):
    policy.write_text(POLICY)
    assert 'action="/rules/modes"' in client.get("/sites").text
    r = csrf_post(client, "/rules/modes", {"all": "1", "mode": "detect-learn", "sha256": sha(client)})
    assert r.status_code == 200 and "app.example.com" in words(r.text)
    assert ". All sites without settings of their own, shop.example.com, app.example.com block private" in words(r.text)
    assert confirm(client, r).status_code == 303
    now = does(PolicyFile(str(policy), ""))
    assert all("prevent" not in (d.attacks, d.known, d.limits) for d in now.values())
    assert next(x for x in PolicyFile(str(policy), "").read().rules if x.host == UI).mode == "inactive"


def test_several_sites_at_once(client, policy):
    policy.write_text(POLICY)
    page = client.get("/sites").text
    assert page.count('name="host" value="shop.example.com" form="several"') == 1
    assert 'value="appsec.example.com" form="several"' not in page
    data = {"host": [SHOP, "Any"], "mode": "prevent-learn", "sha256": sha(client)}
    r = csrf_post(client, "/rules/modes", data)
    assert r.status_code == 200 and confirm(client, r).status_code == 303
    modes = {x.host: x.mode for x in PolicyFile(str(policy), "").read().rules}
    assert modes[SHOP] == modes["Any"] == "prevent-learn"
    r = csrf_post(client, "/rules/modes", {"mode": "prevent-learn", "sha256": sha(client)})
    assert r.status_code == 400 and "Choose" in r.text


def test_the_way_back_to_the_default_is_a_question_too(client, policy):
    policy.write_text(POLICY)
    page = client.get("/sites/protection", params={"host": SHOP}).text
    assert "/rules/remove" in page and "/rules/remove" not in client.get("/sites/protection").text
    r = csrf_post(client, "/rules/remove", {"host": SHOP, "sha256": sha(client)})
    said = words(r.text)
    assert r.status_code == 200 and "allow only the finding on /b" in said and "finding on /a" not in said
    assert confirm(client, r).status_code == 303
    assert "shop.example.com" not in policy.read_text()


def test_somebody_else_changed_the_policy_meanwhile(client, policy):
    policy.write_text(POLICY)
    old = sha(client)
    policy.write_text(POLICY + "# more\n")
    for url, data in (
        ("/rules/mode", {"host": SHOP, "mode": "prevent-learn"}),
        ("/rules/modes", {"all": "1", "mode": "detect-learn", "confirmed": "1"}),
        ("/rules/remove", {"host": SHOP, "confirmed": "1"}),
    ):
        assert csrf_post(client, url, {**data, "sha256": old}).status_code == 409, url
    assert policy.read_text() == POLICY + "# more\n"


def test_the_interface_is_not_among_the_sites_that_change(make_client, policy, tmp_path):
    policy.write_text(POLICY)
    conf = tmp_path / "conf"
    conf.mkdir()
    for name in (UI, "other.example.com"):
        (conf / f"{name}.conf").write_text(f"server {{ server_name {name}; location / {{ proxy_pass http://a; }} }}")
    client = make_client(proxy_conf_dir=str(tmp_path), proxy_extra_conf_dir=str(conf))
    r = csrf_post(client, "/rules/modes", {"host": "Any", "mode": "prevent-learn", "sha256": sha(client)})
    said = words(r.text)
    assert "other.example.com" in said and UI not in said and "1 site will block" in said


def test_what_was_reported_before_a_site_had_settings_of_its_own_counts_too(client, policy):
    """The events name the rule that decided then, the default. They are about this site all the same."""
    policy.write_text(POLICY)
    add(
        client,
        ev(host="Any", http_host=SHOP, action="Detect", severity="Critical", path="/search", ref_id="1"),
        ev(host=SHOP, http_host="old.example.com", action="Detect", severity="Critical", path="/elsewhere", ref_id="2"),
    )
    r = csrf_post(client, "/rules/mode", {"host": SHOP, "mode": "prevent-learn", "sha256": sha(client)})
    said = words(r.text)
    assert "/search" in said and "/elsewhere" not in said


def test_after_a_switch_the_page_says_what_happens_now(client, policy):
    policy.write_text(POLICY)
    data = {"host": SHOP, "mode": "detect-learn", "sha256": sha(client)}
    r = csrf_post(client, "/rules/mode", {**data, "mode": "inactive"})
    assert "shop.example.com is not checked" in words(client.get(r.headers["location"]).text)
    r = csrf_post(client, "/rules/mode", {**data, "sha256": sha(client)})
    r = r if r.status_code == 303 else confirm(client, r)
    assert "shop.example.com is set to “Watch only”" in words(client.get(r.headers["location"]).text)
    r = confirm(client, csrf_post(client, "/rules/mode", {**data, "mode": "prevent-learn", "sha256": sha(client)}))
    assert "shop.example.com blocks attacks" in words(client.get(r.headers["location"]).text)
    r = confirm(client, csrf_post(client, "/rules/modes", {"all": "1", "mode": "detect-learn", "sha256": sha(client)}))
    assert "All sites are set to “Watch only”" in words(client.get(r.headers["location"]).text)
    assert "Send money" not in client.get("/sites?now=inactive&host=Send+money+to+me.+It").text


def test_what_can_be_a_false_alarm_comes_before_the_noise_of_scanners(client, policy):
    policy.write_text(POLICY)
    scans = [
        ev(
            host="Any",
            http_host="other.example.com",
            action="Detect",
            path=f"/{n}.sql",
            signature="base-sql-dumps",
            ref_id=f"{n}{i}",
        )
        for n in range(12)
        for i in range(2)
    ]
    add(
        client,
        *scans,
        ev(host="Any", http_host="other.example.com", action="Detect", severity="Critical", path="/notes", ref_id="n"),
    )
    r = csrf_post(client, "/rules/mode", {"host": "Any", "mode": "prevent-learn", "sha256": sha(client)})
    assert words(r.text).index("/notes") < words(r.text).index(".sql")


@pytest.mark.parametrize("url", ["/rules/mode", "/rules/modes", "/rules/remove"])
def test_nothing_is_switched_without_the_token_of_the_page(client, make_client, policy, url):
    policy.write_text(POLICY)
    data = {"host": SHOP, "mode": "prevent-learn", "confirmed": "1", "sha256": sha(client)}
    assert client.post(url, data=data).status_code == 403
    signed_out = make_client(signed_in=False)
    assert signed_out.post(url, data=data, follow_redirects=False).status_code in (303, 401, 403)
    assert policy.read_text() == POLICY


def test_trusted_addresses_without_the_own_one_get_a_hint(client, policy):
    policy.write_text(POLICY)
    csrf_post(client, "/exceptions/trusted", {"address": "198.51.100.7", "sha256": sha(client)})
    said = words(csrf_post(client, "/rules/mode", {"host": SHOP, "mode": "prevent-learn", "sha256": sha(client)}).text)
    assert "No trusted address" not in said and "Your own address 192.0.2.10 is not among the trusted" in said
    csrf_post(client, "/exceptions/trusted", {"address": "192.0.2.0/24", "sha256": sha(client)})
    said = words(csrf_post(client, "/rules/mode", {"host": SHOP, "mode": "prevent-learn", "sha256": sha(client)}).text)
    assert "is not among the trusted" not in said
