from dataclasses import replace

import pytest

from oas_waf_control.policy import PolicyFile, PolicyInvalid
from oas_waf_control.protection import Limit, Protection, ProtectionFile, effective

POLICY = """\
policies:
  default:
    mode: detect-learn
    practices: [web]
    triggers: [log]
  specific-rules:
    # --- public ---
    - host: app.example.com
      mode: detect-learn
      practices: [web]
    - host: shop.example.com
      mode: prevent-learn   # sells things

practices:
  # for every site
  - name: web
    web-attacks:
      override-mode: as-top-level
      minimum-confidence: high   # not lower
      rule-modes: {base-logs: detect, OAS-1001: prevent}
    snort-signatures:
      override-mode: inactive

log-triggers:
  - name: log
    appsec-logging: {prevent-events: true}
"""
APP, SHOP = "app.example.com", "shop.example.com"


@pytest.fixture
def pf(tmp_path):
    (tmp_path / "local_policy.yaml").write_text(POLICY)
    return ProtectionFile(PolicyFile(str(tmp_path / "local_policy.yaml"), str(tmp_path / "backups")))


def text(pf):
    with open(pf.policy.path) as fh:
        return fh.read()


def write(pf, content):
    with open(pf.policy.path, "w") as fh:
        fh.write(content)


def change(pf, host, *sections, **values):
    return pf.change(replace(pf.read()[host], **values), sections, pf.policy.sha256())


def added(pf, before=POLICY):
    """The lines that a change has added, and those it has taken out."""
    old, new = before.splitlines(), text(pf).splitlines()
    return [line for line in new if line not in old], [line for line in old if line not in new]


def test_read(pf):
    found = pf.read()
    assert found[APP].base == "" and found[APP].confidence == "high" and not found[APP].inherited
    assert found[APP].other_rules == {"base-logs": "detect", "OAS-1001": "prevent"}
    assert found[SHOP].inherited == {"rules"} and found[SHOP].confidence == "high"
    assert found[APP].limits == [] and not found[APP].has_countries and found[APP].sources == []


@pytest.mark.parametrize(
    ("host", "place"), [(APP, "      practices: ["), (SHOP, "      practices: ["), ("Any", "    practices: [")]
)
def test_base_rules_for_one_site_alone(pf, host, place):
    """The others go on with the entry that they had in common, and single rules and groups stay."""
    before = pf.read()
    change(pf, host, "rules", base="prevent")
    after = pf.read()
    # what names no practice itself goes with the default rule
    same = {SHOP: SHOP} if host == "Any" else {}
    for name in ("Any", APP, SHOP):
        assert after[name].base == ("prevent" if name == host or name in same else ""), name
        assert after[name].other_rules == before[name].other_rules and after[name].confidence == "high"
    new, gone = added(pf)
    name = "web-default" if host == "Any" else f"web-{host.replace('.', '-')}"
    assert f"{place}{name}]" in new and f"  - name: {name}" in new
    assert "      rule-modes: {base-logs: detect, OAS-1001: prevent, base: prevent}" in new
    assert gone in ([], ["    practices: [web]"], ["      practices: [web]"])  # comments and all other lines stay

    # the second change finds an entry that nobody else uses
    first = text(pf)
    change(pf, host, "rules", base="")
    assert text(pf) == first.replace(", base: prevent}", "}")


def test_an_entry_that_is_the_only_one_goes_again(pf):
    content = POLICY.replace("      rule-modes: {base-logs: detect, OAS-1001: prevent}\n", "").replace(
        "      practices: [web]\n", ""
    )
    write(pf, content)
    change(pf, "Any", "rules", base="detect")
    assert "      rule-modes:\n        base: detect\n" in text(pf)
    change(pf, "Any", "rules", base="")
    assert text(pf) == content


def test_nothing_is_written_for_what_stays(pf):
    sha = pf.policy.sha256()
    assert change(pf, SHOP, "rules", "texts", "limits", "countries", "sources") == sha and text(pf) == POLICY


def test_without_any_practice(pf):
    write(pf, "policies:\n  default:\n    mode: detect-learn\n")
    change(pf, "Any", "rules", base="inactive", confidence="medium")
    assert text(pf) == (
        "policies:\n  default:\n    mode: detect-learn\n    practices: [ui-default]\npractices:\n  - name: ui-default\n"
        "    web-attacks:\n      override-mode: as-top-level\n      minimum-confidence: medium\n      rule-modes:\n"
        "        base: inactive\n"
    )


def test_long_texts_for_one_site_alone(pf):
    found = pf.read()[APP]
    assert (found.texts_kb, found.long_texts) == (2048, "files")  # what the agent does without a word
    change(pf, SHOP, "texts", texts_kb=8192, long_texts="check-start")
    after = pf.read()
    assert (after[SHOP].texts_kb, after[SHOP].long_texts) == (8192, "check-start")
    assert (after[APP].texts_kb, after["Any"].texts_kb) == (2048, 2048) and after[SHOP].confidence == "high"
    new, gone = added(pf)
    assert gone == [] and "      inspection-limit-kb: 8192" in new and "      large-body: check-start" in new


def test_long_texts_in_the_other_form(pf):
    write(pf, BETA2.replace("PRACTICE", "inherited").replace("BLOCK", "inherited").replace("XX", "AQ"))
    change(pf, "Any", "texts", texts_kb=4096)
    assert "inspectionLimitKb: 4096" in text(pf) and "largeBody" not in text(pf)
    change(pf, "Any", "texts", long_texts="check-start")
    assert "largeBody: check-start" in text(pf) and pf.read()["Any"].texts_kb == 4096


@pytest.mark.parametrize("values", [{"texts_kb": 63}, {"texts_kb": 16385}, {"long_texts": "pass"}])
def test_long_texts_that_the_agent_refuses(pf, values):
    with pytest.raises(ValueError):
        change(pf, APP, "texts", **values)
    assert text(pf) == POLICY


def test_limits(pf):
    login = Limit("/login", 10, "minute", "failed-auth")
    change(pf, APP, "limits", limits=[login, Limit("/*", 300)], limits_mode="prevent")
    found = pf.read()
    assert found[APP].limits == [login, Limit("/*", 300)] and found[APP].limits_mode == "prevent"
    assert found[SHOP].limits == []
    assert "      access-control-practices: [ui-app-example-com]\n" in text(pf)
    assert "        - {uri: /login, limit: 10, unit: minute, count: failed-auth}\n" in text(pf)

    # what the UI does not show stays with its limit
    write(pf, text(pf).replace("count: failed-auth}", "count: failed-auth, event-severity: medium}"))
    change(pf, APP, "limits", limits=[replace(login, limit=5, comment="slow down")])
    assert (
        "{uri: /login, limit: 5, unit: minute, count: failed-auth, event-severity: medium, comment: slow down}"
        in text(pf)
    )
    assert "/*" not in text(pf)

    change(pf, APP, "limits", limits=[])
    assert pf.read()[APP].limits == [] and "/login" not in text(pf)


@pytest.mark.parametrize("comment", ["? why", "?", "- a", "a: b, #c }", "null", "12"])
def test_any_comment_of_a_limit_can_be_read_again(pf, comment):
    change(pf, APP, "limits", limits=[Limit("/*", 300, comment=comment)])
    assert pf.read()[APP].limits == [Limit("/*", 300, comment=comment)]


def test_limits_of_the_default_rule_can_be_left_out_for_a_site(pf):
    change(pf, "Any", "limits", limits=[Limit("/*", 300)])
    assert pf.read()[SHOP].limits == [Limit("/*", 300)] and pf.read()[SHOP].inherited == {"rules", "access"}
    change(pf, SHOP, "limits", limits=[])
    assert pf.read()[SHOP].limits == [] and pf.read()["Any"].limits == [Limit("/*", 300)]


def test_countries(pf):
    change(pf, APP, "limits", limits=[Limit("/*", 300)])
    change(pf, APP, "countries", deny=["aq", "BV", "AQ"], countries_mode="detect")
    found = pf.read()[APP]
    assert found.deny == ["AQ", "BV"] and found.countries_mode == "detect" and found.limits == [Limit("/*", 300)]
    assert "    geo-filter:\n      override-mode: detect\n      deny: [AQ, BV]\n" in text(pf)
    change(pf, APP, "countries", allow=["CH"], deny=[])
    assert "      allow: [CH]\n" in text(pf) and "deny" not in text(pf)
    change(pf, APP, "countries", allow=[])
    assert "geo-filter" not in text(pf) and pf.read()[APP].limits == [Limit("/*", 300)]


def test_sources_that_teach(pf):
    change(pf, APP, "sources", sources=["192.0.2.10", "2001:db8:1::/64", "192.0.2.10"], min_sources=2)
    found = pf.read()
    assert found[APP].sources == ["192.0.2.10", "2001:db8:1::/64"] and found[APP].min_sources == 2
    assert found[SHOP].sources == []
    content = text(pf)
    assert "      trusted-sources: ui-app-example-com\n" in content
    assert "      source-identifiers: ui-app-example-com\n" in content  # without it the agent trusts nobody
    assert "    identifiers:\n      - sourceIdentifier: sourceip\n" in content
    change(pf, APP, "sources", sources=[])
    assert "trusted-sources" not in text(pf) and pf.read()[APP].sources == []


@pytest.mark.parametrize(
    ("section", "values", "said"),
    [
        ("limits", {"limits": [Limit("login", 1)]}, "begins with /"),
        ("limits", {"limits": [Limit("/a?b=1", 1)]}, "begins with /"),
        ("limits", {"limits": [Limit("/a", 0)]}, "from 1 on"),
        ("limits", {"limits": [Limit("/a", 1), Limit("/a", 1)]}, "twice"),
        ("limits", {"limits": [Limit("/a", 1, "hour")]}, "unit"),
        ("countries", {"deny": ["UK"]}, "country code"),
        ("sources", {"sources": ["office"]}, "IP address"),
        ("sources", {"sources": ["fe80::1%eth0"], "min_sources": 1}, "IP address"),
        ("sources", {"sources": ["192.0.2.1"], "min_sources": 0}, "from 1 on"),
        ("sources", {"sources": ["192.0.2.1"], "min_sources": 2}, "never be 2"),
        ("rules", {"base": "block"}, "mode"),
        ("rules", {"confidence": "low"}, "Block an attack when"),
    ],
)
def test_what_the_agent_refuses_is_not_written(pf, section, values, said):
    with pytest.raises(ValueError, match=said):
        change(pf, APP, section, **values)
    assert text(pf) == POLICY


def test_a_shared_block_is_not_changed_for_others(pf):
    """YAML lets entries share a block: with an anchor, or by taking over another one."""
    content = POLICY.replace("    web-attacks:\n", "    web-attacks: &web\n").replace(
        "\nlog-triggers:",
        "  - name: second\n    web-attacks: *web\n  - name: third\n    web-attacks:\n      <<: *web\n\nlog-triggers:",
    )
    write(pf, content.replace("      practices: [web]", "      practices: [second]"))
    change(pf, APP, "rules", base="prevent")
    assert pf.read()[APP].base == "prevent" and pf.read()["Any"].base == ""
    write(pf, content.replace("      practices: [web]", "      practices: [third]"))
    change(pf, APP, "rules", base="prevent", confidence="medium")
    assert (pf.read()[APP].base, pf.read()[APP].confidence) == ("prevent", "medium")
    assert (pf.read()["Any"].base, pf.read()["Any"].confidence) == ("", "high")


V2 = """\
apiVersion: v1beta2
policies:
  default:
    mode: detect-learn
    threatPreventionPractices: [web]
    accessControlPractices: []
  specificRules:
    - host: app.example.com
      mode: detect-learn
      threatPreventionPractices: []
      accessControlPractices: []
threatPreventionPractices:
  - name: web
    webAttacks: {overrideMode: inherited, minimumConfidence: high}
    snortSignatures: {overrideMode: inactive}
    intrusionPrevention: {overrideMode: inactive}
    fileSecurity: {overrideMode: inactive}
"""


def test_the_form_v1beta2(pf):
    write(pf, V2)
    change(
        pf,
        APP,
        "rules",
        "limits",
        "countries",
        "sources",
        base="prevent",
        limits=[Limit("/*", 20, "second")],
        deny=["AQ"],
        sources=["192.0.2.10"],
        min_sources=1,
    )
    found = pf.read()
    assert found[APP].base == "prevent" and found["Any"].base == "" and found[APP].confidence == "high"
    assert found[APP].limits == [Limit("/*", 20, "second")] and found[APP].deny == ["AQ"]
    assert found[APP].sources == ["192.0.2.10"]
    content = text(pf)
    assert (
        "      threatPreventionPractices: [web-app-example-com]\n      accessControlPractices: [ui-app-example-com]\n"
        in content
    )
    assert "    webAttacks: {overrideMode: inherited, minimumConfidence: high, ruleModes: {base: prevent}}\n" in content
    limits = "      rules:\n        - {uri: /*, limit: 20, unit: second}\n"
    assert limits + "    geoFilter:\n      overrideMode: inherited\n      deny: [AQ]\n" in content
    assert (
        "      trustedSources: ui-app-example-com\n" in content
        and "      sourceIdentifiers: ui-app-example-com\n" in content
    )


@pytest.mark.parametrize("content", [POLICY, V2])
def test_a_rule_for_a_site_that_has_none(pf, content):
    write(pf, content)
    pf.add_rule("new.example.com", pf.policy.sha256())
    snap = pf.policy.read()
    assert snap.rules[-1].host == "new.example.com" and snap.rules[-1].mode == "detect-learn"
    new, gone = added(pf, content)
    assert gone == [] and new == ["    - host: new.example.com"]
    with pytest.raises(Exception, match="has a rule already"):
        pf.add_rule("New.example.com", pf.policy.sha256())


def test_the_first_rule_of_a_policy(pf):
    write(pf, "policies:\n  default:\n    mode: prevent-learn\n")
    pf.add_rule("new.example.com", pf.policy.sha256())
    assert text(pf) == (
        "policies:\n  default:\n    mode: prevent-learn\n  specific-rules:\n    - host: new.example.com\n"
        "      mode: prevent-learn\n"
    )


MERGED = """\
policies:
  default: &default
    mode: detect-learn
    exceptions: [one]
    access-control-practices: [all]
  specific-rules:
    - host: app.example.com
      mode: detect-learn
      access-control-practices: [app]
    - <<: *default
      host: shop.example.com
exceptions:
  - {name: one, action: accept, url: [/x]}
access-control-practices:
  - &all
    name: all
    rate-limit: &rate
      override-mode: detect
      rules: [{uri: /x, limit: 3}]
    geo-filter: &geo {allow: [CH], deny: [FR]}
  - name: app
    rate-limit: {<<: *rate, override-mode: prevent}
    geo-filter: {<<: *geo, override-mode: detect}
  - <<: *all
    name: shop
"""


@pytest.mark.parametrize("entry", ["app", "shop"])
def test_what_an_entry_takes_over_from_another_one_can_be_changed(pf, entry):
    write(pf, MERGED.replace("access-control-practices: [app]", f"access-control-practices: [{entry}]"))
    assert pf.read()[APP].allow == ["CH"] and pf.read()[APP].limits == [Limit("/x", 3)]
    change(pf, APP, "limits", limits=[])
    change(pf, APP, "countries", allow=[], deny=["AQ"])
    found = pf.read()
    assert (found[APP].limits, found[APP].allow, found[APP].deny) == ([], [], ["AQ"])
    change(pf, APP, "countries", deny=[])
    found = pf.read()
    assert not found[APP].has_countries
    assert found["Any"].allow == ["CH"] and found["Any"].limits == [Limit("/x", 3)]


def test_a_part_that_a_rule_takes_over_is_refused_in_words(pf):
    write(pf, MERGED)
    with pytest.raises(PolicyInvalid, match="exceptions.*<<"):
        pf.policy.remove_exception("one", pf.policy.sha256())
    assert text(pf) == MERGED


@pytest.mark.parametrize(
    ("mode", "values", "attacks", "known"),
    [
        ("detect-learn", {}, "detect", "detect"),
        ("prevent-learn", {}, "prevent", "prevent"),
        ("inactive", {"base": "prevent"}, "inactive", "inactive"),  # the agent looks for no rules there
        ("detect-learn", {"base": "prevent"}, "detect", "prevent"),
        ("prevent-learn", {"base": "inactive"}, "prevent", "inactive"),
        ("detect", {"web_mode": "prevent"}, "prevent", "prevent"),
        ("prevent", {"web_mode": "inactive", "base": "prevent"}, "inactive", "inactive"),
        ("", {}, "detect", "detect"),  # without a mode, the agent only observes
    ],
)
def test_what_a_site_does_in_the_end(mode, values, attacks, known):
    done = effective(mode, Protection("a", **values))
    assert (done.attacks, done.known) == (attacks, known)


def test_what_limits_and_countries_do_in_the_end():
    p = Protection("a", limits=[Limit("/login", 5)], has_countries=True, countries_mode="prevent")
    assert (effective("detect", p).limits, effective("detect", p).countries) == ("detect", "prevent")
    assert effective("detect", Protection("a")).limits == ""


# --- nothing changes unseen ------------------------------------------------------------------
def test_two_limits_for_one_path_keep_their_own_keys(pf):
    change(pf, APP, "limits", limits=[Limit("/api/*", 20, "second"), Limit("/api/*", 300)])
    write(
        pf,
        text(pf)
        .replace("limit: 20, unit: second}", "limit: 20, unit: second, by: identifier}")
        .replace("limit: 300, unit: minute}", "limit: 300, unit: minute, event-severity: high}"),
    )
    before = pf.read()[APP].limits
    assert [one.also for one in before] == ["by: identifier", "event-severity: high"]
    change(pf, APP, "limits", limits=[replace(before[0], limit=25), replace(before[1], uri="/api/v2/*")])
    assert "{uri: /api/*, limit: 25, unit: second, by: identifier}" in text(pf)
    assert "{uri: /api/v2/*, limit: 300, unit: minute, event-severity: high}" in text(pf)
    # the first one goes, and the other one keeps what is its own
    change(pf, APP, "limits", limits=[pf.read()[APP].limits[1]])
    assert "by: identifier" not in text(pf) and "event-severity: high" in text(pf)
    # two that differ only in what is not shown are no mistake
    write(
        pf, text(pf).replace("event-severity: high}", "event-severity: high}\n        - {uri: /api/v2/*, limit: 300}")
    )
    both = pf.read()[APP].limits
    change(pf, APP, "limits", limits=[*both, Limit("/new", 1)])
    assert len(pf.read()[APP].limits) == 3 and "event-severity: high" in text(pf)


@pytest.mark.parametrize("form", ["v1beta1", "v1beta2"])
def test_a_site_can_trust_nobody_while_the_default_does(pf, form):
    if form == "v1beta2":
        shop = (
            "    - {host: shop.example.com, mode: detect, threatPreventionPractices: [], accessControlPractices: []}\n"
        )
        write(pf, V2.replace("threatPreventionPractices:\n  - name", shop + "threatPreventionPractices:\n  - name"))
    change(pf, "Any", "sources", sources=["192.0.2.10"], min_sources=1)
    assert pf.read()[SHOP].sources == ["192.0.2.10"] and "sources" in pf.read()[SHOP].inherited
    change(pf, SHOP, "sources", sources=[])
    assert pf.read()[SHOP].sources == [] and "sources" not in pf.read()[SHOP].inherited
    assert pf.read()["Any"].sources == ["192.0.2.10"] == pf.read()[APP].sources
    # also if the site had some of its own
    change(pf, APP, "sources", sources=["198.51.100.1"], min_sources=1)
    change(pf, APP, "sources", sources=[])
    assert pf.read()[APP].sources == []


def test_what_is_read_belongs_to_one_version_of_the_file(pf, monkeypatch):
    """Somebody writes the file while it is read."""
    newer = POLICY.replace("minimum-confidence: high", "minimum-confidence: medium")
    changed = []

    def then_a_change(real):
        def read(self):
            found = real(self)
            if not changed:
                changed.append(1)
                write(pf, newer)
            return found

        return read

    for name in ("text", "sha256"):
        monkeypatch.setattr(PolicyFile, name, then_a_change(getattr(PolicyFile, name)))
    pf.read()
    monkeypatch.undo()
    write(pf, POLICY)  # back to the version that was there first
    assert pf.read()[APP].confidence == "high"


FULL = """\
policies:
  default:
    mode: detect-learn
    practices: [web, second]
    access-control-practices: [access]
    triggers: [log]
    custom-response: page
    trusted-sources: office
    source-identifiers: who
    exceptions: [one]
  specific-rules:
    - host: app.example.com
      mode: prevent-learn
      asset-type: web-api
      practices: [web]
      access-control-practices: [access]
      trusted-sources: office
      source-identifiers: who
      triggers: [log]
      custom-response: page
      exceptions: [one, two]
    - host: shop.example.com/api/
      mode: prevent-learn
practices:
  - name: web
    web-attacks:
      override-mode: prevent
      minimum-confidence: high
      max-body-size-kb: 2000
      max-header-size-bytes: 9000
      max-url-size-bytes: 4000
      max-object-depth: 30
      large-body: block
      inspection-limit-kb: 4096
      rule-modes: {base-logs: detect, OAS-1001: prevent, local-x: prevent}
      protections: {non-valid-http-methods: true}
    openapi-schema-validation: {override-mode: detect, files: [/etc/oas/a.yaml], base-path: /api}
  - name: second
    web-attacks: {minimum-confidence: medium}
access-control-practices:
  - name: access
    rate-limit:
      override-mode: prevent
      rules:
        - {uri: /api/*, limit: 20, unit: second, by: identifier, comment: fast}
        - {uri: /api/*, limit: 300, unit: minute, event-severity: high}
    geo-filter: {override-mode: detect, deny: [AQ], unknown-country: block, no-database: block, event-severity: high}
trusted-sources:
  - {name: office, sourcesIdentifiers: [192.0.2.1, 192.0.2.2], minNumOfSources: 2}
source-identifiers:
  - {name: who, identifiers: [{sourceIdentifier: x-forwarded-for, value: [10.0.0.0/8]}, {sourceIdentifier: sourceip}]}
exceptions:
  - {name: one, action: skip, url: [^/a$], countryName: [Switzerland], sourceIdentifier: [office]}
  - {name: two, action: drop, sourceIp: [192.0.2.9], comment: why}
custom-responses:
  - {name: page, mode: response-code-only, http-response-code: 418}
log-triggers:
  - {name: log, appsec-logging: {detect-events: true}, extended-logging: {url-path: true}}
rules:
  - {id: local-x, title: X, severity: medium, attack-type: General, when: {all: []}}
rule-pack-version: "7"
"""


def resolved(content):
    """Rule -> everything that counts for it, with the entries in place of their names."""
    from ruamel.yaml import YAML

    doc = YAML(typ="safe").load(content)
    lists = ("practices", "access-control-practices", "trusted-sources", "source-identifiers", "exceptions")
    entries = {top: {e["name"]: {k: v for k, v in e.items() if k != "name"} for e in doc.get(top, [])} for top in lists}
    rules = {"Any": doc["policies"]["default"], **{r["host"]: r for r in doc["policies"].get("specific-rules", [])}}
    found = {}
    for host, rule in rules.items():
        found[host] = dict(rule)
        for top in lists:
            names = rule.get(top) or []
            found[host][top] = [entries[top][n] for n in ([names] if isinstance(names, str) else names)]
    rest = {k: v for k, v in doc.items() if k not in (*lists, "policies")}
    return found, rest


@pytest.mark.parametrize("host", ["Any", "app.example.com", "shop.example.com/api/"])
@pytest.mark.parametrize(
    ("section", "values", "touched"),
    [
        ("rules", {"base": "prevent"}, ("web-attacks", "rule-modes", "base")),
        ("rules", {"confidence": "medium"}, ("web-attacks", "minimum-confidence")),
        ("texts", {"long_texts": "check-start"}, ("web-attacks", "large-body")),
        ("texts", {"texts_kb": 16384}, ("web-attacks", "inspection-limit-kb")),
        ("limits", {"limits_mode": "detect"}, ("rate-limit", "override-mode")),
        ("countries", {"deny": ["AQ", "BV"]}, ("geo-filter", "deny")),
        ("sources", {"min_sources": 1}, ("minNumOfSources",)),
    ],
)
def test_a_change_leaves_every_other_key_as_it_is(pf, host, section, values, touched):
    write(pf, FULL)
    before, rest = resolved(FULL)
    inherits = {h for h in before if not before[h]["practices"]}  # these follow the default
    change(pf, host, section, **values)
    after, rest_after = resolved(text(pf))
    assert rest_after == rest
    top = {"rules": "practices", "texts": "practices", "sources": "trusted-sources"}.get(
        section, "access-control-practices"
    )

    def without(entry, path):
        head, *more = path
        return {k: without(v, more) if k == head and more else v for k, v in entry.items() if k != head or more}

    for rule in before:
        old, new = dict(before[rule]), dict(after[rule])
        if rule != host:
            assert new == old, rule
            continue
        source = old[top] or before["Any"][top][:1]  # the first one counts
        assert [without(e, touched) for e in new[top]] == [without(e, touched) for e in source]
        assert new[top] != source
        for key in ("source-identifiers", top):  # an entry of its own names who the sender is too
            old.pop(key, None), new.pop(key, None)
        assert new == old
    assert inherits == {"shop.example.com/api/"}


BETA2 = """apiVersion: v1beta2
policies:
  default: {mode: prevent, threatPreventionPractices: [web], accessControlPractices: [access], triggers: []}
threatPreventionPractices:
  - name: web
    practiceMode: PRACTICE
    webAttacks: {overrideMode: BLOCK}
    snortSignatures: {overrideMode: inactive}
    intrusionPrevention: {overrideMode: inactive}
    fileSecurity: {overrideMode: inactive}
accessControlPractices:
  - name: access
    practiceMode: PRACTICE
    rateLimit: {overrideMode: BLOCK, rules: [{uri: /a, limit: 5, unit: minute}]}
    geoFilter: {overrideMode: BLOCK, deny: [XX]}
"""


@pytest.mark.parametrize(
    ("practice", "block", "wanted"),
    [
        ("detect", "inherited", "detect"),  # as the agent does it: this one only observes, although the rule blocks
        ("detect-learn", "as-top-level", "detect"),
        ("inactive", "inherited", "inactive"),
        ("detect", "prevent-learn", "prevent"),
        ("inherited", "inherited", "prevent"),
        ("as-top-level", "inherited", "prevent"),
    ],
)
def test_the_mode_of_the_practice_counts_for_its_blocks(pf, practice, block, wanted):
    write(pf, BETA2.replace("PRACTICE", practice).replace("BLOCK", block))
    does = effective("prevent", pf.read()["Any"])
    assert (does.attacks, does.known, does.limits, does.countries) == (wanted,) * 4
