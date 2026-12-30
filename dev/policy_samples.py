"""Writes one policy file for each kind of change that the UI makes, in both forms of a policy.

The agent has to take each of them:

    python dev/policy_samples.py out
    for f in out/*.yaml; do docker run --rm --network none -v "$PWD/out:/etc/oas:ro" IMAGE \\
      check-policy "/etc/oas/${f##*/}"; done
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime
from pathlib import Path

from oas_waf_control.events import Event
from oas_waf_control.exception_builder import FIELDS, OFFERED_ACTIONS, build_exception, validate_conditions
from oas_waf_control.own_site import PATHS, ensure
from oas_waf_control.plain_exception import build_plain
from oas_waf_control.policy import OFFERED_MODES, PolicyException, PolicyFile
from oas_waf_control.protection import (
    BLOCK_MODES,
    CONFIDENCES,
    COUNTS,
    LONG_TEXT_CHOICES,
    RULE_MODES,
    TEXTS_CHOICES,
    UNITS,
    Limit,
    ProtectionFile,
)
from oas_waf_control.service_exception import conditions, url_pattern
from oas_waf_control.switching import modes_set, rule_removed
from oas_waf_control.trusted import build_trusted, read_network

NOW = datetime(2026, 12, 29, 12, 0)
HOST = "app.example.com"
EVENT = Event(
    ref_id="r",
    event_time="2026-12-29T12:00:00.000",
    host=HOST,
    http_host="App.example.com:8443",
    method="GET",
    path="/a b/%C3%A4;x/{id}/[1]+&~$^|(\\d)*?\"'<>.php",
    query="",
    source_ip="2001:db8::1",
    incident_type="SQL Injection",
    severity="High",
    action="Prevent",
    confidence="High",
    matched_location="body",
    matched_parameter="user[name].a-b\\c",
    matched_sample="1' or 1=1--\n\t\x01 {,3} \\Z (?=a) [a-\\d] é 😀 ***",
    raw="",
    signature="base-env",
    country="CH",
)


def samples(new: Callable[[str], PolicyFile]) -> None:
    def sha(file: PolicyFile) -> str:
        return file.sha256()

    for mode in OFFERED_MODES:
        file = new(f"mode-{mode}")
        file.set_mode(HOST, mode, sha(file))
    keys = {key for key, _label, _getter in FIELDS}
    for action in OFFERED_ACTIONS:
        for fields in ({"hostName", "url", "paramName"}, keys, *({key} for key in keys)):
            exc = build_exception(EVENT, set(fields), action, "a: comment # with signs", NOW)
            file = new(f"exception-{action}-{'all' if fields == keys else '-'.join(sorted(fields))}")
            file.add_exception(HOST, exc, sha(file))
    body = replace(EVENT, http_host=HOST, path="/a/12/b", matched_parameter="", matched_sample="a line")
    semicolon = replace(EVENT, http_host=HOST, path="/a%3Bb/c")
    for name, event in (("body", body), ("semicolon", semicolon)):
        file = new(f"exception-of-a-{name}")
        exc = build_exception(event, {"hostName", "url", "paramName"}, "skip", "", NOW)
        file.add_exception(HOST, exc, sha(file))
    file = new("exception-edited")
    file.add_exception("Any", PolicyException("x", "accept", "", {"url": ["^/a$"]}), sha(file))
    patterns = [r"[\w-.]+", r"(?i)^/\p{L}+$", "/x/.*", r"[a&&b]", "a++", r"\x41{2,3}", "[^[]"]
    values = {"url": patterns, "sourceIp": ["192.0.2.7/24", "::ffff:192.0.2.1"], "countryCode": ["de", "XK"]}
    file.update_exception("x", "skip", "", validate_conditions(values), sha(file))
    for site in ("", HOST, "new.example.com"):
        for address in ("192.0.2.7", "198.51.100.0/24", "2001:db8::/48", "::ffff:192.0.2.1", "10.0.0.0/8"):
            file = new(f"trusted-{site or 'all'}-{address.replace('/', '_').replace(':', '-')}")
            entry = build_trusted(read_network(address), site, "", ["Any", HOST], NOW)
            file.add_exception(entry.hosts[0], entry, sha(file))
    for action in OFFERED_ACTIONS:
        for site in ("", HOST, "new.example.com"):
            file = new(f"plain-{action}-{site or 'all'}")
            plain = build_plain(
                action=action,
                site=site,
                path="/a b/*/{id}+(x).php".replace(" ", "_"),
                parameter="user[*]",
                rule="base-*",
                address="192.0.2.7 2001:db8::/48",
                comment="? why: #",
                rules=["Any", HOST],
                now=NOW,
            )
            file.add_exception(plain.hosts[0], plain, sha(file))
    file = new("service-profile")
    route = conditions(HOST, "content", [url_pattern("/{owner}/{repo}/_edit/{path*}", case) for case in (True, False)])
    file.add_exception(HOST, PolicyException("field", "skip", "", route), sha(file))

    def protect(name: str, section: str, host: str = HOST, **values: object) -> None:
        file = new(name)
        protection = ProtectionFile(file)
        protection.change(replace(protection.read()[host], **values), [section], sha(file))  # type: ignore[arg-type]

    for host in ("Any", HOST):
        for base in RULE_MODES:
            protect(f"base-{host}-{base or 'site'}", "rules", host, base=base)
        for confidence in CONFIDENCES:
            protect(f"confidence-{host}-{confidence}", "rules", host, confidence=confidence)
        for longer in LONG_TEXT_CHOICES:
            for kb in TEXTS_CHOICES:
                protect(f"texts-{host}-{longer}-{kb}", "texts", host, long_texts=longer, texts_kb=kb)
        for mode in BLOCK_MODES:
            limits = [Limit(f"/{unit}/{count}/*", 7, unit, count, "why: so") for unit in UNITS for count in COUNTS]
            protect(f"limits-{host}-{mode or 'site'}", "limits", host, limits=limits, limits_mode=mode)
            protect(f"countries-{host}-{mode or 'site'}", "countries", host, deny=["AQ"], countries_mode=mode)
        protect(f"countries-{host}-allow", "countries", host, allow=["CH", "DE", "XK"], deny=["FR"])
        protect(f"sources-{host}", "sources", host, sources=["192.0.2.10", "2001:db8::/64"], min_sources=2)
    for name, hosts in (
        ("own-site", ["appsec.example.com"]),
        ("own-site-shared", [f"appsec.example.com{p}" for p in PATHS]),
    ):
        file = new(name)
        protect_all = ProtectionFile(file)
        everything = replace(protect_all.read()["Any"], base="prevent", limits=[Limit("/*", 300)], deny=["AQ"])
        protect_all.change(everything, ["rules", "limits", "countries"], sha(file))
        ensure(file, hosts)
    file = new("site-trusts-nobody")
    protection = ProtectionFile(file)
    for host, sources in (("Any", ["192.0.2.10"]), (HOST, [])):
        wanted = replace(protection.read()[host], sources=sources, min_sources=1)
        protection.change(wanted, ["sources"], sha(file))
    file = new("limits-twice")
    protection = ProtectionFile(file)
    twice = [Limit("/api/*", 20, "second"), Limit("/api/*", 300)]
    protection.change(replace(protection.read()[HOST], limits=twice), ["limits"], sha(file))
    protection.change(replace(protection.read()[HOST], limits_mode="detect"), ["limits"], sha(file))
    file = new("last-exception")
    for host, name in (("Any", "a"), (HOST, "b")):
        file.add_exception(host, PolicyException(name, "skip", "", {"url": ["^/a$"]}), sha(file))
    for name in ("a", "b"):
        file.remove_exception(name, sha(file))
    everything_blocks = {"base": "prevent", "limits_mode": "prevent", "limits": [Limit("/*", 300)], "deny": ["AQ"]}
    protect_two = ["rules", "limits", "countries"]
    for name, change in (
        ("switched-several", lambda f: modes_set(f, ["Any", HOST, "new.example.com"], "prevent-learn")),
        ("switched-all", lambda f: modes_set(f, None, "detect-learn", nothing_blocks=True)),
        ("rule-removed", lambda f: rule_removed(f, HOST)),
    ):
        file = new(name)
        for host in ("Any", HOST):
            protection = ProtectionFile(file)
            protection.change(replace(protection.read()[host], **everything_blocks), protect_two, sha(file))  # type: ignore[arg-type]
        file.add_exception(HOST, PolicyException("own", "skip", "", {"url": ["^/a$"]}), sha(file))
        file.change(sha(file), change(file))
    file = new("everything")
    protection = ProtectionFile(file)
    protection.add_rule("new.example.com", sha(file))
    many = {
        "base": "prevent",
        "limits": [Limit("/*", 300)],
        "allow": ["CH"],
        "sources": ["192.0.2.10"],
        "min_sources": 1,
    }
    for host in ("new.example.com", "Any", HOST):
        wanted = replace(protection.read()[host], **many)  # type: ignore[arg-type]
        protection.change(wanted, ["rules", "limits", "countries", "sources"], sha(file))
    for host, sections in (
        (HOST, ["rules", "limits", "countries"]),
        ("Any", ["rules", "limits", "countries", "sources"]),
    ):
        wanted = replace(protection.read()[host], base="", limits=[], allow=[], sources=[], min_sources=1)
        protection.change(wanted, sections, sha(file))


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    here = Path(__file__).resolve().parent
    for form, base in (("v1", "policy.base.yaml"), ("v2", "policy.v1beta2.yaml")):
        text = (here / base).read_text()

        def new(name: str, form: str = form, text: str = text) -> PolicyFile:
            path = out / f"{form}-{name}.yaml"
            path.write_text(text)
            return PolicyFile(str(path), str(out / ".backups"))

        new("untouched")
        samples(new)
    print(len(list(out.glob("*.yaml"))), "files")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
