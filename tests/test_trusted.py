import hashlib
import ipaddress
import re
from datetime import datetime

import pytest

from conftest import csrf_post
from oas_waf_control.exception_builder import MatchBudget, Matcher
from oas_waf_control.policy import PolicyException, PolicyFile
from oas_waf_control.trusted import (
    MAX_AT_ONCE,
    build_trusted,
    covered_by,
    is_trusted,
    read_network,
    read_networks,
    written,
)
from support import ev

NOW = datetime(2026, 12, 23, 20, 0, 0)
ADDRESSES = ["192.0.2.7", "198.51.100.1", "2001:db8::1", "203.0.113.0/24"]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def exceptions(policy, tmp_path):
    return PolicyFile(str(policy), str(tmp_path / "backups")).read().exceptions


def trust(client, policy, address, site="", **kw):
    return csrf_post(client, "/exceptions/trusted", {"address": address, "site": site, "sha256": sha(policy), **kw})


@pytest.mark.parametrize(
    "text, expected",
    [
        (" 192.0.2.7 ", "192.0.2.7"),
        ("192.0.2.7/32", "192.0.2.7"),
        ("192.0.2.7/24", "192.0.2.0/24"),
        ("192.0.2.0/255.255.255.0", "192.0.2.0/24"),
        ("10.0.0.0/8", "10.0.0.0/8"),
        ("fd00::/8", "fd00::/8"),
        ("2001:DB8::1", "2001:db8::1"),
        ("2001:db8:1:2::5/64", "2001:db8:1:2::/64"),
    ],
)
def test_address_is_normalised(text, expected):
    assert written(read_network(text)) == expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        "host.example.com",
        "192.0.2.1 192.0.2.2",
        "0.0.0.0/0",
        "::/0",
        "8.0.0.0/8",
        "10.0.0.0/7",
        "2001::/16",
        "::ffff:0.0.0.0/96",
        "::ffff:0.0.0.0/95",
        "::/64",
        "::/32",
        "::ffff:8.0.0.0/104",
        "fe80::1%eth0",
    ],
)
def test_no_address_or_too_large(text):
    with pytest.raises(ValueError):
        read_network(text)


def test_a_mapped_address_is_the_ipv4_address():
    """The agent takes both forms for the same address."""
    assert written(read_network("::ffff:192.0.2.7")) == "192.0.2.7"
    assert written(read_network("::ffff:192.0.2.0/120")) == "192.0.2.0/24"


def test_only_plain_allow_exceptions_are_entries():
    def exc(action="accept", hosts=("Any",), **conditions):
        return PolicyException("x", action, "", conditions, list(hosts))

    assert is_trusted(exc(sourceIp=["192.0.2.7"]))
    assert is_trusted(exc(sourceIp=["192.0.2.7"], hostName=["^a$"]))
    assert not is_trusted(exc(sourceIp=["192.0.2.7"], url=["^/a$"]))
    assert not is_trusted(exc(hostName=["^a$"]))
    assert not is_trusted(exc("drop", sourceIp=["192.0.2.7"]))
    assert not is_trusted(exc(hosts=(), sourceIp=["192.0.2.7"]))
    assert is_trusted(exc(sourceIp=["192.0.2.7", "192.0.2.8", "192.0.2.9"], hostName=["^a$", "^b$", "^c$"]))
    assert not is_trusted(exc(sourceIp=["192.0.2.0/255.255.255.0"]))
    assert not is_trusted(exc(sourceIp=["192.0.2.7"], hostName=[""]))
    assert not is_trusted(exc(sourceIp=["192.0.2.7"], hostName=[]))


def test_covered():
    def entry(address, site=""):
        return build_trusted(ipaddress.ip_network(address), site, "", ["Any", "app.example.com"], NOW)

    everywhere, one_rule = entry("192.0.2.0/24"), entry("192.0.2.0/24", "app.example.com")
    by_name = entry("192.0.2.0/24", "new.example.com")
    for new in (entry("192.0.2.7"), entry("192.0.2.7", "app.example.com"), entry("192.0.2.7", "new.example.com")):
        assert covered_by(new, [everywhere]) is everywhere
    assert covered_by(entry("192.0.2.7", "app.example.com"), [one_rule]) is one_rule
    assert covered_by(entry("192.0.2.7", "new.example.com"), [by_name]) is by_name
    assert covered_by(entry("192.0.2.7"), [one_rule, by_name]) is None
    assert covered_by(entry("192.0.2.7", "new.example.com"), [one_rule]) is None
    assert covered_by(entry("192.0.0.0/16"), [everywhere]) is None
    assert covered_by(entry("2001:db8::1"), [everywhere]) is None


def test_trust_for_all_sites(client, policy, tmp_path):
    response = trust(client, policy, "192.0.2.7", comment="Admin\n at home")
    assert response.status_code == 303
    (exc,) = exceptions(policy, tmp_path)
    assert (exc.action, exc.conditions, exc.hosts) == ("accept", {"sourceIp": ["192.0.2.7"]}, ["Any"])
    assert exc.comment == "Admin at home"
    html = client.get(response.headers["location"]).text
    assert "is let through now, without being examined" in html
    section = html.split('<section id="trusted">')[1].split("</section>")[0]
    assert "192.0.2.7" in section and "every site" in section and "Admin at home" in section
    assert exc.name not in html.split("</section>")[1]  # not listed twice
    matcher = Matcher([exc], MatchBudget())
    assert matcher.covering(ev()) and not matcher.covering(ev(source_ip="192.0.2.8"))


def test_trust_for_a_site_with_its_own_rule(client, policy, tmp_path):
    assert trust(client, policy, "192.0.2.7", "app.example.com").status_code == 303
    (exc,) = exceptions(policy, tmp_path)
    assert exc.conditions == {"sourceIp": ["192.0.2.7"]} and exc.hosts == ["app.example.com"]


def test_trust_for_a_site_without_a_rule(make_client, policy, tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "new.example.com.access.log").touch()
    client = make_client(nginx_log_dir=str(logs))
    assert '<option value="new.example.com">' in client.get("/exceptions").text
    assert trust(client, policy, "192.0.2.7", "new.example.com").status_code == 303
    (exc,) = exceptions(policy, tmp_path)
    assert exc.hosts == ["Any"] and exc.conditions["sourceIp"] == ["192.0.2.7"]
    matcher = Matcher([exc], MatchBudget())
    assert matcher.covering(ev(host="Any", http_host="New.example.com:443"))
    assert not matcher.covering(ev(http_host="app.example.com"))


def test_refused_input_stays_in_the_form(client, policy):
    before = policy.read_bytes()
    for address, site, why in (
        ("0.0.0.0/0", "", "too large to trust"),
        ("nonsense", "app.example.com", "nonsense is not an address"),
        ("192.0.2.7", "other.example.com", "unknown site"),
    ):
        response = trust(client, policy, address, site, comment="kept")
        assert response.status_code == 400 and why in response.text
        assert f">{address}</textarea>" in response.text and 'value="kept"' in response.text
        assert re.search(r'<details class="more" open>', response.text)
    assert policy.read_bytes() == before


def test_several_at_once(client, policy, tmp_path):
    text = "192.0.2.7\r\n198.51.100.1, 2001:db8::1\r\n\r\n192.0.2.7 203.0.113.5 203.0.113.0/24"
    response = trust(client, policy, text, "app.example.com", comment="Admins")
    assert response.status_code == 303
    found = exceptions(policy, tmp_path)
    assert [e.conditions["sourceIp"] for e in found] == [[a] for a in ADDRESSES]
    assert all(e.hosts == ["app.example.com"] and e.comment == "Admins" for e in found)
    assert len({e.name for e in found}) == 4
    note = client.get(response.headers["location"]).text.split("is let through now")[0]
    assert all(f"<code>{a}</code>" in note for a in ADDRESSES)


def test_one_bad_address_saves_none(client, policy):
    before = policy.read_bytes()
    response = trust(client, policy, "192.0.2.7\nnonsense")
    assert response.status_code == 400 and "line 2: nonsense is not an address" in response.text
    assert "192.0.2.7\nnonsense</textarea>" in response.text
    assert policy.read_bytes() == before


def test_too_many_at_once():
    many = [f"192.0.2.{n}" for n in range(MAX_AT_ONCE + 1)]
    assert len(read_networks(" ".join(many[1:]))) == MAX_AT_ONCE
    with pytest.raises(ValueError, match="too many"):
        read_networks(" ".join(many))
    with pytest.raises(ValueError, match="Enter an address"):
        read_networks(" , ")


def test_already_trusted(client, policy, tmp_path):
    assert trust(client, policy, "192.0.2.0/24").status_code == 303
    response = trust(client, policy, "192.0.2.7", "app.example.com")
    assert response.status_code == 400 and "already trusted" in response.text
    assert len(exceptions(policy, tmp_path)) == 1


def test_conflict_and_csrf(client, policy):
    before = policy.read_bytes()
    assert trust(client, policy, "192.0.2.7", sha256="old").status_code == 409
    assert client.post("/exceptions/trusted", data={"address": "192.0.2.7", "sha256": sha(policy)}).status_code == 403
    assert policy.read_bytes() == before


def test_remove(client, policy, tmp_path):
    before = policy.read_text()
    trust(client, policy, "192.0.2.7")
    (exc,) = exceptions(policy, tmp_path)
    csrf_post(client, "/exceptions/delete", {"name": exc.name, "sha256": sha(policy)})
    assert exceptions(policy, tmp_path) == []
    assert "192.0.2.7" not in policy.read_text() and before.splitlines()[0] in policy.read_text()


def test_unreadable_policy_offers_no_form(client, policy):
    policy.write_text("policies: [")
    assert "Trust addresses" not in client.get("/exceptions").text


def test_one_already_trusted_saves_none(client, policy):
    trust(client, policy, "192.0.2.0/24")
    before = policy.read_bytes()
    response = trust(client, policy, "198.51.100.1 192.0.2.7")
    assert response.status_code == 400 and "192.0.2.7 is already trusted" in response.text
    assert policy.read_bytes() == before


def test_long_addresses_get_names_of_their_own(client, policy, tmp_path):
    prefix = "2001:db8:1111:2222:3333:4444:5555"
    assert trust(client, policy, f"{prefix}:6661 {prefix}:6662").status_code == 303
    assert len({e.name for e in exceptions(policy, tmp_path)}) == 2


def test_private_network_in_mapped_form():
    assert read_network("::ffff:10.0.0.0/104").prefixlen == 8


def test_rule_names_with_blanks_and_wildcards():
    rules = ["Any", " app.example.com ", "*.example.com"]

    def entry(site):
        return build_trusted(read_network("192.0.2.7"), site, "", rules, NOW)

    assert entry(" app.example.com ").hosts == [" app.example.com "]
    assert entry("*.example.com").hosts == ["*.example.com"] and "hostName" not in entry("*.example.com").conditions
    below = entry("new.example.com")  # the wildcard rule decides, but it stands for other sites as well
    assert below.hosts == ["Any"] and below.conditions["hostName"]


def test_every_wrong_line_is_named():
    text = "192.0.2.7\n203.0.113.999, 198.51.100.1\n\n1.0.0.0/8\nfe80::1%eth0"
    with pytest.raises(ValueError) as refused:
        read_networks(text)
    said = str(refused.value)
    assert "line 2: 203.0.113.999 is not an address" in said
    assert "line 4: 1.0.0.0/8 is too large to trust" in said and "line 5: fe80::1%eth0 is not an address" in said
    assert "192.0.2.7" not in said and "198.51.100.1" not in said


def test_a_single_wrong_address_needs_no_line():
    with pytest.raises(ValueError, match="^nonsense is not an address"):
        read_networks("nonsense")


def test_the_own_address_is_one_click_away_and_eight_fit_on_a_page(client, policy):
    form = client.get("/exceptions").text.split('action="/exceptions/trusted"')[1].split("</form>")[0]
    assert 'data-add-address="192.0.2.10"' in form and 'rows="8"' in form
    trust(client, policy, " ".join(f"198.51.100.{n}" for n in range(1, 9)))
    section = client.get("/exceptions").text.split('<section id="trusted">')[1].split("</section>")[0]
    assert section.count("<tr data-address=") == 8 and "<article" not in section
