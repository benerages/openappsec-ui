"""Requests for files that no site offers: noise of scanners, put together and out of the list to look at."""

import re
from html import unescape

from conftest import csrf_post
from support import add, ev

SCAN = {
    "incident_type": "Vulnerability Scanning",
    "matched_parameter": "",
    "matched_location": "url",
    "matched_sample": "",
    "action": "Detect",
    "http_host": "app.example.com",
}


def scan(path="/.env", ip="192.0.2.66", **kw):
    signature = kw.pop("signature", "base-env")
    return ev(path=path, source_ip=ip, ref_id=f"{path}{ip}{kw}", signature=signature, **{**SCAN, **kw})


def words(html):
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", html)))


def section(html):
    return re.search(r'<details class="scans".*?</details>', html, re.S)


def test_scans_are_one_closed_row_and_do_not_count_as_open(client, policy):
    add(
        client,
        ev(),
        *[scan(f"/{name}", ip) for name in (".env", ".git/config", "dump.sql") for ip in ("192.0.2.66", "192.0.2.67")],
        scan("/.env", "192.0.2.66", http_host="shop.example.com", action="Prevent"),
    )
    html = client.get("/events?open=1").text
    found = section(html)
    said = words(found[0])
    assert "3 files that no site offers" in said and "7 requests from 2 addresses" in said
    rows = re.findall(r'<tr data-source="([^"]+)"', found[0])
    assert rows == ["192.0.2.66", "192.0.2.67"]
    first = words(found[0].split('data-source="192.0.2.66"')[1].split("</tr>")[0])
    assert "4" in first and "3 files" in first and "2 sites" in first and "1 blocked" in first
    assert "open" not in found[0].split(">")[0]  # closed
    # the paths stay reachable, for a rule that finds something ordinary
    assert found[0].count('data-pane="/events/') == 4
    # the same file at two sites is told apart
    assert "shop.example.com" in words(found[0].split("</table>")[1])
    listed = html.replace(found[0], "")
    assert listed.count('class="path"') == 1 and "1 group" in words(listed)
    assert 'data-count="1"' in client.get("/_status/open-count").text


def test_only_paths_found_by_a_base_rule_are_scans(client, policy):
    add(
        client,
        scan("/a", signature=""),  # the engine found it
        scan("/b", signature="OAS-1001"),  # a rule of a pack
        scan("/c", signature="base-command-value", matched_parameter="host"),  # in what a visitor sent
        scan("/d"),
    )
    html = client.get("/events?open=1").text
    assert "1 file that no site offers" in words(section(html)[0])
    assert 'data-count="3"' in client.get("/_status/open-count").text


def test_with_nothing_else_the_page_says_that_nothing_is_open(client, policy):
    add(client, scan())
    html = client.get("/events?open=1").text
    assert section(html) and "Nothing to look at" in words(html)
    assert 'data-count=""' in client.get("/_status/open-count").text


def test_a_scanner_can_be_hidden_with_one_click_and_shown_again(client, policy):
    add(client, scan(), scan("/dump.sql"))
    form = re.search(
        r'<form[^>]*action="/events/hides/source".*?</form>', section(client.get("/events?open=1").text)[0], re.S
    )
    data = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', form[0]))
    data = {k: unescape(v) for k, v in data.items() if k != "csrf"}
    assert data["source_ip"] == "192.0.2.66"
    r = csrf_post(client, "/events/hides/source", data)
    assert r.status_code == 303
    page = client.get(r.headers["location"]).text
    assert "Hidden: 2 events from 192.0.2.66" in words(page) and "Undo" in page and not section(page)
    undo = re.search(r'<form[^>]*action="/events/hides/remove".*?</form>', page, re.S)
    data = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', undo[0]))
    data = {k: unescape(v) for k, v in data.items() if k != "csrf"}
    assert csrf_post(client, "/events/hides/remove", data).status_code == 303
    assert section(client.get("/events?open=1").text)


def test_the_overview_counts_them_apart(client, policy):
    add(client, ev(), scan(), scan("/dump.sql", "192.0.2.67"))
    said = words(client.get("/dashboard").text)
    assert "1 thing to look at" in said
    assert "2 of them asked for files that no site offers" in said and "need nothing" in said


def test_what_the_engine_finds_in_the_path_of_a_scanner_is_noise_too(client, policy):
    """The engine finds /.ssh/id_rsa before the rule does. Whoever asks for several such files is a scanner."""
    path = dict(signature="", incident_type="Path Traversal")
    add(
        client,
        *[scan(f"/{name}") for name in (".env", ".git/config", "dump.sql")],
        scan("/.ssh/id_rsa", **path),
        scan("/files/../a", ip="192.0.2.99", **path),  # from somebody else
        scan("/search", signature="", incident_type="SQL Injection", matched_parameter="q"),  # in what was sent
        scan("/login", signature="", incident_type="Request Rate Limit"),
    )
    html = client.get("/events?open=1").text
    assert "4 files that no site offers" in words(section(html)[0])
    assert 'data-count="3"' in client.get("/_status/open-count").text


def test_two_files_do_not_make_a_scanner_of_an_address(client, policy):
    add(client, scan("/.env"), scan("/dump.sql"), scan("/a/../b", signature="", incident_type="Path Traversal"))
    assert 'data-count="1"' in client.get("/_status/open-count").text


def test_a_hidden_scanner_leaves_the_row_also_if_another_one_asked_for_the_same_files(client, policy):
    names = (".env", ".git/config", "dump.sql")
    add(client, *[scan(f"/{name}", ip) for name in names for ip in ("192.0.2.66", "192.0.2.67")])
    r = csrf_post(
        client, "/events/hides/source", {"source_ip": "192.0.2.66", "reason": "noise", "back": "/events?open=1"}
    )
    page = client.get(r.headers["location"]).text
    found = section(page)
    assert re.findall(r'<tr data-source="([^"]+)"', found[0]) == ["192.0.2.67"]
    assert "3 requests from 1 address" in words(found[0])
