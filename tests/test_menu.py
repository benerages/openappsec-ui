"""What the menu and the tabs offer, and that they leave out what is not set up."""

import re

import pytest


def tabs(client, page="/sites"):
    found = re.search(r'<nav class="tabs".*?</nav>', client.get(page).text, re.S)
    return re.findall(r">([^<]+)</a>", found[0]) if found else []


def test_tabs_show_only_what_is_set_up(make_client, policy, tmp_path):
    assert tabs(make_client(tuning_url="")) == []  # one page needs no tabs
    assert tabs(make_client()) == []
    for name in ("sites", "access", "certs"):
        (tmp_path / name).mkdir()
    nginx = {"proxy_conf_dir": str(tmp_path / "sites"), "proxy_cert_dir": str(tmp_path / "certs")}
    client = make_client(tuning_url="", proxy_access_dir=str(tmp_path / "access"), **nginx)
    assert tabs(client) == ["Sites", "Access lists"]


@pytest.mark.parametrize("page", ["/tuning", "/nginx/access"])
def test_a_page_that_is_not_set_up_says_so_without_an_error(make_client, policy, page):
    html = make_client(tuning_url="").get(page).text
    main = html.split("<main")[1]
    assert "README" in main and "OAS_CONTROL_" not in main and "note error" not in main


def test_services_are_not_offered_yet(client, policy):
    for path in ("/services", "/services/site?name=app.example.com"):
        assert client.get(path).status_code == 404
    for page in ("/sites", "/settings", "/dashboard", "/events"):
        assert "/services" not in client.get(page).text


def test_buy_me_a_coffee_is_a_plain_link_in_the_settings(client, policy):
    assert "buymeacoffee" not in client.get("/exceptions").text
    html = client.get("/settings/version").text
    link = re.search(r'<a [^>]*buymeacoffee.com/benerages"[^>]*>', html)
    assert link and "noreferrer" in link[0] and "class" not in link[0]
    assert not re.search(r"<(img|script|link)[^>]+buymeacoffee", html)  # nothing is loaded from there


# --- the pages below an entry ---------------------------------------------------------------------------


def fold(html):
    """Whether the pages of Learning stand open in the menu, and the part of the menu itself."""
    found = re.search(r'<details class="pages"( open)?>.*?</details>', html, re.S)
    return bool(found[1]), found[0]


def test_the_pages_of_learning_are_folded_in_beside_their_link(client, policy):
    is_open, part = fold(client.get("/sites").text)
    assert not is_open
    assert '<summary aria-label="Show the pages of Learning">' in part and part.count("<a ") == 3
    menu = client.get("/sites").text.split('<nav aria-label="Main">')[1].split("</nav>")[0]
    assert '<a href="/learning">' in menu.replace(part, "")  # the entry itself still leads to its page


@pytest.mark.parametrize("page", ["/learning", "/learning/words", "/learning/model", "/tuning"])
def test_they_are_open_on_these_pages_whatever_was_chosen(client, policy, page):
    for choice in ("", "closed", "open"):
        client.cookies.set("oas_menu", choice, domain="appsec.example.com")
        assert fold(client.get(page).text)[0]


def test_the_choice_of_this_browser_comes_with_the_page(client, policy):
    client.cookies.set("oas_menu", "open", domain="appsec.example.com")
    assert fold(client.get("/sites").text)[0]
    client.cookies.set("oas_menu", "closed", domain="appsec.example.com")
    assert not fold(client.get("/sites").text)[0]
