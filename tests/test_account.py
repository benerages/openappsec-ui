import re
from pathlib import Path

import pytest

from conftest import BASE_URL, TEST_PASSWORD, TEST_USER, csrf_post
from oas_waf_control.users import UserFile
from support import login, write_htpasswd

NEW_PASSWORD = "another-pass-2?"


def post(client, url, **data):
    return csrf_post(client, url, {"current": TEST_PASSWORD, "as_user": TEST_USER, **data})


def page_version(client):
    return re.search(r'name="version" value="([0-9a-f]+)"', client.get("/account").text).group(1)


def saved(response, part, more=""):
    """Whether the answer leads to the row that says when it was saved."""
    return re.fullmatch(rf"/settings/users\?saved={part}&at=\d+{more}", response.headers["location"])


def users(settings):
    return UserFile(str(Path(settings.data_dir) / "htpasswd")).snapshot()[0]


def test_account_page_lists_users(client):
    r = client.get("/account")
    assert r.status_code == 200
    assert TEST_USER in r.text
    for action in ("/account/password", "/account/name", "/account/users/add"):
        assert f'action="{action}"' in r.text
    assert 'action="/account/users/remove"' not in r.text  # nobody else to remove
    assert 'autocomplete="new-password"' in r.text


def test_remove_form_offers_only_others(client):
    post(client, "/account/users/add", name="bob", new=NEW_PASSWORD, confirm=NEW_PASSWORD)
    html = client.get("/account").text
    assert 'action="/account/users/remove"' in html
    assert 'name="name" value="bob"' in html and f'name="name" value="{TEST_USER}"><' not in html


def test_header_links_to_account(client):
    assert 'href="/settings/users"' in client.get("/hosts").text


def test_change_password(client):
    r = post(client, "/account/password", new=NEW_PASSWORD, confirm=NEW_PASSWORD)
    assert r.status_code == 303 and saved(r, "password")
    assert "session=" in r.headers["set-cookie"]
    page = client.get(r.headers["location"])
    assert page.status_code == 200 and ">Saved " in page.text
    assert login(client, password=TEST_PASSWORD, user=TEST_USER).status_code == 401
    assert login(client, password=NEW_PASSWORD, user=TEST_USER).status_code == 303


def test_change_password_ends_other_sessions(make_client):
    a, b = make_client(), make_client()
    assert b.get("/sites", follow_redirects=False).status_code == 200
    assert post(a, "/account/password", new=NEW_PASSWORD, confirm=NEW_PASSWORD).status_code == 303
    assert a.get("/sites", follow_redirects=False).status_code == 200
    r = b.get("/sites", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login")


@pytest.mark.parametrize(
    ("data", "text"),
    [
        ({"new": "weak", "confirm": "weak"}, "at least 12 characters"),
        ({"new": NEW_PASSWORD, "confirm": NEW_PASSWORD + "x"}, "The new passwords do not match."),
        ({"new": NEW_PASSWORD, "confirm": NEW_PASSWORD, "current": "wrong"}, "Current password is wrong."),
    ],
)
def test_change_password_refused(client, data, text):
    r = post(client, "/account/password", **data)
    assert r.status_code == 400 and text in r.text
    assert login(client, password=TEST_PASSWORD, user=TEST_USER).status_code == 303


def test_wrong_current_password_counts_as_failure(client):
    for _ in range(5):
        assert (
            post(client, "/account/password", new=NEW_PASSWORD, confirm=NEW_PASSWORD, current="wrong").status_code
            == 400
        )
    r = post(client, "/account/password", new=NEW_PASSWORD, confirm=NEW_PASSWORD)
    assert r.status_code == 429


def test_rename_self(client, settings):
    r = post(client, "/account/name", name="carol")
    assert r.status_code == 303 and saved(r, "name")
    page = client.get(r.headers["location"])
    assert ">Saved " in page.text and "carol" in page.text
    assert users(settings) == ["carol"]


def test_rename_refused(client, settings):
    assert post(client, "/account/name", name="bad name").status_code == 400
    assert post(client, "/account/name", name="carol", current="wrong").status_code == 400
    assert users(settings) == [TEST_USER]


def test_add_and_remove_user(client, settings):
    r = post(client, "/account/users/add", name="bob", new=NEW_PASSWORD, confirm=NEW_PASSWORD)
    assert r.status_code == 303 and saved(r, "added")
    assert "User added" in client.get(r.headers["location"]).text
    assert users(settings) == [TEST_USER, "bob"]
    assert post(client, "/account/users/add", name="bob", new=NEW_PASSWORD, confirm=NEW_PASSWORD).status_code == 400
    r = post(client, "/account/users/remove", name="bob", version=page_version(client))
    assert r.status_code == 303 and saved(r, "removed")
    assert users(settings) == [TEST_USER]
    current = UserFile(str(Path(settings.data_dir) / "htpasswd")).snapshot()[1]
    r = post(client, "/account/users/remove", name=TEST_USER, version=current)
    assert r.status_code == 400 and "You cannot remove yourself." in r.text


def test_added_user_can_sign_in(client):
    post(client, "/account/users/add", name="bob", new=NEW_PASSWORD, confirm=NEW_PASSWORD)
    assert login(client, password=NEW_PASSWORD, user="bob").status_code == 303


def test_auth_file_blocks_changes(make_client, tmp_path):
    path = write_htpasswd(tmp_path / "external")
    c = make_client(auth_file=str(path))
    login(c)
    before = path.read_bytes()
    page = c.get("/account")
    assert page.status_code == 200 and "OAS_CONTROL_AUTH_FILE" in page.text
    r = csrf_post(c, "/account/password", {"current": "secret-pw", "new": NEW_PASSWORD, "confirm": NEW_PASSWORD})
    assert r.status_code == 409
    assert path.read_bytes() == before


def test_account_post_requires_csrf(client):
    r = client.post(
        "/account/password",
        data={"current": TEST_PASSWORD, "new": NEW_PASSWORD, "confirm": NEW_PASSWORD},
        headers={"Origin": BASE_URL},
        follow_redirects=False,
    )
    assert r.status_code == 403


def test_rename_ends_other_sessions_even_after_renaming_back(make_client):
    a, b = make_client(), make_client()
    assert post(a, "/account/name", name="carol").status_code == 303
    assert post(a, "/account/name", name=TEST_USER, as_user="carol").status_code == 303
    assert a.get("/sites", follow_redirects=False).status_code == 200
    assert b.get("/sites", follow_redirects=False).status_code == 303


def test_long_password_refused_through_route(client):
    long = "ä" * 36 + "!"
    r = post(client, "/account/password", new=long, confirm=long)
    assert r.status_code == 400 and "at most 72 bytes" in r.text


def test_remove_options_carry_value(client):
    post(client, "/account/users/add", name="bob", new=NEW_PASSWORD, confirm=NEW_PASSWORD)
    assert 'data-row="remove-bob"' in client.get("/account").text


def test_wrong_current_password_locks_login_too(client):
    for _ in range(5):
        post(client, "/account/password", new=NEW_PASSWORD, confirm=NEW_PASSWORD, current="wrong")
    assert login(client, password=TEST_PASSWORD, user=TEST_USER).status_code == 429


def test_auth_file_does_not_create_builtin_users(make_client, settings, tmp_path):
    make_client(auth_file=str(write_htpasswd(tmp_path / "external")))
    assert not (Path(settings.data_dir) / "htpasswd").exists()


def test_remove_refuses_when_users_changed_meanwhile(client, settings):
    import re as _re

    post(client, "/account/users/add", name="bob", new=NEW_PASSWORD, confirm=NEW_PASSWORD)
    version = _re.search(r'name="version" value="([0-9a-f]+)"', client.get("/account").text).group(1)
    store = UserFile(str(Path(settings.data_dir) / "htpasswd"))
    store.remove("bob")
    store.add("bob", "other-password-3#")  # the name now belongs to another account
    r = post(client, "/account/users/remove", name="bob", version=version)
    assert r.status_code == 409 and "changed in the meantime" in r.text
    assert "bob" in users(settings)


def test_remove_with_current_version(client, settings):
    import re as _re

    post(client, "/account/users/add", name="bob", new=NEW_PASSWORD, confirm=NEW_PASSWORD)
    version = _re.search(r'name="version" value="([0-9a-f]+)"', client.get("/account").text).group(1)
    assert post(client, "/account/users/remove", name="bob", version=version).status_code == 303
    assert users(settings) == [TEST_USER]


def test_change_refused_when_account_replaced_after_sign_in_check(client, settings, monkeypatch):
    from oas_waf_control.users import hash_password
    from oas_waf_control.web import routes_account

    path = Path(settings.data_dir) / "htpasswd"

    class ReplaceOnEnter:
        """The account is replaced (same name, same password) between the middleware's check
        and the route's lock."""

        def __enter__(self):
            path.write_text(f"{TEST_USER}:{hash_password(TEST_PASSWORD)}\n")

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(routes_account, "_LOCK", ReplaceOnEnter())
    r = post(client, "/account/password", new=NEW_PASSWORD, confirm=NEW_PASSWORD)
    assert r.status_code == 401
    assert login(client, password=NEW_PASSWORD, user=TEST_USER).status_code == 401


def test_form_for_another_account_is_refused(client):
    r = post(client, "/account/password", new=NEW_PASSWORD, confirm=NEW_PASSWORD, as_user="someone-else")
    assert r.status_code == 409 and "another account" in r.text
    assert login(client, password=TEST_PASSWORD, user=TEST_USER).status_code == 303


def test_forms_name_the_account_they_were_opened_for(client):
    assert f'name="as_user" value="{TEST_USER}"' in client.get("/account").text


def test_page_says_when_a_saved_change_may_not_survive_a_crash(client, monkeypatch):
    from oas_waf_control import users as users_module

    def broken(_path):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(users_module, "_sync_dir", broken)
    r = post(client, "/account/password", new=NEW_PASSWORD, confirm=NEW_PASSWORD)
    assert r.status_code == 303 and saved(r, "password", "&unsynced=1")
    page = client.get(r.headers["location"]).text
    assert ">Saved " in page and "may not survive a crash" in page
