"""What a new installation shows first: what to do, and what is done already."""

import re
from html import unescape

from conftest import ADMIN_IP, TEST_PASSWORD, csrf_post
from oas_waf_control.policy import PolicyFile
from oas_waf_control.users import UserFile, ensure_user_file
from support import add, ev, login


def steps(client):
    """Step -> whether it is done; the page without the box gives none."""
    html = client.get("/dashboard").text
    return {key: "data-done" in rest for key, rest in re.findall(r'<li data-step="(\w+)"([^>]*)>', html)}


def words(html):
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", html)))


def test_a_new_installation_says_what_to_do(make_client, policy, tmp_path):
    (tmp_path / "sites").mkdir()
    client = make_client(proxy_conf_dir=str(tmp_path / "sites"))
    assert steps(client) == {"password": True, "site": False, "trust": False, "block": False}
    html = client.get("/dashboard").text
    assert "No site yet" in words(html) or "Nothing is examined" in words(html)
    assert f"trust={ADMIN_IP}" in html and 'href="/nginx/new"' in html
    assert "access.log" not in words(html)


def test_the_generated_password_is_a_step_until_it_is_changed(tmp_path):
    path = str(tmp_path / "htpasswd")
    user, password = ensure_user_file(path)
    users = UserFile(path)
    assert users.has_first_password(user)
    users.add("other", "another-pass-1!")
    assert not users.has_first_password("other") and users.has_first_password(user)
    users.set_password(user, "another-pass-1!")
    assert not users.has_first_password(user)
    assert password not in "".join(p.read_text() for p in tmp_path.iterdir())


def test_whoever_signs_in_with_it_sees_the_step(make_client, policy, capsys):
    client = make_client(signed_in=False)
    said = capsys.readouterr().err
    user, password = re.search(r"User name: (\S+)", said)[1], re.search(r"Password: +(\S+)", said)[1]
    assert "in the log of the container" in words(client.get("/login").text)
    login(client, password, user)
    assert steps(client)["password"] is False
    data = {"current": password, "new": TEST_PASSWORD, "confirm": TEST_PASSWORD, "as_user": user}
    assert csrf_post(client, "/account/password", data).status_code == 303
    assert "in the log of the container" not in words(client.get("/login").text)
    assert steps(client)["password"] is True


def test_the_steps_are_done_one_after_the_other_and_then_gone(make_client, policy, settings):
    client = make_client()
    add(client, ev())
    assert steps(client) == {"password": True, "site": True, "trust": False, "block": False}
    file = PolicyFile(settings.policy_path, settings.data_dir + "/policy-backups")
    data = {"address": "192.0.2.10", "site": "", "sha256": file.sha256()}
    assert csrf_post(client, "/exceptions/trusted", data).status_code == 303
    assert steps(client)["trust"] is True
    file.set_mode("app.example.com", "prevent-learn", file.sha256())
    assert steps(client) == {}
    file.set_mode("app.example.com", "detect-learn", file.sha256())
    assert steps(client) == {}  # they do not come back


def test_the_steps_can_be_closed(client, policy):
    assert steps(client)
    assert csrf_post(client, "/dashboard/steps/close").status_code == 303
    assert steps(client) == {}


def test_the_link_opens_the_form_with_the_address(client, policy):
    html = client.get(f"/exceptions?trust={ADMIN_IP}").text
    form = html.split('action="/exceptions/trusted"')[1].split("</form>")[0]
    assert f">{ADMIN_IP}</textarea>" in form
    assert re.search(r'<details class="more" open>\s*<summary>Trust addresses', html)
