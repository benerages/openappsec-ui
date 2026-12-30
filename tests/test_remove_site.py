"""A site that is removed takes along what belongs to it alone; settings that have no site are no site."""

import re
from datetime import UTC, datetime, timedelta
from html import unescape

import pytest

from conftest import csrf_post
from oas_waf_control.agents import STATS
from oas_waf_control.notify.prefs import STATE as NOTIFY
from oas_waf_control.notify.prefs import Common, Rule, common_of
from oas_waf_control.policy import PolicyFile
from oas_waf_control.proxy_hosts import file_version
from oas_waf_control.site_asker import Question, check_paths, keep_check_path
from oas_waf_control.site_health import PREFIX, Answers, stored
from oas_waf_control.timefmt import to_agent_ts
from oas_waf_control.traffic import AccessLogFollower
from support import FakeReloader, add, ev
from test_proxy_web import CERTS, form

APP, SHOP, NOTES, GONE = "app.example.com", "shop.example.com", "notes.example.com", "gone.example.com"

POLICY = """policies:
  default:
    mode: detect-learn
    practices: [base]
    triggers: [log]
    exceptions: [for-all]
  specific-rules:
    - host: app.example.com
      mode: prevent-learn
      practices: [app-only]
      triggers: [app-log]
      exceptions: [for-all, app-1, app-2, for-two]
    - host: app.example.com/admin
      mode: prevent-learn
      practices: [app-only]
      triggers: [log]
    - host: shop.example.com
      mode: detect-learn
      practices: [base]
      triggers: [log]
      exceptions: [for-two]
    - host: "*.example.org"
      mode: detect-learn
      practices: [base]
      triggers: [log]
    - host: gone.example.com
      mode: prevent-learn
      practices: [gone-only]
      triggers: [log]
      exceptions: [gone-1]
    - host: old.example.net
      mode: detect-learn
      practices: [base]
      triggers: [log]

practices:
  - name: base
    web-attacks: {override-mode: as-top-level, minimum-confidence: high}
  - name: app-only
    web-attacks: {override-mode: as-top-level, minimum-confidence: high}
  - name: gone-only
    web-attacks: {override-mode: as-top-level, minimum-confidence: high}

log-triggers:
  - name: log
    log-destination: {cloud: false}
  - name: app-log
    log-destination: {cloud: false}

exceptions:
  - {name: for-all, action: skip, url: [/all]}
  - {name: app-1, action: skip, url: [/one]}
  - {name: app-2, action: accept, url: [/two]}
  - {name: for-two, action: skip, url: [/both]}
  - {name: gone-1, action: skip, url: [/three]}
"""

SERVER = "server {{\n    listen 443 ssl;\n    server_name {};\n    waf on;\n    location / {{ proxy_pass http://127.0.0.1:3003; }}\n}}\n"
EXAMINED = '{"state": "ready", "connections": 4, "decisions": {"requests": 10, "passed": 10}}'


@pytest.fixture
def dirs(tmp_path):
    for name in ("conf", "extra", "logs"):
        (tmp_path / name).mkdir()
    return tmp_path


@pytest.fixture
def site(make_client, policy, dirs):
    """nginx has files by hand for app and for shop with notes; gone and old are only in the policy."""
    policy.write_text(POLICY)
    (dirs / "extra" / "app.conf").write_text(SERVER.format(APP))
    (dirs / "extra" / "shop.conf").write_text(SERVER.format(f"{SHOP} {NOTES} a.example.org"))
    c = make_client(
        proxy_conf_dir=str(dirs / "conf"),
        proxy_extra_conf_dir=str(dirs / "extra"),
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/etc/nginx/certs/live",
        nginx_log_dir=str(dirs / "logs"),
    )
    c.app.state.reloader = FakeReloader()
    store = c.app.state.store
    store.set_state("ingest_status", "connected")
    store.set_state("agent_running", "running")
    store.set_state(STATS, f"{to_agent_ts(datetime.now(UTC))} {EXAMINED}")
    return c


def words(html):
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", html)))


def fields(html, action):
    """What the first form with this address sends, and nothing that the browser would not."""
    form = re.search(rf'<form[^>]*action="{re.escape(action)}".*?</form>', html, re.S)
    assert form, f"no form for {action}"
    found: dict[str, list[str]] = {}
    for name, value in re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', form[0]):
        if name != "csrf":
            found.setdefault(name, []).append(unescape(value))
    return found


def ask_file(client, dirs, name="app.conf"):
    text = (dirs / "extra" / name).read_text()
    return csrf_post(client, "/nginx/files/delete", {"name": name, "version": file_version(text)})


def remove_file(client, dirs, name="app.conf"):
    r = ask_file(client, dirs, name)
    assert r.status_code == 200
    return csrf_post(client, "/nginx/files/delete", fields(r.text, "/nginx/files/delete"))


def rules(policy):
    return [r.host for r in PolicyFile(str(policy), "").read().rules]


def exceptions(policy):
    return [e.name for e in PolicyFile(str(policy), "").read().exceptions]


def answered(client, name, *items):
    found = Answers()
    for seconds, status in items:
        found.add(datetime.now(UTC) - timedelta(seconds=seconds), status)
    hour = datetime.now(UTC).strftime("%Y-%m-%dT%H")
    client.app.state.store.add_traffic(
        {(hour, name, "192.0.2.7"): (5, 0, 0)}, {PREFIX + name: found.dump()}, hours={(hour, name): (1, 2, 1)}
    )


def unused(html):
    found = re.search(r'<details[^>]*id="unused".*?</details>', html, re.S)
    return found[0] if found else ""


# removing a site


def test_the_question_says_what_goes_and_changes_nothing(site, dirs, policy):
    r = ask_file(site, dirs)
    said = words(r.text)
    assert "Its settings and 2 exceptions go too" in said
    fold = re.search(r"<details.*?</details>", r.text[r.text.index("exceptions go too") :], re.S)[0]
    assert "allow only the finding on /one" in words(fold) and "allow whole request on /two" in words(fold)
    assert "/both" not in fold and "/all" not in fold
    assert policy.read_text() == POLICY and (dirs / "extra" / "app.conf").exists()
    assert site.app.state.reloader.calls == 0


def test_a_removed_file_takes_the_settings_of_its_host_along(site, dirs, policy):
    r = remove_file(site, dirs)
    assert r.status_code == 303 and not (dirs / "extra" / "app.conf").exists()
    assert rules(policy) == ["Any", SHOP, "*.example.org", GONE, "old.example.net"]
    assert exceptions(policy) == ["for-all", "for-two", "gone-1"]
    text = policy.read_text()
    assert "app-only" not in text and "app-log" not in text and "- name: log" in text
    assert [b.read_text() for b in dirs.rglob("local_policy.yaml.*")] == [POLICY]
    assert "its protection settings" in words(site.get(r.headers["location"]).text)


def test_a_site_of_the_form_takes_its_settings_along(site, dirs, policy):
    assert csrf_post(site, "/nginx", form(host=GONE)).status_code == 303
    path = dirs / "conf" / f"{GONE}.conf"
    r = csrf_post(site, "/nginx/delete", {"host": GONE, "version": file_version(path.read_text())})
    assert r.status_code == 200 and "Its settings and 1 exception go too" in words(r.text) and path.exists()
    r = csrf_post(site, "/nginx/delete", fields(r.text, "/nginx/delete"))
    assert r.status_code == 303 and not path.exists()
    assert GONE not in rules(policy) and "gone-1" not in exceptions(policy)


def test_a_host_that_another_file_has_too_keeps_its_settings(site, dirs, policy):
    (dirs / "extra" / "app-http.conf").write_text(f"server {{\n    listen 80;\n    server_name {APP};\n}}\n")
    assert "go too" not in words(ask_file(site, dirs).text)
    assert remove_file(site, dirs).status_code == 303
    assert policy.read_text() == POLICY


def test_a_pattern_goes_only_with_the_last_site_that_it_fits(site, dirs, policy):
    (dirs / "extra" / "all.conf").write_text(SERVER.format("*.example.org"))
    assert remove_file(site, dirs, "all.conf").status_code == 303
    assert policy.read_text() == POLICY  # a.example.org is still there
    (dirs / "extra" / "all.conf").write_text(SERVER.format("*.example.org"))
    assert remove_file(site, dirs, "shop.conf").status_code == 303
    assert SHOP not in rules(policy) and "*.example.org" in rules(policy)
    assert remove_file(site, dirs, "all.conf").status_code == 303
    assert "*.example.org" not in rules(policy)


@pytest.mark.parametrize("name", ["*.example.com", r"~^app\.example\.com$"])
def test_a_host_that_a_pattern_of_nginx_still_serves_keeps_its_settings(site, dirs, policy, name):
    (dirs / "extra" / "all.conf").write_text(SERVER.format(name))
    assert "go too" not in words(ask_file(site, dirs).text)
    assert remove_file(site, dirs).status_code == 303
    assert policy.read_text() == POLICY
    r = csrf_post(site, "/rules/unused/remove", {"host": [APP]})
    assert r.status_code == 400 and policy.read_text() == POLICY


def test_nginx_refuses_so_the_settings_stay(site, dirs, policy):
    site.app.state.reloader = FakeReloader(False, "nginx: [emerg] broken")
    assert remove_file(site, dirs).status_code == 502
    assert (dirs / "extra" / "app.conf").exists() and policy.read_text() == POLICY


def test_the_policy_cannot_be_written_so_the_page_offers_to_try_again(site, dirs, policy, monkeypatch):
    from oas_waf_control.policy import PolicyWriteError

    def refuses(self, *args, **kwargs):
        raise PolicyWriteError("No space left on device")

    with monkeypatch.context() as m:
        m.setattr(PolicyFile, "_write", refuses)
        r = remove_file(site, dirs)
    said = words(r.text)
    assert r.status_code == 500 and not (dirs / "extra" / "app.conf").exists() and APP in rules(policy)
    assert "nginx does not serve it any more" in said and "No space left" in said and "was not removed" not in said
    assert "Try again" in said
    again = csrf_post(site, "/rules/unused/remove", fields(r.text, "/rules/unused/remove"))
    assert again.status_code == 303 and APP not in rules(policy) and "app-1" not in exceptions(policy)


def test_a_policy_that_changed_after_the_question_is_asked_about_again(site, dirs, policy):
    sent = fields(ask_file(site, dirs).text, "/nginx/files/delete")
    policy.write_text(POLICY.replace("app-1", "app-9"))
    r = csrf_post(site, "/nginx/files/delete", sent)
    assert r.status_code == 409 and "changed in the meantime" in r.text and (dirs / "extra" / "app.conf").exists()
    assert csrf_post(site, "/nginx/files/delete", fields(r.text, "/nginx/files/delete")).status_code == 303
    assert "app-9" not in policy.read_text()


def test_a_site_can_be_removed_without_a_readable_policy(site, dirs, policy):
    policy.write_text("policies: [")
    r = ask_file(site, dirs)
    assert r.status_code == 200 and "could not be read" in r.text
    assert csrf_post(site, "/nginx/files/delete", fields(r.text, "/nginx/files/delete")).status_code == 303
    assert policy.read_text() == "policies: ["


def test_what_was_kept_about_its_state_goes_and_its_history_stays(site, dirs, policy):
    store = site.app.state.store
    for name in (APP, SHOP):
        answered(site, name, (900, 502), (5, 502))
    add(site, ev(host=APP, http_host=APP))
    store.set_state(NOTIFY, Common(rules={APP: Rule(50, 3, 9), SHOP: Rule(60, 3, 9)}).dump())
    assert remove_file(site, dirs).status_code == 303
    since = datetime.now(UTC) - timedelta(days=1)
    assert set(store.site_hours(since)) == {SHOP} and set(stored(store)) == {SHOP}
    assert set(common_of(store).rules) == {SHOP}
    assert store.traffic_by_site(since)[APP] == 5 and APP in store.overview_events(since).sites
    assert f'data-site="{APP}"' not in site.get("/dashboard").text


def test_the_old_lines_of_its_log_do_not_bring_its_state_back(site, dirs):
    now = datetime.now(UTC)
    stamp = now.strftime("%d/%b/%Y:%H:%M:%S +0000")
    (dirs / "logs" / f"{APP}.access.log").write_text(
        f'192.0.2.7 - - [{stamp}] "GET / HTTP/1.1" 502 157 "-" "curl"\n' * 3
    )
    follower = AccessLogFollower(site.app.state.settings, site.app.state.store)
    follower.poll_once()
    assert APP in stored(site.app.state.store)
    assert remove_file(site, dirs).status_code == 303
    follower.poll_once()
    assert APP not in stored(site.app.state.store)


def test_a_removed_site_is_not_asked_any_more(site, dirs):
    asker = site.app.state.site_asker
    asker._sites = lambda: {
        n: Question(n) for n in (APP, SHOP) if n in "".join(f.read_text() for f in dirs.rglob("*.conf"))
    }
    assert APP in {**asker._due(), **asker._known}
    assert remove_file(site, dirs).status_code == 303
    assert APP not in asker._due()


def test_its_check_address_goes_too(site, dirs):
    store = site.app.state.store
    keep_check_path(store, [APP], "/health")
    keep_check_path(store, [SHOP], "/ready")
    assert remove_file(site, dirs).status_code == 303
    assert check_paths(store) == {SHOP: "/ready"}


def test_a_site_that_is_added_again_is_a_site_again(site, dirs, policy):
    answered(site, APP, (5, 200))
    assert remove_file(site, dirs).status_code == 303
    (dirs / "extra" / "app.conf").write_text(SERVER.format(APP))
    assert f'data-site="{APP}"' in site.get("/dashboard").text
    row = re.search(r'data-manual="app.conf".*?</tr>', site.get("/sites").text, re.S)[0]
    assert "App offline" not in words(row) and "Own settings" in row


# settings without a site


def test_settings_without_a_site_are_below_the_sites(site):
    html = site.get("/sites").text
    fold = unused(html)
    assert "Settings without a site (2)" in words(fold)
    assert GONE in fold and "old.example.net" in fold and APP not in fold and "*.example.org" not in fold
    assert "nginx has no site of this name here" in words(fold)
    assert fold.count(">Remove</button>") == 2 and "Remove all" in fold
    assert f'data-host="{GONE}"' not in html.replace(fold, "") and f'data-host="{APP}/admin"' in html


def test_settings_without_a_site_have_no_state_and_are_no_problem(site):
    answered(site, GONE, (900, 502), (5, 502))
    assert "App offline" not in words(site.get("/sites").text)
    html = site.get("/dashboard").text
    assert f'data-site="{GONE}"' not in html and GONE not in html and f'data-site="{APP}"' in html


def test_nobody_is_told_about_settings_without_a_site(site):
    answered(site, GONE, (900, 502), (5, 502))
    answered(site, APP, (900, 502), (5, 502))
    found, _state = site.app.state.notifier._watcher.look(datetime.now(UTC))
    assert [m.sites for m in found if m.occasion == "site"] == [(APP,)]


def test_settings_without_a_site_are_removed_after_a_question(site, policy):
    answered(site, GONE, (900, 502), (5, 502))
    fold = unused(site.get("/sites").text)
    r = csrf_post(site, "/rules/unused/remove", fields(fold, "/rules/unused/remove"))
    assert r.status_code == 200 and "allow only the finding on /three" in words(r.text) and policy.read_text() == POLICY
    r = csrf_post(site, "/rules/unused/remove", fields(r.text, "/rules/unused/remove"))
    assert r.status_code == 303 and GONE not in rules(policy) and "gone-1" not in exceptions(policy)
    assert GONE not in stored(site.app.state.store) and "old.example.net" in rules(policy)


def test_all_settings_without_a_site_go_at_once(site, policy):
    sha = PolicyFile(str(policy), "").sha256()
    r = csrf_post(site, "/rules/unused/remove", {"host": [GONE, "old.example.net"], "sha256": sha})
    assert "2 names" in words(r.text)
    r = csrf_post(site, "/rules/unused/remove", fields(r.text, "/rules/unused/remove"))
    assert r.status_code == 303
    assert rules(policy) == ["Any", APP, f"{APP}/admin", SHOP, "*.example.org"]
    assert not unused(site.get(r.headers["location"]).text)


@pytest.mark.parametrize("host", [APP, "Any", "nobody.example.com", f"{APP}/admin", ""])
def test_settings_of_a_site_are_not_removed_there(site, policy, host):
    sha = PolicyFile(str(policy), "").sha256()
    r = csrf_post(site, "/rules/unused/remove", {"host": host, "sha256": sha, "confirmed": "1"})
    assert r.status_code == 400 and policy.read_text() == POLICY


def test_without_the_files_of_nginx_everything_stays_as_it_was(make_client, policy):
    policy.write_text(POLICY)
    html = make_client().get("/sites").text
    assert not unused(html) and f'data-host="{GONE}"' in html
    r = csrf_post(make_client(), "/rules/unused/remove", {"host": GONE, "confirmed": "1"})
    assert r.status_code == 404 and policy.read_text() == POLICY


def test_a_site_of_a_pattern_in_nginx_is_a_site(site, dirs):
    (dirs / "extra" / "rx.conf").write_text(SERVER.format(r"~^gone\.example\.com$"))
    (dirs / "extra" / "net.conf").write_text(SERVER.format("*.example.net"))
    assert not unused(site.get("/sites").text)
