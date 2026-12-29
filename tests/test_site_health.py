"""Whether a site runs, as far as the answers in its access log say so."""

from datetime import UTC, datetime, timedelta

import pytest

from oas_waf_control.config import Settings
from oas_waf_control.db import Store
from oas_waf_control.protection_state import EXAMINED, NOT_EXAMINED, UNKNOWN, SiteState
from oas_waf_control.site_health import PREFIX, Answers, health, stored
from oas_waf_control.traffic import AccessLogFollower

NOW = datetime(2026, 12, 15, 12, tzinfo=UTC)
YES = SiteState(EXAMINED)


def answers(*items):
    """(seconds before NOW, status), the oldest first."""
    found = Answers()
    for ago, status in items:
        found.add(NOW - timedelta(seconds=ago), status)
    return found


def judged(*items, examined=YES, **kw):
    return health(answers(*items), examined, NOW, **kw)


@pytest.mark.parametrize("status", [200, 204, 206, 302, 304, 401, 404, 405, 500, 501])
def test_any_answer_of_the_service_counts_also_an_error_of_its_own_and_a_sign_in(status):
    h = judged((20, status))
    assert (h.level, h.label) == ("ok", "Running")
    assert [m.state for m in h.marks] == ["ok", "ok", "ok"]


def test_without_a_visitor_nothing_is_claimed():
    h = judged()
    assert (h.level, h.label) == ("unknown", "Not known yet")
    assert "No visitor" in h.why and h.since is None
    assert [m.state for m in h.marks] == ["unknown", "unknown", "ok"]


@pytest.mark.parametrize("status", [502, 503, 504])
def test_the_service_is_not_reachable(status):
    h = judged((600, 200), (90, status), (45, status), (5, status))
    assert (h.level, h.label) == ("bad", "Service not reachable")
    assert h.since == NOW - timedelta(seconds=90)
    assert str(status) in h.why and h.todo
    assert [m.state for m in h.marks] == ["ok", "bad", "ok"]


def test_a_short_stop_changes_nothing():
    assert judged((60, 200), (20, 502), (10, 502)).level == "ok"
    assert judged((60, 200), (30, 502), (10, 502)).level == "bad"


def test_one_error_alone_is_a_warning_and_no_outage():
    h = judged((300, 200), (60, 502))
    assert (h.level, h.label) == ("warn", "Last answer was an error")


def test_an_answer_ends_an_outage_and_says_since_when_it_runs():
    h = judged((900, 200), (800, 502), (700, 502), (400, 200), (10, 200))
    assert h.level == "ok" and h.since == NOW - timedelta(seconds=400)


def test_a_single_error_does_not_restart_the_clock():
    h = judged((900, 200), (800, 502), (795, 200), (10, 200))
    assert h.since == NOW - timedelta(seconds=900)


def test_some_failures_among_answers_are_a_warning():
    ok = [(200 - n, 200) for n in range(40)]
    h = judged(*ok, (150, 504), (140, 504), (130, 504), (5, 200))
    assert (h.level, h.label) == ("warn", "Some requests fail")
    assert "3 of" in h.why


def test_one_failure_among_many_answers_is_none():
    assert judged(*[(200 - n, 200) for n in range(40)], (120, 504), (5, 200)).level == "ok"


def test_nearly_every_request_fails_although_one_got_an_answer():
    h = judged(*[(200 - 2 * n, 502) for n in range(40)], (20, 404), (15, 502), (14, 502), (13, 502))
    assert (h.level, h.label) == ("bad", "Service not reachable")


@pytest.mark.parametrize("status", [301, 308, 400, 403, 408, 413, 429, 444, 499])
def test_what_nginx_can_answer_alone_says_nothing_about_the_service(status):
    h = judged((20, status))
    assert h.level == "unknown"
    assert [m.state for m in h.marks] == ["ok", "unknown", "ok"]
    assert judged((90, 502), (45, 502), (5, status)).level == "bad"  # and does not end an outage


def test_an_old_answer_is_not_an_answer_of_now():
    h = judged((3 * 3600, 200))
    assert h.level == "unknown" and "3 hours ago" in h.why
    h = judged((3 * 3600 + 60, 502), (3 * 3600, 502))
    assert h.level == "warn" and h.label == "Last answer was an error"


def test_a_running_site_that_is_not_examined_is_yellow():
    h = judged((20, 200), examined=SiteState(NOT_EXAMINED, "switched off in nginx (waf off;)"))
    assert (h.level, h.label) == ("warn", "Not examined")
    assert "waf off" in h.why
    assert [m.state for m in h.marks] == ["ok", "ok", "bad"]


def test_control_itself_is_never_examined_and_still_green():
    h = judged((20, 200), examined=SiteState(NOT_EXAMINED, "itself"), own=True)
    assert (h.level, h.label) == ("ok", "Running")
    assert h.marks[2].state == "off"


def test_an_outage_comes_before_not_examined():
    h = judged((90, 502), (5, 502), examined=SiteState(NOT_EXAMINED, "x"))
    assert h.label == "Service not reachable"


@pytest.mark.parametrize("examined", [SiteState(UNKNOWN, "no new numbers"), None])
def test_a_running_site_is_not_green_while_nobody_knows_whether_it_is_examined(examined):
    h = judged((20, 200), examined=examined)
    assert (h.key, h.level, h.label) == ("unknown", "unknown", "Running, but not known whether examined")
    assert "not known whether requests are examined" in h.why
    assert [m.state for m in h.marks] == ["ok", "ok", "unknown"]


def test_a_quick_restart_is_not_called_unreachable_once_the_service_answers_again():
    h = judged((200, 200), *[(120 - n, 502) for n in range(20)], (60, 200), (30, 200), (5, 200))
    assert (h.level, h.label) == ("warn", "Some requests fail")
    assert "20 of 24" in h.why and "The last one was not" in h.why and "within 5 minutes" in h.why


def test_error_pages_because_the_agent_is_away_are_not_blamed_on_the_service():
    away = SiteState(NOT_EXAMINED, "OAS WAF is stopped")
    h = judged((90, 503), (5, 503), examined=away, closed=True)
    assert (h.level, h.label) == ("bad", "Visitors get an error page")
    assert "OAS WAF" in h.why and h.marks[1].state == "unknown"
    assert judged((90, 502), (5, 502), examined=away, closed=True).label == "Service not reachable"


def test_without_a_log_it_says_how_to_get_one():
    h = judged(log=False)
    assert h.level == "unknown" and "access log" in h.why and h.todo


def test_a_log_that_cannot_be_read_makes_everything_unknown():
    h = judged((20, 200), reading=False)
    assert h.level == "unknown" and h.marks[0].state == h.marks[1].state == "unknown"


def test_what_is_kept_comes_back_and_damage_counts_as_nothing():
    found = answers((900, 200), (800, 502), (700, 502), (400, 200), (10, 504))
    assert Answers.load(found.dump()) == found
    for text in ("", "{", "[]", '{"a": 5}', '{"minutes": {"x": 1}}', '{"last": "no"}', '{"minutes": [[1]]}', "null"):
        assert Answers.load(text) == Answers()


def test_lines_out_of_order_do_not_turn_the_state():
    """nginx writes a line when a request ends, so a slow 504 comes after quicker answers, with a time of now; but the
    clock of a host can be set back."""
    found = answers((10, 200), (4000, 502), (3900, 502))
    assert health(found, YES, NOW).level == "ok"


def test_the_future_is_not_believed():
    found = Answers()
    found.add(NOW + timedelta(days=2), 200)
    assert health(found, YES, NOW).level == "unknown"


# --- from the log ---------------------------------------------------------------------------------


def line(ago=5, status=200):
    when = (NOW - timedelta(seconds=ago)).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'203.0.113.9 - - [{when}] "GET / HTTP/1.1" {status} 1 "-" "-"\n'


@pytest.fixture
def logs(tmp_path):
    (tmp_path / "logs").mkdir()
    return tmp_path / "logs"


@pytest.fixture
def follower(tmp_path, logs):
    store = Store(str(tmp_path / "t.db"))
    yield AccessLogFollower(
        Settings(base_url="https://ui.example.com", nginx_log_dir=str(logs)), store, now=lambda: NOW
    )
    store.close()


def test_the_follower_notes_the_answers_of_each_site(follower, logs):
    (logs / "a.example.com.access.log").write_text(line(90, 502) + line(20, 502))
    (logs / "b.example.com.access.log").write_text(line())
    follower.poll_once()
    found = stored(follower.store)
    assert health(found["a.example.com"], YES, NOW).label == "Service not reachable"
    assert health(found["b.example.com"], YES, NOW).label == "Running"
    with (logs / "a.example.com.access.log").open("a") as fh:
        fh.write(line(1, 200))
    follower.poll_once()
    assert health(stored(follower.store)["a.example.com"], YES, NOW).label == "Running"


def test_after_an_update_the_end_of_the_log_says_how_it_is(follower, logs):
    """The version before counted these lines and noted nothing about the answers."""
    (logs / "a.example.com.access.log").write_text(line(300) * 2000 + line(20))
    follower.poll_once()
    follower.store.set_state(PREFIX + "a.example.com", "")
    before = follower.store.traffic_summary(NOW - timedelta(days=1))
    follower.poll_once()
    assert health(stored(follower.store)["a.example.com"], YES, NOW).label == "Running"
    assert follower.store.traffic_summary(NOW - timedelta(days=1)) == before


def test_an_outage_that_is_over_leaves_no_warning():
    """Its failures are still among the answers of the last minutes, but the service is back."""
    a = Answers()
    for second in range(60):
        a.add(NOW - timedelta(seconds=70 - second), 502)
    a.add(NOW - timedelta(seconds=5), 200)
    found = health(a, SiteState(EXAMINED), NOW)
    assert found.label == "Running" and found.since == NOW - timedelta(seconds=5)


def test_a_closed_site_is_named_with_the_first_refusal():
    away = SiteState(NOT_EXAMINED, "OAS WAF is stopped")
    assert judged((60, 200), (5, 503), examined=away, closed=True).label == "Visitors get an error page"
    assert judged((60, 200), (5, 502), examined=away, closed=True).label != "Visitors get an error page"
