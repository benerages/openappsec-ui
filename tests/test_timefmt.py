from openappsec_ui.timefmt import fmt_agent_time


def test_agent_time_utc_to_zurich():
    assert fmt_agent_time("2026-12-13T21:44:34.718", "Europe/Zurich") == "13.12.2026 22:44:34"


def test_agent_time_summer():
    assert fmt_agent_time("2026-07-01T10:00:00", "Europe/Zurich") == "01.07.2026 12:00:00"


def test_invalid_time_returned_unchanged():
    assert fmt_agent_time("garbage", "Europe/Zurich") == "garbage"
    assert fmt_agent_time("", "Europe/Zurich") == ""
