from oas_waf_control.timefmt import fmt_agent_time


def test_agent_time_utc_to_zurich():
    assert fmt_agent_time("2026-12-13T21:44:34.718", "Europe/Zurich") == "13.12.2026 22:44:34"


def test_agent_time_summer():
    assert fmt_agent_time("2026-07-01T10:00:00", "Europe/Zurich") == "01.07.2026 12:00:00"


def test_invalid_time_returned_unchanged():
    assert fmt_agent_time("garbage", "Europe/Zurich") == "garbage"
    assert fmt_agent_time("", "Europe/Zurich") == ""


def test_normalize_ts_variants():
    from oas_waf_control.timefmt import normalize_ts

    assert normalize_ts("2026-12-13T22:44:07.123456789+01:00") == "2026-12-13T21:44:07.123"
    assert normalize_ts("2026-12-13T21:44:07Z") == "2026-12-13T21:44:07.000"
    assert normalize_ts("2026-12-13T21:44:34.718") == "2026-12-13T21:44:34.718"
    assert normalize_ts("nonsense") == ""


def test_to_agent_ts():
    from datetime import UTC, datetime

    from oas_waf_control.timefmt import to_agent_ts

    assert to_agent_ts(datetime(2026, 12, 13, 21, 44, 7, 5000, tzinfo=UTC)) == "2026-12-13T21:44:07.005"
