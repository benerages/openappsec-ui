"""Time formatting helpers."""

from datetime import UTC, datetime
from zoneinfo import ZoneInfo


def parse_agent_time(value: str) -> datetime | None:
    """Parse the agent's eventTime (UTC, no zone suffix)."""
    try:
        dt = datetime.fromisoformat(value.rstrip("Z"))
    except ValueError:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def fmt_agent_time(value: str, tz: str) -> str:
    dt = parse_agent_time(value)
    if dt is None:
        return value
    return dt.astimezone(ZoneInfo(tz)).strftime("%d.%m.%Y %H:%M:%S")
