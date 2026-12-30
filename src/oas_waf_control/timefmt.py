"""Time formatting helpers."""

from datetime import UTC, datetime
from zoneinfo import ZoneInfo


def parse_agent_time(value: str) -> datetime | None:
    """Parse the agent's eventTime (UTC, no zone suffix)."""
    if not value:  # also what a template does not know
        return None
    try:
        dt = datetime.fromisoformat(value.rstrip("Z"))
    except ValueError:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def fmt_agent_time(value: str, tz: str) -> str:
    dt = parse_agent_time(value)
    if dt is None:
        return value or ""
    return dt.astimezone(ZoneInfo(tz)).strftime("%d.%m.%Y %H:%M:%S")


_AGENT_FMT = "%Y-%m-%dT%H:%M:%S.%f"


def to_agent_ts(dt: datetime) -> str:
    """Format an aware datetime like the agent's eventTime (UTC, milliseconds)."""
    return dt.astimezone(UTC).strftime(_AGENT_FMT)[:-3]


def normalize_ts(value: str) -> str:
    """Convert an RFC 3339 timestamp (any precision/offset) to agent format, '' if invalid."""
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    head, sep, rest = text.partition(".")
    if sep:
        digits = ""
        while rest and rest[0].isdigit():
            digits, rest = digits + rest[0], rest[1:]
        text = f"{head}.{(digits + '000000')[:6]}{rest}"
    try:
        dt = datetime.fromisoformat(text)
        return to_agent_ts(dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC))
    except (ValueError, OverflowError):  # an offset can lead out of the years there are
        return ""
