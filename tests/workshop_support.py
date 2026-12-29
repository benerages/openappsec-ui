"""Events of a site with visitors, scanners and somebody who wants an exception, for the tests of the workshop."""

import itertools
from datetime import UTC, datetime, timedelta

from oas_waf_control.policy import PolicyFile
from oas_waf_control.timefmt import to_agent_ts
from oas_waf_control.workshop import look
from support import ev, insert_event

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
BLOG, SHOP = "blog.example.com", "shop.example.com"
POLICY = """apiVersion: v1beta1
policies:
  default: {mode: detect-learn, practices: [web], triggers: [log]}
  specific-rules:
    - {host: blog.example.com, mode: detect-learn, practices: [web], triggers: [log]}
    - {host: shop.example.com, mode: prevent-learn, practices: [web], triggers: [log]}
practices:
  - name: web
    web-attacks: {override-mode: as-top-level, minimum-confidence: high}
log-triggers:
  - name: log
    appsec-logging: {detect-events: true, prevent-events: true}
"""
SENDERS = ("198.51.100.7", "203.0.113.20", "192.0.2.33")  # three networks
_numbers = itertools.count()


def write_policy(path, text=POLICY):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def flag(store, ip, days_ago, path="/notes/save", field="body", site=BLOG, minutes=0, **kw):
    """One event about a field, `days_ago` and three hours before NOW."""
    number = next(_numbers)
    values = {
        "event_time": to_agent_ts(NOW - timedelta(days=days_ago, hours=3, minutes=minutes)),
        "host": site,
        "http_host": site,
        "method": "POST",
        "path": path,
        "query": "",
        "source_ip": ip,
        "incident_type": "Cross Site Scripting",
        "severity": "High",
        "confidence": "High",
        "action": "Detect",
        "matched_location": "body",
        "matched_parameter": field,
        "matched_sample": "<b>a note</b>",
        "override": "None",
    }
    insert_event(store, f"2026-12-29T00:00:00.{number:09d}Z", f"w{number}", ev(**{**values, **kw}))


def again(store, senders=SENDERS, days=(1, 2, 3), **kw):
    """The same finding from each sender on each day."""
    for ip in senders:
        for day in days:
            flag(store, ip, day, **kw)


def seen(store, policy_path=None, now=NOW, sites=(BLOG, SHOP), **kw):
    exceptions = []
    if policy_path is not None:
        exceptions = PolicyFile(str(policy_path), str(policy_path.parent / "backups")).read().exceptions
    return look(store, set(sites), exceptions, now, **kw)
