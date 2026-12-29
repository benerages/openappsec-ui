"""A site with visitors, scanners and somebody who wants an exception, for the tests of the workshop."""

import itertools
from datetime import UTC, datetime, timedelta

from oas_waf_control.policy import PolicyFile
from oas_waf_control.protection import ProtectionFile
from oas_waf_control.timefmt import to_agent_ts
from oas_waf_control.workshop import look
from support import ev, insert_event

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
BLOG = "blog.example.com"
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
VISITORS = ("198.51.100.7", "203.0.113.20", "192.0.2.33", "2001:db8:5:1::9")  # four networks
_numbers = itertools.count()


def write_policy(path, text=POLICY):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def visit(store, ip, days_ago, ok=12, refused=0, site=BLOG, hour=9):
    """Requests in the access log of the site."""
    day = (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%d")
    store.add_traffic({(f"{day}T{hour:02d}", site, ip): (ok + refused, refused, 0)}, {})


def flag(store, ip, days_ago, path="/notes/save", field="body", site=BLOG, minutes=0, **kw):
    """An event about a field."""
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


def ordinary_use(store, senders=VISITORS, days=(1, 2, 3), **kw):
    """Visitors who come back and send the same kind of note."""
    for ip in senders:
        for day in days:
            visit(store, ip, day, site=kw.get("site", BLOG))
            flag(store, ip, day, **kw)


def seen(store, policy_path, now=NOW, sites=(BLOG, "shop.example.com")):
    file = PolicyFile(str(policy_path), str(policy_path.parent / "backups"))
    return look(store, file.read(), ProtectionFile(file).read(), {name: name for name in sites}, now)
