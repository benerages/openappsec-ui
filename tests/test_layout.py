"""How the modules depend on each other."""

import re
from pathlib import Path

WEB = Path(__file__).parent.parent / "src" / "oas_waf_control" / "web"


def test_route_modules_do_not_import_each_other():
    """Helpers that several pages share live in modules without routes (common, policy_writes,
    exception_views, sites_view, ...), so a route module never imports another one."""
    found = [
        f"{path.name}: {line.strip()}"
        for path in sorted(WEB.glob("routes_*.py"))
        for line in path.read_text(encoding="utf-8").splitlines()
        if re.match(r"\s*(from \.routes_|from \. import routes_|from oas_waf_control\.web\.routes_)", line)
    ]
    assert not found
