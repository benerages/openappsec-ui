import pytest

from oas_waf_control.attack_names import attack_types
from oas_waf_control.web.display import learning, readable, short_path


def test_short_path_unchanged_when_short():
    assert short_path("/search", 60) == "/search"


def test_short_path_keeps_start_and_end():
    path = "/Clustered0509/homelab/_edit/main/npmrb/nginx/.env"
    out = short_path(path, 40)
    assert out.startswith("/Clustered0509/homelab/…/") and out.endswith("/nginx/.env")
    assert len(out) <= 40


@pytest.mark.parametrize("path", ["x" * 100, "/" + "y" * 100, "/a/" + "b" * 100, "/a/b/" + "c" * 100])
def test_short_path_cuts_one_huge_segment(path):
    out = short_path(path, 30)
    assert len(out) <= 31 and out.endswith("…") and path.startswith(out[:-1])


@pytest.mark.parametrize(
    "text, expected",
    [
        ("SQL Injection", ["SQL Injection"]),
        ("A, B", ["A", "B"]),
        ("A,B,", ["A", "B"]),
        ("", []),
        (" , ", []),
    ],
)
def test_attack_types_splits_and_drops_empty(text, expected):
    assert attack_types(text) == expected


@pytest.mark.parametrize(
    "pattern, text",
    [
        (r"^/search\.php$", "/search.php"),
        ("^id$", "id"),
        ("id", "id"),
        ("^$", "^$"),
        (r"^/org/[^/]+/_edit$", r"^/org/[^/]+/_edit$"),
        (r"^\d+$", r"^\d+$"),
        (r"^cost\$", r"^cost\$"),
        (r"^a\\b$", r"a\b"),
        ("^/a", "^/a"),
    ],
)
def test_readable_patterns(pattern, text):
    assert readable(pattern) == text


def test_learning_levels():
    assert learning(None) is None
    assert learning({"readinessDisplayName": "High School", "recommendationDisplayName": "Keep learning"}) == {
        "level": 3,
        "name": "High School",
        "tip": "",
        "advice": "Keep learning",
        "advice_tip": "",
    }
    assert learning({"readiness": "Something new"})["level"] == 0


def test_readable_host_of_a_block():
    assert readable(r"(?i)^app\.example\.com\.?(:[0-9]*)?$") == "app.example.com"
    assert readable(r"(?i)^(a|b)\.?(:[0-9]*)?$") == r"(?i)^(a|b)\.?(:[0-9]*)?$"
