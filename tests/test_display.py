import pytest

from openappsec_ui.web.display import attack_types, short_path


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


@pytest.mark.parametrize("text, expected", [
    ("SQL Injection", ["SQL Injection"]),
    ("A, B", ["A", "B"]),
    ("A,B,", ["A", "B"]),
    ("", []),
    (" , ", []),
])
def test_attack_types_splits_and_drops_empty(text, expected):
    assert attack_types(text) == expected
