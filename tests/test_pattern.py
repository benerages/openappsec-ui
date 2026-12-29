import pytest

from oas_waf_ui.pattern import problem
from oas_waf_ui.service_exception import url_pattern

# what oas-agent takes, see "Patterns" in docs/behaviour/exceptions.md of its repository
GOOD = [
    r"^/search\.php$",
    r"^/a/[^/]+/edit$",
    r"(?i)^app\.example\.com\.?(:[0-9]*)?$",
    r"/a/{id}",
    r"[^[]+",
    r"[a&&b]",
    r"[\w-.]+",
    r"[a-z0-9_-]{2,}",
    r"a++b*+c?+d{2}+",
    r"(?:a|b)(?P<name>c)\x41\t\d\pL",
    r"[]a]",
    r"[^]a]",
    r"[[:alpha:]]+",
    r"a\-b\/c\"d",
    r"^[-\d]+$",
    url_pattern("/{owner}/{repo}/_edit/{path*}", False),
]
BAD = [
    (r"^/(?!admin).*$", "looks ahead"),
    (r"(?=a)a", "looks ahead"),
    (r"(?<!a)b", "looks ahead"),
    (r"(?>a+)b", "(?:"),
    (r"(a)\1", "refers to a group"),
    (r"(?P<x>a)(?P=x)", "(?P="),
    (r"a{,3}", "{0,3}"),
    (r"a\Z", r"\Z"),
    (r"\Qa.b\E", r"\Q"),
    (r"[a-\d]", "range"),
    (r"(?#note)a", "(?#"),
    (r"[^/]{5000}", "1000"),
    ("a" * 5000, "long"),
    # the text of the UI for a plain path counts only in its place
    (url_pattern("/a/{x}", True) + "|b", "looks ahead"),
    ("/x" + url_pattern("/a/{x}", True), "looks ahead"),
]


@pytest.mark.parametrize("pattern", GOOD)
def test_a_pattern_that_the_agent_takes(pattern):
    assert problem(pattern) == ""


@pytest.mark.parametrize(("pattern", "said"), BAD)
def test_a_pattern_that_the_agent_refuses(pattern, said):
    assert said in problem(pattern)
