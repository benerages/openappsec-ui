import difflib
import os
import shutil
import stat
from pathlib import Path

import pytest
from ruamel.yaml import YAML, YAMLError

from oas_waf_control.policy import MODES, PolicyConflict, PolicyException, PolicyFile, PolicyInvalid

FIXTURE = Path(__file__).parent / "fixtures" / "local_policy.yaml"


@pytest.fixture
def pf(tmp_path):
    d = tmp_path / "appsec"
    d.mkdir()
    shutil.copy(FIXTURE, d / "local_policy.yaml")
    return PolicyFile(str(d / "local_policy.yaml"), str(tmp_path / "backups"))


def changed_lines(old: str, new: str) -> list[str]:
    return [
        line
        for line in difflib.unified_diff(old.splitlines(), new.splitlines(), lineterm="", n=0)
        if line[:1] in "+-" and line[:3] not in ("+++", "---")
    ]


def exc(name="ui-test", action="accept", **conditions):
    return PolicyException(
        name=name, action=action, comment="false positive", conditions=conditions or {"url": ["^/search$"]}, hosts=[]
    )


def test_modes_labels():
    assert MODES == {
        "prevent-learn": "Block attacks",
        "detect-learn": "Watch only",
        "prevent": "Block attacks",
        "detect": "Watch only",
        "inactive": "Off",
    }


def test_roundtrip_identity(pf):
    assert pf.render(pf.load_document()) == FIXTURE.read_text()


def test_rules_include_default_first(pf):
    s = pf.read()
    assert s.rules[0].host == "Any" and s.rules[0].mode == "detect-learn"
    assert [r.host for r in s.rules][1:] == ["app.example.com", "shop.example.com", "intern.example.com"]
    assert len(s.sha256) == 64 and s.exceptions == []


def test_change_touches_only_target_lines(pf):
    old = Path(pf.path).read_text()
    pf.set_mode("shop.example.com", "prevent-learn", pf.read().sha256)
    new = Path(pf.path).read_text()
    assert changed_lines(old, new) == ["-      mode: detect-learn", "+      mode: prevent-learn"]
    assert new.splitlines()[old.splitlines().index('    - host: "shop.example.com"') + 1] == "      mode: prevent-learn"
    assert {r.host: r.mode for r in pf.read().rules}["shop.example.com"] == "prevent-learn"


def test_set_default_mode(pf):
    pf.set_mode("Any", "prevent", pf.read().sha256)
    assert pf.read().rules[0].mode == "prevent"


def test_conflict(pf):
    with pytest.raises(PolicyConflict):
        pf.set_mode("app.example.com", "detect", "0" * 64)


def test_invalid_mode_and_host(pf):
    with pytest.raises(PolicyInvalid):
        pf.set_mode("app.example.com", "block", pf.read().sha256)
    with pytest.raises(PolicyInvalid):
        pf.set_mode("nope.example.com", "detect", pf.read().sha256)


def test_add_and_remove_exception(pf):
    old = Path(pf.path).read_text()
    pf.add_exception("shop.example.com", exc(), pf.read().sha256)
    s = pf.read()
    assert [(e.name, e.action, e.comment, e.conditions, e.hosts) for e in s.exceptions] == [
        ("ui-test", "accept", "false positive", {"url": ["^/search$"]}, ["shop.example.com"])
    ]
    assert {r.host: r.exceptions for r in s.rules}["shop.example.com"] == ["ui-test"]
    new = Path(pf.path).read_text()
    # only additions, and the comment before the next rule stays in place
    assert all(line.startswith("+") for line in changed_lines(old, new))
    lines = new.splitlines()
    i = lines.index("      exceptions: [ui-test]")
    assert lines[i - 1] == "      custom-response: appsec-default-web-user-response"
    assert lines[i + 1 : i + 4] == ["", "    # --- internal only ---", '    - host: "intern.example.com"']
    doc = YAML(typ="safe").load(new)
    assert doc["exceptions"] == [
        {"name": "ui-test", "action": "accept", "comment": "false positive", "url": ["^/search$"]}
    ]

    pf.remove_exception("ui-test", pf.read().sha256)
    assert Path(pf.path).read_text() == old


def test_add_exception_to_default_for_any(pf):
    pf.add_exception("Any", exc(name="ui-any"), pf.read().sha256)
    assert pf.read().rules[0].exceptions == ["ui-any"]
    assert YAML(typ="safe").load(Path(pf.path).read_text())["policies"]["default"]["exceptions"] == ["ui-any"]


def test_second_exception_same_host(pf):
    pf.add_exception("app.example.com", exc(name="ui-a"), pf.read().sha256)
    pf.add_exception("app.example.com", exc(name="ui-b", paramName=["^id$"]), pf.read().sha256)
    assert {r.host: r.exceptions for r in pf.read().rules}["app.example.com"] == ["ui-a", "ui-b"]


def test_duplicate_name_and_bad_action(pf):
    pf.add_exception("app.example.com", exc(name="ui-a"), pf.read().sha256)
    with pytest.raises(PolicyInvalid):
        pf.add_exception("shop.example.com", exc(name="ui-a"), pf.read().sha256)
    with pytest.raises(PolicyInvalid):
        pf.add_exception("shop.example.com", exc(name="ui-b", action="allow"), pf.read().sha256)
    with pytest.raises(PolicyInvalid):
        pf.add_exception("shop.example.com", PolicyException("ui-c", "accept", "", {}, []), pf.read().sha256)


def test_remove_unknown(pf):
    with pytest.raises(PolicyInvalid):
        pf.remove_exception("missing", pf.read().sha256)


def test_handwritten_exception_listed(pf):
    text = (
        Path(pf.path)
        .read_text()
        .replace(
            "      custom-response: appsec-default-web-user-response\n\n    # --- internal",
            "      custom-response: appsec-default-web-user-response\n      exceptions:\n        - manual-1\n\n    # --- internal",
        )
    )
    text += "\nexceptions:\n  - name: manual-1\n    action: skip\n    sourceIp: 192.0.2.5\n"
    Path(pf.path).write_text(text)
    e = pf.read().exceptions[0]
    assert (e.name, e.action, e.conditions, e.hosts) == (
        "manual-1",
        "skip",
        {"sourceIp": ["192.0.2.5"]},
        ["shop.example.com"],
    )
    pf.remove_exception("manual-1", pf.read().sha256)
    assert "manual-1" not in Path(pf.path).read_text()


def test_backup_rotation(pf, tmp_path):
    for i in range(32):
        pf.set_mode("app.example.com", "detect" if i % 2 else "prevent", pf.read().sha256)
    backups = sorted(os.listdir(tmp_path / "backups"))
    assert len(backups) == 30 and all(b.startswith("local_policy.yaml.") for b in backups)
    assert not any(n.startswith(".") for n in os.listdir(Path(pf.path).parent))


def test_backup_holds_previous_content(pf, tmp_path):
    before = Path(pf.path).read_text()
    pf.set_mode("app.example.com", "prevent", pf.read().sha256)
    (backup,) = os.listdir(tmp_path / "backups")
    assert (tmp_path / "backups" / backup).read_text() == before


def test_file_mode_0644(pf):
    os.chmod(pf.path, 0o600)
    pf.set_mode("app.example.com", "prevent", pf.read().sha256)
    assert stat.S_IMODE(os.stat(pf.path).st_mode) == 0o644


def test_restore_backup(pf, tmp_path):
    before = Path(pf.path).read_text()
    pf.set_mode("app.example.com", "prevent", pf.read().sha256)
    (name,) = pf.backups()
    pf.restore(name, pf.read().sha256)
    assert Path(pf.path).read_text() == before
    with pytest.raises(PolicyInvalid):
        pf.restore("../etc/passwd", pf.read().sha256)


def test_sha256_matches_read_and_works_on_broken_yaml(pf):
    assert pf.sha256() == pf.read().sha256
    with open(pf.path, "a", encoding="utf-8") as fh:
        fh.write("broken: [unclosed\n")
    with pytest.raises(YAMLError):
        pf.read()
    assert len(pf.sha256()) == 64


def test_preview_exception_is_a_diff_and_writes_nothing(pf):
    before = Path(pf.path).read_text(encoding="utf-8")
    x = exc("ui-preview", url=["^/search$"])
    diff = pf.preview_exception("app.example.com", x)
    assert Path(pf.path).read_text(encoding="utf-8") == before
    assert pf.backups() == []
    added = [line for line in diff.splitlines() if line.startswith("+") and not line.startswith("+++")]
    assert "+  - name: ui-preview" in added
    assert any("exceptions: [ui-preview]" in line for line in added)
    assert not any(line.startswith("-") and not line.startswith("---") for line in diff.splitlines())


def test_preview_exception_validates(pf):
    with pytest.raises(PolicyInvalid):
        pf.preview_exception("nope.example.com", exc("ui-x", url=["/"]))


# --- update_exception -----------------------------------------------------------------------
def with_two(pf):
    pf.add_exception("app.example.com", exc("first", url=["^/a$"], paramName=["^id$"]), pf.read().sha256)
    pf.add_exception("app.example.com", exc("second", url=["^/b$"]), pf.read().sha256)


def test_update_changes_values_action_comment(pf):
    with_two(pf)
    pf.update_exception("first", "suppressLog", "x", {"url": ["^/api/.*$"], "paramName": ["^id$"]}, pf.read().sha256)
    e = next(e for e in pf.read().exceptions if e.name == "first")
    assert (e.action, e.comment, e.conditions, e.hosts) == (
        "suppressLog",
        "x",
        {"url": ["^/api/.*$"], "paramName": ["^id$"]},
        ["app.example.com"],
    )


def test_update_keeps_position(pf):
    with_two(pf)
    pf.update_exception("first", "accept", "c", {"url": ["^/z$"]}, pf.read().sha256)
    assert [e.name for e in pf.read().exceptions] == ["first", "second"]


def test_update_removes_and_adds_keys(pf):
    with_two(pf)
    pf.update_exception(
        "first", "accept", "false positive", {"url": ["^/a$"], "sourceIp": ["192.0.2.0/24"]}, pf.read().sha256
    )
    e = pf.read().exceptions[0]
    assert e.conditions == {"url": ["^/a$"], "sourceIp": ["192.0.2.0/24"]}


def test_update_comment_added_after_action_and_removed(pf):
    with_two(pf)
    pf.update_exception("first", "accept", "", {"url": ["^/a$"], "paramName": ["^id$"]}, pf.read().sha256)
    text = Path(pf.path).read_text()
    assert "  - name: first\n    action: accept\n    url:" in text
    assert pf.read().exceptions[0].comment == ""
    pf.update_exception("first", "accept", "back", {"url": ["^/a$"], "paramName": ["^id$"]}, pf.read().sha256)
    assert "  - name: first\n    action: accept\n    comment: back\n" in Path(pf.path).read_text()


def test_update_noop_does_not_write(pf, tmp_path):
    with_two(pf)
    backups = len(os.listdir(tmp_path / "backups"))
    sha = pf.read().sha256
    assert (
        pf.update_exception("first", "accept", "false positive", {"url": ["^/a$"], "paramName": ["^id$"]}, sha) == sha
    )
    assert len(os.listdir(tmp_path / "backups")) == backups


def test_update_keeps_following_comment(pf):
    with_two(pf)
    text = Path(pf.path).read_text().replace("  - name: second\n", "\n  # --- next ---\n  - name: second\n")
    Path(pf.path).write_text(text)
    pf.update_exception(
        "first", "accept", "false positive", {"url": ["^/a$"], "paramName": ["^id2$"]}, pf.read().sha256
    )
    new = Path(pf.path).read_text()
    assert "\n  # --- next ---\n  - name: second\n" in new
    assert "^id2$" in new
    pf.update_exception("first", "accept", "false positive", {"url": ["^/a$"]}, pf.read().sha256)
    new = Path(pf.path).read_text()
    assert "\n  # --- next ---\n  - name: second\n" in new
    pf.update_exception("first", "accept", "false positive", {"url": ["^/a$"], "hostName": ["^x$"]}, pf.read().sha256)
    new = Path(pf.path).read_text()
    assert "\n  # --- next ---\n  - name: second\n" in new
    assert pf.read().exceptions[0].conditions == {"url": ["^/a$"], "hostName": ["^x$"]}


def test_update_unknown_name_invalid(pf):
    with pytest.raises(PolicyInvalid, match="no exception named"):
        pf.update_exception("nope", "accept", "", {"url": ["^/a$"]}, pf.read().sha256)


def test_update_requires_condition_and_valid_action(pf):
    with_two(pf)
    with pytest.raises(PolicyInvalid):
        pf.update_exception("first", "accept", "", {"url": []}, pf.read().sha256)
    with pytest.raises(PolicyInvalid):
        pf.update_exception("first", "allow", "", {"url": ["^/a$"]}, pf.read().sha256)
    with pytest.raises(PolicyInvalid):
        pf.update_exception("first", "accept", "", {"name": ["x"]}, pf.read().sha256)


def test_update_conflict(pf):
    with_two(pf)
    with pytest.raises(PolicyConflict):
        pf.update_exception("first", "accept", "", {"url": ["^/a$"]}, "0" * 64)


def test_preview_update_writes_nothing(pf):
    with_two(pf)
    before = Path(pf.path).read_text()
    diff = pf.preview_update("first", "suppressLog", "false positive", {"url": ["^/a$"], "paramName": ["^id$"]})
    assert "-    action: accept" in diff and "+    action: suppressLog" in diff
    assert Path(pf.path).read_text() == before


LIST_WITH_COMMENTS = """
exceptions:
  - name: by-hand
    action: accept
    url:
      - '^/a$'  # keep-a
      - '^/b$'  # keep-b
      - '^/c$'  # keep-c

    # --- after the list ---
"""


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        (
            ["^/a$", "^/x$", "^/c$"],
            ["      - '^/a$'  # keep-a", "      - '^/x$'  # keep-b", "      - '^/c$'  # keep-c"],
        ),
        (["^/b$", "^/c$"], ["      - '^/b$'  # keep-b", "      - '^/c$'  # keep-c"]),
        (["^/a$", "^/b$"], ["      - '^/a$'  # keep-a", "      - '^/b$'  # keep-b"]),
        (
            ["^/a$", "^/b$", "^/c$", "^/d$"],
            ["      - '^/a$'  # keep-a", "      - '^/b$'  # keep-b", "      - '^/c$'  # keep-c", "      - ^/d$"],
        ),
    ],
)
def test_update_edits_list_in_place(pf, values, expected):
    Path(pf.path).write_text(Path(pf.path).read_text() + LIST_WITH_COMMENTS, newline="\n")
    pf.update_exception("by-hand", "accept", "", {"url": values}, pf.read().sha256)
    lines = Path(pf.path).read_text().split("    url:\n")[1].splitlines()
    assert lines[: len(expected)] == expected
    assert lines[len(expected) : len(expected) + 2] == ["", "    # --- after the list ---"]
    assert pf.read().exceptions[0].conditions == {"url": values}


SHARED_LIST = """
exceptions:
  - name: first
    action: accept
    url: &u
      - '^/old$'  # keep-old
      - '^/keep$'
  - name: second
    action: accept
    url: *u
"""


def test_update_does_not_change_a_list_shared_by_alias(pf):
    Path(pf.path).write_text(Path(pf.path).read_text() + SHARED_LIST, newline="\n")
    pf.update_exception("first", "accept", "", {"url": ["^/new$", "^/keep$"]}, pf.read().sha256)
    conditions = {e.name: e.conditions for e in pf.read().exceptions}
    assert conditions == {"first": {"url": ["^/new$", "^/keep$"]}, "second": {"url": ["^/old$", "^/keep$"]}}
    pf.update_exception("second", "accept", "", {"url": ["^/other$"]}, pf.read().sha256)
    conditions = {e.name: e.conditions for e in pf.read().exceptions}
    assert conditions == {"first": {"url": ["^/new$", "^/keep$"]}, "second": {"url": ["^/other$"]}}


def test_new_exception_keeps_a_single_name_written_without_a_list(pf):
    """`exceptions: manual-1` (one name, no list) is read as a list of one; adding an exception must
    keep it in force instead of replacing it."""
    text = (
        Path(pf.path)
        .read_text()
        .replace(
            "      custom-response: appsec-default-web-user-response\n\n    # --- internal",
            "      custom-response: appsec-default-web-user-response\n      exceptions: manual-1\n\n    # --- internal",
        )
    )
    text += "\nexceptions:\n  - name: manual-1\n    action: skip\n    sourceIp: 192.0.2.5\n"
    Path(pf.path).write_text(text)
    assert pf.read().exceptions[0].hosts == ["shop.example.com"]
    pf.add_exception("shop.example.com", exc(), pf.read().sha256)
    hosts = {e.name: e.hosts for e in pf.read().exceptions}
    assert hosts == {"manual-1": ["shop.example.com"], "ui-test": ["shop.example.com"]}
    assert "    # --- internal" in Path(pf.path).read_text()


def test_read_parses_the_file_again_only_when_it_changed(tmp_path, monkeypatch):
    import shutil
    from pathlib import Path

    from oas_waf_control.policy import PolicyFile

    path = tmp_path / "local_policy.yaml"
    shutil.copy(Path(__file__).parent / "fixtures" / "local_policy.yaml", path)
    pf = PolicyFile(str(path), str(tmp_path / "backups"))
    parsed = []
    original = PolicyFile.load_document

    def counting(self, text=None):
        parsed.append(1)
        return original(self, text)

    monkeypatch.setattr(PolicyFile, "load_document", counting)
    first = pf.read()
    second = PolicyFile(str(path), str(tmp_path / "backups")).read()
    assert len(parsed) == 1 and first == second
    first.exceptions.clear()  # each caller has its own copy
    assert pf.read().exceptions == second.exceptions
    path.write_text(path.read_text() + "\n# changed\n")
    assert pf.read().sha256 != second.sha256 and len(parsed) == 2


def test_restore_replaces_a_policy_that_is_gone_or_not_text(pf, tmp_path):
    """Exactly then a backup is needed."""
    good = Path(pf.path).read_text()
    pf.set_mode("app.example.com", "prevent", pf.read().sha256)
    (name,) = pf.backups()

    os.remove(pf.path)
    pf.restore(name, "")
    assert Path(pf.path).read_text() == good and pf.backups() == [name]  # there was nothing to save

    latin = b"# caf\xe9\npolicies:\n"
    Path(pf.path).write_bytes(latin)
    with pytest.raises(PolicyConflict):
        pf.restore(name, "")
    pf.restore(name, pf.sha256())
    assert Path(pf.path).read_text() == good
    saved = next(n for n in pf.backups() if n != name)
    assert (tmp_path / "backups" / saved).read_bytes() == latin
    with pytest.raises(PolicyInvalid, match="UTF-8"):
        pf.restore(saved, pf.sha256())


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_what_stands_above_the_start_of_the_document_is_kept(pf, newline):
    head = "# Owner: ops team\n\n# ask before changes\n---  # policy\n"
    old = (head + FIXTURE.read_text()).replace("\n", newline)
    Path(pf.path).write_bytes(old.encode())
    assert pf.render(pf.load_document()) == old
    pf.set_mode("shop.example.com", "prevent-learn", pf.read().sha256)
    new = Path(pf.path).read_bytes().decode()
    assert new.startswith(head.replace("\n", newline))
    assert changed_lines(old, new) == ["-      mode: detect-learn", "+      mode: prevent-learn"]


def test_an_error_names_the_line_in_the_file(pf):
    Path(pf.path).write_text("# one\n# two\n---\npolicies:\n  default: [\n")
    with pytest.raises(YAMLError) as error:
        pf.read()
    assert "line 6" in str(error.value) or "line 5" in str(error.value)


def test_the_rules_of_v1beta2_have_their_mode(pf):
    text = """apiVersion: v1beta2
policies:
  default: {mode: detect-learn}
  specificRules:
    - host: shop.example.com
      mode: detect-learn  # later
      exceptions: [health]
exceptions:
  - name: health
    action: accept
    condition: [{key: url, value: /health}]
"""
    Path(pf.path).write_text(text)
    assert [(r.host, r.mode) for r in pf.read().rules] == [
        ("Any", "detect-learn"),
        ("shop.example.com", "detect-learn"),
    ]
    pf.set_mode("shop.example.com", "prevent-learn", pf.sha256())
    assert Path(pf.path).read_text() == text.replace("detect-learn  # later", "prevent-learn # later")


V2_POLICY = """\
apiVersion: example.com/v1beta2
policies:
  default:
    mode: detect-learn
    threatPreventionPractices: [web]
    accessControlPractices: []
  specificRules:
    - host: app.example.com
      mode: detect-learn
      threatPreventionPractices: []
      accessControlPractices: []
exceptions:
  - name: health   # the monitoring
    action: accept
    condition:
      - key: url
        value: /api/health
      - key: url
        value: /api/ready
      - key: sourceIp
        value: 192.0.2.0/24
threatPreventionPractices:
  - name: web
    webAttacks: {overrideMode: inherited}
"""


def test_exceptions_in_the_form_v1beta2(pf):
    path = Path(pf.path)
    path.write_text(V2_POLICY)
    (health,) = pf.read().exceptions
    assert health.conditions == {"url": ["/api/health", "/api/ready"], "sourceIp": ["192.0.2.0/24"]}

    new = PolicyException("new", "skip", "", {"paramName": ["^q$"], "url": ["^/a$", "^/b$"]})
    pf.add_exception("app.example.com", new, pf.sha256())
    text = path.read_text()
    assert (
        "  - name: new\n    action: skip\n    condition:\n      - {key: paramName, value: ^q$}\n"
        "      - {key: url, value: ^/a$}\n      - {key: url, value: ^/b$}\nthreatPreventionPractices:\n"
    ) in text
    assert "      exceptions: [new]\n" in text
    assert pf.read().exceptions[1].conditions == new.conditions

    pf.update_exception("health", "accept", "", {"url": ["/api/health"], "countryCode": ["CH"]}, pf.sha256())
    text = path.read_text()
    assert (
        "  - name: health   # the monitoring\n    action: accept\n    condition:\n      - key: url\n"
        "        value: /api/health\n      - key: countryCode\n        value: CH\n"
    ) in text
    pf.remove_exception("health", pf.sha256())
    pf.remove_exception("new", pf.sha256())
    before = (
        V2_POLICY[: V2_POLICY.index("exceptions:")] + V2_POLICY[V2_POLICY.index("threatPreventionPractices:\n  -") :]
    )
    assert path.read_text() == before


def test_a_version_the_agent_does_not_read(pf):
    path = Path(pf.path)
    path.write_text("apiVersion: v1\n" + path.read_text())
    with pytest.raises(PolicyInvalid, match="version v1, which OAS WAF does not read"):
        pf.add_exception("app.example.com", exc(), pf.sha256())


def test_the_only_exception_can_be_deleted(pf):
    head = "policies:\n  default:\n    mode: detect-learn\n"
    text = head + "    exceptions: [health]\nexceptions:\n  - name: health\n    action: skip\n    url: [^/health$]\n"
    Path(pf.path).write_text(text + "\n# the practices\npractices: []\n")
    pf.remove_exception("health", pf.read().sha256)
    assert Path(pf.path).read_text() == head + "\n# the practices\npractices: []\n"


def test_an_exception_a_rule_names_twice_can_be_deleted(pf):
    pf.add_exception("app.example.com", exc("a"), pf.read().sha256)
    pf.add_exception("app.example.com", exc("b"), pf.read().sha256)
    path = Path(pf.path)
    path.write_text(path.read_text().replace("[a, b]", "[a, b, a]"))
    pf.remove_exception("a", pf.read().sha256)
    assert [e.name for e in pf.read().exceptions] == ["b"] and "exceptions: [b]" in path.read_text()


def test_a_condition_that_cannot_be_taken_out_is_reported(pf):
    """One that comes from a YAML merge stays in force when it is left empty in the form."""
    path = Path(pf.path)
    path.write_text(
        path.read_text()
        + "common: &common\n  url: [^/a$]\nexceptions:\n  - <<: *common\n    name: merged\n    action: skip\n"
        + "    paramName: [id]\n"
    )
    before = path.read_text()
    with pytest.raises(PolicyInvalid, match="url.*<<"):
        pf.update_exception("merged", "skip", "", {"paramName": ["id"]}, pf.read().sha256)
    assert path.read_text() == before
    pf.update_exception("merged", "skip", "", {"url": ["^/a$"], "paramName": ["q"]}, pf.read().sha256)
    assert pf.read().exceptions[0].conditions == {"url": ["^/a$"], "paramName": ["q"]}


def test_an_exception_made_from_a_template_changes_alone(pf):
    """Two exceptions take their values from the same mapping with a YAML merge."""
    path = Path(pf.path)
    template = "common: &common\n  url: [^/a$]\n  comment: shared\n"
    one = "  - <<: *common\n    name: {0}\n    action: skip\n    paramName: [{0}]\n"
    path.write_text(path.read_text() + template + "exceptions:\n" + one.format("m1") + one.format("m2"))
    pf.update_exception("m1", "skip", "own", {"url": ["^/b$"], "paramName": ["m1"]}, pf.read().sha256)
    m1, m2 = pf.read().exceptions
    assert (m1.conditions["url"], m1.comment) == (["^/b$"], "own")
    assert (m2.conditions["url"], m2.comment) == (["^/a$"], "shared")
    assert template in path.read_text()
    before = path.read_text()
    with pytest.raises(PolicyInvalid, match="comment.*<<"):
        pf.update_exception("m2", "skip", "", {"url": ["^/a$"], "paramName": ["m2"]}, pf.read().sha256)
    assert path.read_text() == before


def test_a_link_to_the_policy_stays_a_link(pf):
    path = Path(pf.path)
    target = path.with_name("prod.yaml")
    path.rename(target)
    path.symlink_to("prod.yaml")
    pf.set_mode("Any", "prevent", pf.read().sha256)
    assert path.is_symlink() and "mode: prevent\n" in target.read_text() and pf.read().rules[0].mode == "prevent"


# keys that only oas-agent knows, in the forms people write them
OAS_POLICY = """\
apiVersion: v1beta1
rule-pack-version: "2026.12"   # stay on this one
policies:
  default:
    mode: detect-learn
    practices: [web]
    triggers: [log]
    access-control-practices: [doors]
  specific-rules:
    - host: api.example.com/v1/
      mode: detect-learn
      asset-type: web-api
      practices:
          - web
      access-control-practices:
          - doors
practices:
  - name: web
    web-attacks:
      override-mode: as-top-level
      large-body: check-start
      inspection-limit-kb: 0x1000
      rule-modes: {OAS-1001: prevent,   "local-login": inactive}
    openapi-schema-validation:
      override-mode: detect
      files:
      - /etc/oas/api.yaml
      enforcement-level: endpointOnly
      base-path: /v1
      unknown-parameters: block
      event-severity: high
access-control-practices:
  - name: doors
    rate-limit:
      override-mode: prevent
      rules:
        - {uri: /login, limit: 5, unit: minute, count: failed-auth, by: identifier, event-severity: high}
        - uri: "/*"
          limit: 010
          unit: second
          comment: 'a "quoted" text'
    geo-filter:
      override-mode: as-top-level
      allow: [CH, "NO",
              de]
      deny: []
      unknown-country: ~
      private-address: pass
      no-database: pass
      event-severity: medium
rules:
  - name: local-login
    when: >-
      path == "/login"
      and method == "POST"
    action: block
log-triggers:
  - name: log
    appsec-logging: {prevent-events: true}
"""


def test_unknown_keys_survive_a_change(pf):
    path = Path(pf.path)
    path.write_text(OAS_POLICY)
    host = "api.example.com/v1/"
    pf.set_mode(host, "prevent-learn", pf.sha256())
    rule = f"    - host: {host}\n      mode: "
    expected = OAS_POLICY.replace(rule + "detect-learn", rule + "prevent-learn")
    assert path.read_text() == expected

    pf.add_exception(host, PolicyException("new", "skip", "", {"paramName": ["^q$"]}), pf.sha256())
    expected = expected.replace("          - doors\n", "          - doors\n      exceptions: [new]\n")
    expected += "exceptions:\n  - name: new\n    action: skip\n    paramName:\n      - ^q$\n"
    assert path.read_text() == expected
    pf.remove_exception("new", pf.sha256())
    assert path.read_text() == OAS_POLICY.replace(rule + "detect-learn", rule + "prevent-learn")
