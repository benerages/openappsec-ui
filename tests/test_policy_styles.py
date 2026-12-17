"""Policy files in other styles than the fixture: indentation, line endings, comment placement,
concurrent writers and write errors."""

import difflib
import os
import threading
import time
from pathlib import Path

import pytest

from openappsec_ui import policy as policy_mod
from openappsec_ui.policy import PolicyException, PolicyFile, PolicyWriteError


def changed(old: str, new: str) -> list[str]:
    return [line for line in difflib.unified_diff(old.splitlines(), new.splitlines(), lineterm="", n=0)
            if line[:1] in "+-" and line[:3] not in ("+++", "---")]


def make(tmp_path, text: str, newline: str = "\n") -> PolicyFile:
    d = tmp_path / "appsec"
    d.mkdir(exist_ok=True)
    p = d / "local_policy.yaml"
    p.write_bytes(text.replace("\n", newline).encode())
    return PolicyFile(str(p), str(tmp_path / "backups"))


def exc(name="ui-x", **conditions):
    return PolicyException(name=name, action="accept", comment="", conditions=conditions or {"url": ["^/a$"]})


UNINDENTED = """\
policies:
  default:
    mode: detect-learn
    practices:
    - webapp-default-practice
  specific-rules:
  - host: "app.example.com"
    mode: detect-learn
    practices:
    - webapp-default-practice
  - host: "shop.example.com"
    mode: detect-learn
practices:
- name: webapp-default-practice
  web-attacks:
    minimum-confidence: high
"""

FOUR_SPACES = """\
policies:
    default:
        mode: detect-learn
    specific-rules:
        -   host: "app.example.com"
            mode: detect-learn
        -   host: "shop.example.com"
            mode: detect-learn
practices:
    -   name: webapp-default-practice
        web-attacks:
            minimum-confidence: high
"""


@pytest.mark.parametrize("text", [UNINDENTED, FOUR_SPACES], ids=["unindented-dash", "four-spaces"])
def test_other_indent_styles_roundtrip(tmp_path, text):
    pf = make(tmp_path, text)
    assert pf.render(pf.load_document()) == text


@pytest.mark.parametrize("text", [UNINDENTED, FOUR_SPACES], ids=["unindented-dash", "four-spaces"])
def test_other_indent_styles_change_one_line(tmp_path, text):
    pf = make(tmp_path, text)
    pf.set_mode("shop.example.com", "prevent", pf.read().sha256)
    lines = text.splitlines()
    mode_line = lines[next(i for i, line in enumerate(lines) if "shop.example.com" in line) + 1]
    assert changed(text, Path(pf.path).read_text()) == ["-" + mode_line,
                                                        "+" + mode_line.replace("detect-learn", "prevent")]


def test_crlf_is_kept(tmp_path):
    pf = make(tmp_path, UNINDENTED, newline="\r\n")
    pf.set_mode("shop.example.com", "prevent", pf.read().sha256)
    raw = Path(pf.path).read_bytes()
    assert b"\r\n" in raw and b"\n" not in raw.replace(b"\r\n", b"")
    assert len(changed(UNINDENTED, raw.decode().replace("\r\n", "\n"))) == 2


COMMENTS = """\
policies:
  default:
    mode: detect-learn
  specific-rules:
    - host: "app.example.com"
      mode: detect-learn
      practices: [p]   # trailing

    # --- internal ---
    - host: "shop.example.com"
      mode: detect-learn
      exceptions: [keep-a]   # keep me
practices:
  - name: p
exceptions:
  - name: keep-a
    action: accept
    url:
      - ^/a$
# tail comment
# second tail
"""


def test_append_ref_keeps_eol_comment_and_heading(tmp_path):
    pf = make(tmp_path, COMMENTS)
    pf.add_exception("app.example.com", exc("ui-x"), pf.read().sha256)
    new = Path(pf.path).read_text()
    assert "      practices: [p]   # trailing\n      exceptions: [ui-x]\n\n    # --- internal ---\n" in new


def test_append_exception_keeps_tail_comment_last(tmp_path):
    pf = make(tmp_path, COMMENTS)
    pf.add_exception("app.example.com", exc("ui-x"), pf.read().sha256)
    new = Path(pf.path).read_text()
    assert new.endswith("      - ^/a$\n# tail comment\n# second tail\n")
    assert new.index("- name: ui-x") < new.index("# tail comment")


def test_remove_last_exception_keeps_file_end_comment(tmp_path):
    pf = make(tmp_path, COMMENTS)
    pf.remove_exception("keep-a", pf.read().sha256)
    new = Path(pf.path).read_text()
    assert "keep-a" not in new
    assert new.endswith("# tail comment\n# second tail\n")
    assert "# keep me" not in new
    assert "      mode: detect-learn\npractices:" in new


def test_remove_middle_exception_keeps_heading_of_next(tmp_path):
    text = COMMENTS.replace("# tail comment\n# second tail\n", "") + \
        "\n  # --- generated ---\n  - name: keep-b\n    action: accept\n    url:\n      - ^/b$\n"
    pf = make(tmp_path, text)
    pf.remove_exception("keep-a", pf.read().sha256)
    new = Path(pf.path).read_text()
    assert "  # --- generated ---\n  - name: keep-b" in new


def test_concurrent_writers_do_not_lose_updates(tmp_path, monkeypatch):
    pf1 = make(tmp_path, UNINDENTED)
    pf2 = PolicyFile(pf1.path, pf1.backup_dir)
    sha = pf1.read().sha256
    original = PolicyFile._validate

    def slow(self, text):
        time.sleep(0.2)
        return original(self, text)

    monkeypatch.setattr(PolicyFile, "_validate", slow)
    results = []

    def run(pf, host):
        try:
            pf.set_mode(host, "prevent", sha)
            results.append("ok")
        except policy_mod.PolicyConflict:
            results.append("conflict")

    threads = [threading.Thread(target=run, args=(pf1, "app.example.com")),
               threading.Thread(target=run, args=(pf2, "shop.example.com"))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) == ["conflict", "ok"]


def test_write_error_is_reported_without_backup(tmp_path):
    pf = make(tmp_path, UNINDENTED)
    directory = os.path.dirname(pf.path)
    os.chmod(directory, 0o555)
    try:
        with pytest.raises(PolicyWriteError) as err:
            pf.set_mode("shop.example.com", "prevent", pf.read().sha256)
        assert "Permission denied" in str(err.value)
        assert pf.backups() == []
    finally:
        os.chmod(directory, 0o755)


EXCEPTIONS_FIRST = """\
exceptions:
  - name: only
    action: accept
    url: [^/a$]

# Host policies
policies:
  default:
    mode: detect-learn
    exceptions: [only]
"""


def test_removing_last_exception_keeps_following_heading(tmp_path):
    pf = make(tmp_path, EXCEPTIONS_FIRST)
    pf.remove_exception("only", pf.sha256())
    text = Path(pf.path).read_text()
    assert "# Host policies\npolicies:" in text
    assert "exceptions" not in text


BLOCK_REFS = """\
policies:
  default:
    mode: detect-learn
    exceptions:
      - keep-a
      # second group
      - keep-b
    triggers: [t]
exceptions:
  - name: keep-a
    action: accept
    url: [^/a$]
  - name: keep-b
    action: accept
    url: [^/b$]
"""


def test_removing_reference_keeps_comment_before_next_reference(tmp_path):
    pf = make(tmp_path, BLOCK_REFS)
    pf.remove_exception("keep-a", pf.sha256())
    text = Path(pf.path).read_text()
    assert "    exceptions:\n      # second group\n      - keep-b\n" in text or \
           "    exceptions:\n    # second group\n      - keep-b\n" in text, text


SHARED_REFS = """\
policies:
  default:
    mode: detect-learn
  specific-rules:
    - host: "app.example.com"
      mode: detect-learn
      exceptions: &refs [manual]
    - host: "shop.example.com"
      mode: detect-learn
      exceptions: *refs
exceptions:
  - name: manual
    action: accept
    url: [^/m$]
"""


@pytest.mark.parametrize("host,other", [("app.example.com", "shop.example.com"),
                                        ("shop.example.com", "app.example.com")])
def test_adding_exception_to_aliased_reference_list_leaves_other_host_alone(tmp_path, host, other):
    pf = make(tmp_path, SHARED_REFS)
    pf.add_exception(host, exc("ui-new"), pf.sha256())
    refs = {r.host: r.exceptions for r in pf.read().rules}
    assert refs[host] == ["manual", "ui-new"]
    assert refs[other] == ["manual"]  # the alias is resolved to its own list; same content


def test_restore_keeps_crlf_of_backup(tmp_path):
    pf = make(tmp_path, BLOCK_REFS, newline="\r\n")
    sha = pf.set_mode("Any", "prevent-learn", pf.sha256())
    backup = pf.backups()[0]
    pf.restore(backup, sha)
    assert Path(pf.path).read_bytes() == BLOCK_REFS.replace("\n", "\r\n").encode()


def test_failed_replace_keeps_old_backups(tmp_path, monkeypatch):
    pf = make(tmp_path, BLOCK_REFS)
    os.makedirs(pf.backup_dir)
    for i in range(policy_mod.KEEP_BACKUPS):
        Path(pf.backup_dir, f"local_policy.yaml.2026010{1 + i // 10}-0000{i % 10:02d}").write_text("old\n")
    before = sorted(os.listdir(pf.backup_dir))
    assert len(pf.backups()) == policy_mod.KEEP_BACKUPS

    def fail(*args, **kwargs):
        raise OSError(13, "Permission denied")

    monkeypatch.setattr(policy_mod.os, "replace", fail)
    with pytest.raises(PolicyWriteError):
        pf.set_mode("Any", "prevent-learn", pf.sha256())
    assert sorted(os.listdir(pf.backup_dir)) == before
