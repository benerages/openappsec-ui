"""Changes are tested in a copy of nginx's configuration before any file nginx reads is touched."""
import asyncio
import os
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from openappsec_ui.config import Settings
from openappsec_ui.proxy_hosts import FileChange, ProxyHostFiles, Reloader, apply_changes

pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
WATCHER = Path(__file__).parent.parent / "contrib" / "nginx-reload-watcher.sh"

# `nginx -t -c <copy>` prints every file of the copy and fails if one contains BROKEN
NGINX = """#!/bin/sh
echo "$@" >> {calls}
case $1 in
-v) echo "nginx version: nginx/1.30.9" >&2; exit 0 ;;
-V) echo "configure arguments: --prefix=/x --conf-path={etc}/nginx.conf --user=nginx" >&2; exit 0 ;;
-t) [ "${{2:-}}" = -c ] || exit 0
    top=${{3%/nginx.conf}}
    cd "$top" && find . -type f | sort | while read -r f; do echo "== $f"; cat "$f"; done
    find . -type l | sort | sed 's/^/-> /'
    if grep -rq BROKEN .; then echo "nginx: [emerg] BROKEN in $top/conf.d/x.conf:1"; exit 1; fi ;;
esac
exit 0
"""


class Nginx:
    def __init__(self, tmp_path):
        self.etc, self.tmp, self.calls = tmp_path / "etc", tmp_path / "work", tmp_path / "calls"
        self.own, self.conf_d, self.snippets = (self.etc / n for n in ("own", "conf.d", "snippets"))
        for d in (self.own, self.conf_d, self.snippets, self.tmp, tmp_path / "bin", tmp_path / "data"):
            d.mkdir(parents=True)
        self.calls.write_text("")
        (self.etc / "nginx.conf").write_text(
            f"http {{\n  include mime.types;\n  include {self.conf_d}/*.conf;\n  include {self.own}/*.conf;\n}}\n")
        (self.etc / "mime.types").write_text("types { text/html html; }\n")
        (self.conf_d / "a.conf").write_text(f"server {{ include {self.snippets}/lan.conf; }}\n")
        (self.snippets / "lan.conf").write_text("allow 192.0.2.0/24;\ndeny all;\n")
        (self.snippets / "unused.conf").write_text("deny all;\n")
        fake = tmp_path / "bin" / "nginx"
        fake.write_text(NGINX.format(calls=self.calls, etc=self.etc))
        fake.chmod(0o755)
        self.env = {**os.environ, "PATH": f"{tmp_path}/bin:{os.environ['PATH']}", "WATCH_INTERVAL": "0.05",
                    "WATCH_TMP": str(self.tmp)}
        self.files = ProxyHostFiles(Settings(
            base_url="https://ui.example.com", data_dir=str(tmp_path / "data"), proxy_conf_dir=str(self.own),
            proxy_extra_conf_dir=str(self.conf_d), proxy_extra_conf_path=str(self.conf_d),
            proxy_access_dir=str(self.snippets), proxy_access_path=str(self.snippets)))

    def run(self, call, script=WATCHER):
        proc = subprocess.Popen(["sh", str(script), str(self.own)], env=self.env)
        try:
            return asyncio.run(call(Reloader(str(self.own), timeout=10, interval=0.05)))
        finally:
            proc.terminate()
            proc.wait(5)

    def check(self, *changes, names=()):
        return self.run(lambda reloader: reloader.check(self.files, changes, names))

    def live(self):
        return {str(p.relative_to(self.etc)): p.read_text() for p in self.etc.rglob("*")
                if p.is_file() and p.name != ".nginx-version"}


@pytest.fixture
def nginx(tmp_path):
    return Nginx(tmp_path)


def test_a_new_file_is_tested_in_a_copy(nginx):
    before = nginx.live()
    ok, output = nginx.check(FileChange(str(nginx.own), "new.conf", None, "server { new; }\n"))
    assert ok is True and "== ./own/new.conf\nserver { new; }" in output
    assert "== ./snippets/lan.conf" in output and "types { text/html html; }" in output
    after = nginx.live()
    after.pop("own/.reload-result")
    assert after == before  # nothing nginx reads was touched, no candidate is left over
    assert list(nginx.tmp.iterdir()) == []
    assert "-s reload" not in nginx.calls.read_text()


def test_a_refused_change_never_reaches_the_live_files(nginx):
    before = nginx.live()
    change = FileChange(str(nginx.conf_d), "a.conf", before["conf.d/a.conf"], "BROKEN\n")
    ok, output = nginx.run(lambda reloader: apply_changes(nginx.files, reloader, "a.conf", [change]))
    assert ok is False and f"BROKEN in {nginx.etc}/conf.d/x.conf:1" in output  # the real path, not the copy's
    after = nginx.live()
    after.pop("own/.reload-result")
    assert after == before and nginx.files.unsettled() is None
    assert "-s reload" not in nginx.calls.read_text()


def test_removed_and_changed_files_are_seen_together(nginx):
    ok, output = nginx.check(
        FileChange(str(nginx.own), "a.example.com.conf", None, "server { moved; }\n"),
        FileChange(str(nginx.conf_d), "a.conf", "x", None))
    assert ok is True and "moved" in output and "a.conf" not in output.replace("a.example.com.conf", "")


def test_a_file_nginx_does_not_load_is_refused(nginx):
    files = replace(nginx.files.settings, proxy_extra_conf_path="/somewhere/else")
    nginx.files = ProxyHostFiles(files)
    ok, output = nginx.check(FileChange(str(nginx.conf_d), "a.conf", "x", "server { }\n"))
    assert ok is False and "nginx does not load /somewhere/else/a.conf" in output


def test_an_unused_access_list_may_be_changed(nginx):
    change = FileChange(str(nginx.snippets), "unused.conf", "deny all;\n", "allow all;\n", loaded=False)
    assert nginx.check(change)[0] is True
    assert nginx.check(replace(change, loaded=True))[0] is False


def test_includes_are_followed_as_nginx_reads_them(nginx):
    text = ("# include /nowhere/in/a/comment.conf;\r\n"
            'server {\r\n  add_header X "include /quoted;\n  } still quoted";\n'
            "  set $a ${b}c; if ($x ~ a{2}) { }\n"
            "  include 'snippets/lan.conf'; return 200 \"it\\\"s\"; include\n    snippets/*.conf;\n}")
    ok, output = nginx.check(FileChange(str(nginx.own), "n.conf", None, text))
    assert ok is True
    copied = output.split("== ./own/n.conf\n")[1].split("== ./")[0].rstrip("\n")
    expected = text.replace("'snippets/lan.conf'", f'"{nginx.etc}/snippets/lan.conf"') \
        .replace("    snippets/*.conf", f'    "{nginx.etc}/snippets/*.conf"').replace("\r", "")
    assert copied.replace("\r", "") == expected
    assert "== ./snippets/unused.conf" in output


def test_other_files_next_to_nginx_conf_are_linked(nginx):
    (nginx.etc / "certs").mkdir()
    (nginx.etc / "dhparam.pem").write_text("x")
    ok, output = nginx.check(FileChange(str(nginx.snippets), "unused.conf", "x", None, loaded=False))
    assert ok is True and "-> ./certs\n" in output and "-> ./dhparam.pem" in output
    assert "unused.conf" not in output


def test_a_linked_candidate_is_not_read(nginx, tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("TOP SECRET\n")

    async def linked(reloader):
        os.symlink(secret, nginx.own / ".reload-candidate.1")
        return await reloader._answer(await reloader._ask(["", "check", "write any new.conf"]))

    status, output = nginx.run(linked)
    assert status == "refused" and "could not be read" in output and "SECRET" not in output


@pytest.mark.parametrize("line", ["write any /etc/../../x", "write any /x y", "write any", "run any /x",
                                  "write maybe /x", "write any /x$(id)", "write any //x", "remove loaded ../x"])
def test_invalid_lists_of_files_are_refused(nginx, line):
    async def ask(reloader):
        return await reloader._answer(await reloader._ask(["", "check", line]))

    status, output = nginx.run(ask)
    assert status == "refused" and "not valid" in output


def test_a_name_clash_is_refused_in_the_test(nginx):
    text = '# conflicting server name "b.example.com" on 0.0.0.0:443\n'  # the fake prints the files
    change = FileChange(str(nginx.own), "b.conf", None, text)
    assert nginx.check(change, names=["b.example.com"])[0] is False
    assert nginx.check(change, names=["c.example.com"])[0] is True


def test_an_unwritable_temporary_directory_is_reported(nginx):
    nginx.env["WATCH_TMP"] = "/nowhere"
    ok, output = nginx.check(FileChange(str(nginx.own), "n.conf", None, "x;\n"))
    assert ok is False and "WATCH_TMP" in output


def test_an_older_watcher_is_recognised_and_nothing_is_written(nginx, tmp_path):
    old = tmp_path / "old.sh"
    old.write_text('while :; do if [ -f "$1/.reload-request" ]; then t=$(sed -n 1p "$1/.reload-request"); '
                   'rm "$1/.reload-request"; printf "%s ok\\n" "$t" > "$1/.reload-result"; fi; sleep 0.05; done\n')
    change = FileChange(str(nginx.own), "n.conf", None, "x;\n")
    ok, output = nginx.run(lambda reloader: apply_changes(nginx.files, reloader, "n", [change]), script=old)
    assert ok is False and "older than this UI" in output and not (nginx.own / "n.conf").exists()


def test_the_watcher_says_which_nginx_runs(nginx):
    (nginx.own / ".nginx-version").write_text("nginx/1.0.0\n")  # from the container before this one
    nginx.check(FileChange(str(nginx.own), "new.conf", None, "server { new; }\n"))
    assert (nginx.own / ".nginx-version").read_text() == "nginx/1.30.9\n"
    assert not (nginx.own / ".nginx-version.tmp").exists()


@pytest.mark.parametrize("ups", range(1, 12))
def test_an_include_never_leads_out_of_the_copy(nginx, tmp_path, ups):
    outside = tmp_path / "outside.conf"
    outside.write_text("keep this;\n")
    before = sorted(tmp_path.rglob("*"))
    for path in ("../" * ups + str(outside).lstrip("/"), f"{nginx.etc}/" + "../" * ups + "etc/nginx.conf",
                 f"'{nginx.etc}/..'", "snippets/../../outside.conf",
                 f"{nginx.etc}/snippets/" + ".[.]/" * ups + str(outside).lstrip("/"), ".?/" * ups + "outside.conf",
                 f"{nginx.etc}/" + ".*/" * ups + "x.conf"):
        ok, output = nginx.check(FileChange(str(nginx.own), "n.conf", None, f"include {path};\n"))
        assert ok is False and "cannot be tested safely" in output and "own/n.conf includes" in output
    assert outside.read_text() == "keep this;\n" and (nginx.etc / "nginx.conf").read_text()
    assert [p for p in sorted(tmp_path.rglob("*")) if p not in before and p.parent != nginx.own] == []


@pytest.mark.parametrize("word", ['"include"', "'include'"])
def test_a_quoted_include_is_one_too(nginx, word):
    (nginx.conf_d / "a.conf").write_text(f"{word} {nginx.snippets}/lan.conf;\n")
    ok, output = nginx.check(FileChange(str(nginx.snippets), "lan.conf", "x", "BROKEN\n"))
    assert ok is False and "== ./snippets/lan.conf\nBROKEN" in output
    ok, output = nginx.check(FileChange(str(nginx.own), "n.conf", None, f"{word} ../x.conf;\n"))
    assert ok is False and "cannot be tested safely" in output


@pytest.mark.parametrize("path", ["'a\"b'", "'a\\b'", "'a\n/etc/passwd'"])
def test_an_include_that_cannot_be_written_back_is_refused(nginx, path):
    ok, output = nginx.check(FileChange(str(nginx.own), "n.conf", None, f"include {path};\n"))
    assert ok is False and "cannot be tested safely" in output


def test_the_last_file_of_a_directory_is_gone_in_the_copy(nginx):
    (nginx.snippets / "unused.conf").unlink()
    ok, output = nginx.check(FileChange(str(nginx.conf_d), "a.conf", "x", None),
                             FileChange(str(nginx.own), "a.example.com.conf", None, "server { moved; }\n"))
    assert ok is True and "moved" in output and "-> ./conf.d" not in output
    (nginx.own / "b.conf").write_text("include snippets/lan.conf;\n")
    (nginx.conf_d / "a.conf").unlink()
    ok, output = nginx.check(FileChange(str(nginx.snippets), "lan.conf", "x", None))
    assert "-> ./snippets" not in output and "lan.conf\nallow" not in output


@pytest.mark.parametrize("include", ["./snippets/lan.conf", "{etc}/snippets//lan.conf", "{etc}/././snippets/./lan.conf",
                                     "{etc}/*/lan.conf", "{etc}/snippet?/l*.conf"])
def test_a_changed_file_is_found_however_it_is_included(nginx, include):
    (nginx.conf_d / "a.conf").write_text(f"include {include.format(etc=nginx.etc)};\n")
    ok, output = nginx.check(FileChange(str(nginx.snippets), "lan.conf", "x", "BROKEN\n"))
    assert ok is False and "== ./snippets/lan.conf\nBROKEN" in output


def test_a_new_file_below_a_pattern_for_directories(nginx):
    (nginx.etc / "nginx.conf").write_text(f"include {nginx.etc}/o*/*.conf;\n")
    ok, output = nginx.check(FileChange(str(nginx.own), "n.conf", None, "new;\n"))
    assert ok is True and "== ./own/n.conf" in output
    (nginx.etc / "nginx.conf").write_text(f"include {nginx.etc}/*.conf;\n")  # * does not match a slash
    assert "does not load" in nginx.check(FileChange(str(nginx.own), "n.conf", None, "new;\n"))[1]


def test_what_is_not_a_file_is_refused(nginx):
    os.symlink("/nowhere", nginx.conf_d / "dangling.conf")
    ok, output = nginx.check(FileChange(str(nginx.own), "n.conf", None, "x;\n"))
    assert ok is False and "dangling.conf is included, but it is not a file" in output
    (nginx.conf_d / "dangling.conf").unlink()
    ok, output = nginx.check(FileChange(str(nginx.own), "n.conf", None, "include snippets;\n"))
    assert ok is False and "snippets is included, but it is not a file" in output
