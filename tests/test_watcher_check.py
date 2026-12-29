"""Changes are tested in a copy of nginx's configuration before any file nginx reads is touched."""

import asyncio
import os
import shutil
import subprocess
import time
from dataclasses import replace
from pathlib import Path

import pytest

from oas_waf_control.config import Settings
from oas_waf_control.proxy_hosts import (
    CHECK_FILE,
    FileChange,
    ProxyHostChanged,
    ProxyHostFiles,
    Reloader,
    apply_changes,
)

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
            f"http {{\n  include mime.types;\n  include {self.conf_d}/*.conf;\n  include {self.own}/*.conf;\n}}\n"
        )
        (self.etc / "mime.types").write_text("types { text/html html; }\n")
        (self.conf_d / "a.conf").write_text(f"server {{ include {self.snippets}/lan.conf; }}\n")
        (self.snippets / "lan.conf").write_text("allow 192.0.2.0/24;\ndeny all;\n")
        (self.snippets / "unused.conf").write_text("deny all;\n")
        fake = tmp_path / "bin" / "nginx"
        fake.write_text(NGINX.format(calls=self.calls, etc=self.etc))
        fake.chmod(0o755)
        self.env = {
            **os.environ,
            "PATH": f"{tmp_path}/bin:{os.environ['PATH']}",
            "WATCH_INTERVAL": "0.05",
            "WATCH_TMP": str(self.tmp),
        }
        self.files = ProxyHostFiles(
            Settings(
                base_url="https://ui.example.com",
                data_dir=str(tmp_path / "data"),
                proxy_conf_dir=str(self.own),
                proxy_extra_conf_dir=str(self.conf_d),
                proxy_extra_conf_path=str(self.conf_d),
                proxy_access_dir=str(self.snippets),
                proxy_access_path=str(self.snippets),
            )
        )

    def run(self, call, script=WATCHER):
        version = self.own / ".nginx-version"
        version.unlink(missing_ok=True)
        proc = subprocess.Popen(["sh", str(script), str(self.own)], env=self.env)
        try:
            deadline = time.monotonic() + (5 if script == WATCHER else 0)
            while not version.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            return asyncio.run(call(Reloader(str(self.own), timeout=10, interval=0.05)))
        finally:
            proc.terminate()
            proc.wait(5)

    def check(self, *changes, names=()):
        return self.run(lambda reloader: reloader.check(self.files, changes, names))

    def live(self):
        return {
            str(p.relative_to(self.etc)): p.read_text()
            for p in self.etc.rglob("*")
            if p.is_file() and p.name != ".nginx-version"
        }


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
        FileChange(str(nginx.conf_d), "a.conf", "x", None),
    )
    assert ok is True and "moved" in output and "a.conf" not in output.replace("a.example.com.conf", "")


def test_a_file_nginx_does_not_load_is_refused(nginx):
    files = replace(nginx.files.settings, proxy_extra_conf_path="/somewhere/else")
    nginx.files = ProxyHostFiles(files)
    ok, output = nginx.check(FileChange(str(nginx.conf_d), "a.conf", "x", "server { }\n"))
    assert ok is False and "nginx does not load /somewhere/else/a.conf" in output


def test_an_unused_access_list_may_be_changed(nginx):
    change = FileChange(str(nginx.snippets), "unused.conf", "deny all;\n", "allow all;\n", need="any")
    assert nginx.check(change)[0] is True
    assert nginx.check(replace(change, need="loaded"))[0] is False


@pytest.mark.parametrize("include", ["{snippets}/unused.conf", "{snippets}/*.conf", "snippets/un*.conf"])
def test_a_list_nginx_loads_in_some_way_is_not_removed(nginx, include):
    change = FileChange(str(nginx.snippets), "unused.conf", "deny all;\n", None, need="unused")
    assert nginx.check(change)[0] is True
    conf = nginx.etc / "nginx.conf"
    conf.write_text(conf.read_text() + f"http {{ include {include.format(snippets=nginx.snippets)}; }}\n")
    ok, output = nginx.check(change)
    assert ok is False and f"still loads {nginx.snippets}/unused.conf" in output


def test_a_file_is_found_through_links_to_it(nginx):
    """As with sites-enabled/app.conf, a link to sites-available/app.conf."""
    available = nginx.etc / "available"
    available.mkdir()
    (available / "b.conf").write_text("b;\n")
    os.symlink(available / "b.conf", nginx.conf_d / "b.conf")
    nginx.files = ProxyHostFiles(
        replace(nginx.files.settings, proxy_extra_conf_dir=str(available), proxy_extra_conf_path=str(available))
    )
    ok, output = nginx.check(FileChange(str(available), "b.conf", "b;\n", "new;\n"))
    assert ok is True and "== ./conf.d/b.conf\nnew;" in output
    ok, output = nginx.check(FileChange(str(available), "b.conf", "b;\n", None))
    assert ok is False and "conf.d/b.conf is a link to the file that would be removed" in output
    nginx.files = ProxyHostFiles(
        replace(nginx.files.settings, proxy_extra_conf_dir=str(nginx.conf_d), proxy_extra_conf_path=str(nginx.conf_d))
    )
    ok, output = nginx.check(FileChange(str(nginx.conf_d), "b.conf", "b;\n", None))  # the link itself
    assert ok is True and "b.conf" not in output
    nginx.files = ProxyHostFiles(
        replace(nginx.files.settings, proxy_extra_conf_dir=str(available), proxy_extra_conf_path=str(available))
    )
    (available / "c.conf").write_text("c;\n")
    assert "does not load" in nginx.check(FileChange(str(available), "c.conf", "c;\n", "new;\n"))[1]


def test_a_directory_that_is_a_link(nginx):
    os.symlink(nginx.conf_d, nginx.etc / "enabled")
    (nginx.etc / "nginx.conf").write_text(f"http {{ include {nginx.etc}/enabled/*.conf; }}\n")
    ok, output = nginx.check(FileChange(str(nginx.conf_d), "a.conf", "x", "new;\n"))
    assert ok is True and "== ./enabled/a.conf\nnew;" in output
    ok, output = nginx.check(FileChange(str(nginx.conf_d), "a.conf", "x", None))
    assert ok is True and "a.conf" not in output


def test_a_new_file_in_a_directory_that_is_included_through_a_link(nginx):
    os.symlink(nginx.own, nginx.etc / "enabled")
    (nginx.etc / "nginx.conf").write_text(f"http {{ include {nginx.etc}/enab*/*.conf; }}\n")
    ok, output = nginx.check(FileChange(str(nginx.own), "n.conf", None, "new;\n"))
    assert ok is True and "== ./enabled/n.conf\nnew;" in output
    assert "does not load" in nginx.check(FileChange(str(nginx.own), "n.txt", None, "new;\n"))[1]


def test_nothing_outside_of_the_http_block_is_tested(nginx):
    """Whoever may write requests could have code loaded there."""
    modules = nginx.etc / "modules"
    modules.mkdir()
    (modules / "a.conf").write_text("include snippets/inner.conf;\n")
    (nginx.snippets / "inner.conf").write_text("x;\n")
    conf = nginx.etc / "nginx.conf"
    conf.write_text(f"# }} {{\ninclude {modules}/*.conf;\n" + conf.read_text())

    for path in (conf, modules / "a.conf", modules / "new.conf", nginx.snippets / "inner.conf"):

        async def ask(reloader, path=path):
            (nginx.own / ".reload-candidate.1").write_text("load_module /x.so;\n")
            return await reloader._answer(await reloader._ask(["", f"write any {path}"], CHECK_FILE), CHECK_FILE)

        status, output = nginx.run(ask)
        assert (
            status == "refused" and f"{path} is outside of the http" in output and "-t" not in nginx.calls.read_text()
        )
        # also in a block that is not one of sites
        (nginx.own / ".reload-candidate.1").write_text("x;\n")
        if path == modules / "a.conf":
            before = conf.read_text()
            conf.write_text(
                f"events {{ include {path}; }}\nstream {{ include {nginx.own}/*.conf; }}\n"
                + before.replace(f"include {modules}/*.conf;\n", "")
            )
            assert "is outside of the http" in nginx.run(ask)[1]
            conf.write_text(before)
        # also if an earlier include of it is in the http block
        conf.write_text(f"http {{ include {nginx.snippets}/inner.conf; }}\n" + conf.read_text())
    (nginx.own / ".reload-candidate.1").unlink()
    assert nginx.check(FileChange(str(nginx.snippets), "lan.conf", "x", "y;\n"))[0] is True


@pytest.mark.parametrize("name", ['"http"', "'http'"])
def test_a_quoted_http_block_is_one_too(nginx, name):
    conf = nginx.etc / "nginx.conf"
    conf.write_text(conf.read_text().replace("http {", f"{name} {{"))
    assert nginx.check(FileChange(str(nginx.own), "n.conf", None, "new;\n"))[0] is True


def test_a_file_someone_edits_during_the_test_is_left_alone(nginx):
    path, old = nginx.conf_d / "a.conf", (nginx.conf_d / "a.conf").read_text()

    class Edited(Reloader):
        async def check(self, files, changes, names=()):
            answer = await super().check(files, changes, names)
            path.write_text("by hand;\n")
            (nginx.own / "n.conf").write_text("by hand;\n")
            return answer

    for change in (
        FileChange(str(nginx.conf_d), "a.conf", old, "new;\n"),
        FileChange(str(nginx.conf_d), "a.conf", old, None),
        FileChange(str(nginx.own), "n.conf", None, "new;\n"),
    ):
        path.write_text(old)
        (nginx.own / "n.conf").unlink(missing_ok=True)
        with pytest.raises(ProxyHostChanged):
            nginx.run(lambda _r, c=change: apply_changes(nginx.files, Edited(str(nginx.own), 10, 0.05), "a", [c]))
        assert path.read_text() == (nginx.own / "n.conf").read_text() == "by hand;\n"
        assert nginx.files.unsettled() is None and "-s reload" not in nginx.calls.read_text()


def test_includes_are_followed_as_nginx_reads_them(nginx):
    text = (
        "# include /nowhere/in/a/comment.conf;\r\n"
        'server {\r\n  add_header X "include /quoted;\n  } still quoted";\n'
        "  set $a ${b}c; if ($x ~ a{2}) { }\n"
        '  include \'snippets/lan.conf\'; return 200 "it\\"s"; include\n    snippets/*.conf;\n}'
    )
    ok, output = nginx.check(FileChange(str(nginx.own), "n.conf", None, text))
    assert ok is True
    copied = output.split("== ./own/n.conf\n")[1].split("== ./")[0].rstrip("\n")
    expected = (
        text.replace("'snippets/lan.conf'", f'"{nginx.etc}/snippets/lan.conf"')
        .replace("    snippets/*.conf", f'    "{nginx.etc}/snippets/*.conf"')
        .replace("\r", "")
    )
    assert copied.replace("\r", "") == expected
    assert "== ./snippets/unused.conf" in output


def test_other_files_next_to_nginx_conf_are_linked(nginx):
    (nginx.etc / "certs").mkdir()
    (nginx.etc / "dhparam.pem").write_text("x")
    ok, output = nginx.check(FileChange(str(nginx.snippets), "unused.conf", "x", None, need="unused"))
    assert ok is True and "-> ./certs\n" in output and "-> ./dhparam.pem" in output
    assert "unused.conf" not in output


def test_a_linked_candidate_is_not_read(nginx, tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("TOP SECRET\n")

    async def linked(reloader):
        os.symlink(secret, nginx.own / ".reload-candidate.1")
        return await reloader._answer(await reloader._ask(["", "write any new.conf"], CHECK_FILE), CHECK_FILE)

    status, output = nginx.run(linked)
    assert status == "refused" and "could not be read" in output and "SECRET" not in output


@pytest.mark.parametrize(
    "line",
    [
        "write any /etc/../../x",
        "write any /x y",
        "write any",
        "run any /x",
        "write maybe /x",
        "write unused /x",
        "write any /x$(id)",
        "write any //x",
        "remove loaded ../x",
    ],
)
def test_invalid_lists_of_files_are_refused(nginx, line):
    async def ask(reloader):
        return await reloader._answer(await reloader._ask(["", line], CHECK_FILE), CHECK_FILE)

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


def test_an_older_watcher_never_gets_to_see_a_test(nginx, tmp_path):
    """It would take it for a request to reload nginx."""
    old = tmp_path / "old.sh"
    old.write_text(
        'while :; do if [ -f "$1/.reload-request" ]; then t=$(sed -n 1p "$1/.reload-request"); '
        'rm "$1/.reload-request"; printf "%s ok\\n" "$t" > "$1/.reload-result"; nginx -s reload; fi; sleep 0.05; done\n'
    )
    change = FileChange(str(nginx.own), "n.conf", None, "x;\n")
    ok, output = nginx.run(lambda reloader: apply_changes(nginx.files, reloader, "n", [change]), script=old)
    assert ok is False and "older than this UI" in output and not (nginx.own / "n.conf").exists()

    async def downgraded(reloader):  # the file of a newer watcher is still there
        (nginx.own / ".nginx-version").write_text("nginx/1.30.9\n")
        reloader.timeout = 0.5
        return await apply_changes(nginx.files, reloader, "n", [change])

    ok, output = nginx.run(downgraded, script=old)
    assert ok is False and "No answer" in output and not (nginx.own / CHECK_FILE).exists()
    assert nginx.calls.read_text() == ""


def test_the_watcher_says_which_nginx_runs(nginx):
    nginx.check(FileChange(str(nginx.own), "new.conf", None, "server { new; }\n"))
    assert (nginx.own / ".nginx-version").read_text() == "nginx/1.30.9\n"
    assert not (nginx.own / ".nginx-version.tmp").exists()


@pytest.mark.parametrize("ups", range(1, 12))
def test_an_include_never_leads_out_of_the_copy(nginx, tmp_path, ups):
    outside = tmp_path / "outside.conf"
    outside.write_text("keep this;\n")
    before = sorted(tmp_path.rglob("*"))
    for path in (
        "../" * ups + str(outside).lstrip("/"),
        f"{nginx.etc}/" + "../" * ups + "etc/nginx.conf",
        f"'{nginx.etc}/..'",
        "snippets/../../outside.conf",
        f"{nginx.etc}/snippets/" + ".[.]/" * ups + str(outside).lstrip("/"),
        ".?/" * ups + "outside.conf",
        f"{nginx.etc}/" + ".*/" * ups + "x.conf",
    ):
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
    ok, output = nginx.check(
        FileChange(str(nginx.conf_d), "a.conf", "x", None),
        FileChange(str(nginx.own), "a.example.com.conf", None, "server { moved; }\n"),
    )
    assert ok is True and "moved" in output and "-> ./conf.d" not in output
    (nginx.own / "b.conf").write_text("include snippets/lan.conf;\n")
    (nginx.conf_d / "a.conf").unlink()
    ok, output = nginx.check(FileChange(str(nginx.snippets), "lan.conf", "x", None))
    assert "-> ./snippets" not in output and "lan.conf\nallow" not in output


@pytest.mark.parametrize(
    "include",
    [
        "./snippets/lan.conf",
        "{etc}/snippets//lan.conf",
        "{etc}/././snippets/./lan.conf",
        "{etc}/*/lan.conf",
        "{etc}/snippet?/l*.conf",
    ],
)
def test_a_changed_file_is_found_however_it_is_included(nginx, include):
    (nginx.conf_d / "a.conf").write_text(f"include {include.format(etc=nginx.etc)};\n")
    ok, output = nginx.check(FileChange(str(nginx.snippets), "lan.conf", "x", "BROKEN\n"))
    assert ok is False and "== ./snippets/lan.conf\nBROKEN" in output


def test_a_new_file_below_a_pattern_for_directories(nginx):
    (nginx.etc / "nginx.conf").write_text(f"http {{ include {nginx.etc}/o*/*.conf; }}\n")
    ok, output = nginx.check(FileChange(str(nginx.own), "n.conf", None, "new;\n"))
    assert ok is True and "== ./own/n.conf" in output
    (nginx.etc / "nginx.conf").write_text(
        f"http {{ include {nginx.etc}/mime*.conf; include {nginx.etc}/o*.conf; }}\n"
    )  # * does not match a slash
    assert "does not load" in nginx.check(FileChange(str(nginx.own), "n.conf", None, "new;\n"))[1]


def test_what_is_not_a_file_is_refused(nginx):
    os.symlink("/nowhere", nginx.conf_d / "dangling.conf")
    ok, output = nginx.check(FileChange(str(nginx.own), "n.conf", None, "x;\n"))
    assert ok is False and "dangling.conf is included, but it is not a file" in output
    (nginx.conf_d / "dangling.conf").unlink()
    ok, output = nginx.check(FileChange(str(nginx.own), "n.conf", None, "include snippets;\n"))
    assert ok is False and "snippets is included, but it is not a file" in output
