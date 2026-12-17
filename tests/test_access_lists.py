import asyncio
import ipaddress
import os
from dataclasses import replace
from pathlib import Path

import pytest

from conftest import ChecksPass
from openappsec_ui import access_lists
from openappsec_ui.access_changes import LockoutRisk, apply_access_change, follow_admins, includes, list_items
from openappsec_ui.access_lists import AccessList, Entry, allows, from_rows, parse, render
from openappsec_ui.config import Settings
from openappsec_ui.proxy_hosts import FileChange, ProxyHostChanged, ProxyHostFiles, access_choices, file_version

LAN = """# Internal networks only
allow 192.0.2.0/24;
allow 2001:db8::/64; # office
# the old printer
deny 192.0.2.9;
deny all;
"""
IP = ipaddress.ip_address


class FakeReloader(ChecksPass):
    def __init__(self, ok=True):
        self.ok = ok

    async def reload(self, names=()):
        return self.ok, "nginx says"


def test_parse_keeps_addresses_notes_and_comments():
    lan = parse("lan", LAN)
    assert lan == AccessList(
        "lan",
        [
            Entry("allow", "192.0.2.0/24"),
            Entry("allow", "2001:db8::/64", "office"),
            Entry("deny", "192.0.2.9", "the old printer"),
        ],
        "deny",
        "Internal networks only",
    )
    assert parse("lan", render(lan)) == lan
    assert parse("lan", LAN.replace("\n", "\r\n")) == lan


def test_a_list_without_a_last_rule_allows_everyone_else():
    access = parse("x", "deny 192.0.2.1;\n")
    assert access.default == "" and render(access) == "deny 192.0.2.1;\n"
    assert allows(access, IP("192.0.2.2")) and not allows(access, IP("192.0.2.1"))


@pytest.mark.parametrize(
    "text",
    [
        "",
        "# only a comment\n",
        "allow all; add_header X 1;\n",
        "satisfy any;\nallow all;\n",
        "allow 192.0.2.1\n",
        "location / { allow all; }\n",
        "allow '192.0.2.1';\n",
    ],
)
def test_other_files_are_not_access_lists(text):
    assert parse("x", text) is None


def test_the_first_matching_entry_counts():
    lan = parse("lan", "allow 192.0.2.9;\ndeny 192.0.2.0/24;\nallow 192.0.2.8;\nallow 2001:db8::/32;\ndeny all;\n")
    assert [allows(lan, IP(a)) for a in ("192.0.2.9", "192.0.2.8", "2001:db8::1", "198.51.100.1")] == [
        True,
        False,
        True,
        False,
    ]


def test_rows_are_checked():
    rows = [("allow", " 192.0.2.7/24 ", "a\nb"), ("allow", "", ""), ("deny", "2001:DB8::1", "")]
    access, errors = from_rows("x", rows, "deny", "one\r\ntwo; allow all;")
    assert errors == []
    assert render(access) == "# one\n# two; allow all;\nallow 192.0.2.0/24; # a b\ndeny 2001:db8::1;\ndeny all;\n"
    for row in (
        ("allow", "192.0.2.300", ""),
        ("allow", "x; allow all", ""),
        ("run", "192.0.2.1", ""),
        ("allow", "", "note only"),
        ("allow", "fe80::1%eth0", ""),
        ("allow", "192.0.2.1", "x" * 201),
    ):
        assert from_rows("x", [row], "deny", "")[1], row
    assert from_rows("x", [("allow", "192.0.2.1", "")] * 2, "deny", "")[1]
    assert from_rows("x", [], "maybe", "")[1]


@pytest.fixture
def files(tmp_path):
    for name in ("own", "conf.d", "snippets"):
        (tmp_path / name).mkdir()
    (tmp_path / "snippets" / "lan.conf").write_text(LAN)
    (tmp_path / "snippets" / "spare.conf").write_text("deny all;\n")
    (tmp_path / "snippets" / "proxy.conf").write_text("proxy_http_version 1.1;\n")
    (tmp_path / "conf.d" / "ui.conf").write_text(
        "server { server_name ui.example.com; location / { include /etc/nginx/snippets/lan.conf; } }\n"
    )
    return ProxyHostFiles(
        Settings(
            base_url="https://ui.example.com",
            data_dir=str(tmp_path),
            proxy_conf_dir=str(tmp_path / "own"),
            proxy_extra_conf_dir=str(tmp_path / "conf.d"),
            proxy_access_dir=str(tmp_path / "snippets"),
        )
    )


def change(files, name, access, reloader=None, **kw):
    return asyncio.run(
        apply_access_change(files, reloader or FakeReloader(), name, access, ui_host="ui.example.com", **kw)
    )


def test_lists_show_where_they_are_used(files):
    items = {i.access.name: i for i in list_items(files, "ui.example.com")}
    assert list(items) == ["lan", "spare"]  # proxy.conf is something else
    assert items["lan"].usage.files == ["ui"] and items["lan"].usage.by_ui
    assert items["spare"].usage.files == []


@pytest.mark.parametrize(
    "include, found",
    [
        ("./snippets/lan.conf", True),
        ("/etc/nginx/snippets//lan.conf", True),
        ("/etc/nginx/./conf.d/../snippets/lan.conf", True),
        ("../nginx/snippets/lan.conf", True),
        ("/etc/nginx/snippets/lan.conf", True),
        ("snippets/lan.conf", True),
        ("/etc/nginx/snippets/*.conf", True),
        ("/etc/nginx/*/lan.conf", True),
        ("/etc/nginx/*.conf", False),
        ("/etc/nginx/*/*/lan.conf", False),
        ("/*.conf", False),
        ("'snippets/lan.conf'", True),
        ("/etc/nginx/snippets/wlan.conf", False),
        ("other/lan.conf", False),
    ],
)
def test_includes(include, found):
    assert includes(f"location / {{ include {include}; }}", "/etc/nginx/snippets/lan.conf") is found
    assert not includes(f"# include {include};\n", "/etc/nginx/snippets/lan.conf")


def test_lists_are_choices_for_hosts(files):
    s = files.settings
    assert {c.label: c.lines for c in access_choices(s)}["lan"] == "include /etc/nginx/snippets/lan.conf;"
    s = replace(s, proxy_access="LAN only=/etc/nginx/snippets/lan.conf")  # known by this name already
    assert [c.label for c in access_choices(s)] == ["LAN only", "spare", "Public"]


def test_change_create_and_remove(files):
    path = Path(files.access_dir, "lan.conf")
    access = replace(parse("lan", LAN), entries=[Entry("allow", "198.51.100.0/24")])
    reloader = FakeReloader()
    assert change(files, "lan", access, reloader, expected=file_version(LAN), client=IP("198.51.100.1"))[0]
    assert path.read_text() == render(access) and reloader.checked[0].need == "loaded"
    with pytest.raises(ProxyHostChanged):
        change(files, "lan", access, expected=file_version(LAN))
    with pytest.raises(ValueError, match="still used by ui"):
        change(files, "lan", None)
    reloader = FakeReloader()
    assert change(files, "spare", None, reloader)[0] and reloader.checked[0].need == "unused"
    assert not Path(files.access_dir, "spare.conf").exists()
    with pytest.raises(ValueError, match="already exists"):
        change(files, "proxy", access, new=True)
    reloader = FakeReloader()
    assert change(files, "new", access, reloader, new=True)[0]
    assert Path(files.access_dir, "new.conf").exists() and reloader.checked[0].need == "any"


def test_a_list_nginx_refuses_is_put_back(files):
    assert change(files, "lan", replace(parse("lan", LAN), entries=[]), FakeReloader(False))[0] is False
    assert Path(files.access_dir, "lan.conf").read_text() == LAN


def test_nobody_locks_themselves_out(files):
    access = replace(parse("lan", LAN), entries=[])
    with pytest.raises(ValueError, match="lock you out"):
        change(files, "lan", access, client=IP("192.0.2.1"), confirmed=True)
    assert change(files, "spare", access, client=IP("192.0.2.1"))[0]  # not the list of the UI's site
    Path(files.extra_dir, "ui.conf").unlink()  # now the UI cannot tell
    with pytest.raises(LockoutRisk):
        change(files, "lan", access, client=IP("192.0.2.1"))
    Path(files.extra_dir, "wild.conf").write_text("server { server_name *.example.com; }\n")  # not the site itself
    with pytest.raises(LockoutRisk):
        change(files, "lan", access, client=IP("192.0.2.1"))
    assert change(files, "lan", access, client=IP("192.0.2.1"), confirmed=True)[0]


@pytest.mark.parametrize(
    "text, by_ui",
    [
        ("server { server_name ui.example.com; } server { server_name b.example.com; include LIST; }", False),
        ("server { server_name ui.example.com; include LIST; } server { server_name b.example.com; }", True),
        ("http { server { server_name ui.example.com; location / { include LIST; } } }", True),
        ("http { server { server_name ui.example.com; } server { server_name b.example.com; include LIST; } }", False),
        ("include LIST; server { server_name ui.example.com; }", True),
        ("http { include LIST; server { server_name ui.example.com; } }", True),
        ("server { server_name ui.example.com; } server { include LIST; }", True),  # whose name may be in an include
        (
            "server { server_name ui.example.com; } server { server_name b.example.com; include LIST; } }",
            True,
        ),  # broken
        ("server { server_name b.example.com; include LIST; }", False),
    ],
)
def test_whether_the_ui_uses_a_list_is_decided_per_server_block(files, text, by_ui):
    Path(files.extra_dir, "ui.conf").write_text(text.replace("LIST", "/etc/nginx/snippets/lan.conf") + "\n")
    used = {i.access.name: i for i in list_items(files, "ui.example.com")}["lan"].usage
    assert used.files == ["ui"] and used.by_ui is by_ui


def test_links_are_neither_listed_nor_replaced(files, tmp_path):
    (tmp_path / "target").write_text(LAN)
    os.symlink(tmp_path / "target", Path(files.access_dir, "linked.conf"))
    assert "linked" not in [a.name for a, _t in access_lists.read_lists(files.access_dir)]
    with pytest.raises(ValueError):
        change(files, "linked", parse("linked", LAN), new=True)
    assert (tmp_path / "target").read_text() == LAN


def test_a_list_follows_the_admins(files):
    path = Path(files.access_dir, "lan.conf")
    path.write_text(render(replace(parse("lan", LAN), follows_admins=True)))
    admins = [("192.0.2.5", "laptop"), ("2001:db8::/64", "")]
    assert "empty" in asyncio.run(follow_admins(files, FakeReloader(), lambda: []))["lan"]
    assert "192.0.2.0/24" in path.read_text()  # an empty admin list is not taken over
    assert "lan" in asyncio.run(follow_admins(files, FakeReloader(False), lambda: admins))
    files.finish()
    assert asyncio.run(follow_admins(files, FakeReloader(), lambda: admins)) == {}
    followed = parse("lan", path.read_text())
    assert followed.follows_admins and followed.description == "Internal networks only"
    assert followed.entries == [Entry("allow", "192.0.2.5", "laptop"), Entry("allow", "2001:db8::/64")]
    before = path.stat().st_mtime_ns
    assert asyncio.run(follow_admins(files, FakeReloader(False), lambda: admins)) == {}  # nothing to do
    assert path.stat().st_mtime_ns == before
    assert Path(files.access_dir, "spare.conf").read_text() == "deny all;\n"


def test_a_list_used_by_another_snippet(files):
    Path(files.access_dir, "common").write_text("include /etc/nginx/snippets/spare.conf;\n")
    items = {i.access.name: i for i in list_items(files, "ui.example.com")}
    assert items["spare"].usage.files == ["common"]


def test_the_site_of_the_ui_uses_a_list_through_snippets(files):
    Path(files.access_dir, "inner.conf").write_text("include snippets/lan.conf;\ngzip off;\n")
    Path(files.access_dir, "outer.conf").write_text("include snippets/inner.conf;\ninclude snippets/outer.conf;\n")
    site = Path(files.extra_dir, "ui.conf")
    site.write_text(site.read_text().replace("lan.conf", "outer.conf"))
    used = {i.access.name: i for i in list_items(files, "ui.example.com")}["lan"].usage
    assert used.files == ["inner", "outer", "ui"] and used.by_ui
    with pytest.raises(ValueError, match="lock you out"):
        change(files, "lan", replace(parse("lan", LAN), entries=[]), client=IP("192.0.2.1"), confirmed=True)


def test_usage_when_the_lists_are_in_the_directory_of_the_hosts(files):
    s = replace(files.settings, proxy_access_dir=files.dir, proxy_access_path="/etc/nginx/own")
    files = ProxyHostFiles(s)
    Path(files.dir, "lan.conf").write_text(LAN)
    Path(files.extra_dir, "x.conf").write_text("server { include /etc/nginx/own/lan.conf; }\n")
    assert list_items(files, "")[0].usage.files == ["x"]


def test_all_belongs_to_everyone_else():
    access, errors = from_rows("x", [("allow", "ALL", "")], "deny", "")
    assert errors and access.entries
    shadowed = parse("x", "allow 192.0.2.1;\nallow all;\ndeny 192.0.2.2;\ndeny all;\n")
    assert shadowed.everyone_else == "allow" and allows(shadowed, IP("192.0.2.2"))
    assert parse("lan", LAN).everyone_else == "deny"


def test_netmasks_become_prefixes():
    rows = [("allow", "192.0.2.0/255.255.255.0", ""), ("allow", "192.0.2.4/32", ""), ("deny", "2001:db8::/032", "")]
    access, errors = from_rows("x", rows, "deny", "")
    assert not errors and [e.address for e in access.entries] == ["192.0.2.0/24", "192.0.2.4/32", "2001:db8::/32"]


def test_a_description_cannot_make_a_list_follow_the_admins():
    text = access_lists.FOLLOWS_ADMINS[2:]
    access, _errors = from_rows("x", [("allow", "192.0.2.1", "")], "deny", f"one\n {text} ")
    assert access.description == "one" and not parse("x", render(access)).follows_admins


def test_the_name_of_the_map_is_taken(files):
    with pytest.raises(ValueError, match="uses itself"):
        change(files, "00-openappsec-ui", parse("x", LAN), new=True)
    # and the undo tells the map from a file of that name elsewhere
    target = FileChange(files.access_dir, "00-openappsec-ui.conf", None, LAN)
    files.begin("x", [target])
    files.put(target)
    files.restore()
    assert not Path(files.access_dir, "00-openappsec-ui.conf").exists()


def test_an_address_removed_during_the_test_is_not_let_in(files):
    path = Path(files.access_dir, "lan.conf")
    path.write_text(render(replace(parse("lan", LAN), follows_admins=True)))
    before, admins = path.read_text(), [("192.0.2.5", ""), ("192.0.2.6", "")]

    class Removes(FakeReloader):
        async def check(self, files, changes, names=()):
            admins.pop()
            return await super().check(files, changes, names)

    assert "changed meanwhile" in asyncio.run(follow_admins(files, Removes(), lambda: tuple(admins)))["lan"]
    assert path.read_text() == before and files.unsettled() is None
    assert asyncio.run(follow_admins(files, FakeReloader(), lambda: admins)) == {}
    assert "192.0.2.6" not in path.read_text()
