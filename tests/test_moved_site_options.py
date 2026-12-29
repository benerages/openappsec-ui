"""The options of the form for a site that was moved there from a file."""

from dataclasses import replace
from pathlib import Path

import pytest

from oas_waf_control.adopt import adopt, same_directives
from oas_waf_control.config import Settings
from oas_waf_control.nginx_syntax import parse
from oas_waf_control.proxy_hosts import lifted, parse_host_file, render, validate, written

CERTS = Path(__file__).parent / "fixtures" / "certs"
LIVE = "/etc/nginx/certs/live/wild"
SNIPPETS = {
    "listen.conf": "listen 443 ssl;\nlisten 443 quic;\nhttp2 on;\nadd_header Alt-Svc 'h3=\":443\"; ma=86400' always;\n",
    "security.conf": '# headers of every site\nadd_header Strict-Transport-Security "max-age=31536000" always;\n'
    'add_header X-Frame-Options "SAMEORIGIN" always;\nadd_header X-Content-Type-Options "nosniff" always; # end',
    "proxy.conf": "proxy_http_version 1.1;\nproxy_set_header Host $host$port_suffix;\nproxy_set_header X-Forwarded-Host $host$port_suffix;\n"
    "proxy_set_header Upgrade $http_upgrade;\n",
    "lan.conf": "allow 192.0.2.0/24;\ndeny all;\n",
}
SITE = f"""server {{
    include /etc/nginx/snippets/listen.conf;
    server_name git.example.com;
    ssl_certificate     {LIVE}/fullchain.pem;
    ssl_certificate_key {LIVE}/privkey.pem;
    access_log /var/log/nginx/git.example.com.access.log combined;
    include /etc/nginx/snippets/security.conf;

    location / {{
        include /etc/nginx/snippets/lan.conf;
        include /etc/nginx/snippets/proxy.conf;
        proxy_pass http://127.0.0.1:3003;
        proxy_request_buffering off; # large pushes
    }}
}}
"""


@pytest.fixture
def settings(tmp_path):
    for name, text in SNIPPETS.items():
        (tmp_path / name).write_text(text)
    return Settings(
        base_url="https://ui.example.com",
        data_dir=str(tmp_path),
        proxy_access_dir=str(tmp_path),
        proxy_access_path="/etc/nginx/snippets",
        proxy_cert_dir=str(CERTS),
        proxy_cert_path="/etc/nginx/certs/live",
        proxy_sign_in="A=authelia http://authelia:9091; G=oauth2-proxy http://o2p:4180",
        proxy_client_ca="Staff=/etc/nginx/ca/staff.pem",
        proxy_http3=True,
    )


def moved(settings, text=SITE, **options):
    return replace(adopt(text, settings), **options)


def block(text, *path):
    """The directives of a block, with those of the files it includes in their place."""
    statements = parse(text)
    for words in (["server"], *path):
        statements = next(s for s in statements if s.words == list(words)).children

    def lines(found):
        for s in found:
            name = s.values[-1].removeprefix("/etc/nginx/snippets/")
            if s.values[0] == "include" and name in SNIPPETS:
                yield from lines(parse(SNIPPETS[name]))
            elif s.body is None:
                yield " ".join(s.words)

    return list(lines(statements))


ROOT = ["location", "/"]


def test_a_move_shows_buffering_as_a_switch_and_changes_nothing(settings):
    h = moved(settings)
    assert not h.request_buffering and h.response_buffering and "proxy_request_buffering" not in h.custom_location
    text = render(h, settings)
    assert same_directives(SITE, text) and parse_host_file(text) == h
    assert "# large pushes" in text
    # a site moved by an older version is shown the same way
    old = replace(h, request_buffering=True, custom_location=h.custom_location + "\nproxy_request_buffering off;")
    assert same_directives(render(old, settings), render(lifted(old, settings), settings))
    assert not lifted(old, settings).request_buffering
    on = replace(old, custom_location="proxy_request_buffering on;")
    assert lifted(on, settings) == on


def test_the_form_knows_what_the_file_says(settings):
    said = {k: (f.values[2], f.file) for k, f in written(moved(settings), settings).items()}
    assert said.pop("http3") == ("quic", "/etc/nginx/snippets/listen.conf")
    security, proxy = "/etc/nginx/snippets/security.conf", "/etc/nginx/snippets/proxy.conf"
    assert said == {
        "hsts": ("max-age=31536000", security),
        "frame": ("SAMEORIGIN", security),
        "upstream_host": ("$host$port_suffix", proxy),
    }
    # nginx takes the headers of the location if it has any
    own = moved(settings, SITE.replace("proxy_pass", "add_header X-Own 1;\n proxy_pass"))
    assert set(written(own, settings)) == {"upstream_host", "http3"}


def test_an_option_takes_the_place_of_the_line_in_an_included_file(settings):
    h = moved(settings, hsts="on")
    assert validate(h, settings) == []
    text = render(h, settings)
    lines = block(text)
    assert [line for line in lines if "Strict-Transport" in line and "add_header" in line] == [
        'add_header Strict-Transport-Security "max-age=63072000" always'
    ]
    # everything else is still there, once
    assert (
        'add_header X-Frame-Options "SAMEORIGIN" always' in lines
        and 'add_header X-Content-Type-Options "nosniff" always' in lines
    )
    assert "security.conf;" not in text and "# copied from /etc/nginx/snippets/security.conf" in text
    assert "include /etc/nginx/snippets/listen.conf;" in text and "include /etc/nginx/snippets/proxy.conf;" in text
    again = parse_host_file(text)
    assert again.hsts == "on" and block(render(again, settings)) == lines
    assert (
        block(render(replace(again, hsts="preload"), settings)).count(
            'add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always'
        )
        == 1
    )


def test_an_option_can_be_turned_off(settings):
    h = moved(settings, hsts="off", frame="off")
    assert validate(h, settings) == []
    text = render(h, settings)
    assert "Strict-Transport" not in " ".join(block(text)) and "X-Frame" not in " ".join(block(text))
    assert 'add_header X-Content-Type-Options "nosniff" always' in block(text)
    saved = parse_host_file(text)
    assert (saved.hsts, saved.frame) == ("", "")
    assert validate(replace(h, adopted=False), settings)  # only where a file can say something


def test_a_header_in_the_location_too(settings):
    site = SITE.replace(
        "proxy_pass", "add_header X-Own 1;\n        add_header x-frame-options DENY;\n        proxy_pass"
    )
    lines = block(render(moved(settings, site, frame="SAMEORIGIN"), settings), ROOT)
    assert 'add_header X-Frame-Options "SAMEORIGIN" always' in lines and "add_header x-frame-options DENY" not in lines
    assert "add_header X-Own 1" in lines
    # with this, nginx does hand them down, and they would be sent twice
    merged = render(
        moved(settings, site.replace("access_log", "add_header_inherit merge;\n access_log"), noindex=True), settings
    )
    assert "X-Robots" not in " ".join(block(merged, ROOT)) and "add_header X-Robots-Tag" in " ".join(block(merged))


def test_the_host_name_for_the_upstream(settings):
    def to_app(text):
        return [line.split(" ", 1)[1] for line in block(text, ROOT) if line.startswith("proxy_set_header")]

    h = moved(settings, upstream_host=True, upstream="https://backend.example.net")
    text = render(h, settings)
    assert sorted(to_app(text)) == ["Host $proxy_host", "Upgrade $http_upgrade", "X-Forwarded-Host $host$port_suffix"]
    assert "proxy_ssl_server_name on" in block(text, ROOT) and "include /etc/nginx/snippets/lan.conf;" in text
    # lines in the server block: nginx drops them for a location with one of its own
    site = SITE.replace("        include /etc/nginx/snippets/proxy.conf;\n", "").replace(
        "    access_log", "    include /etc/nginx/snippets/proxy.conf;\n    access_log"
    )
    assert to_app(render(moved(settings, site), settings)) == []
    text = render(moved(settings, site, upstream_host=True), settings)
    assert sorted(to_app(text)) == ["Host $proxy_host", "Upgrade $http_upgrade", "X-Forwarded-Host $host$port_suffix"]
    assert "include /etc/nginx/snippets/proxy.conf;" in text


@pytest.mark.parametrize("own_lines", [True, False])
def test_sign_in(settings, own_lines):
    site = SITE if own_lines else SITE.replace("        include /etc/nginx/snippets/proxy.conf;\n", "")
    site = site.replace("    access_log", "    proxy_set_header Remote-User $remote_user;\n    access_log")
    if own_lines:
        site = site.replace("        proxy_pass", "        proxy_set_header remote-user x;\n        proxy_pass")
    h = moved(settings, site, sign_in="a")
    assert validate(h, settings) == []
    text = render(h, settings)
    server, root = block(text), block(text, ROOT)
    assert "auth_request /.oas-waf-control/auth" in server and "error_page 401 = @oas_control_sign_in" in server
    # the name of the user comes from the service only, wherever nginx takes the lines from
    for lines in [server, root] if own_lines else [server]:
        assert [line for line in lines if "remote-user" in line.lower()] == [
            "proxy_set_header Remote-User $oas_control_user0"
        ]
    assert own_lines or not any(line.startswith("proxy_set_header") for line in root)
    assert parse_host_file(text).sign_in == "a"


def test_pages_of_the_service_have_the_access_rule(settings):
    text = render(moved(settings, sign_in="g"), settings)
    assert "deny all" in block(text, ["location", "^~", "/oauth2/"])


def test_client_certificate(settings):
    h = moved(settings, client_ca="staff")
    assert validate(h, settings) == []
    text = render(h, settings)
    assert "ssl_verify_client on" in block(text)
    assert "proxy_set_header X-SSL-Client-Verify $ssl_client_verify" in block(text, ROOT)


@pytest.mark.parametrize(
    "old, new, options, reason",
    [
        ("access_log", "auth_request /mine;\n access_log", {"sign_in": "a"}, "auth_request"),
        ("proxy_pass", "auth_request off;\n proxy_pass", {"sign_in": "a"}, "auth_request"),
        ("proxy_pass", "auth_basic x;\n proxy_pass", {"sign_in": "g"}, "auth_basic"),
        ("access_log", "ssl_verify_client off;\n access_log", {"client_ca": "staff"}, "ssl_verify_client"),
        ("access_log", "listen 80;\n access_log", {"client_ca": "staff"}, "without TLS"),
        ("include /etc/nginx/snippets/listen.conf;", "", {"client_ca": "staff"}, "without TLS"),
    ],
)
def test_what_would_undo_a_protection_is_refused(settings, old, new, options, reason):
    site = SITE.replace(old, new, 1)
    assert validate(moved(settings, site), settings) == []
    assert reason in " ".join(validate(moved(settings, site, **options), settings))


def test_the_same_in_an_included_file(settings, tmp_path):
    (tmp_path / "proxy.conf").write_text("include snippets/more.conf;\n")
    (tmp_path / "more.conf").write_text("auth_request off;\n")
    assert "auth_request" in " ".join(validate(moved(settings, sign_in="a"), settings))


def test_files_the_ui_cannot_read(settings):
    """It must not guess what a file says that nginx reads."""
    for include in (
        "/etc/letsencrypt/options.conf",
        "/etc/nginx/snippets/s*.conf",
        "other.conf",
        "/etc/nginx/snippets/none.conf",
    ):
        site = SITE.replace("access_log", f"include {include};\n    access_log")
        h = moved(settings, site)
        assert same_directives(site, render(h, settings))
        for options in ({"hsts": "on"}, {"sign_in": "a"}, {"client_ca": "staff"}):
            with pytest.raises(ValueError, match="cannot read"):
                render(replace(h, **options), settings)


def test_access_rules_are_not_copied(settings, tmp_path):
    (tmp_path / "security.conf").write_text(SNIPPETS["security.conf"])
    h = moved(settings, hsts="on")
    (tmp_path / "security.conf").write_text(SNIPPETS["security.conf"] + "\ninclude /etc/nginx/snippets/lan.conf;\n")
    with pytest.raises(ValueError, match="access rules"):
        render(h, settings)


def test_files_in_files_and_several_on_one_line(settings, tmp_path):
    (tmp_path / "outer.conf").write_text("gzip off;\ninclude snippets/security.conf;\n")
    site = SITE.replace(
        "include /etc/nginx/snippets/security.conf;",
        "etag off; include /etc/nginx/snippets/outer.conf; gunzip on; # here",
    )
    text = render(moved(settings, site, hsts="on"), settings)
    lines = block(text)
    assert {"etag off", "gzip off", "gunzip on", 'add_header X-Content-Type-Options "nosniff" always'} <= set(lines)
    assert "max-age=31536000" not in text.split("\n", 3)[-1] and "# here" in text


def test_an_include_for_a_site_of_the_form_counts_as_well(settings, tmp_path):
    (tmp_path / "own.conf").write_text("add_header X-Own 1;\n")
    h = replace(
        moved(settings),
        adopted=False,
        custom_server="",
        noindex=True,
        custom_location="include /etc/nginx/snippets/own.conf;",
    )
    assert "X-Robots-Tag" in " ".join(block(render(h, settings), ROOT))


@pytest.mark.parametrize(
    "server, location, sent",
    [
        ("add_header_inherit merge;", "add_header_inherit on; add_header X-Own 1;", True),
        ("add_header_inherit merge;", "add_header_inherit off;", True),
        ("add_header_inherit off;", "", True),
        ("", "add_header_inherit off;", True),
        ("", "add_header_inherit MERGE; add_header X-Own 1;", False),
        ("add_header_inherit merge;", "add_header X-Own 1;", False),
        ("add_header_inherit merge;", "", False),
    ],
)
def test_headers_that_nginx_does_not_hand_down_are_repeated(settings, server, location, sent):
    """Whichever add_header_inherit counts for location /, the header is sent, and once."""
    site = SITE.replace("access_log", f"{server}\n    access_log").replace(
        "proxy_pass", f"{location}\n        proxy_pass"
    )
    text = render(moved(settings, site, noindex=True), settings)
    assert ("X-Robots-Tag" in " ".join(block(text, ROOT))) == sent
    assert "add_header X-Robots-Tag" in " ".join(block(text))


@pytest.mark.parametrize(
    "server, location, hsts",
    [
        ("add_header_inherit merge;", "add_header X-Own 1;", True),
        ("", "add_header X-Own 1;", False),
        ("", "add_header_inherit Off;", False),
    ],
)
def test_the_form_knows_which_headers_are_handed_down(settings, server, location, hsts):
    site = SITE.replace("access_log", f"{server}\n    access_log").replace(
        "proxy_pass", f"{location}\n        proxy_pass"
    )
    assert ("hsts" in written(moved(settings, site), settings)) == hsts


def test_many_files_with_the_same_header(settings, tmp_path):
    for n in range(25):
        (tmp_path / f"h{n}.conf").write_text(
            f"add_header Strict-Transport-Security max-age={n};\nproxy_set_header Remote-User u{n};\n"
        )
    includes = "".join(f"include /etc/nginx/snippets/h{n}.conf;\n" for n in range(25))
    text = render(
        moved(settings, SITE.replace("access_log", includes + "access_log"), hsts="on", sign_in="a"), settings
    )
    assert "/h" not in text.replace("# copied from /etc/nginx/snippets/h", "").replace("http://", "")
    lines = block(text)
    assert len([line for line in lines if line.startswith("add_header Strict-Transport")]) == 1
    assert len([line for line in lines if "Remote-User" in line]) == 1


def test_access_rules_in_a_block_are_not_copied_either(settings, tmp_path):
    h = moved(settings, hsts="on")
    (tmp_path / "security.conf").write_text(
        SNIPPETS["security.conf"] + "\nlocation /metrics { limit_except GET { deny all; } }\n"
    )
    with pytest.raises(ValueError, match="access rules"):
        render(h, settings)


def test_a_null_byte_is_an_error_and_no_crash(settings, tmp_path):
    (tmp_path / "null.conf").write_text("etag off;\x00")
    h = moved(settings)
    for name in ("a\x00b", "null.conf"):
        bad = replace(h, custom_server=f'{h.custom_server}\ninclude "/etc/nginx/snippets/{name}";')
        assert written(bad, settings)["upstream_host"]
        with pytest.raises(ValueError, match="cannot read"):
            render(replace(bad, hsts="on"), settings)
        validate(replace(bad, sign_in="a"), settings)


def test_satisfy_in_capitals(settings):
    h = moved(settings, sign_in="g")
    text = render(replace(h, custom_location=h.custom_location + "\nsatisfy ANY;"), settings)
    assert "deny all" not in block(text, ["location", "^~", "/oauth2/"])


def test_the_host_name_of_the_site_comes_back(settings):
    """Its line was taken out when the host name of the upstream was chosen; without one, nginx would
    go on sending that."""
    for site in (
        SITE,
        SITE.replace("        include /etc/nginx/snippets/proxy.conf;\n", "        proxy_set_header Host $host;\n"),
    ):
        saved = parse_host_file(render(moved(settings, site, upstream_host=True), settings))
        h = replace(saved, upstream_host=False)
        h.adopt_from(saved, settings)
        assert "proxy_set_header Host $host" in block(render(h, settings), ROOT)
        again = parse_host_file(render(h, settings))
        before = replace(again)
        again.adopt_from(h, settings)
        assert again == before
    # still in the server block, from where nginx hands it down: nothing to add
    server = SITE.replace("        include /etc/nginx/snippets/proxy.conf;\n", "").replace(
        "    access_log", "    include /etc/nginx/snippets/proxy.conf;\n    access_log"
    )
    saved = parse_host_file(render(moved(settings, server, upstream_host=True), settings))
    h = replace(saved, upstream_host=False)
    h.adopt_from(saved, settings)
    assert not any(line.startswith("proxy_set_header") for line in block(render(h, settings), ROOT))


def test_a_broken_file_of_the_server_block_does_not_matter_for_buffering(settings, tmp_path):
    """The option is for location / only, so the UI need not understand the rest."""
    h = moved(settings, SITE.replace("access_log", "include /etc/nginx/snippets/broken.conf;\n    access_log"))
    (tmp_path / "broken.conf").write_text("add_header X-Broken 1\n")
    assert "proxy_request_buffering off" in block(render(h, settings), ROOT)


TCP_SITE = SITE.replace(
    "include /etc/nginx/snippets/listen.conf;",
    "listen 443 ssl;\n    listen [::]:443 ssl ipv6only=on;\n    listen 80;\n    http2 on;",
)


def test_http3_next_to_the_listeners_of_the_site(settings):
    h = moved(settings, TCP_SITE, http3="on")
    assert validate(h, settings) == []
    text = render(h, settings)
    lines = block(text)
    assert [line for line in lines if line.endswith("quic")] == ["listen 443 quic", "listen [::]:443 quic"]
    assert "add_header Alt-Svc 'h3=\":443\"; ma=86400' always" in lines and "listen 80" in lines
    saved = parse_host_file(text)
    assert saved.http3 == "on" and block(render(saved, settings)) == lines
    off = block(render(replace(saved, http3=""), settings))
    assert not any("quic" in line or "Alt-Svc" in line for line in off)
    other = moved(settings, TCP_SITE.replace("443", "8443"), http3="on")
    assert 'h3=":8443"' in render(other, settings)


def test_http3_of_the_file_can_stay_or_be_turned_off(settings):
    h = moved(settings)
    assert same_directives(render(replace(h, http3="on"), settings), SITE)  # it has that already
    text = render(replace(h, http3="off"), settings)
    lines = block(text)
    assert "listen 443 ssl" in lines and "http2 on" in lines
    assert not any("quic" in line or "Alt-Svc" in line for line in lines)
    assert parse_host_file(text).http3 == "" and "http3" not in written(parse_host_file(text), settings)


@pytest.mark.parametrize(
    "old, new, choice, reason",
    [
        ("include /etc/nginx/snippets/listen.conf;", "listen 443 ssl; listen 443 quic reuseport;", "off", "reuseport"),
        ("include /etc/nginx/snippets/listen.conf;", "listen 443 quic;", "off", "not listen"),
        ("include /etc/nginx/snippets/listen.conf;", "listen 80; listen 443 quic;", "off", "not listen"),
        ("include /etc/nginx/snippets/listen.conf;", "listen unix:/run/a.sock ssl;", "on", "no listen"),
        ("access_log", 'set $n "$host $http_host"; if ($n !~ x) { return 400; } access_log', "on", "http_host"),
        ("access_log", 'set $n "$host ${http_host}"; if ($n !~ x) { return 400; } access_log', "on", "http_host"),
        (
            "access_log",
            "set $bad 1; if ($http_host = git.example.com) { set $bad 0; } if ($bad) { return 400; } access_log",
            "on",
            "http_host",
        ),
        ("proxy_pass", "if ($HTTP_HOST != git.example.com) { return 400; } proxy_pass", "on", "http_host"),
        ("access_log", "if ($http_host != git.example.com) { return 400; } access_log", "on", "http_host"),
    ],
)
def test_where_http3_would_not_work(settings, old, new, choice, reason):
    site = (SITE if "listen.conf" in old else TCP_SITE).replace(old, new, 1)
    with pytest.raises(ValueError, match=reason):
        render(moved(settings, site, http3=choice), settings)


def test_http3_stays_on_where_the_listener_is_the_default(settings, tmp_path):
    (tmp_path / "listen.conf").write_text(
        "listen 443 ssl;\nlisten 443 quic default;\n"
    )  # the old word for default_server
    with pytest.raises(ValueError, match="default_server"):
        render(moved(settings, http3="off"), settings)


def test_a_check_of_the_names_that_knows_http3(settings, tmp_path):
    (tmp_path / "names.conf").write_text('set $n "$http3 $host $http_host";\nif ($n !~ x) { return 400; }\n')
    site = TCP_SITE.replace("access_log", "include /etc/nginx/snippets/names.conf;\n    access_log")
    assert "listen 443 quic;" in render(moved(settings, site, http3="on"), settings)
    (tmp_path / "names.conf").write_text('set $n "$host $http_host";\nif ($n !~ x) { return 400; }\n')
    with pytest.raises(ValueError, match="http_host"):
        render(moved(settings, site, http3="on"), settings)
    (tmp_path / "names.conf").write_text("if ($http_host != git.example.com) { return 400; }\n")
    with pytest.raises(ValueError, match="http_host"):
        render(moved(settings, site, http3="on"), settings)


@pytest.mark.parametrize(
    "lines",
    [
        "if ($http_host_override = 1) { return 403; }",
        'set $names "$host $http_host"; if ($http3) { set $names "$host $host"; } if ($names !~* x) { return 400; }',
        'set $own $http_host; if ($own = "") { set $own $host; }',
        "if ($http3) { set $own $host; } proxy_set_header Host $own;",
        "proxy_set_header Host $http_host;",  # the module adds it before nginx looks
        "set $own $http_host; if ($request_method = TRACE) { return 405; }",
    ],
)
def test_sites_that_http3_does_not_break(settings, lines):
    site = TCP_SITE.replace("access_log", lines + "\n    access_log", 1)
    assert "listen 443 quic;" in render(moved(settings, site, http3="on"), settings)


@pytest.mark.parametrize(
    "lines, value",
    [
        ('set $n "$http3 $host $http_host"; if ($n !~ x) { return 400; }', "$http_host"),
        ("set $own $http_host;", "$own"),
    ],
)
def test_the_application_would_get_no_host_over_http3(settings, lines, value):
    """Measured: nginx keeps the empty value of $http_host it read for a set or if."""
    site = TCP_SITE.replace("access_log", lines + "\n    access_log", 1)
    h = moved(
        settings, site.replace("include /etc/nginx/snippets/proxy.conf", f"proxy_set_header Host {value}"), http3="on"
    )
    with pytest.raises(ValueError, match=r"use \$host"):
        render(h, settings)
    assert "listen 443 quic;" in render(replace(h, upstream_host=True), settings)  # that line is gone then


def test_http3_is_offered_for_every_port_of_the_site(settings):
    site = TCP_SITE.replace("listen 80;", "listen 8443 ssl; listen [::]:8443 ssl;")
    assert """add_header Alt-Svc 'h3=":443"; ma=86400, h3=":8443"; ma=86400' always;""" in render(
        moved(settings, site, http3="on"), settings
    )


def test_turning_http3_off_where_it_is_not_on(settings):
    site = SITE.replace("include /etc/nginx/snippets/listen.conf;", "listen 80;")
    assert "listen 80" in block(render(moved(settings, site, http3="off"), settings))


def test_a_moved_site_keeps_what_it_says_about_the_agent(settings):
    silent = moved(settings)
    assert (silent.waf, silent.agent_down) == ("", "") and "waf" not in "".join(block(render(silent, settings)))
    said = SITE.replace("server_name", "waf on;\n    waf_agent_down block;\n    server_name")
    h = moved(settings, said)
    assert (h.waf, h.agent_down) == ("on", "block") and "waf" not in h.custom_server
    assert same_directives(said, render(h, settings)) and parse_host_file(render(h, settings)) == h
    lines = block(render(replace(h, waf="off"), settings))
    assert "waf off;".rstrip(";") in lines and "waf on" not in lines and "waf_agent_down block" not in lines
    # one that stands in an included file gives way too
    (Path(settings.proxy_access_dir) / "listen.conf").write_text(SNIPPETS["listen.conf"] + "waf off;\n")
    text = render(moved(settings, waf="on"), settings)
    assert "waf on;" in text and "waf off;" not in text
