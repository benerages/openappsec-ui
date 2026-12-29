"""nginx files of versions before 1.0.0, and of nginx modules before that of OAS WAF."""

import pytest

from oas_waf_control import before_1_0
from oas_waf_control.proxy_hosts.older import converted, outdated, silent, switched_on

SITE = """# a comment stays
server {
    listen 443 ssl;
    waf_engine rust;   # the new one
    waf_agent_down pass;
    ngx_cp_async_mode on;
    location / {
        proxy_pass http://app:80;
    }
    location /files/ {
        cp-nano-nginx-attachment off;
        proxy_pass http://app:81;
    }
}
"""


def test_a_site_with_old_directives():
    assert outdated(SITE) == ["cp-nano-nginx-attachment", "waf_engine", "ngx_cp_async_mode"]
    new = converted(SITE)
    assert (
        new
        == """# a comment stays
server {
    listen 443 ssl;
    waf on;   # the new one
    waf_agent_down pass;
    location / {
        proxy_pass http://app:80;
    }
    location /files/ {
        waf off;
        proxy_pass http://app:81;
    }
}
"""
    )
    assert outdated(new) == [] and converted(new) == new


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("waf_engine cpp;", "waf on;"),  # examined before by the other agent
        ("cp-nano-nginx-attachment on;\nwaf_engine rust;", "waf on;\n"),
        ("waf_engine rust;\ncp-nano-nginx-attachment off;", "waf off;\n"),
        ("waf_observer on;\nwaf_observer_socket /run/oas/agent.sock;\nlisten 80;", "listen 80;"),
        ("cp_worker_processes 4; # as many\nlisten 80;", "listen 80;"),
        ("listen 80; cp_worker_processes 4; listen 81;", "listen 80; listen 81;"),
        # inside of a block that was switched off, naming the agent switched nothing on
        ("cp-nano-nginx-attachment off; location /a { waf_engine rust; }", "waf off; location /a { }"),
        (
            "cp-nano-nginx-attachment off; location /a { cp-nano-nginx-attachment on; }",
            "waf off; location /a { waf on; }",
        ),
        ("waf on;\nwaf_engine rust;", "waf on;\n"),
        ("# waf_engine rust;\nset $a 'waf_engine rust;';", "# waf_engine rust;\nset $a 'waf_engine rust;';"),
        (
            f"proxy_set_header Connection {before_1_0.MAP_VARIABLE};",
            "proxy_set_header Connection $oas_control_connection;",
        ),
    ],
)
def test_each_old_directive(old, new):
    assert converted(old) == new


def test_a_site_that_does_not_say_whether_it_is_examined():
    text = "server {\n    listen 80;\n    return 301 https://a;\n}\nserver {\n  listen 443;\n  location / { proxy_pass http://a; }\n}\n"
    assert silent(text)
    new = switched_on(text)
    assert new == text.replace("server {\n  listen 443;", "server {\n  waf on;\n  listen 443;")
    assert not silent(new) and switched_on(new) == new
    assert not silent("waf on;\n" + text)  # it says so for all of them
    assert not silent("server { listen 80; return 404; }") and not silent("server {")
    assert switched_on("server { location / { proxy_pass http://a; } }") == (
        "server { waf on; location / { proxy_pass http://a; } }"
    )
