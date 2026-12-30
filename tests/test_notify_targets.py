"""Where OAS WAF Control may send to, and how it does: stand-ins on this machine, never a real server."""

import contextlib
import http.server
import json
import smtplib
import socket
import threading
import time

import pytest

from oas_waf_control.config import Settings
from oas_waf_control.notify.send import Answered, Failed, send_mail, send_web
from oas_waf_control.notify.targets import Guard, Refused, read_mail, read_topic, read_url

NEAR = ["172.30.80.0/24", "10.9.0.0/16", "fd00:9::/64"]
NAMES = {
    "socket-proxy": ["172.30.80.5"],
    "crowdsec.example.com": ["192.168.7.2"],
    "ntfy.example.com": ["203.0.113.9"],
    "lan.example.com": ["192.168.7.2"],
    "beside.example.com": ["10.9.0.4"],
    "crowdsec-near.example.com": ["10.9.0.5"],
    "rebound.example.com": ["127.0.0.1", "169.254.169.254", "::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "0.0.0.0"],
    "mixed.example.com": ["172.30.80.5", "203.0.113.9"],
}


def guard(**kw):
    settings = Settings(base_url="https://appsec.example.com", **kw)
    return Guard(settings, near=lambda: NEAR, resolve=lambda host: NAMES.get(host, []), own=lambda: ["10.9.0.9"])


@pytest.mark.parametrize(
    "text",
    [
        "ftp://example.com/",
        "file:///etc/passwd",
        "//example.com/x",
        "https://user:pw@example.com/",
        "https://example.com/a b",
        "https://example.com/\r\nX: 1",
        "https://exa\u00e4mple.com/",
        "https:///x",
        "https://example.com:0/",
        "https://example.com:70000/",
        "https://example.com/" + "a" * 2000,
    ],
)
def test_only_plain_web_addresses_are_taken(text):
    with pytest.raises(Refused):
        read_url(text)


def test_what_is_a_topic_and_a_mail_address():
    assert read_url(" https://Hook.example.com:8443/a?b=c ") == "https://Hook.example.com:8443/a?b=c"
    assert (
        read_topic("My-alerts_1") == "My-alerts_1" and read_mail("a.b+c@mail.example.com") == "a.b+c@mail.example.com"
    )
    for bad in ("a/b", "a b", "x" * 65, "\u00e4"):
        with pytest.raises(Refused):
            read_topic(bad)
    for bad in ("a@b, c@d.example", "a", "a@b\r\nBcc: x@example.com", "<a@example.com>", "-oQ@", "@example.com"):
        with pytest.raises(Refused):
            read_mail(bad)


@pytest.mark.parametrize(
    ("host", "port", "may"),
    [
        ("ntfy.example.com", 443, True),
        ("lan.example.com", 80, True),  # a service in the own network, on another machine or a published port
        ("lan.example.com", 2375, False),  # the API of Docker, wherever it is
        ("socket-proxy", 2375, False),  # beside Control
        ("172.30.80.5", 80, False),
        ("beside.example.com", 80, False),
        ("fd00:9::4", 80, False),
        ("rebound.example.com", 80, False),
        ("127.0.0.1", 8090, False),
        ("[::1]", 80, False),
        ("224.0.0.1", 80, False),
        ("unknown.example.com", 80, False),
    ],
)
def test_nothing_beside_control_can_be_reached(host, port, may):
    if may:
        assert guard().addresses(host, port) == NAMES[host]
    else:
        with pytest.raises((Refused, Failed)):
            guard().addresses(host, port)


def test_of_several_addresses_only_the_allowed_ones_count():
    assert guard().addresses("mixed.example.com", 443) == ["203.0.113.9"]


def test_a_network_beside_control_can_be_allowed_but_never_its_services():
    allowed = guard(notify_allow=("10.9.0.0/16",), crowdsec_lapi_url="http://crowdsec-near.example.com:8080")
    assert allowed.addresses("beside.example.com", 80) == ["10.9.0.4"]
    with pytest.raises(Refused):
        allowed.addresses("10.9.0.9", 8090)  # Control itself
    for port in (8080, 6060):
        with pytest.raises(Refused):
            allowed.addresses("crowdsec-near.example.com", port)
    # elsewhere it is the port that counts: other programs of that machine are none of its business
    far = guard(crowdsec_lapi_url="http://crowdsec.example.com:8080")
    assert far.addresses("lan.example.com", 80) == ["192.168.7.2"]
    with pytest.raises(Refused):
        far.addresses("lan.example.com", 8080)


class Here:
    """Instead of the guard: every name is this machine."""

    def addresses(self, host, port):
        return ["127.0.0.1"]


@pytest.fixture
def web():
    """A web server that keeps what it got and answers with `status`."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            server.got.append((self.command, self.path, dict(self.headers), body))
            self.send_response(server.status)
            self.send_header("Location", "/elsewhere")
            self.end_headers()
            self.wfile.write(b"a secret answer")

        do_GET = do_POST  # noqa: N815

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.got, server.status = [], 200
    server.url = f"http://hook.example.com:{server.server_address[1]}/in?key=1"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def test_a_message_arrives_at_a_web_address(web):
    send_web(web.url, Here(), json.dumps({"title": "\u00fc"}).encode(), {"Authorization": "Bearer t"})
    method, path, headers, body = web.got[0]
    assert (method, path, json.loads(body)) == ("POST", "/in?key=1", {"title": "\u00fc"})
    assert headers["Host"].startswith("hook.example.com:") and headers["Authorization"] == "Bearer t"


@pytest.mark.parametrize("status", [302, 404, 500])
def test_a_redirect_is_not_followed_and_of_an_answer_only_the_status_is_said(web, status):
    web.status = status
    with pytest.raises(Failed) as failed:
        send_web(web.url, Here(), b"{}")
    assert str(status) in str(failed.value) and "secret" not in str(failed.value) and len(web.got) == 1


def test_a_server_that_never_ends_its_answer_does_not_hold_it_up(monkeypatch):
    monkeypatch.setattr("oas_waf_control.notify.send.IN_ALL", 0.6)
    listener = socket.create_server(("127.0.0.1", 0))

    def drip():
        connection, _ = listener.accept()
        try:
            while True:
                connection.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                threading.Event().wait(0.05)
        except OSError:
            pass

    threading.Thread(target=drip, daemon=True).start()
    with pytest.raises(Failed):
        send_web(f"http://slow.example.com:{listener.getsockname()[1]}/", Here(), b"{}")
    listener.close()


def test_nobody_listens():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
    with pytest.raises(Failed, match="no connection"):
        send_web(f"http://gone.example.com:{port}/", Here(), b"{}")


class MailServer:
    """As much of a mail server as one message needs. `refuse`: a command that it answers with 550."""

    def __init__(self, refuse=""):
        self.listener, self.refuse = socket.create_server(("127.0.0.1", 0)), refuse
        self.port, self.said, self.message = self.listener.getsockname()[1], [], ""
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        connection, _ = self.listener.accept()
        lines = connection.makefile("rwb")

        def answer(text):
            lines.write(text.encode() + b"\r\n")
            lines.flush()

        answer("220 stand-in")
        for raw in lines:
            line = raw.decode().strip()
            self.said.append(line)
            word = line.split(" ")[0].upper()
            if word == self.refuse:
                answer("550 a secret answer")
            elif word == "DATA":
                answer("354 go on")
                for part in iter(lines.readline, b".\r\n"):
                    self.message += part.decode()
                answer("250 taken")
            elif word == "QUIT":
                answer("221 bye")
                return
            else:
                answer("250 stand-in")


def mail(port, **kw):
    given = dict(host="mail.example.com", port=port, tls="none", user="", password="", sender="waf@example.com")
    send_mail(
        Here(), "<1@appsec.example.com>", "me@example.com", "Gr\u00fcsse\r\nBcc: x@example.com", "Text", **given | kw
    )


def test_a_mail_arrives():
    server = MailServer()
    mail(server.port)
    assert "rcpt to:<me@example.com>" in server.said and "mail from:<waf@example.com>" in server.said[1]
    head = server.message.split("\r\n\r\n")[0]
    assert "Message-ID: <1@appsec.example.com>" in head and "Auto-Submitted: auto-generated" in head
    assert "\r\nBcc" not in head and "utf-8" in head


def test_of_a_mail_server_only_the_number_is_said_and_no_password_goes_in_clear():
    server = MailServer(refuse="RCPT")
    with pytest.raises(Failed) as failed:
        mail(server.port)
    assert "550" in str(failed.value) and "secret" not in str(failed.value)
    with pytest.raises(Failed):
        mail(server.port, user="waf", password="pw")
    with pytest.raises(Failed, match=r"from this sender \(550\)\. No password is set\."):
        mail(MailServer(refuse="MAIL").port, user="waf")
    with pytest.raises(Failed):  # it offers no encryption
        mail(MailServer().port, tls="starttls")


def test_the_time_for_a_mail_ends_also_if_it_took_long_to_connect(monkeypatch):
    """The server goes on with its greeting for ever."""
    listener = socket.create_server(("127.0.0.1", 0))

    def talk():
        connection, _ = listener.accept()
        with connection, contextlib.suppress(OSError):
            for _n in range(100):
                connection.sendall(b"220-wait\r\n")
                time.sleep(0.1)

    class Slow:
        def addresses(self, host, port):
            time.sleep(0.4)
            return ["127.0.0.1"]

    monkeypatch.setattr("oas_waf_control.notify.send.IN_ALL", 0.2)
    threading.Thread(target=talk, daemon=True).start()
    began = time.monotonic()
    server = {"port": listener.getsockname()[1], "tls": "none", "user": "", "password": "", "sender": "w@example.com"}
    with listener, pytest.raises(Failed):
        send_mail(Slow(), "<1@example.com>", "a@example.com", "t", "x", host="mail.example.com", **server)
    assert time.monotonic() - began < 5


def test_a_private_address_is_for_the_servers_of_the_settings_and_not_for_a_webhook():
    ours, theirs = guard(), guard().for_webhooks()
    assert ours.addresses("lan.example.com", 443) == ["192.168.7.2"]
    for host in ("lan.example.com", "10.200.0.1", "172.31.0.9", "100.64.0.1", "fd12::1", "::ffff:192.168.7.2"):
        with pytest.raises(Refused, match="OAS_CONTROL_NOTIFY_ALLOW"):
            theirs.addresses(host, 443)
    assert theirs.addresses("ntfy.example.com", 443) == ["203.0.113.9"]
    allowed = guard(notify_allow=("192.168.7.0/24",)).for_webhooks()
    assert allowed.addresses("lan.example.com", 443) == ["192.168.7.2"]
    with pytest.raises(Refused):
        allowed.addresses("lan.example.com", 2375)


def test_a_failure_knows_the_status(web):
    web.status = 403
    with pytest.raises(Answered) as failed:
        send_web(web.url, Here(), b"{}")
    assert failed.value.status == 403


@pytest.mark.parametrize(
    ("user", "password", "said"),
    [
        ("waf", "pw", "Check the user, the password"),
        ("", "pw", "No user is set"),
        ("waf", "", "No password is set"),
        ("", "", "Check the sender. The server may also"),
    ],
)
def test_a_refused_sender_says_what_to_look_at(monkeypatch, user, password, said):
    class Server(smtplib.SMTP):
        def __init__(self, *_args):
            self.sock = None

        def login(self, *_args):
            pass

        def send_message(self, *_args):
            raise smtplib.SMTPSenderRefused(550, b"no", "waf@example.com")

    monkeypatch.setattr("oas_waf_control.notify.send._Smtp", Server)
    with pytest.raises(Failed, match=said):
        mail(465, user=user, password=password, tls="tls")
