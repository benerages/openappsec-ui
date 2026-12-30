"""One message to a web address or a mail server. Of an answer only its number is looked at, a redirect is not followed,
and the connection goes to the address that the guard has checked."""

from __future__ import annotations

import http.client
import smtplib
import socket
import ssl
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from email.message import EmailMessage
from email.utils import formatdate
from typing import Protocol

from .targets import Failed, Refused, split_url

__all__ = ["Failed", "Refused", "send_mail", "send_web"]

CONNECT, EACH, IN_ALL = 5.0, 8.0, 15.0  # seconds: to connect, for each step, for a message
MAX_TRIED = 3  # addresses of one name
NO_ANSWER = "There was no usable answer: the server ended the connection or took too long."


class Answered(Failed):
    """With a status that is not a success."""

    def __init__(self, status: int) -> None:
        self.status = status
        super().__init__(f"The server answered with HTTP {status}.")


class Addresses(Protocol):
    def addresses(self, host: str, port: int) -> list[str]: ...


def _connect(guard: Addresses, host: str, port: int) -> socket.socket:
    for address in guard.addresses(host, port)[:MAX_TRIED]:
        try:
            connection = socket.create_connection((address, port), CONNECT)
        except OSError:
            continue
        connection.settimeout(EACH)
        return connection
    raise Failed("There was no connection to the server: no connection could be made.")


@contextmanager
def _limited(current: Callable[[], socket.socket | None]) -> Iterator[None]:
    """End the connection when the message takes too long, also if the server says a little again and again."""

    def end() -> None:
        connection = current()
        if connection is not None:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:  # it is closed already
                pass

    done = threading.Event()

    def watch() -> None:
        """Again and again: when the time is up, there may be no connection yet."""
        if not done.wait(IN_ALL):
            end()
            while not done.wait(0.5):
                end()

    threading.Thread(target=watch, name="notify-limit", daemon=True).start()
    try:
        yield
    except ssl.SSLError as exc:
        raise Failed("The encrypted connection failed, for example because of the certificate of the server.") from exc
    except smtplib.SMTPException as exc:
        if not isinstance(exc, smtplib.SMTPServerDisconnected):
            raise
        raise Failed(NO_ANSWER) from exc
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise Failed(NO_ANSWER) from exc
    finally:
        done.set()


def send_web(url: str, guard: Addresses, body: bytes | None = None, headers: Mapping[str, str] | None = None) -> None:
    """POST with a JSON body, or GET without one."""
    secure, host, port, rest = split_url(url)
    connection = http.client.HTTPConnection(host, port)
    connection.sock = _connect(guard, host, port)
    try:
        with _limited(lambda: connection.sock):
            if secure:
                connection.sock = ssl.create_default_context().wrap_socket(connection.sock, server_hostname=host)
            given = {"User-Agent": "oas-waf-control", "Connection": "close", **(headers or {})}
            if body is not None:
                given["Content-Type"] = "application/json"
            named = f"[{host}]" if ":" in host else host
            given["Host"] = named if port == (443 if secure else 80) else f"{named}:{port}"
            connection.request("GET" if body is None else "POST", rest, body, given)
            status = connection.getresponse().status
    finally:
        connection.close()
    if 300 <= status < 400:
        raise Failed(f"The server answered with a redirect (HTTP {status}), which is not followed.")
    if not 200 <= status < 300:
        raise Answered(status)


class _Smtp(smtplib.SMTP):
    """Goes to the address that was checked, and knows the server by its name."""

    def __init__(self, guard: Addresses, host: str, port: int, secure: bool, name: str, opened: Callable) -> None:
        self._guard, self._secure, self._opened = guard, secure, opened
        super().__init__(host, port, local_hostname=name, timeout=EACH)

    def _get_socket(self, host, port, timeout):
        connection = _connect(self._guard, host, port)
        if self._secure:
            connection = ssl.create_default_context().wrap_socket(connection, server_hostname=host)
        self._opened(connection)
        return connection


def _one_line(text: str) -> str:
    return " ".join(text.split())


def send_mail(
    guard: Addresses,
    id: str,
    to: str,
    title: str,
    text: str,
    *,
    host: str,
    port: int,
    tls: str,
    user: str,
    password: str,
    sender: str,
) -> None:
    """`tls`: "tls" from the start, "starttls", or "none", which takes no password."""
    if password and tls == "none":
        raise Refused("A password is not sent without encryption.")
    message = EmailMessage()
    message["From"], message["To"], message["Subject"] = sender, to, _one_line(title)
    message["Date"], message["Message-ID"] = formatdate(), id
    message["Auto-Submitted"] = "auto-generated"
    message.set_content(text)
    server: _Smtp | None = None
    opened: list[socket.socket] = []  # before the first words of the server, there is no `server` yet
    try:
        with _limited(lambda: server.sock if server is not None else next(iter(opened), None)):
            name = id.strip("<>").rpartition("@")[2] or "localhost"
            server = _Smtp(guard, host, port, tls == "tls", name, opened.append)
            if tls == "starttls":
                server.starttls(context=ssl.create_default_context())
            if user and password:
                server.login(user, password)
            server.send_message(message, sender, [to])
    except smtplib.SMTPRecipientsRefused as exc:
        code = next(iter(exc.recipients.values()), (0, b""))[0]
        raise Failed(f"The mail server does not take mail for this address ({code}).") from exc
    except smtplib.SMTPAuthenticationError as exc:
        raise Failed(f"The mail server refused the user or the password ({exc.smtp_code}).") from exc
    except smtplib.SMTPSenderRefused as exc:
        if user and password:
            why = "Check the user, the password and the sender."
        elif user or password:
            why = f"No {'password' if user else 'user'} is set."
        else:
            why = "Check the sender. The server may also want a user and a password."
        raise Failed(f"The mail server does not take mail from this sender ({exc.smtp_code}). {why}") from exc
    except smtplib.SMTPResponseException as exc:
        raise Failed(f"The mail server refused the notification ({exc.smtp_code}).") from exc
    except smtplib.SMTPNotSupportedError as exc:
        raise Failed("The mail server does not offer what is set, for example no encryption with STARTTLS.") from exc
    except smtplib.SMTPException as exc:
        raise Failed("The mail server did not take the notification.") from exc
    finally:
        if server is not None:
            server.close()
        for connection in opened:
            connection.close()
