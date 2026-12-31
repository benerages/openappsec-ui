"""The words of the messages, in English and German, and the JSON of a webhook. No message holds anything of what a
visitor sent; addresses of visitors only if the user wants them."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from zoneinfo import ZoneInfo

from ..attack_names import attack_names

NAMED = 5  # sites or addresses that a message names
SITE_OFFLINE = "nginx"  # nginx itself does not answer for a site, not only the app behind it
OTHER = "*"  # instead of names that were asked for and that no site has


@dataclass(frozen=True)
class Message:
    """`state`: begin, end, or news for what has no end and for an attack that goes on."""

    occasion: str
    state: str
    key: str  # the same message is sent once
    at: float
    path: str  # the page of Control that shows more
    sites: tuple[str, ...] = ()
    kind: str = ""
    count: int = 0
    blocked: int = 0
    senders: int = 0
    addresses: tuple[tuple[str, int], ...] = ()  # the busiest first, with their events
    internal: bool = False  # the busiest one is in a private network
    why: str = ""  # a key of GONE or OWN, or SITE_OFFLINE
    name: str = ""  # of a certificate or a version
    since: float = 0
    until: float = 0
    facts: Mapping[str, Any] = field(default_factory=dict)  # of a summary


# occasion or alarm -> what it says, in English and German
GONE = {
    "stopped": ("OAS WAF is stopped. No request is checked.", "OAS WAF ist gestoppt. Keine Anfrage wird geprüft."),
    "missing": (
        "The container of OAS WAF is not there. No request is checked.",
        "Der Container von OAS WAF ist nicht da. Keine Anfrage wird geprüft.",
    ),
    "unhealthy": (
        "OAS WAF runs but does not answer. No request is checked.",
        "OAS WAF läuft, antwortet aber nicht. Keine Anfrage wird geprüft.",
    ),
    "no-policy": (
        "OAS WAF runs without protection settings. No request is checked.",
        "OAS WAF läuft ohne Schutzeinstellungen. Keine Anfrage wird geprüft.",
    ),
    "no-connection": (
        "nginx has no connection to OAS WAF, or is stopped. No request is checked.",
        "nginx hat keine Verbindung zu OAS WAF oder ist gestoppt. Keine Anfrage wird geprüft.",
    ),
    "log": (
        "The log of OAS WAF cannot be read. It is not known whether requests are checked.",
        "Das Log von OAS WAF ist nicht lesbar. Es ist nicht bekannt, ob Anfragen geprüft werden.",
    ),
    "old-numbers": (
        "No new numbers come from OAS WAF. It is not known whether requests are checked.",
        "Von OAS WAF kommen keine neuen Zahlen. Es ist nicht bekannt, ob Anfragen geprüft werden.",
    ),
    "refused": (
        "OAS WAF refused the new protection settings. The ones before stay in force.",
        "OAS WAF hat die neuen Schutzeinstellungen abgelehnt. Die vorherigen gelten weiter.",
    ),
}
_GONE_ELSE = ("It is not known whether requests are checked.", "Es ist nicht bekannt, ob Anfragen geprüft werden.")
OWN = {
    "trusted": ("It is a trusted address.", "Es ist eine vertraute Adresse."),
    "signed-in": (
        "Somebody was signed in to OAS WAF Control from this address.",
        "Von dieser Adresse war jemand bei OAS WAF Control angemeldet.",
    ),
    "regular": (
        "The same address came regularly before and got through.",
        "Dieselbe Adresse kam vorher regelmässig und wurde durchgelassen.",
    ),
}
_EXAMINED = {
    "examined": ("Requests are checked.", "Anfragen werden geprüft."),
    "not examined": ("Requests are NOT checked.", "Anfragen werden NICHT geprüft."),
    "unknown": _GONE_ELSE,
}


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


class _Words:
    def __init__(self, message: Message, lang: str, zone: ZoneInfo, addresses: bool) -> None:
        self.m, self.de, self.zone, self.addresses = message, lang == "de", zone, addresses

    def say(self, english: str, german: str) -> str:
        return german if self.de else english

    def time(self, at: float) -> str:
        return datetime.fromtimestamp(at, self.zone).strftime("%d.%m. %H:%M")

    def listed(self, names: tuple[str, ...] | list[str]) -> str:
        shown, more = ", ".join(names[:NAMED]), len(names) - NAMED
        return shown + (self.say(f" and {more} more", f" und {more} weitere") if more > 0 else "")

    def places(self, sites: tuple[str, ...]) -> str:
        return self.listed([self.say("other names", "andere Namen") if s == OTHER else s for s in sites])

    def events(self, n: int) -> str:
        return self.say(_count(n, "request", "requests"), _count(n, "Anfrage", "Anfragen"))

    def senders(self, n: int) -> str:
        return self.say(_count(n, "address", "addresses"), _count(n, "Adresse", "Adressen"))

    def long(self, seconds: float) -> str:
        minutes = max(1, round(seconds / 60))
        if minutes < 120:
            return self.say(_count(minutes, "minute", "minutes"), _count(minutes, "Minute", "Minuten"))
        return self.say(f"{round(minutes / 60)} hours", f"{round(minutes / 60)} Stunden")

    def kind(self) -> str:
        return attack_names(self.m.kind, self.de)

    def who(self) -> str:
        if not self.addresses or not self.m.addresses:
            return ""
        named = [f"{address} ({n})" for address, n in self.m.addresses]
        return self.say("Addresses: ", "Adressen: ") + self.listed(named) + "."

    def gone_begin(self) -> tuple[str, str]:
        text = GONE.get(self.m.why, _GONE_ELSE)[self.de]
        title = self.say("Protection down", "Schutz ausgefallen")
        if self.m.why == "refused":
            title = self.say("New protection settings refused", "Neue Schutzeinstellungen abgelehnt")
        return title, f"{text} " + self.say(f"Since {self.time(self.m.since)}.", f"Seit {self.time(self.m.since)}.")

    def gone_end(self) -> tuple[str, str]:
        long = self.long(self.m.at - self.m.since)
        if self.m.why == "refused":
            return (
                self.say("The protection settings are in force again", "Die Schutzeinstellungen gelten wieder"),
                self.say(
                    f"OAS WAF has loaded the protection settings. That took {long}.",
                    f"OAS WAF hat die Schutzeinstellungen geladen. Das dauerte {long}.",
                ),
            )
        return (
            self.say("Protection is back", "Der Schutz ist wieder da"),
            self.say(
                f"Requests are checked again. It took {long}.", f"Anfragen werden wieder geprüft. Es dauerte {long}."
            ),
        )

    def attack_begin(self) -> tuple[str, str]:
        return self.say("Attack wave", "Angriffswelle") + f": {self._first()}", self._ten_minutes()

    def attack_news(self) -> tuple[str, str]:
        since = self.say(f"Since {self.time(self.m.since)}.", f"Seit {self.time(self.m.since)}.")
        title = self.say("The attack wave goes on", "Die Angriffswelle dauert an")
        return f"{title}: {self._first()}", f"{since} {self._ten_minutes()}"

    def _ten_minutes(self) -> str:
        m = self.m
        sites = self.places(m.sites)
        text = self.say(
            f"{sites}: {self.events(m.count)} from {self.senders(m.senders)} in 10 minutes, {m.blocked} blocked.",
            f"{sites}: {self.events(m.count)} von {self.senders(m.senders)} in 10 Minuten, {m.blocked} blockiert.",
        )
        if m.kind:
            text += self.say(f" Mostly: {self.kind()}.", f" Meistens: {self.kind()}.")
        text += " " + self.say(f"As of {self.time(m.at)}.", f"Stand {self.time(m.at)}.")
        if who := self.who():
            text += f" {who}"
        if m.internal:
            text += self.say(
                " Most came from your own network. If that is one of your programs, create an exception from an event.",
                " Das meiste kam aus dem eigenen Netz. Ist es ein eigenes Programm, lässt sich aus einem Ereignis eine "
                "Ausnahme erstellen.",
            )
        return text

    def _first(self) -> str:
        return self.places(self.m.sites) if len(self.m.sites) == 1 else self._number(len(self.m.sites))

    def _number(self, n: int) -> str:
        return self.say(_count(n, "site", "sites"), _count(n, "Website", "Websites"))

    def attack_end(self) -> tuple[str, str]:
        m = self.m
        text = self.say(
            f"Over: {m.blocked} blocked of {self.events(m.count)}, {self.senders(m.senders)}. {self.places(m.sites)}, "
            f"{self.time(m.since)} to {self.time(m.until)}.",
            f"Vorbei: {m.blocked} von {self.events(m.count)} blockiert, {self.senders(m.senders)}. "
            f"{self.places(m.sites)}, {self.time(m.since)} bis {self.time(m.until)}.",
        )
        return self.say("The attack wave is over", "Die Angriffswelle ist vorbei") + f": {self._first()}", text

    def own_news(self) -> tuple[str, str]:
        m = self.m
        site = self.places(m.sites)
        text = self.say(
            f"{site}: {self.events(m.count)} from {self.senders(m.senders)} blocked, the last one {self.time(m.at)}",
            f"{site}: {self.events(m.count)} von {self.senders(m.senders)} blockiert, zuletzt {self.time(m.at)}",
        )
        text += f" ({self.kind()}). " if m.kind else ". "
        text += OWN[m.why][self.de]
        if who := self.who():
            text += f" {who}"
        return self.say(
            f"Known visitor blocked: {site}",
            f"Bekannter Besucher blockiert: {site}",
        ), text

    def site_begin(self) -> tuple[str, str]:
        site, since = self.places(self.m.sites), self.time(self.m.since)
        if self.m.why == SITE_OFFLINE:
            return self.say(f"Site offline: {site}", f"Website offline: {site}"), self.say(
                f"nginx does not answer for it since {since}. Visitors do not reach it.",
                f"nginx antwortet dafür nicht seit {since}. Besucher erreichen sie nicht.",
            )
        return self.say(f"App offline: {site}", f"App offline: {site}"), self.say(
            f"nginx has got no usable answer from the app since {since}.",
            f"nginx bekommt seit {since} keine brauchbare Antwort von der App.",
        )

    def site_end(self) -> tuple[str, str]:
        site, long = self.places(self.m.sites), self.long(self.m.at - self.m.since)
        return self.say(f"Online again: {site}", f"Wieder online: {site}"), self.say(
            f"Visitors get answers again after {long}.", f"Besucher bekommen nach {long} wieder Antworten."
        )

    def certificate_news(self) -> tuple[str, str]:
        m = self.m
        if m.until <= m.at:
            text = self.say(f"It expired {self.time(m.until)}.", f"Es ist seit {self.time(m.until)} abgelaufen.")
        else:
            text = self.say(
                f"It expires {self.time(m.until)} and was not renewed yet.",
                f"Es läuft am {self.time(m.until)} ab und wurde noch nicht erneuert.",
            )
        if m.sites:
            text += self.say(" It is for ", " Es gilt für ") + self.places(m.sites) + "."
        title = self.say("Certificate expires soon", "Zertifikat läuft bald ab")
        if m.until <= m.at:
            title = self.say("Certificate expired", "Zertifikat abgelaufen")
        return f"{title}: {m.name}", text

    def version_news(self) -> tuple[str, str]:
        return self.say(f"OAS WAF {self.m.name} is available", f"OAS WAF {self.m.name} ist da"), self.say(
            "There is a newer version. The README describes the update.",
            "Es gibt eine neuere Version. Das README beschreibt die Aktualisierung.",
        )

    def summary_news(self) -> tuple[str, str]:
        f, m = self.m.facts, self.m
        lines = [_EXAMINED.get(f.get("examined", ""), _GONE_ELSE)[self.de]]
        if f.get("requests") is not None:
            lines.append(self.say(f"Requests: {f['requests']}", f"Anfragen: {f['requests']}"))
        lines.append(self.say(f"Blocked: {f['blocked']}", f"Blockiert: {f['blocked']}"))
        lines.append(self.say(f"Found, not blocked: {f['reported']}", f"Erkannt, nicht blockiert: {f['reported']}"))
        if m.sites:
            lines.append(self.say("Most at: ", "Am meisten bei: ") + self.places(m.sites))
        if f.get("down"):
            lines.append(self.say("Offline: ", "Offline: ") + self.listed(f["down"]))
        since, until = self.time(m.since), self.time(m.at)
        lines.append(self.say(f"From {since} to {until}.", f"Von {since} bis {until}."))
        return self.say("Summary of OAS WAF", "Zusammenfassung von OAS WAF"), "\n".join(lines)

    def test_news(self) -> tuple[str, str]:
        return self.say("Test notification of OAS WAF", "Testbenachrichtigung von OAS WAF"), self.say(
            f"Notifications arrive here. Sent {self.time(self.m.at)}.",
            f"Benachrichtigungen kommen hier an. Gesendet {self.time(self.m.at)}.",
        )

    def limit_news(self) -> tuple[str, str]:
        until = self.time(self.m.until)
        if self.m.why == "gone":
            return self.say("Many notifications about the protection", "Viele Benachrichtigungen zum Schutz"), self.say(
                f"The protection was down and back many times within an hour. Until {until} you hear no more about the "
                "protection. OAS WAF Control shows how it is.",
                f"In einer Stunde fiel der Schutz viele Male aus und kam wieder. Bis {until} kommt zum Schutz keine "
                "Benachrichtigung mehr. OAS WAF Control zeigt den Stand.",
            )
        return self.say("More notifications than usual", "Mehr Benachrichtigungen als üblich"), self.say(
            f"Many notifications came within an hour. Until {until} you only hear if the protection is down. "
            "OAS WAF Control shows the rest.",
            f"In einer Stunde kamen viele Benachrichtigungen. Bis {until} kommt nur noch eine, wenn der Schutz ausfällt. "
            "Das Übrige zeigt OAS WAF Control.",
        )


def words(message: Message, lang: str, zone: ZoneInfo, *, addresses: bool = False) -> tuple[str, str]:
    """Title and text."""
    return getattr(_Words(message, lang, zone, addresses), f"{message.occasion}_{message.state}")()


def payload(message: Message, lang: str, zone: ZoneInfo, base_url: str, *, addresses: bool) -> dict[str, Any]:
    """What a webhook gets. README.md describes it: a field may be added, but none changes its meaning."""
    title, text = words(message, lang, zone, addresses=addresses)
    data: dict[str, Any] = {
        "version": 1,
        "id": message.key,
        "occasion": message.occasion,
        "state": message.state,
        "title": title,
        "text": text,
        "time": datetime.fromtimestamp(message.at, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "link": base_url + message.path,
        "sites": list(message.sites),
    }
    if message.occasion in ("attack", "own"):
        data |= {
            "kind": message.kind,
            "events": message.count,
            "blocked": message.blocked,
            "senders": message.senders,
        }
        if addresses:
            data["addresses"] = [address for address, _n in message.addresses]
    if message.name:
        data["name"] = message.name
    return data
