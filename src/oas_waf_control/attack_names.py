"""The names of the attack types: what an event says, in plain words. The one table for them. Events, the database,
filters in an address and the JSON of a webhook keep the technical word."""

from __future__ import annotations

# the technical word of an event -> the name in English and in German
NAMES: dict[str, tuple[str, str]] = {
    "Vulnerability Scanning": ("Search for weaknesses", "Suche nach Lücken"),
    "SQL Injection": ("Database attack", "Datenbank-Angriff"),
    "Cross Site Scripting": ("Script attack", "Skript-Angriff"),
    "Path Traversal": ("File access", "Dateizugriff"),
    "Remote Code Execution": ("Command attack", "Befehls-Angriff"),
    "LDAP Injection": ("Directory attack", "Verzeichnis-Angriff"),
    "XML External Entity": ("XML attack", "XML-Angriff"),
    "URL instead of file": ("Foreign address", "Fremde Adresse"),
    "Evasion Techniques": ("Disguised attack", "Getarnter Angriff"),
    "General": ("Other attack", "Anderer Angriff"),
    "Http limit violation": ("Too large", "Zu gross"),
    "Illegal http method violation": ("Method not allowed", "Methode nicht erlaubt"),
    "Schema Validation": ("Not in the API document", "Nicht im API-Dokument"),
    "Geo Filter": ("Country not allowed", "Land nicht erlaubt"),
    "Request Rate Limit": ("Too many requests", "Zu viele Anfragen"),
    "Inspection limit": ("Too long to check", "Zu lang zum Prüfen"),
}


def attack_types(text: str) -> list[str]:
    """The technical words in an event, which joins several with commas. Some have none, and a line of the log may not
    say any."""
    return [part.strip() for part in (text or "").split(",") if part.strip()]


def attack_name(technical: str, german: bool = False) -> str:
    """The plain name of one type; the technical word if it has none."""
    return NAMES[technical][german] if technical in NAMES else technical


def attack_names(text: str, german: bool = False) -> str:
    """The same for all types of an event."""
    return ", ".join(attack_name(name, german) for name in attack_types(text))


def with_technical(text: str) -> str:
    """For a place without room for two sizes: "Database attack (SQL Injection)"."""
    plain = attack_names(text)
    return f"{plain} ({text})" if plain != text else text


def searched(text: str) -> list[str]:
    """What to look for in the events if somebody searches for this text: itself, the same with the technical words, as
    an event with several types has them, and the technical words of the types whose plain name has it."""
    technical = {names[0].lower(): word for word, names in NAMES.items()}
    several = ", ".join(technical.get(part.lower(), part) for part in attack_types(text))
    wanted = text.strip().lower()
    found = [word for word, names in NAMES.items() if wanted and wanted in names[0].lower()]
    return list(dict.fromkeys([text, *([several] if several else []), *found]))
