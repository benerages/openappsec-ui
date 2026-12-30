"""Every word of the pages about the learning, so that it can be translated in one place."""

from __future__ import annotations

from datetime import datetime

from ..learned import FEW, GONE, IN_FORCE, KNOWN_WELL, LEARNING, STARTED, UNKNOWN, WAITING

TITLE = "Learning"
BY_SITE = "By site"
WORDS_PAGE = "What was learned"
MODEL_PAGE = "Model"
QUESTIONS = "Learning questions"
ON = "On"
TODAY, YESTERDAY = "Today", "Yesterday"

LEAD = (
    "OAS WAF learns what is ordinary at each of your sites, and stops taking it for an attack. It does so by itself, "
    "also while it blocks."
)
TOO_OLD = (
    "This version of OAS WAF does not tell yet what it learned. It learns all the same. After an update to 1.0.0-rc.7 "
    "or later, it stands here."
)
TOLD_BEFORE = (
    "This version of OAS WAF does not tell what it learned. It learns all the same. What stands here is from before, "
    "when a later version told it."
)
NOTHING_SAID = (
    "OAS WAF has not told anything yet. It does so a short time after its start, and then whenever it has learned "
    "something."
)

STATES = {
    KNOWN_WELL: "Knows it well",
    LEARNING: "Learning",
    STARTED: "Started",
    FEW: "Too few visitors",
    UNKNOWN: "Not known yet",
}

KNOWN = "Know their site well"
WORDS = "Learned as ordinary"
MODEL = "Model"
NOTHING = "–"
NOT_TOLD = "Not told yet"
NOT_NOW = "Not told now"
NOTHING_WAITS = "Nothing waits"
ALL_KNOWN = "All of them"
NO_SITE = "No site yet"

HOW_WELL = "How well it knows each site"
LEAST_FIRST = "least first"
SITE, STATE, FIELD, SINCE = "Site", "State", "Field", "Since"
VISITORS, LEARNED, NEW = "Visitors, 7 days", "Learned", "New this week"
LAST = "Learned last"
ALL = "All of it"
NOTHING_NEW = "Nothing new yet. What was known from the beginning stands under"
NO_WORDS = "Nothing yet. A word is ordinary once three visitors have sent it on three days."

KINDS_ONLY = "kinds of words only, never what somebody wrote"
ORDINARY_HERE = "What is ordinary here"
MAY_HOLD, KIND_OF_CONTENT, SEEN_FROM, ORDINARY = "May hold", "Kind of content", "Seen from", "Ordinary"
ENOUGH = "enough visitors"
FASTER = "Does it take too long?"
LEARN_FASTER = "Learn faster"
FASTER_TEXT = "Name addresses whose requests are always ordinary, such as your office."
FASTER_LINK = "Addresses to learn from"
NOT_THERE = "There is no such site here, or its protection is off."

WORD_STATES = {IN_FORCE: "ordinary", WAITING: "still waits", GONE: "no longer ordinary"}
STATE_KEYS = {"ordinary": IN_FORCE, "waiting": WAITING, "gone": GONE}
SEARCH = "site, field or word"
NEWER, OLDER = "Previous", "Next"

# places of a field, as the events name them
PLACES = {
    "url": "path of the address",
    "url parameter": "address",
    "url param": "address",
    "body": "form field",
    "cookie": "cookie",
    "header": "header",
    "referer": "page before",
    "referer parameter": "page before",
    "referer param": "page before",
}
# types of content of the agent -> what they are called
TYPES = {
    "html_input": "HTML",
    "urls": "links",
    "free_text": "text",
    "free_text_french": "French text",
    "pipes": "text with |",
    "long_random_text": "long codes",
    "base64": "encoded data",
    "administration_config": "settings of a program",
    "local_file_path": "file paths",
    "semicolon_delimiter": "lists with ;",
    "asterisk_delimiter": "text with *",
    "comma_delimiter": "lists with ,",
    "ampersand_delimiter": "text with &",
    "binary_input": "binary data",
}

# The words are names of the vocabulary of the agent, such as sql_union: how each begins -> what such words are called.
WORD_KINDS = {
    **dict.fromkeys(("sql", "sqlf", "nosql", "word", "quote", "num"), "words of databases"),
    **dict.fromkeys(("cmd", "sh"), "commands"),
    **dict.fromkeys(("file", "path", "dots", "target"), "file paths"),
    **dict.fromkeys(("js", "jsf", "on"), "scripts"),
    **dict.fromkeys(("tag", "attr"), "HTML"),
    **dict.fromkeys(("code", "codef", "fn", "java", "jndi", "name", "serial", "rsc"), "program code"),
    **dict.fromkeys(("xml", "xpath"), "XML"),
    **dict.fromkeys(("net", "url"), "network addresses"),
    **dict.fromkeys(("head", "crlf"), "headers"),
    "sign": "special signs",
    "tpl": "templates",
    "ldap": "searches in directories",
    "enc": "encoded data",
}

NO_NAME = "(without a name)"
ALL_HTML = "html input"  # this place has no name: what is ordinary in every field with HTML
ALL_HTML_FIELDS = "all fields with HTML"

MODEL_LEAD = (
    "The model knows what attacks look like. It is the same for all sites, and comes with each version. What is "
    "ordinary at your sites is learned on top of it, and stays on this server."
)
IN_USE = "in use"
OWN_MODEL = "Your own model"
OWN, OWN_FOOT = "own", "from your own file"
WITHOUT_NAME = "The built-in model"
WITHOUT_NAME_TEXT = "This version of OAS WAF does not tell the name of its model."
NO_MODEL = "Not known. OAS WAF says it once a minute while it runs."
KNOWS, FROM, CHECKSUM, LICENCE = "Knows", "From", "Checksum", "Licence"
FROM_OWN = "a file of your own, not the one that comes with OAS WAF"
APACHE = "Apache 2.0, made for OAS WAF"
JUDGED = "How a request is judged"
STEPS = (
    ("1. The model looks for signs", "Each has a weight. One alone is mostly harmless"),
    ("2. What is ordinary is taken away", "What this site has learned for this field"),
    ("3. The rest is added up", "Above the limit, the request is blocked"),
)

SERVICE = "Learning service"
INSTALLED, NOT_INSTALLED = "installed", "optional, not installed"
ADDS, NEEDS, INSTALL = "Adds", "Needs", "Install"
SERVICE_ADDS = (
    "Questions about what is not sure. Your answer guides what is learned",
    "For each site, how far the learning is and what to do next",
    "Learning together, for several OAS WAF in front of the same sites",
)
SERVICE_NEEDS = "Two more containers, one of them a database, with up to 1.3 GB of memory together"
SERVICE_README = "adds it, see the README"
SERVICE_ON = "Its questions stand on a page of their own:"


def number(n: int) -> str:
    return f"{n:,}"


def day(at: datetime) -> str:
    return f"{at:%d.%m.%Y}"


def moment(at: datetime, now: datetime) -> str:
    """Both in the time zone of the pages."""
    days = (now.date() - at.date()).days
    return f"{ {0: TODAY, 1: YESTERDAY}.get(days, day(at)) } {at:%H:%M}"


def still_learning(n: int) -> str:
    return f"{n} still learning"


def still_wait(n: int) -> str:
    return f"{number(n)} still wait{'s' if n == 1 else ''}"


def visitors(n: int, more: bool) -> str:
    return f"{'more than ' if more else ''}{number(n)} visitor{'' if n == 1 else 's'}"


def too_few(n: int) -> str:
    said = "No visitors" if n == 0 else f"{n} visitor{'' if n == 1 else 's'}"
    return f"{said} in a week. Name addresses to learn from, and it goes faster"


def started(first_words: str) -> str:
    return f"first words from {first_words}"


def off(names: list[str], more: int) -> str:
    return f"Not in the list, because the protection is off: {', '.join(names)}{f' and {more} more' if more else ''}."


OWN_SITE = "OAS WAF Control itself is never checked, so it is not in the list."


def learns_since(when: str, at_least: bool) -> str:
    return f"learns {'at least ' if at_least else ''}since {when}"


IN_7_DAYS = "in 7 days. Three are enough for a word"


def of_this_week(new: int, much: bool) -> str:
    if not new:
        return "none of them this week"
    return f"{number(new)} of them this week{', so there is still much new' if much else ', which is little'}"


def ahead(state: str, days: int, first_words: str) -> tuple[str, str]:
    """What comes next. `days`: until two weeks are over."""
    if state == KNOWN_WELL:
        return STATES[state], "and goes on learning what is new"
    if state == STARTED:
        return f"First words from {first_words}", "A word has to come on three days"
    if state == FEW:
        return STATES[state], "It takes at least 3 in a week"
    if state == UNKNOWN:
        return STATES[state], "OAS WAF has not told anything about this site"
    if days > 0:
        about = "About a week" if 5 <= days <= 9 else f"{days} day{'' if days == 1 else 's'}"
        return f"{about} to go", "if as many people come as now"
    return "Not finished yet", "It knows the site well once a week brings little new"


def left_out(n: int) -> str:
    return f"{number(n)} more field{'' if n == 1 else 's'} had no place in this list."


def no_place(n: int) -> str:
    said = "word is ordinary, but has" if n == 1 else "words are ordinary, but have"
    return f"{number(n)} more {said} no place in this list."


def as_of(when: str) -> str:
    return f"as of {when}"


def silent_since(when: str) -> str:
    return f"OAS WAF has not said anything since {when}. The numbers here are from then."


def of_before(when: str) -> tuple[str, str]:
    """What comes next, if the numbers are of before."""
    return f"As of {when}", "How it is now is not known"


def waits_for(sources: int, days: int) -> tuple[str, str]:
    """From how many visitors, on how many days, and what is missing: three of each are enough. No days: the agent does
    not know them, as with a learning service."""
    if days == 0:
        return f"{sources} of 3 visitors" if sources < 3 else f"{sources} visitors", WORD_STATES[WAITING]
    if sources < 3:
        said, missing = f"{sources} of 3 visitors", ["one more visitor" if sources == 2 else "more visitors"]
    else:
        said, missing = f"{sources} visitors", []
    if days < 3 and (sources >= 3 or days < 2):
        said += f", {days} of 3 days"
        missing.append("one more day" if days == 2 else f"{3 - days} more days")
    return said, missing[0] if len(missing) == 1 else WORD_STATES[WAITING]


def _is_many(kind: str) -> bool:
    return kind.split(" with ")[0].split(" of ")[0].split(" in ")[0].endswith("s")


def sentence(kinds: list[str], everywhere: bool = False) -> str:
    """What is ordinary, before the name of the field, or before ALL_HTML_FIELDS."""
    where = "in" if everywhere else "in the field"
    if not kinds:
        return f"New ordinary words {where}"
    if len(kinds) > 3:
        kinds = [*kinds[:2], "other content"]
    what = kinds[0] if len(kinds) == 1 else f"{', '.join(kinds[:-1])} and {kinds[-1]}"
    is_one = len(kinds) == 1 and not _is_many(kinds[0])
    return f"{what[:1].upper()}{what[1:]} {'is' if is_one else 'are'} ordinary {where}"


def signs(signs: int, pairs: int) -> str:
    return f"{number(signs)} signs of attacks, and {number(pairs)} pairs that say more together"


def part_of(version: str) -> str:
    return f"part of OAS WAF {version}".rstrip()


def model_foot(name: str) -> str:
    return f"{name}, in use"
