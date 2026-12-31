"""One name for each thing: words that no page and no text shows, because another one stands for them. What a file,
the database or a program needs keeps its word."""

import ast
import re
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from oas_waf_control import attack_names, events
from oas_waf_control.db import EventFilter, Store
from oas_waf_control.notify.texts import SITE_OFFLINE, Message, words
from oas_waf_control.web.exception_views import ACTION_CHOICES
from support import ev, insert_event

SOURCE = Path(attack_names.__file__).parent
TEMPLATES = SOURCE / "web/templates"
# word -> what stands for it
FORBIDDEN = {
    r"examin\w*|inspect\w*": "check",
    r"polic(y|ies)": "protection settings",
    r"agents?": "OAS WAF",
    r"report(s|ed|ing)?": "found, not blocked",
    r"prevent(s|ed)?|drop(s|ped)?": "block",
    r"detect(s|ed)?": "watch only, found",
    r"services?": "app",
    r"source address(es)?|this source|sources": "address",
    r"covered|covers": "with exception",
    r"bad paths?|base rules|skip inspection|stop logging|benign|malicious|dismiss": "see the list of names",
}
WORDS = re.compile(rf"\b(?:{'|'.join(FORBIDDEN)})\b", re.IGNORECASE)
# (part of a file name, text around the word): where the word is meant
ALLOWED = (
    ("", r"[Ll]earning service|extra learning service"),  # oas-learnd, a program beside OAS WAF
    ("_protection_bar.html", r"waf_agent_down block;"),
    ("_protection_bar.html", r"inspection_key"),
    ("site_health.py", r"waf_agent_down (block|pass);"),
    ("protection_state.py", r"waf_agent_socket"),
    ("sites.html", r"mode: (prevent|detect)-learn"),
    ("protection.html", r"oas-agent"),  # the container, for a variable of it
    ("settings_texts.py", r"sign-in service"),
)
SHOWN = ("title", "aria-label", "placeholder", "data-confirm", "data-l", "alt")


def without_allowed(name: str, text: str) -> str:
    for part, pattern in ALLOWED:
        if part in name:
            text = re.sub(pattern, " ", text)
    return text


def shown_by(template: str) -> list[str]:
    """What stands in a template for the reader: the text, some attributes, and texts in expressions."""
    template = re.sub(r"\{#.*?#\}", " ", template, flags=re.S)
    code = re.findall(r"\{\{.*?\}\}|\{%.*?%\}", template, flags=re.S)
    code = [re.sub(r"[=!]= *'[^']*'|'[^']*' *:", " ", part) for part in code]  # values, not texts
    # a word alone is a key: a text has a blank or begins with a capital
    texts = [t for part in code for t in re.findall(r"'([^'<>]*)'", part) if " " in t.strip() or t[:1].isupper()]
    text = re.sub(r"\{\{.*?\}\}|\{%.*?%\}", "\x00", template, flags=re.S)
    attributes = re.findall(rf"""\s(?:{"|".join(SHOWN)})="([^"]*)\"""", text)
    return [*texts, *attributes, *re.sub(r"<[^>]*>", "\n", text).split("\n")]


@pytest.mark.parametrize(
    "path", sorted(p for p in TEMPLATES.glob("*.html") if p.name != "_icons.html"), ids=lambda p: p.name
)
def test_no_page_shows_a_word_that_has_another_name(path):
    found = [t.strip() for t in shown_by(path.read_text()) if WORDS.search(without_allowed(path.name, t))]
    assert not found


def test_the_look_at_templates_sees_text_attributes_and_expressions():
    page = """{# policy #}<a href="/agent" class="detect" title="The policy">{{ 'It reports' if mode == 'prevent' }} An agent</a>"""
    assert [t.strip() for t in shown_by(page) if WORDS.search(t)] == ["It reports", "The policy", "\x00 An agent"]


# modules whose texts stand on pages or in notifications
MODULES = (
    "agent_status",
    "app_containers",
    "closed_messages",
    "exception_width",
    "policy_changes",
    "protection",
    "protection_state",
    "site_health",
    "notify/texts",
    "web/begin_again",
    "web/check_address",
    "web/common",
    "web/exception_views",
    "web/first_steps",
    "web/overview_texts",
    "web/learning_texts",
    "web/learning_view",
    "web/notifications",
    "web/programs_view",
    "web/routes_account",
    "web/routes_exceptions",
    "web/routes_numbers",
    "web/routes_programs",
    "web/routes_protection",
    "web/routes_settings",
    "web/routes_switch",
    "web/routes_tuning",
    "web/settings_texts",
    "web/settings_view",
    "web/sites_view",
)
GERMAN = re.compile(r"\b(Regelwerk\w*|gesperrt|Dienst\w*|[Mm]eld(et|en|ung|ungen)|Quell(e|adresse)n?)\b|ß")


def texts_of(module: str) -> list[str]:
    tree = ast.parse((SOURCE / f"{module}.py").read_text())
    no_text = {
        id(node)
        for outer in ast.walk(tree)
        for node in ast.walk(outer)
        if (isinstance(outer, ast.Expr) and isinstance(outer.value, ast.Constant))  # a docstring
        or (isinstance(outer, ast.Call) and ast.unparse(outer.func).startswith(("log.", "re.")))
    }
    found = [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    return [n.value for n in found if id(n) not in no_text and (" " in n.value.strip() or n.value[:1].isupper())]


@pytest.mark.parametrize("module", MODULES)
def test_no_text_of_the_program_has_a_word_that_has_another_name(module):
    # the word for a state inside the program is no text
    texts = [t for t in texts_of(module) if t != "not examined"]
    assert not [t for t in texts if WORDS.search(without_allowed(f"{module}.py", t))]


def test_the_german_texts_keep_to_the_names_too():
    assert not [t for t in texts_of("notify/texts") if GERMAN.search(t)]


def test_every_attack_type_of_the_table_has_a_name_in_both_languages():
    for technical, names in attack_names.NAMES.items():
        assert len(names) == 2 and all(name.strip() and name != technical for name in names), technical
    for place in (0, 1):  # two types with one name could not be told apart
        assert len({names[place] for names in attack_names.NAMES.values()}) == len(attack_names.NAMES)


def test_the_attack_types_that_the_program_knows_have_a_name():
    known = events.NOT_AN_ATTACK | {what for _queries, what, *_rest in events.CHECKS.values()}
    assert known <= attack_names.NAMES.keys()


def test_a_type_without_a_name_shows_its_technical_word():
    assert attack_names.attack_names("SQL Injection, Something New") == "Database attack, Something New"
    assert attack_names.attack_names("SQL Injection", german=True) == "Datenbank-Angriff"
    assert attack_names.with_technical("Path Traversal") == "File access (Path Traversal)"
    assert attack_names.with_technical("Something New") == "Something New"
    assert attack_names.attack_names("") == ""


@pytest.mark.parametrize("text", ["SQL Injection", "sql", "Database attack", "database"])
def test_a_search_finds_the_plain_and_the_technical_word(tmp_path, text):
    store = Store(str(tmp_path / "events.sqlite"))
    for n, kind in enumerate(("SQL Injection, Something New", "Path Traversal")):
        insert_event(store, f"2026-12-30T10:00:0{n}Z", f"line {n}", ev(incident_type=kind))
    events_found, total = store.query_events(EventFilter(since=None, until=None, incident=text), 1, 10)
    assert total == 1 and events_found[0].incident_type.startswith("SQL")


def test_the_order_by_attack_type_goes_by_the_names_that_are_shown(tmp_path):
    store = Store(str(tmp_path / "events.sqlite"))
    for n, kind in enumerate(("Cross Site Scripting", "SQL Injection", "Evasion Techniques")):
        insert_event(store, f"2026-12-30T10:00:0{n}Z", f"line {n}", ev(incident_type=kind))
    found, _total = store.query_events(EventFilter(since=None, until=None), 1, 10, "type", False)
    names = [attack_names.attack_name(e.incident_type) for e in found]
    assert names == ["Database attack", "Disguised attack", "Script attack"]


def test_two_types_are_found_and_sorted_by_the_names_that_the_page_shows(tmp_path):
    store = Store(str(tmp_path / "events.sqlite"))
    kinds = ("Evasion Techniques", "SQL Injection, Cross Site Scripting")
    for n, kind in enumerate(kinds):
        insert_event(store, f"2026-12-30T10:00:0{n}Z", f"line {n}", ev(incident_type=kind))
    shown = attack_names.attack_names(kinds[1])
    _found, total = store.query_events(EventFilter(since=None, until=None, incident=shown), 1, 10)
    assert total == 1  # the form of the filter sends what it shows
    kinds_found, _total = store.query_events(EventFilter(since=None, until=None), 1, 10, "type", False)
    assert [e.incident_type for e in kinds_found] == [kinds[1], kinds[0]]


def test_the_help_of_allow_only_the_finding_says_when_nothing_is_checked():
    # without a parameter, a value, a place or a rule, `skip` leaves out everything that is sent, see exception_width.py
    assert "Without a parameter, a value, a place or a rule, nothing" in ACTION_CHOICES["skip"]


@pytest.mark.parametrize(("why", "title"), [("", "App offline"), (SITE_OFFLINE, "Site offline")])
def test_the_notification_says_whether_the_app_or_the_site_is_offline(why, title):
    message = Message("site", "begin", "k", 0, "/sites", sites=("app.example.com",), why=why)
    assert words(message, "en", ZoneInfo("UTC"))[0] == f"{title}: app.example.com"
    german = words(message, "de", ZoneInfo("UTC"))[0]
    assert german == f"{title.replace('Site', 'Website')}: app.example.com"
