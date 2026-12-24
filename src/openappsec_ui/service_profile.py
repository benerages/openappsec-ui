"""Service profiles: what a web service accepts (routes, methods, fields, uploads), written by an AI
that read its source code, and the check of that answer.

The answer comes from outside and may be wrong or manipulated. So it holds statements about the
service only, never rules or patterns: anything else makes the whole answer invalid."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from typing import Any

from .service_prompt import PROMPT

MAX_BYTES = 5 * 1024 * 1024
MAX_ROUTES, MAX_FIELDS, MAX_UPLOADS, MAX_UNRESOLVED = 5_000, 20_000, 5_000, 2_000
MAX_REPOS, MAX_PREFIXES = 5, 10
MAX_PATH, MAX_TEXT = 500, 2_000
MAX_STARS = 3  # {name*} in one path

METHODS = tuple(
    "GET HEAD POST PUT PATCH DELETE OPTIONS TRACE CONNECT PROPFIND PROPPATCH MKCOL COPY MOVE LOCK UNLOCK REPORT "
    "SEARCH MKCALENDAR ACL".split()
)
AUTH = ("required", "none", "unknown")
FIELD_TYPES = ("text", "html", "markdown", "code", "file")
FIELD_PLACES = ("body", "query", "form")

_REPO = re.compile(r"https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100})")
_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/+@-]{0,99}")
_SITE = re.compile(r"(?=.{1,253}\Z)[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*")
_PLAIN = r"[A-Za-z0-9._~!$&'()*+,;=:@%-]"
_PATH = re.compile(rf"(?:/(?:{_PLAIN}|\{{[A-Za-z0-9_-]{{1,64}}\*?\}})*)+")
_PREFIX = re.compile(rf"(?:/{_PLAIN}+)+")
PLACE = re.compile(r"\{[A-Za-z0-9_-]+\*?\}")  # a placeholder in a path
_NAME = re.compile(r"[A-Za-z0-9_.\[\]$@:-]{1,200}")

# Words in the name of a field that say it holds no free text. Such a field is never proposed for an
# exception, whatever the answer says about it.
_NOT_FREE_TEXT = frozenset(
    "name names title password passwd pwd pass secret secrets token key keys search query q term filter file files "
    "filename path paths dir directory folder url uri link href src redirect next return callback host domain ip "
    "command cmd exec shell script sql id ids uuid user username login email mail sort order type format lang "
    "template include page".split()
)
_NEVER_FREE_TEXT = ("passw", "secret", "token", "apikey", "credential")  # also inside a word
_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")


class ProfileError(ValueError):
    """The answer, or what the user entered for the prompt, cannot be used; the text says where and why."""


@dataclass(frozen=True)
class Source:
    """What the prompt asks about."""

    repos: tuple[str, ...]
    ref: str
    prefix: str = ""


@dataclass(frozen=True)
class Route:
    path: str
    methods: frozenset[str]
    methods_complete: bool
    admin: bool


@dataclass(frozen=True)
class Field:
    path: str
    method: str
    name: str
    type: str


@dataclass(frozen=True)
class Upload:
    path: str
    method: str


@dataclass
class Profile:
    basis: str = "source"
    case_sensitive: bool = False  # unknown counts as False: a path in another case may reach the same route
    prefixes: tuple[str, ...] = ()
    sources: list[dict[str, str]] = field(default_factory=list)
    routes: list[Route] = field(default_factory=list)
    fields: list[Field] = field(default_factory=list)
    uploads: list[Upload] = field(default_factory=list)
    unresolved: list[dict[str, str]] = field(default_factory=list)
    dropped: list[str] = field(default_factory=list)  # entries left out, and why


def read_site(text: str) -> str:
    """The host name of a site. It is also the name of its access log, so nothing else is let through."""
    site = text.strip().lower()
    if not _SITE.fullmatch(site):
        raise ProfileError("The site must be a host name such as app.example.com.")
    return site


def read_source(repos: str, ref: str, prefix: str) -> Source:
    """What the user entered for the prompt; one repository per line."""
    found: dict[str, str] = {}
    for line in repos.split():
        url = line.rstrip("/").removesuffix(".git")
        match = _REPO.fullmatch(url)
        if not match or match.group(2) in (".", ".."):
            raise ProfileError("A repository must look like https://github.com/owner/name.")
        found.setdefault(url.lower(), url)
    if not found:
        raise ProfileError("Enter at least one repository.")
    if len(found) > MAX_REPOS:
        raise ProfileError(f"At most {MAX_REPOS} repositories.")
    ref, prefix = ref.strip(), prefix.strip().rstrip("/")
    if not _REF.fullmatch(ref):
        raise ProfileError("Enter the version as a tag or commit, such as v1.24.0.")
    if prefix and (not _PREFIX.fullmatch(prefix) or len(prefix) > MAX_PATH):
        raise ProfileError("The prefix must be a path such as /app, or empty.")
    return Source(tuple(found.values()), ref, prefix)


def build_prompt(source: Source) -> str:
    """The text for the AI. It holds what the user entered and nothing else about this installation."""
    values = {"{{repos}}": ", ".join(source.repos), "{{ref}}": source.ref, "{{prefix}}": source.prefix or "none"}
    text = PROMPT
    for name, value in values.items():
        text = text.replace(name, value)
    return text


def leaf(name: str) -> str:
    """The last part of a parameter's name that is more than an index: the agent and the source write
    the way to a field in different ways."""
    parts = [part for part in re.split(r"[.\[\]#]+", name) if part]
    return next((part for part in reversed(parts) if not part.isdigit()), parts[-1] if parts else "")


def is_free_text(item: Field) -> bool:
    """Whether a field may be proposed for an exception at all."""
    name = leaf(item.name)
    words = {word.lower() for word in _WORDS.findall(name) if not word.isdigit()}
    return (
        item.type != "file"
        and bool(words)
        and not words & _NOT_FREE_TEXT
        and not any(part in name.lower() for part in _NEVER_FREE_TEXT)
    )


def free_text(profile: Profile) -> dict[tuple[str, str], Field]:
    """The fields that may be proposed, by route and name. One that several methods take counts once."""
    return {(f.path, leaf(f.name).casefold()): f for f in profile.fields if is_free_text(f)}


def has_fixed_part(route: Route) -> bool:
    """False for routes such as /{path*} or /{owner}/{repo}, which fit almost any path."""
    return "{" not in route.path or any(part and "{" not in part for part in route.path.split("/"))


def without(prefix: str, path: str) -> str | None:
    """The path below a prefix, None if it is not there."""
    if path == prefix:
        return "/"
    return path[len(prefix) :] if path.startswith(prefix + "/") else None


def differs(sources: list[dict[str, str]], source: Source) -> str:
    """Why a profile made from `sources` may not fit the source entered, "" if it does."""
    have = {s["repo"].lower().rstrip("/").removesuffix(".git") for s in sources}
    missing = [r for r in source.repos if r.lower() not in have]
    if missing:
        return f"The profile does not name {', '.join(missing)} as its source."
    wrong = sorted({s["ref"] for s in sources if s["ref"] != source.ref and s["commit"] != source.ref})
    if wrong:
        return f"The profile was made for {', '.join(repr(w) for w in wrong)}, not for {source.ref!r}."
    return ""


# reading the answer


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found: dict[str, Any] = {}
    for key, value in pairs:
        if key in found:
            raise ProfileError(f"The key {key[:50]!r} is there twice in one object.")
        found[key] = value
    return found


def _no_constant(name: str) -> None:
    raise ProfileError(f"{name} is not a valid value.")


class _Reader:
    """An object of the answer: every key is known, and every value has the type asked for."""

    def __init__(self, value: Any, where: str, allowed: tuple[str, ...]) -> None:
        self.where = where
        if not isinstance(value, dict):
            raise ProfileError(f"{where}: expected an object.")
        unknown = sorted(set(value) - set(allowed))
        if unknown:
            raise ProfileError(f"{where}: unknown key {unknown[0][:50]!r}.")
        self.value = value

    def _fail(self, key: str, expected: str) -> ProfileError:
        return ProfileError(f"{self.where}.{key}: expected {expected}.")

    def text(self, key: str, default: str | None = None) -> str:
        value = self.value.get(key, default)
        if not isinstance(value, str) or len(value) > MAX_TEXT:
            raise self._fail(key, f"a text of at most {MAX_TEXT} characters")
        return " ".join("".join(c if c.isprintable() else " " for c in value).split())

    def one_of(self, key: str, allowed: tuple[str, ...], default: str | None = None) -> str:
        value = self.value.get(key, default)
        if not isinstance(value, str) or value not in allowed:
            raise self._fail(key, "one of " + ", ".join(allowed))
        return value

    def flag(self, key: str) -> bool:
        value = self.value.get(key)
        if not isinstance(value, bool):
            raise self._fail(key, "true or false")
        return value

    def matching(self, key: str, pattern: re.Pattern[str], limit: int, expected: str) -> str:
        value = self.value.get(key)
        if not isinstance(value, str) or len(value) > limit or not pattern.fullmatch(value):
            raise self._fail(key, expected)
        return value

    def path(self, key: str = "path") -> str:
        value = self.matching(
            key, _PATH, MAX_PATH, "a path such as /api/items/{id}, without spaces, patterns or a query"
        )
        if value.count("*}") > MAX_STARS:
            raise self._fail(key, f"at most {MAX_STARS} parts written as {{name*}}")
        return value

    def items(self, key: str, limit: int, default: list | None = None) -> list[tuple[str, Any]]:
        """(where, item) of a list."""
        value = self.value.get(key, default)
        if not isinstance(value, list):
            raise self._fail(key, "a list")
        if len(value) > limit:
            raise self._fail(key, f"at most {limit} entries")
        return [(f"{self.where}.{key}[{i}]", item) for i, item in enumerate(value)]


def parse_profile(data: bytes) -> Profile:
    """The answer of the AI as a profile. Raises ProfileError if any part of it is not as asked for."""
    if len(data) > MAX_BYTES:
        raise ProfileError(f"The answer is larger than {MAX_BYTES // 1024 // 1024} MB.")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ProfileError("The answer is not UTF-8 text.") from None
    if not text.strip():
        raise ProfileError("The answer is empty.")
    text = _unfenced(text.strip())
    try:
        value = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except json.JSONDecodeError as exc:
        raise ProfileError(f"Not valid JSON: {exc.msg} in line {exc.lineno}. Paste only the JSON object.") from None
    except RecursionError:
        raise ProfileError("Not valid JSON: nested too deeply.") from None
    except ProfileError:
        raise
    except ValueError:  # a number with too many digits
        raise ProfileError("Not valid JSON: a number is too long.") from None
    if isinstance(value, dict) and "error" in value:
        raise ProfileError(_answered_error(value))
    return _profile(value)


def _unfenced(text: str) -> str:
    """Without the ``` lines around it that many answers have."""
    first, _newline, rest = text.partition("\n")
    if first.strip() in ("```", "```json") and rest.endswith("```"):
        return rest[:-3]
    return text


def _answered_error(value: dict[str, Any]) -> str:
    error, newest = str(value["error"])[:200], str(value.get("newest", ""))[:100]
    if error == "no access to the source":
        return "The AI could not open the source code. Use one that can read repositories, or give it a local copy."
    if error == "version not found":
        return "The repository does not contain this version." + (f" The newest one is {newest}." if newest else "")
    return f"The AI answered with an error: {error}"


def _profile(value: Any) -> Profile:
    top = _Reader(
        value,
        "answer",
        ("schema", "basis", "matching", "source", "routes", "fields", "uploads", "unresolved"),
    )
    if value.get("schema") != 1 or isinstance(value["schema"], bool):
        raise ProfileError("answer.schema: expected 1.")
    profile = Profile(basis=top.one_of("basis", ("source", "api-description"), "source"))
    if value.get("matching") is not None:
        matching = _Reader(value["matching"], "answer.matching", ("case_sensitive", "prefixes"))
        if matching.value.get("case_sensitive") is not None:
            profile.case_sensitive = matching.flag("case_sensitive")
        if matching.value.get("prefixes") is not None:
            profile.prefixes = tuple(_prefixes(matching))
    for where, item in top.items("source", MAX_REPOS):
        entry = _Reader(item, where, ("repo", "ref", "commit"))
        profile.sources.append({key: entry.text(key, "") for key in ("repo", "ref", "commit")})
    _read_routes(top, profile)
    _read_parameters(top, profile)
    for where, item in top.items("unresolved", MAX_UNRESOLVED, []):
        entry = _Reader(item, where, ("what", "reason", "evidence"))
        profile.unresolved.append({key: entry.text(key, "") for key in ("what", "reason", "evidence")})
    if not profile.routes:
        raise ProfileError("The answer has no route with evidence.")
    return profile


def _prefixes(matching: _Reader) -> list[str]:
    """With "" among them the service answers without a prefix too."""
    found = []
    for where, prefix in matching.items("prefixes", MAX_PREFIXES):
        if not isinstance(prefix, str) or len(prefix) > MAX_PATH:
            raise ProfileError(f"{where}: expected a path such as /app, or an empty text.")
        prefix = prefix.rstrip("/")
        if prefix and not _PREFIX.fullmatch(prefix):
            raise ProfileError(f"{where}: expected a path such as /app, or an empty text.")
        if prefix not in found:
            found.append(prefix)
    return found


def _read_routes(top: _Reader, profile: Profile) -> None:
    keys = ("path", "methods", "methods_complete", "admin", "auth", "condition", "evidence")
    merged: dict[str, Route] = {}
    for where, item in top.items("routes", MAX_ROUTES):
        entry = _Reader(item, where, keys)
        path, complete, admin = entry.path(), entry.flag("methods_complete"), entry.flag("admin")
        entry.one_of("auth", AUTH, "unknown")
        entry.text("condition", "")
        methods = set()
        for at, method in entry.items("methods", len(METHODS)):
            if not isinstance(method, str) or method not in METHODS:
                raise ProfileError(f"{at}: not an HTTP method.")
            methods.add(method)
        if not entry.text("evidence", ""):
            profile.dropped.append(f"Route {path}: no evidence.")
            continue
        if why := _never_seen(path):
            profile.dropped.append(f"Route {path}: {why}.")
            continue
        route = Route(path, frozenset(methods), complete and bool(methods), admin)
        other = merged.get(path)
        if other is not None:
            if other.admin != admin:
                profile.dropped.append(f"Route {path}: listed both as admin and not; counted as admin.")
            route = replace(
                route,
                methods=other.methods | route.methods,
                methods_complete=other.methods_complete and route.methods_complete,
                admin=other.admin or admin,
            )
        merged[path] = route
    profile.routes = list(merged.values())


def _never_seen(path: str) -> str:
    """Why no request can be compared with a path, "" if they can. nginx decodes a request's path and
    resolves "//", "." and ".." first."""
    parts = path[1:].split("/")
    if "%" in path or "" in parts[:-1] or "." in parts or ".." in parts:
        return "nginx never sees a path in this form"
    if any("*}" in part and part.count("{") > 1 for part in parts):
        return "{name*} shares its part of the path with another placeholder"
    return ""


def _read_parameters(top: _Reader, profile: Profile) -> None:
    routes = {route.path: route for route in profile.routes}

    def fits(what: str, path: str, method: str, evidence: str) -> bool:
        route = routes.get(path)
        why = ""
        if not evidence:
            why = "no evidence"
        elif route is None:
            why = "its path is not among the routes"
        elif method not in route.methods:
            why = f"its route does not accept {method}"
        if why:
            profile.dropped.append(f"{what} at {method} {path}: {why}.")
        return not why

    for where, item in top.items("fields", MAX_FIELDS, []):
        entry = _Reader(item, where, ("path", "method", "in", "name", "type", "evidence"))
        path, method = entry.path(), entry.one_of("method", METHODS)
        entry.one_of("in", FIELD_PLACES)
        name = entry.matching("name", _NAME, 200, "the name of a parameter")
        kind = entry.one_of("type", FIELD_TYPES)
        if fits(f"Field {name}", path, method, entry.text("evidence", "")):
            profile.fields.append(Field(path, method, name, kind))
    for where, item in top.items("uploads", MAX_UPLOADS, []):
        entry = _Reader(item, where, ("path", "method", "auth", "evidence"))
        path, method = entry.path(), entry.one_of("method", METHODS)
        entry.one_of("auth", AUTH, "unknown")
        if fits("Upload", path, method, entry.text("evidence", "")):
            profile.uploads.append(Upload(path, method))
