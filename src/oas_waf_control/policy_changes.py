"""What a change of the policy was, in words: from the file before it and the one after it. So it also holds for
changes by hand, and nothing about a change has to be kept beside the copies."""

from __future__ import annotations

from .exception_limits import END, METHOD, PLACE, end_text, in_places
from .exception_width import NAMELESS, is_body
from .field_names import visible
from .policy import DEFAULT_HOST, MODES, PolicyException, PolicyFile, PolicySnapshot
from .protection import Protection, ProtectionFile
from .trusted import is_trusted
from .web.display import readable

_VERBS = {
    "skip": "allow only the finding",
    "accept": "allow whole request",
    "suppressLog": "do not record",
    "drop": "always block",
}
_SECTIONS = {
    "private files and certainty of": ("base", "confidence", "other_rules"),
    "request limit of": ("limits", "limits_mode"),
    "countries of": ("countries_mode", "allow", "deny"),
    "addresses to learn from at": ("sources", "min_sources"),
    "long texts at": ("texts_kb", "long_texts"),
}


def exception_title(exc: PolicyException, tz: str = "") -> str:
    """An exception in a few words, such as "allow only the finding in parameter body on /notes/save". `tz`: the time
    zone of the pages; without it an end stands there as in the file, with its own zone."""

    def values(key: str) -> str:
        return " or ".join(map(visible, map(readable, exc.conditions.get(key, ()))))

    words = [_VERBS.get(exc.action, exc.action)]
    if exc.action == "skip" and "protectionName" in exc.conditions:
        words.append(f"of rule {values('protectionName')}")
    if "paramName" in exc.conditions:
        names = exc.conditions["paramName"]
        place = NAMELESS if all(is_body(name, exc) for name in names) else f"parameter {values('paramName')}"
        words.append(f"{'in' if exc.action == 'skip' else 'with'} {place}")
    if PLACE in exc.conditions:
        something = "" if exc.action == "skip" or "paramName" in exc.conditions else "with something "
        words.append(something + in_places(exc.conditions[PLACE], short=True))
    if "url" in exc.conditions:
        words.append(f"on {values('url')}")
    if METHOD in exc.conditions:
        words.append(f"with {values(METHOD)}")
    if "sourceIp" in exc.conditions:
        words.append(f"from {values('sourceIp')}")
    if len(words) == 1:
        words += filter(None, [" and ".join(f"{key} {values(key)}" for key in exc.conditions if key != END)])
    if END in exc.conditions:
        words.append(_until(exc, tz).strip())
    return " ".join(words)


def _until(exc: PolicyException, tz: str) -> str:
    if not exc.conditions.get(END):
        return ""
    return f" until {end_text(exc, tz) if tz else exc.conditions[END][0].replace('T', ' ')}"


def _place(host: str) -> str:
    return "the default" if host == DEFAULT_HOST else host


def _exceptions(old: PolicySnapshot, new: PolicySnapshot, tz: str) -> list[str]:
    before, after = {e.name: e for e in old.exceptions}, {e.name: e for e in new.exceptions}
    said = []
    for name, exc in after.items():
        was = before.get(name)
        if was is None:
            said.append(
                f"{', '.join(exc.conditions['sourceIp'])} trusted{_until(exc, tz)}"
                if is_trusted(exc)
                else f"exception added: {exception_title(exc, tz)}"
            )
        elif (was.action, was.conditions, was.comment) != (exc.action, exc.conditions, exc.comment):
            said.append(f"exception changed: {exception_title(exc, tz)}")
    for name, exc in before.items():
        if name not in after:
            said.append(
                f"{', '.join(exc.conditions['sourceIp'])} not trusted any more"
                if is_trusted(exc)
                else f"exception removed: {exception_title(exc, tz)}"
            )
    return said


def _rules(old: PolicySnapshot, new: PolicySnapshot) -> list[str]:
    before, after = {r.host: r for r in old.rules}, {r.host: r for r in new.rules}
    said = []
    if any(r.own and h not in before for h, r in after.items()):
        said.append("this interface is never checked")
    for host, rule in after.items():
        if rule.own:
            continue
        if host not in before:
            said.append(f"{_place(host)} got settings of its own")
        elif before[host].mode != rule.mode:
            said.append(f"{_place(host)} set to “{MODES.get(rule.mode, rule.mode or 'nothing')}”")
    said += [f"settings of {host} removed" for host, rule in before.items() if host not in after and not rule.own]
    return said


def _protection(old: dict[str, Protection], new: dict[str, Protection]) -> list[str]:
    return [
        f"{section} {_place(host)}"
        for section, fields in _SECTIONS.items()
        for host, p in new.items()
        # what comes from the default is said there
        if host in old
        and any(getattr(p, f) != getattr(old[host], f) for f in fields)
        and not (_inherits(p, section) and _inherits(old[host], section))
    ]


def _inherits(p: Protection, section: str) -> bool:
    key = (
        "rules"
        if section.startswith(("private", "long texts"))
        else "sources"
        if section.startswith("addresses")
        else "access"
    )
    return key in p.inherited


def what_changed(old: str, new: str, tz: str = "") -> list[str]:
    """From the text of the file before and after the change; nothing if both are the same. `tz`: see exception_title."""
    if old == new:
        return []
    reader = PolicyFile("", "")
    protections = ProtectionFile(reader)
    try:
        before, after = reader.read_text(old), reader.read_text(new)
        said = [*_rules(before, after), *_exceptions(before, after, tz)]
        if not said:
            said = _protection(protections.read_text(old), protections.read_text(new))
        if not said:
            hosts = {e.name: e.hosts for e in before.exceptions}
            said = [
                f"for other sites: {exception_title(e, tz)}"
                for e in after.exceptions
                if e.name in hosts and sorted(hosts[e.name]) != sorted(e.hosts)
            ]
    except Exception:  # noqa: BLE001 - whatever is wrong with a file by hand
        return ["a version that cannot be read"]
    return said or ["something else in the file"]
