"""The two forms of a policy file, v1beta1 and v1beta2: the same content with other names."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Form:
    version: str
    specific_rules: str = "specific-rules"
    # at the top of the file, and the key with which a rule names an entry
    practices: tuple[str, str] = ("practices", "practices")
    access_practices: tuple[str, str] = ("access-control-practices", "access-control-practices")
    trusted_sources: tuple[str, str] = ("trusted-sources", "trusted-sources")
    source_identifiers: tuple[str, str] = ("source-identifiers", "source-identifiers")
    log_triggers: tuple[str, str] = ("log-triggers", "triggers")
    web_attacks: str = "web-attacks"
    override_mode: str = "override-mode"
    practice_mode: str = ""  # of an entry, for its blocks without a mode of their own
    as_the_site: str = "as-top-level"
    minimum_confidence: str = "minimum-confidence"
    rule_modes: str = "rule-modes"
    large_body: str = "large-body"
    inspection_limit: str = "inspection-limit-kb"
    rate_limit: str = "rate-limit"
    geo_filter: str = "geo-filter"
    identifiers: str = "identifiers"
    identifier: str = "sourceIdentifier"
    # blocks that an entry has to have, each with a mode
    more_of_a_practice: tuple[str, ...] = ()
    lists_of_a_rule: tuple[str, ...] = ()  # a rule has to have them, and an empty one is inherited


V1 = Form("v1beta1")
V2 = Form(
    "v1beta2",
    specific_rules="specificRules",
    practices=("threatPreventionPractices", "threatPreventionPractices"),
    access_practices=("accessControlPractices", "accessControlPractices"),
    trusted_sources=("trustedSources", "trustedSources"),
    source_identifiers=("sourcesIdentifiers", "sourceIdentifiers"),
    log_triggers=("logTriggers", "triggers"),
    web_attacks="webAttacks",
    override_mode="overrideMode",
    practice_mode="practiceMode",
    as_the_site="inherited",
    minimum_confidence="minimumConfidence",
    rule_modes="ruleModes",
    large_body="largeBody",
    inspection_limit="inspectionLimitKb",
    rate_limit="rateLimit",
    geo_filter="geoFilter",
    identifiers="sourcesIdentifiers",
    identifier="identifier",
    more_of_a_practice=("snortSignatures", "intrusionPrevention", "fileSecurity"),
    lists_of_a_rule=("threatPreventionPractices", "accessControlPractices"),
)


def version_of(doc: Mapping[str, Any]) -> str:
    """Such as v1beta1, also if a group stands before it, as in example.com/v1beta1."""
    return str(doc.get("apiVersion") or V1.version).rpartition("/")[2]


def form_of(doc: Mapping[str, Any]) -> Form | None:
    """None for a version that the agent does not read."""
    return {form.version: form for form in (V1, V2)}.get(version_of(doc))
