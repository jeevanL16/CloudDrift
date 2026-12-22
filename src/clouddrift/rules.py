"""Evaluate configuration evidence without inferring effective permissions."""

import fnmatch
import ipaddress
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from importlib.resources import files
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import AwareDatetime, Field, ValidationError, field_validator

from .config import NonEmpty, load_yaml
from .model import DriftError, Finding, Kind, Model, Resource, Severity, digest
from .normalize import STATEMENT_FIELDS, denies_all

LIMIT = "Configuration evidence alone cannot establish effective authorization."
NETWORK = "Routing, public addresses and workload attachment determine reachability."
SEVERITIES = ("info", "low", "medium", "high", "critical")


class Exemption(Model):
    target: NonEmpty
    reason: NonEmpty
    expires: AwareDatetime


class Parameters(Model):
    cidrs: list[str] = Field(default_factory=list)
    sensitive_ports: list[int] = Field(default_factory=list)
    range_threshold: int = Field(default=1024, ge=1, le=65536, strict=True)
    policy_categories: list[Literal["inline", "aws", "customer"]] = Field(
        default_factory=lambda: ["inline", "aws", "customer"]
    )
    protected: list[NonEmpty] = Field(default_factory=list)

    @field_validator("cidrs")
    @classmethod
    def validate_cidrs(cls, values):
        return [str(ipaddress.ip_network(value)) for value in values]

    @field_validator("sensitive_ports")
    @classmethod
    def validate_ports(cls, values):
        if any(not 0 <= value <= 65535 for value in values):
            raise ValueError("Ports must be in 0..65535")
        return values


class Rule(Model):
    id: NonEmpty
    evaluator: NonEmpty
    kinds: list[Kind] = Field(min_length=1)
    version: int = Field(default=1, ge=1)
    severity: Severity
    severity_override: Severity | None = None
    description: NonEmpty
    guidance: NonEmpty
    enabled: bool = Field(default=True, strict=True)
    parameters: Parameters = Field(default_factory=Parameters)
    exemptions: list[Exemption] = Field(default_factory=list)


@dataclass
class Match:
    explanation: str
    evidence: dict[str, Any]
    severity: Severity | None = None
    unknown: bool = False


@dataclass
class Context:
    resource: Resource
    before: Resource | None
    comparison: str
    params: Parameters

    @property
    def old(self):
        return self.before.config if self.before else {}

    @property
    def new(self):
        return {} if self.comparison == "removed" else self.resource.config

    @property
    def comparable(self):
        return self.comparison == "observed" and self.before is not None


def policies(config):
    result = {("inline", name): doc for name, doc in config.get("inline", {}).items()}
    result.update(
        {
            (entry["owner"], arn): entry["document"]
            for arn, entry in config.get("attachments", {}).items()
        }
    )
    if "document" in config:
        result[config["owner"], "default"] = config["document"]
    return result


def allows(doc):
    return [item for item in doc.get("Statement", []) if item.get("Effect") == "Allow"]


def supported(stmt):
    return (
        not (stmt.keys() - STATEMENT_FIELDS)
        and not ({"NotAction", "NotResource", "NotPrincipal"} & stmt.keys())
        and all(
            isinstance(value, str)
            for field in ("Action", "Resource")
            for value in stmt.get(field, [])
        )
    )


def broad(ctx):
    if ctx.comparison == "removed":
        return
    for (category, name), doc in policies(ctx.new).items():
        if category not in ctx.params.policy_categories:
            continue
        for item in allows(doc):
            # This rule independently assesses current posture, even if approved.
            if not supported(item):
                yield Match(
                    "Allow semantics require review. " + LIMIT,
                    {
                        "policy": name,
                        "category": category,
                        "statement": item,
                    },
                    "medium",
                    unknown=True,
                )
            elif "*" in item.get("Action", []) and "*" in item.get("Resource", []):
                qualified = bool(
                    item.get("Condition")
                    or ctx.new.get("boundary")
                    or any(statement.get("Effect") == "Deny" for statement in doc["Statement"])
                )
                yield Match(
                    (
                        "Broad Allow with qualifiers requiring review. "
                        if qualified
                        else "Policy allows all actions on all resources in this statement. "
                    )
                    + LIMIT,
                    {
                        "policy": name,
                        "category": category,
                        "statement": item,
                        "qualified": qualified,
                    },
                    "high" if qualified else "critical",
                )


def includes(pattern, value, *, action=False):
    if action:
        pattern, value = pattern.casefold(), value.casefold()
    if pattern == value or pattern == "*":
        return True
    if any(token in pattern[:-1] or token in value[:-1] for token in "*?"):
        return False
    return pattern.endswith("*") and value.startswith(pattern[:-1])


def covers(new, old, *, action=False):
    return bool(old and new) and all(any(includes(p, v, action=action) for p in new) for v in old)


def widening(ctx):
    if not ctx.comparable:
        return
    previous = policies(ctx.old)
    for (category, name), doc in policies(ctx.new).items():
        if category not in ctx.params.policy_categories:
            continue
        old = allows(previous.get((category, name), {}))
        for item in allows(doc):
            if item in old or not supported(item):
                continue
            # Only compare a unique statement with the same Sid or the only
            # Allow pair. Other semantic changes stay in the structured diff.
            candidates = [
                entry for entry in old if item.get("Sid") and entry.get("Sid") == item["Sid"]
            ]
            if not item.get("Sid") and len(old) == len(allows(doc)) == 1:
                candidates = old
            if len(candidates) != 1 or not supported(candidates[0]):
                continue
            prior = candidates[0]
            if any(prior.get(k) != item.get(k) for k in ("Condition", "Principal")):
                yield Match(
                    "Selectors changed alongside Allow patterns. " + LIMIT,
                    {
                        "policy": name,
                        "before": prior,
                        "after": item,
                    },
                    "medium",
                    unknown=True,
                )
                continue
            a0, a1 = prior.get("Action", []), item.get("Action", [])
            r0, r1 = prior.get("Resource", []), item.get("Resource", [])
            if (
                covers(a1, a0, action=True)
                and covers(r1, r0)
                and not (covers(a0, a1, action=True) and covers(r0, r1))
            ):
                yield Match(
                    "Allow statement expanded action or resource patterns. " + LIMIT,
                    {
                        "policy": name,
                        "before": prior,
                        "after": item,
                    },
                )


def trust(ctx):
    doc = ctx.new.get("trust", {})
    previous = ctx.old.get("trust", {})
    if ctx.comparable and doc == previous:
        return
    for item in allows(doc):
        if item in allows(previous):
            continue
        principals = item.get("Principal", {})
        if not supported(item) or not isinstance(principals, dict):
            yield Match(
                "Trust uses unsupported principal or action semantics. " + LIMIT,
                {"after": item},
                "medium",
                unknown=True,
            )
            continue
        wildcard = any(
            isinstance(value, str) and "*" in value
            for values in principals.values()
            for value in values
        )
        if wildcard and not ctx.comparable:
            yield Match(
                "Trust Allow contains a wildcard principal; review restrictions. " + LIMIT,
                {"after": item},
                "medium" if item.get("Condition") else "high",
                unknown=bool(item.get("Condition")),
            )
            continue
        if not ctx.comparable:
            continue
        candidates = [
            prior
            for prior in allows(previous)
            if prior.get("Action") == item.get("Action") and supported(prior)
        ]
        same_principal = [prior for prior in candidates if prior.get("Principal") == principals]
        weaker = any(
            prior.get("Condition") and not item.get("Condition") for prior in same_principal
        )
        broader = any(
            isinstance(prior.get("Principal"), dict)
            and prior["Principal"] != principals
            and (not item.get("Condition") or prior.get("Condition") == item.get("Condition"))
            and all(
                covers(principals.get(kind, []), values)
                for kind, values in prior["Principal"].items()
            )
            for prior in candidates
        )
        if weaker or broader:
            yield Match(
                "Trust Allow broadened principals or removed its condition. " + LIMIT,
                {"before": candidates, "after": item},
            )
        else:
            yield Match(
                "Trust Allow changed; scope and context need review. " + LIMIT,
                {"before": candidates, "after": item},
                "medium",
                unknown=True,
            )
    if ctx.comparable and any(
        stmt.get("Effect") == "Deny" and stmt not in doc.get("Statement", [])
        for stmt in previous.get("Statement", [])
    ):
        yield Match(
            "A trust Deny changed or was removed. " + LIMIT,
            {"before": previous, "after": doc},
            "high",
            unknown=True,
        )


def introduced(ctx):
    if not ctx.comparable:
        return
    for field in ("attachments", "inline"):
        for name, document in ctx.new.get(field, {}).items():
            category = document.get("owner") if field == "attachments" else "inline"
            if name not in ctx.old.get(field, {}) and category in ctx.params.policy_categories:
                body = document["document"] if field == "attachments" else document
                broad_grant = any(
                    supported(item)
                    and "*" in item.get("Action", [])
                    and "*" in item.get("Resource", [])
                    for item in allows(body)
                )
                yield Match(
                    "A policy document was introduced to this identity. "
                    + (
                        "The observed boundary explicitly denies all actions on all resources."
                        if denies_all(ctx.new.get("boundary"))
                        else LIMIT
                    ),
                    {"policy": name, "field": field, "after": document},
                    "high" if broad_grant else None,
                )


def boundary(ctx):
    if ctx.comparable and ctx.old.get("boundary") != ctx.new.get("boundary"):
        yield Match(
            "The boundary association or its default document changed. " + LIMIT,
            {"before": ctx.old.get("boundary"), "after": ctx.new.get("boundary")},
        )


def managed(ctx):
    if not ctx.comparable:
        return
    old, new = ctx.old.get("attachments", {}), ctx.new.get("attachments", {})
    for arn in sorted(old.keys() & new.keys()):
        if new[arn]["owner"] in ctx.params.policy_categories and old[arn] != new[arn]:
            version_only = old[arn]["document"] == new[arn]["document"]
            yield Match(
                "The attached managed policy default changed. " + LIMIT,
                {"policy": arn, "before": old[arn], "after": new[arn]},
                "low" if version_only else None,
            )
    if (
        "document" in ctx.new
        and ctx.old != ctx.new
        and (ctx.old["document"] != ctx.new["document"] or ctx.old["version"] != ctx.new["version"])
    ):
        yield Match(
            "The customer managed policy default changed. " + LIMIT,
            {"policy": ctx.resource.arn, "before": ctx.old, "after": ctx.new},
            "low" if ctx.old["document"] == ctx.new["document"] else None,
        )


def membership(ctx):
    if ctx.comparable and ctx.old.get("groups") != ctx.new.get("groups"):
        yield Match(
            "Group membership changed. Group policies can contribute permissions. " + LIMIT,
            {"before": ctx.old.get("groups", []), "after": ctx.new.get("groups", [])},
        )


def wide_rules(ctx):
    for key, entry in ctx.new.get("rules", {}).items():
        rule = entry["semantic"]
        if rule["direction"] != "ingress" or rule["kind"] not in {"CidrIpv4", "CidrIpv6"}:
            continue
        observed = ipaddress.ip_network(rule["target"])
        ranges = [ipaddress.ip_network(cidr) for cidr in ctx.params.cidrs]
        if any(observed.version == cidr.version and cidr.subnet_of(observed) for cidr in ranges):
            yield key, rule


def sensitive(ctx):
    for key, rule in wide_rules(ctx):
        if rule["protocol"] == "-1":
            ports = ctx.params.sensitive_ports
        elif (
            rule["protocol"] in {"tcp", "udp"}
            and isinstance(rule["from"], int)
            and isinstance(rule["to"], int)
        ):
            ports = [
                port for port in ctx.params.sensitive_ports if rule["from"] <= port <= rule["to"]
            ]
        else:
            continue
        if ports:
            yield Match(
                "The source can match ingress on configured sensitive ports. " + NETWORK,
                {"rule_key": key, "rule": rule, "ports": sorted(set(ports))},
            )


def ingress(ctx):
    for key, rule in wide_rules(ctx):
        if rule["protocol"] == "-1" or (
            rule["protocol"] in {"tcp", "udp"}
            and isinstance(rule["from"], int)
            and isinstance(rule["to"], int)
            and rule["to"] - rule["from"] + 1 >= ctx.params.range_threshold
        ):
            yield Match(
                "Broad-source ingress spans all protocols or a large port range. " + NETWORK,
                {"rule_key": key, "rule": rule},
            )


def sg_change(ctx):
    if ctx.comparable:
        old, new = ctx.old.get("rules", {}), ctx.new.get("rules", {})
        for key in sorted(new.keys() - old.keys()):
            yield Match(
                "An unexpected rule was added. " + NETWORK,
                {"rule_key": key, "after": new[key]["semantic"]},
            )
        for key in sorted(old.keys() - new.keys()):
            yield Match(
                "An approved rule was removed; check its intended purpose.",
                {"rule_key": key, "before": old[key]["semantic"]},
                "low",
            )


def lifecycle(ctx):
    descriptions = {
        "added": "Resource appeared within a complete comparable scope.",
        "removed": "Resource was absent from a complete comparable scope.",
        "unbaselined": "No approved comparable baseline covers this resource.",
        "partial": "Collection or credential context was incomplete; drift is unknown.",
    }
    if ctx.comparison in descriptions:
        yield Match(
            descriptions[ctx.comparison],
            {"comparison": ctx.comparison},
            unknown=ctx.comparison == "partial",
        )


EVALUATORS: dict[str, Callable] = {
    "broad": broad,
    "widening": widening,
    "trust": trust,
    "introduced": introduced,
    "boundary": boundary,
    "managed": managed,
    "membership": membership,
    "sensitive": sensitive,
    "ingress": ingress,
    "sg_change": sg_change,
    "lifecycle": lifecycle,
}

DEFAULT_FILE = files("clouddrift").joinpath("data/rules.yaml")


def load_rules(path: Path | None = None) -> list[Rule]:
    try:
        defaults = yaml.safe_load(DEFAULT_FILE.read_text(encoding="utf-8"))
        loaded = defaults if path is None else load_yaml(path)
        if not isinstance(loaded, list):
            raise ValueError("Expected a list of rules")
        by_id = {item["id"]: item for item in defaults}
        if path is not None:
            seen = set()
            for item in loaded:
                rule_id = item["id"]
                if rule_id in seen:
                    raise ValueError("Duplicate rules")
                seen.add(rule_id)
                base = by_id.get(rule_id, {})
                by_id[rule_id] = {
                    **base,
                    **item,
                    "parameters": {**base.get("parameters", {}), **item.get("parameters", {})},
                }
        rules = [Rule.model_validate(item) for item in by_id.values()]
        if not all(item.evaluator in EVALUATORS for item in rules):
            raise ValueError("Unrecognized evaluator")
        return rules
    except (ValidationError, KeyError, ValueError, TypeError, OSError, yaml.YAMLError):
        raise DriftError("Invalid rule catalog, parameters, exemptions or evaluator") from None


def evaluate(
    rules, resource, before, comparison, scope, scan_id, stamp: datetime, baseline_id=None
):
    for rule in rules:
        if not rule.enabled or resource.kind not in rule.kinds:
            continue
        if resource.config.get("unknown") and rule.evaluator != "lifecycle":
            continue
        ctx = Context(resource, before, comparison, rule.parameters)
        for match in EVALUATORS[rule.evaluator](ctx):
            evidence = match.evidence.copy()
            state = "unknown" if match.unknown or comparison == "partial" else "open"
            protected = [
                pattern
                for pattern in rule.parameters.protected
                if fnmatch.fnmatchcase(resource.arn, pattern)
            ]
            exemption = next(
                (
                    item
                    for item in rule.exemptions
                    if item.expires > stamp and fnmatch.fnmatchcase(resource.arn, item.target)
                ),
                None,
            )
            if protected:
                evidence["protected"] = protected
            if exemption:
                state = "exempt"
                evidence["exemption"] = exemption.model_dump(mode="json")
            yield Finding(
                id=digest([scope, resource.key, rule.id, match.evidence]),
                rule=rule.id,
                version=rule.version,
                severity=rule.severity_override or match.severity or rule.severity,
                title=rule.description,
                explanation=match.explanation,
                guidance=rule.guidance,
                resource=resource,
                evidence=evidence,
                baseline_id=baseline_id,
                scope=scope,
                scan_id=scan_id,
                first=stamp,
                last=stamp,
                state=state,
            )
