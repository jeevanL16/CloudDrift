"""Versioned application records and stable resource identities."""

import hashlib
import json
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, Self
from uuid import uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

Account = Annotated[str, Field(pattern=r"^\d{12}$")]
Mode = Literal["live", "fixture"]
Severity = Literal["info", "low", "medium", "high", "critical"]
Kind = Literal["iam.role", "iam.user", "iam.group", "iam.policy", "ec2.security-group"]


def now() -> datetime:
    return datetime.now(UTC)


def uid() -> str:
    return uuid4().hex


def canonical(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode()).hexdigest()


class DriftError(Exception):
    """An actionable, safe-to-display application error."""


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Record(Model):
    schema_version: Literal[1] = 1


class Identity(Record):
    account: Account
    partition: str
    profile: str
    arn: str
    principal_id: str

    @property
    def principal(self) -> str:
        return self.principal_id.split(":", 1)[0]

    @property
    def tenant(self) -> str:
        return f"{self.partition}:{self.account}"


class Resource(Record):
    account: Account
    partition: str
    kind: Kind
    region: str
    id: str
    arn: str
    name: str
    tags: dict[str, str] = Field(default_factory=dict)
    config: dict[str, Any]
    observed: AwareDatetime = Field(default_factory=now)
    source: Mode

    @property
    def key(self) -> str:
        return canonical([self.partition, self.account, self.kind, self.region, self.id])

    @property
    def segment(self) -> str:
        return f"{self.kind.split('.')[0]}:{self.region}"


class Coverage(Record):
    segment: str
    complete: bool
    count: int = Field(ge=0)
    seconds: float = Field(ge=0)
    errors: list[str] = Field(default_factory=list)
    start: AwareDatetime | None = None
    end: AwareDatetime | None = None
    selected_events: list[str] | None = None


class Snapshot(Record):
    identity: Identity
    mode: Mode
    segments: list[str]
    resources: list[Resource]
    coverage: list[Coverage]
    contexts: dict[str, Identity] = Field(default_factory=dict)

    @model_validator(mode="after")
    def check_scope(self) -> Self:
        if not self.segments or len(set(self.segments)) != len(self.segments):
            raise ValueError("Snapshot scope must have unique segments")
        if {item.segment for item in self.coverage} != set(self.segments) or len(
            self.coverage
        ) != len(self.segments):
            raise ValueError("Snapshot coverage must match scope")
        if len({item.key for item in self.resources}) != len(self.resources):
            raise ValueError("Duplicate resource identity")
        if any(
            segment not in self.segments or identity.tenant != self.identity.tenant
            for segment, identity in self.contexts.items()
        ):
            raise ValueError("Collection context outside snapshot scope")
        for item in self.resources:
            if (
                item.account != self.identity.account
                or item.partition != self.identity.partition
                or item.source != self.mode
                or item.segment not in self.segments
                or (item.kind.startswith("iam.") != (item.region == "global"))
                or not item.id
                or not item.arn.startswith(f"arn:{item.partition}:")
            ):
                raise ValueError("Resource outside snapshot scope")
        for item in self.coverage:
            if item.count != sum(resource.segment == item.segment for resource in self.resources):
                raise ValueError("Coverage count differs from snapshot")
        return self

    @property
    def scope(self) -> str:
        return digest([self.mode, self.identity.tenant, sorted(self.segments)])

    @property
    def complete(self) -> bool:
        return all(status.complete for status in self.coverage)

    def collector(self, segment: str) -> Identity:
        return self.contexts.get(segment, self.identity)


class Baseline(Record):
    id: str = Field(default_factory=uid)
    snapshot: Snapshot
    scan_id: str | None = None
    origin: Literal["scan", "import"]
    normalizer_version: Literal[1] = 1
    hash: str
    created: AwareDatetime = Field(default_factory=now)
    status: Literal["draft", "approved", "deprecated"] = "draft"
    approved: AwareDatetime | None = None
    operator: str | None = None
    reason: str | None = None
    deprecated: AwareDatetime | None = None


class Change(Record):
    type: Literal["added", "removed", "modified"]
    key: str
    baseline_id: str
    scan_id: str
    before: Resource | None
    after: Resource | None
    diff: list[dict[str, Any]]


class Event(Record):
    id: str
    account: Account
    partition: str
    region: str
    name: str
    service: str
    time: AwareDatetime
    actor: dict[str, str]
    targets: list[str]
    details: dict[str, list[str]]
    error: str | None = None
    success: bool | None
    ip: str | None = None
    agent: str | None = None


class Attribution(Record):
    confidence: Literal["exact", "strong", "ambiguous", "unknown"] = "unknown"
    reason: str = "Investigation pending"
    candidates: list[dict[str, Any]] = Field(default_factory=list)
    coverage: list[Coverage] = Field(default_factory=list)


class Finding(Record):
    id: str
    rule: str
    version: int
    severity: Severity
    title: str
    explanation: str
    guidance: str
    resource: Resource
    evidence: dict[str, Any]
    baseline_id: str | None
    scope: str
    scan_id: str
    first: AwareDatetime
    last: AwareDatetime
    evidence_end: AwareDatetime | None = None
    state: Literal["open", "resolved", "exempt", "unknown"] = "open"
    attribution: Attribution = Field(default_factory=Attribution)


class Scan(Record):
    id: str = Field(default_factory=uid)
    mode: Mode
    start: AwareDatetime = Field(default_factory=now)
    end: AwareDatetime | None = None
    snapshots: list[Snapshot] = Field(default_factory=list)
    baselines: dict[str, str] = Field(default_factory=dict)
    changes: list[Change] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    errors: dict[str, str] = Field(default_factory=dict)
    rule_versions: dict[str, int] = Field(default_factory=dict)


class Plan(Record):
    id: str = Field(default_factory=uid)
    finding_id: str
    scan_id: str | None = None
    baseline_id: str
    target: Resource
    desired: Resource
    before_hash: str
    scan_principal: str
    scan_profile: str | None = None
    lab_principal: str | None = None
    guard_hash: str | None = None
    operation: (
        Literal[
            "delete_role_policy", "revoke_security_group_ingress", "revoke_security_group_egress"
        ]
        | None
    )
    arguments: dict[str, str | list[str]]
    reasons: list[str]
    rationale: str
    hash: str
    created: AwareDatetime = Field(default_factory=now)
    expires: AwareDatetime
    status: Literal["blocked", "preview", "approved", "applying", "attempted", "aborted"] = (
        "preview"
    )
    approval: dict[str, Any] | None = None
    execution: dict[str, Any] | None = None
    verification: dict[str, Any] | None = None
