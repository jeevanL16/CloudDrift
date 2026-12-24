"""Local JSON and Markdown evidence export with deterministic sanitization."""

import hashlib
import hmac
import json
import re
import secrets
from pathlib import Path

from .model import Attribution, Baseline, DriftError, Plan, Scan, canonical, now, uid

SECRET_NAMES = re.compile(
    r"(?i)(secret|password|passwd|authorization|private.?key|access.?key|session.?token|credential|api.?key|external.?id|signature)"
)
SECRET_VALUE = re.compile(
    r"(?i)(?:AKIA|ASIA)[A-Z0-9]{16}|(?:bearer|basic)\s+[A-Za-z0-9+/=._-]+"
    r"|-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|(?:token|secret|password|signature)\s*[:=]\s*\S+"
    r"|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"
)
SAFE_TEXT = {
    "live",
    "fixture",
    "open",
    "resolved",
    "unknown",
    "exempt",
    "approved",
    "draft",
    "deprecated",
    "info",
    "low",
    "medium",
    "high",
    "critical",
    "strong",
    "exact",
    "ambiguous",
    "verified",
    "failed",
    "unverified",
    "allowed",
    "explicitDeny",
    "implicitDeny",
    "ingress",
    "egress",
    "added",
    "removed",
    "modified",
    "replace",
    "add",
    "remove",
    "Allow",
    "Deny",
    "iam.role",
    "iam.user",
    "iam.group",
    "iam.policy",
    "ec2.security-group",
    "global",
    "blocked",
    "preview",
    "attempted",
    "applying",
    "aborted",
    "import",
    "scan",
    "tcp",
    "udp",
    "-1",
}
UTC_TIMESTAMP = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$")
STRUCTURAL_KEYS = {
    "schema_version",
    "mode",
    "scan",
    "baseline_revisions",
    "findings",
    "plans",
    "limitations",
    "public",
    "id",
    "rule",
    "version",
    "severity",
    "title",
    "explanation",
    "guidance",
    "resource",
    "evidence",
    "scope",
    "scan_id",
    "baseline_id",
    "first",
    "last",
    "state",
    "attribution",
    "confidence",
    "reason",
    "candidates",
    "coverage",
    "count",
    "errors",
    "seconds",
    "complete",
    "time",
    "start",
    "end",
    "name",
    "kind",
    "region",
    "account",
    "partition",
    "profile",
    "principal_id",
    "arn",
    "tags",
    "config",
    "source",
    "observed",
    "identity",
    "resources",
    "segments",
    "snapshots",
    "baselines",
    "changes",
    "before",
    "after",
    "diff",
    "path",
    "op",
    "type",
    "key",
    "status",
    "arguments",
    "execution",
    "reads",
    "verification",
    "simulation",
    "event",
    "actor",
    "targets",
    "details",
    "rule_versions",
    "rule_key",
    "operation",
    "event_source",
    "success",
    "reasons",
    "ip",
    "agent",
    "expected",
    "decision",
    "matches",
    "policy",
    "document",
    "statement",
    "direction",
    "protocol",
    "target",
    "desired",
    "approval",
    "snapshot",
    "origin",
    "created",
    "approved",
    "deprecated",
    "hash",
    "normalizer_version",
    "operator",
    "vpc",
    "owner",
    "boundary",
    "attachments",
    "inline",
    "groups",
    "trust",
    "rules",
    "segment",
    "PolicyName",
    "RoleName",
    "GroupId",
    "SecurityGroupRuleIds",
    "Action",
    "Statement",
    "Version",
    "Resource",
    "Effect",
    "Condition",
    "Principal",
    "NotAction",
    "NotResource",
    "NotPrincipal",
}


def sanitize(value, *, public=False, salt=None, key=""):
    if salt is None:
        salt = secrets.token_bytes(32)

    def text(item, context=""):
        if SECRET_VALUE.search(item):
            return "[redacted]"
        safe_value = (
            context
            in {
                "severity",
                "state",
                "confidence",
                "status",
                "kind",
                "type",
                "mode",
                "source",
                "op",
                "direction",
                "protocol",
                "origin",
                "Effect",
                "decision",
                "expected",
            }
            and item in SAFE_TEXT
        )
        if (
            public
            and not safe_value
            and not UTC_TIMESTAMP.fullmatch(item)
            and not re.fullmatch(r"CD-(?:IAM|SG|BASE)-\d{3}", item)
        ):
            return "ref-" + hmac.new(salt, item.encode(), "sha256").hexdigest()[:16]
        return item

    if key in {"tags", "agent", "user_agent", "description"} or SECRET_NAMES.search(key):
        return "[redacted]"
    if isinstance(value, dict):
        return {
            k if k in STRUCTURAL_KEYS else text(k): sanitize(v, public=public, salt=salt, key=k)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [sanitize(item, public=public, salt=salt, key=key) for item in value]
    if isinstance(value, str):
        return text(value, key)
    if public and type(value) is int and 100_000_000_000 <= value <= 999_999_999_999:
        return text(str(value), key)
    return value


def plans_for_scan(store, scan, finding_ids):
    return [
        plan
        for plan in store.list("plan", Plan)
        if plan.finding_id in finding_ids
        and (
            plan.scan_id == scan.id
            or (
                plan.scan_id is None and scan.end and scan.start <= plan.target.observed <= scan.end
            )
        )
    ]


def report_data(store, scan_id):
    scan = store.get("scan", scan_id, Scan)
    findings = []
    for item in scan.findings:
        try:
            attribution = store.get("attribution", f"{scan.id}:{item.id}", Attribution)
            item = item.model_copy(update={"attribution": attribution})
        except DriftError:
            pass
        findings.append(item.model_dump(mode="json"))
    plans = plans_for_scan(store, scan, {item.id for item in scan.findings})
    revisions = [
        store.get("baseline", ident, Baseline).model_dump(mode="json", exclude={"snapshot"})
        for ident in sorted(set(scan.baselines.values()))
    ]
    return {
        "schema_version": 1,
        "mode": "DEMO / FIXTURE" if store.mode == "fixture" else "live",
        "scan": scan.model_dump(mode="json", exclude={"findings"}),
        "findings": findings,
        "plans": [plan.model_dump(mode="json") for plan in plans],
        "baseline_revisions": revisions,
        "limitations": [
            "Comparable complete inventory is required for drift and resolution.",
            "CloudTrail Event History contains regional management events and can lag or have incomplete coverage.",
            "Risk reflects configuration and context. Authorization and workload reachability require separate evidence.",
            "Plan API responses and fresh configuration verification are recorded independently.",
        ],
    }


def markdown(report):
    def inline(value):
        return re.sub(r"([\\`*_{}\[\]()<>|])", r"\\\1", " ".join(str(value).split()))

    scan = report["scan"]
    findings = report["findings"]
    sections = [
        f"# CloudDrift evidence · {report['mode']}",
        "",
        "## Scan and baseline",
        "",
        f"Scan **{inline(scan['id'])}** · {inline(scan['start'])}",
        "",
        "## Collection coverage",
        "",
        "| Account | Segment | Status | Resources |",
        "| --- | --- | --- | --- |",
    ]
    for scope in scan["snapshots"]:
        for item in scope["coverage"]:
            status = "Complete" if item["complete"] else "Incomplete"
            sections.append(
                f"| {inline(scope['identity']['account'])} | {inline(item['segment'])} | {status} | {item['count']} |"
            )
    sections.extend(["", "## Findings at a glance", ""])
    if not findings:
        sections.append("No findings were recorded for this scan.")
    for finding in findings:
        sections.append(
            f"- **{inline(finding['rule'])} · {inline(finding['severity'])}** — "
            f"{inline(finding['resource']['name'])} · {inline(finding['state'])} · "
            f"attribution {inline(finding['attribution']['confidence'])}"
        )
    for heading, value in (
        (
            "Scope, coverage, revisions and changes",
            {**report["scan"], "baseline_revisions": report["baseline_revisions"]},
        ),
        ("Findings and attribution", report["findings"]),
        ("Remediation and verification", report["plans"]),
        ("Limitations", report["limitations"]),
    ):
        # Fenced JSON retains every field and escapes control characters. Use a
        # fence longer than any possible standalone fence in the JSON rendering.
        sections.extend(
            [
                "",
                f"## {heading}",
                "",
                "```json",
                json.dumps(value, indent=2, ensure_ascii=True),
                "```",
            ]
        )
    return "\n".join(sections) + "\n"


def export(store, scan_id, format_name, public=False):
    if format_name not in {"json", "markdown"}:
        raise DriftError("Export format must be json or markdown")
    report = sanitize(report_data(store, scan_id), public=public)
    ident = uid()
    parent = store.root / "exports"
    if parent.resolve() != parent:
        raise DriftError("Export directory must remain inside the mode-specific store")
    folder = parent / ident
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    if store.mode == "fixture":
        report["mode"] = "DEMO / FIXTURE"
    report["public"] = public
    filename = "report.json" if format_name == "json" else "report.md"
    data = ((canonical(report) + "\n") if format_name == "json" else markdown(report)).encode()
    (folder / filename).write_bytes(data)
    manifest = {
        "schema_version": 1,
        "id": ident,
        "mode": report["mode"],
        "scan_id": report["scan"]["id"],
        "created": now().isoformat(),
        "algorithm": "SHA-256",
        "files": {
            filename: hashlib.sha256(data).hexdigest(),
        },
    }
    (folder / "manifest.json").write_text(canonical(manifest) + "\n", encoding="utf-8")
    record = {**manifest, "public": public, "folder": str(folder)}
    with store.transaction() as db:
        store.put(db, "export", ident, record, scan_id)
        store.audit(db, "report.exported", ident, scan=scan_id, public=public)
    return record


def verify_manifest(folder: Path):
    try:
        manifest_path = folder.resolve() / "manifest.json"
        if manifest_path.is_symlink():
            raise DriftError("Manifest must be a regular file inside the evidence directory")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest["schema_version"] != 1 or manifest["algorithm"] != "SHA-256":
            raise DriftError("Unsupported manifest schema or algorithm")
        entries = manifest["files"]
        if (
            not isinstance(entries, dict)
            or not entries
            or not set(entries) <= {"report.json", "report.md"}
            or not all(
                isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value)
                for value in entries.values()
            )
        ):
            raise DriftError("Unsafe or empty manifest file list")
        return all(
            (folder / name).resolve() == folder.resolve() / name
            and hmac.compare_digest(
                hashlib.sha256((folder / name).read_bytes()).hexdigest(), expected
            )
            for name, expected in entries.items()
        )
    except (OSError, ValueError, TypeError, KeyError):
        raise DriftError("Manifest or evidence could not be read") from None
