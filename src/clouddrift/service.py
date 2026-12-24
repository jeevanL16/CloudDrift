"""Application workflows shared by the CLI and dashboard."""

from datetime import timedelta

from pydantic import ValidationError

from .aws import AWS, AWS_ERRORS, error_label
from .model import Baseline, Change, DriftError, Finding, Scan, now
from .normalize import differences, snapshot_hash, view
from .rules import evaluate, load_rules
from .trail import correlate, retrieve


class Service:
    def __init__(self, store, config, source=None):
        self.store = store
        self.config = config
        self.source = source if source is not None else AWS()
        if self.source.mode != store.mode:
            raise DriftError("Collection mode and database mode differ")
        self.rules = load_rules(config.rules)

    def active(self, scope, db=None):
        return next(
            (
                item
                for item in self.store.list("baseline", Baseline, scope=scope, db=db)
                if item.status == "approved"
            ),
            None,
        )

    def scan(self):
        scan = Scan(
            mode=self.store.mode,
            rule_versions={rule.id: rule.version for rule in self.rules if rule.enabled},
        )
        scan.snapshots, scan.errors = self.source.collect(self.config.profiles)
        scan.end = now()
        with self.store.transaction() as db:
            history = self.store.list("scan", Scan, db=db)
            comparisons = {}
            for snapshot in scan.snapshots:
                baseline = next(
                    (
                        item
                        for item in self.store.list(
                            "baseline", Baseline, scope=snapshot.scope, db=db
                        )
                        if item.approved
                        and item.approved <= scan.start
                        and (not item.deprecated or item.deprecated > scan.start)
                    ),
                    None,
                )
                mismatched = set()
                if baseline:
                    if baseline.hash != snapshot_hash(baseline.snapshot):
                        raise DriftError("Active baseline integrity check failed")
                    mismatched = {
                        segment
                        for segment in snapshot.segments
                        if baseline.snapshot.collector(segment).principal
                        != snapshot.collector(segment).principal
                    }
                    for segment in mismatched:
                        scan.errors[f"{snapshot.collector(segment).profile}/{segment}"] = (
                            "Approved baseline was collected under a different principal"
                        )
                    if mismatched != set(snapshot.segments):
                        scan.baselines[snapshot.scope] = baseline.id
                comparisons[snapshot.scope] = (baseline, mismatched)
            for snapshot in scan.snapshots:
                baseline, mismatched = comparisons[snapshot.scope]
                self._compare(db, scan, snapshot, baseline, mismatched, history)
            self.store.put(db, "scan", scan.id, scan)
            self.store.audit(db, "scan.completed", scan.id, errors=scan.errors)
        return scan

    def _compare(self, db, scan, snapshot, baseline, mismatched, history):
        complete = {item.segment for item in snapshot.coverage if item.complete} - mismatched
        known = {item.key: item for item in baseline.snapshot.resources} if baseline else {}
        observed = {item.key: item for item in snapshot.resources}
        prior_findings = {
            finding.id: finding
            for finding in self.store.list("finding", Finding, scope=snapshot.scope, db=db)
        }
        generated = {}
        for key in sorted(known.keys() | observed.keys()):
            after, before = observed.get(key), known.get(key)
            item = after or before
            if item.segment not in complete:
                if not after:
                    continue
                comparison = "partial"
                before = None
            elif not baseline:
                comparison = "unbaselined"
            elif not before:
                comparison = "added"
            elif not after:
                comparison = "removed"
            else:
                comparison = "observed"
            if baseline and comparison != "partial":
                diff = differences(view(before) if before else None, view(after) if after else None)
                if diff:
                    scan.changes.append(
                        Change(
                            type="modified" if comparison == "observed" else comparison,
                            key=key,
                            baseline_id=baseline.id,
                            scan_id=scan.id,
                            before=before,
                            after=after,
                            diff=diff,
                        )
                    )
            for finding in evaluate(
                self.rules,
                item,
                before,
                comparison,
                snapshot.scope,
                scan.id,
                scan.end,
                baseline.id if baseline and comparison != "partial" else None,
            ):
                finding.evidence_end = after.observed if after else scan.end
                prior = prior_findings.get(finding.id)
                if prior:
                    finding.first = prior.first
                    if prior.state != "resolved" and prior.baseline_id == finding.baseline_id:
                        finding.attribution = prior.attribution
                        finding.evidence_end = prior.evidence_end or prior.last
                generated[finding.id] = finding
        newest = not any(
            prior.mode == scan.mode
            and prior.end
            and prior.start > scan.start
            and any(s.scope == snapshot.scope for s in prior.snapshots)
            for prior in history
        )
        for finding in generated.values():
            if newest:
                self.store.put(db, "finding", finding.id, finding, snapshot.scope)
            scan.findings.append(finding)
        if not newest or scan.errors or any(not part.complete for part in scan.snapshots):
            return
        active_rules = {item.id for item in self.rules if item.enabled}
        for ident, old in prior_findings.items():
            if ident not in generated and old.state != "resolved" and old.rule in active_rules:
                old.state = "resolved"
                old.scan_id = scan.id
                self.store.put(db, "finding", ident, old, snapshot.scope)
                scan.findings.append(old)
                self.store.audit(db, "finding.resolved", ident, scan=scan.id)

    def draft(self, scan_id, scope=None):
        scan = self.store.get("scan", scan_id, Scan)
        if scope is None and len(scan.snapshots) != 1:
            raise DriftError("Select a scope from the scan before creating a baseline")
        selected = [item for item in scan.snapshots if scope is None or item.scope == scope]
        if len(selected) != 1 or not selected[0].complete:
            raise DriftError("Baseline requires complete collection for the selected scope")
        snapshot = selected[0]
        return self._draft(snapshot, origin="scan", scan_id=scan_id)

    def import_baseline(self, payload):
        from .normalize import network_rule, policy

        try:
            baseline = Baseline.model_validate(payload)
            snapshot = baseline.snapshot
            if baseline.hash != snapshot_hash(snapshot):
                raise DriftError("Imported snapshot hash does not match its content")
            if not snapshot.complete or snapshot.mode != self.store.mode:
                raise DriftError("Imported snapshot must be complete and match the database mode")
            for item in snapshot.resources:
                config = item.config
                if config.get("unknown"):
                    raise DriftError("Imported snapshot includes an unknown configuration")
                if item.kind == "ec2.security-group":
                    if config["owner"] != item.account or not isinstance(config["rules"], dict):
                        raise DriftError("Invalid imported security group configuration")
                    for key, entry in config["rules"].items():
                        from .model import digest

                        rule = entry["semantic"]
                        if rule["direction"] not in {"ingress", "egress"} or key != digest(rule):
                            raise DriftError("Invalid imported security group rule identity")
                        canonical_rule = network_rule(
                            {
                                "IsEgress": rule["direction"] == "egress",
                                "IpProtocol": rule["protocol"],
                                "FromPort": rule["from"],
                                "ToPort": rule["to"],
                                rule["kind"]: rule["target"],
                            }
                        )
                        if canonical_rule != rule or not isinstance(entry["instances"], list):
                            raise DriftError("Invalid imported security group rule")
                    continue
                if item.kind == "iam.policy":
                    docs = [config["document"]]
                    if config["owner"] != "customer" or not config["version"]:
                        raise DriftError("Invalid imported customer policy metadata")
                else:
                    docs = list(config["inline"].values()) + [
                        entry["document"] for entry in config["attachments"].values()
                    ]
                    if item.kind == "iam.role":
                        docs.append(config["trust"])
                    if config.get("boundary"):
                        docs.append(config["boundary"]["document"])
                    if item.kind == "iam.user" and not isinstance(config["groups"], list):
                        raise DriftError("Invalid imported group membership")
                if any(policy(doc) != doc for doc in docs):
                    raise DriftError("Imported IAM documents must already be normalized")
        except (ValidationError, ValueError, KeyError, TypeError, AttributeError):
            raise DriftError(
                "Imported baseline does not match the expected record and resource schema"
            ) from None
        return self._draft(snapshot, origin="import", scan_id=None)

    def _draft(self, snapshot, origin, scan_id):
        plan = Baseline(
            snapshot=snapshot, hash=snapshot_hash(snapshot), origin=origin, scan_id=scan_id
        )
        with self.store.transaction() as db:
            self.store.put(db, "baseline", plan.id, plan, snapshot.scope)
            self.store.audit(db, "baseline.drafted", plan.id, origin=origin, scan=scan_id)
        return plan

    def baseline_risks(self, baseline):
        return [
            finding
            for item in baseline.snapshot.resources
            for finding in evaluate(
                self.rules,
                item,
                None,
                "unbaselined",
                baseline.snapshot.scope,
                baseline.scan_id or baseline.id,
                now(),
            )
            if finding.severity in {"critical", "high"} or finding.state == "unknown"
        ]

    def approve(self, baseline_id, *, confirmation, operator, reason, acknowledge_risk=False):
        with self.store.transaction() as db:
            draft = self.store.get("baseline", baseline_id, Baseline, db)
            if draft.status != "draft" or not draft.snapshot.complete:
                raise DriftError("Approval requires a complete draft baseline")
            if draft.hash != confirmation or draft.hash != snapshot_hash(draft.snapshot):
                raise DriftError("Pass the exact draft snapshot hash to approve it")
            risks = self.baseline_risks(draft)
            if risks and not acknowledge_risk:
                raise DriftError(
                    f"Review and explicitly acknowledge {len(risks)} high-risk or unknown posture observations"
                )
            if not operator.strip() or not reason.strip():
                raise DriftError("Operator and approval reason are required")
            previous = self.active(draft.snapshot.scope, db)
            if previous:
                previous.status = "deprecated"
                previous.deprecated = now()
                self.store.put(db, "baseline", previous.id, previous, previous.snapshot.scope)
                self.store.audit(db, "baseline.deprecated", previous.id, replacement=draft.id)
            draft.status = "approved"
            draft.approved = now()
            draft.operator, draft.reason = operator.strip(), reason.strip()
            self.store.put(db, "baseline", draft.id, draft, draft.snapshot.scope)
            self.store.audit(
                db,
                "baseline.approved",
                draft.id,
                approval_hash=draft.hash,
                operator=draft.operator,
                reason=draft.reason,
                acknowledged_risks=len(risks),
            )
            return draft

    def investigate(self, finding_id, *, start=None, end=None, scan_id=None):
        as_of = now()
        finding = self.store.get("finding", finding_id, Finding)
        if scan_id is not None and finding.scan_id != scan_id:
            raise DriftError("Select the latest observation to refresh this investigation")
        scan = self.store.get("scan", finding.scan_id, Scan)
        snapshot = next(item for item in scan.snapshots if item.scope == finding.scope)
        segment = finding.resource.segment
        context = snapshot.collector(segment)
        if finding.baseline_id:
            baseline = self.store.get("baseline", finding.baseline_id, Baseline)
            prior = next(
                (r for r in baseline.snapshot.resources if r.key == finding.resource.key), None
            )
            lower = (
                prior.observed
                if prior
                else min(
                    (r.observed for r in baseline.snapshot.resources), default=baseline.created
                )
            )
            # A complete, intervening scan with the approved value narrows the window.
            candidates = []
            for scan_record in self.store.list("scan", Scan):
                if not scan_record.end or not lower < scan_record.end < (
                    finding.evidence_end or finding.first
                ):
                    continue
                for observed in scan_record.snapshots:
                    if (
                        observed.scope != finding.scope
                        or not observed.complete
                        or observed.collector(segment).principal != context.principal
                    ):
                        continue
                    match = next(
                        (r for r in observed.resources if r.key == finding.resource.key), None
                    )
                    if prior and match and view(prior) == view(match):
                        candidates.append(match.observed)
                    if not prior and not match:
                        candidates.append(scan_record.end)
            lower = max([lower, *candidates])
        else:
            lower = as_of - timedelta(days=self.config.trail.days)
        # Resolved findings retain the original observation boundary.
        upper = finding.evidence_end or finding.last
        if start:
            lower = max(lower, start)
        if end:
            upper = min(upper, end)
        if lower > upper:
            raise DriftError("The requested investigation window does not overlap the observation")
        if self.store.mode == "fixture":
            events, coverage = self.source.events(snapshot.identity, finding.resource, lower, upper)
        else:
            profile = next((p for p in self.config.profiles if p.name == context.profile), None)
            if not profile:
                raise DriftError("The scanner profile used for this observation is missing")
            try:
                connection = self.source.connect(profile)
                if (connection.identity.tenant, connection.identity.principal) != (
                    context.tenant,
                    context.principal,
                ):
                    raise DriftError("Current AWS identity does not match the observation")
                events, coverage = retrieve(
                    self.store,
                    connection,
                    profile,
                    self.config.trail,
                    finding.resource,
                    lower,
                    upper,
                    as_of=as_of,
                )
            except AWS_ERRORS as exc:
                from .model import Coverage

                coverage = [
                    Coverage(
                        segment="trail:identity",
                        complete=False,
                        count=0,
                        seconds=0,
                        errors=[error_label(exc)],
                    )
                ]
                events = []
        attribution = correlate(finding, events, coverage, lower, upper)
        with self.store.transaction() as db:
            latest = self.store.get("finding", finding_id, Finding, db)
            if latest.scan_id != finding.scan_id or latest.last != finding.last:
                raise DriftError(
                    "Finding changed during investigation; retry against its latest observation"
                )
            latest.attribution = attribution
            self.store.put(db, "finding", latest.id, latest, latest.scope)
            self.store.put(
                db, "attribution", f"{finding.scan_id}:{finding.id}", attribution, finding.scan_id
            )
            self.store.audit(
                db, "finding.investigated", finding_id, confidence=attribution.confidence
            )
        return latest
