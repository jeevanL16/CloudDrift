"""Plan, approve, execute and independently verify exact lab rollbacks."""

from copy import deepcopy
from datetime import timedelta
from time import sleep

from botocore.exceptions import ClientError

from .aws import AWS_ERRORS, IAM, Inventory, error_label, paged, security_groups
from .config import Profile
from .model import Baseline, DriftError, Finding, Plan, Scan, digest, now
from .normalize import denies_all, snapshot_hash, view
from .rules import evaluate


class LiveLab:
    def __init__(self, source, lab):
        if source.mode != "live":
            raise DriftError("Live AWS remediation requires a live collection adapter")
        self.lab = lab
        self.conn = source.connect(
            Profile(
                name=lab.profile,
                expected_account=lab.expected_account,
                bootstrap_region=lab.bootstrap_region,
            )
        )
        self.identity = self.conn.identity

    def read(self, target, allow):
        if target.kind == "iam.role":
            iam = IAM(self.conn)
            fresh = iam.role(target.name)
            if any(
                paged(
                    iam.client,
                    "list_instance_profiles_for_role",
                    "InstanceProfiles",
                    RoleName=target.name,
                )
            ):
                raise DriftError("Role belongs to an instance profile")
            return fresh
        output = Inventory()
        security_groups(self.conn, target.region, output, target.id)
        if output.errors or len(output.resources) != 1:
            raise DriftError(
                "Targeted security group read is incomplete: " + "; ".join(output.errors)
            )
        ec2 = self.conn.client("ec2", target.region)
        vpcs = ec2.describe_vpcs(VpcIds=[allow.vpc_id])["Vpcs"]
        from .normalize import tags

        if (
            len(vpcs) != 1
            or vpcs[0].get("IsDefault") is not False
            or (
                vpcs[0].get("OwnerId") != self.identity.account
                or tags(vpcs[0].get("Tags")).get(self.lab.tag_key) != self.lab.tag_value
            )
        ):
            raise DriftError("Designated VPC is not a tagged, non-default sandbox VPC")
        if any(
            paged(
                ec2,
                "describe_network_interfaces",
                "NetworkInterfaces",
                Filters=[{"Name": "group-id", "Values": [target.id]}],
            )
        ):
            raise DriftError("Security group has an attached workload interface")
        return next(iter(output.resources.values()))

    def dry_run(self, plan):
        if plan.operation == "delete_role_policy":
            return "Application-side preview; IAM DeleteRolePolicy has no DryRun"
        client = self.conn.client("ec2", plan.target.region, single_attempt=True)
        try:
            getattr(client, plan.operation)(**plan.arguments, DryRun=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DryRunOperation":
                return "EC2 DryRun authorized"
            raise
        raise DriftError("EC2 did not return its expected DryRun response")

    def mutate(self, plan):
        service = "iam" if plan.operation == "delete_role_policy" else "ec2"
        client = self.conn.client(
            service,
            None if service == "iam" else plan.target.region,
            single_attempt=True,
        )
        reply = getattr(client, plan.operation)(**plan.arguments)
        return {
            "status": "api_returned" if reply.get("Return", True) else "unknown",
            "request_id": reply.get("ResponseMetadata", {}).get("RequestId"),
            "http_status": reply.get("ResponseMetadata", {}).get("HTTPStatusCode"),
        }

    def simulate(self, resource):
        from .model import canonical

        config = resource.config
        documents = list(config["inline"].values()) + [
            item["document"] for item in config["attachments"].values()
        ]
        if not documents:
            raise DriftError("No identity policies remain to submit to the IAM simulator")
        client = self.conn.client("iam")
        outcomes = []
        for case in self.lab.simulations:
            params = {
                "PolicyInputList": [canonical(doc) for doc in documents],
                "ActionNames": [case.action],
                "ResourceArns": [case.resource],
                "ContextEntries": [
                    {"ContextKeyName": key, "ContextKeyType": kind, "ContextKeyValues": values}
                    for key, (kind, values) in case.context.items()
                ],
            }
            if config.get("boundary"):
                params["PermissionsBoundaryPolicyInputList"] = [
                    canonical(config["boundary"]["document"])
                ]
            selected = [
                item
                for item in paged(client, "simulate_custom_policy", "EvaluationResults", **params)
                if item["EvalActionName"].lower() == case.action.lower()
                and item["EvalResourceName"] == case.resource
            ]
            decision = selected[0]["EvalDecision"] if len(selected) == 1 else None
            missing = selected[0].get("MissingContextValues", []) if len(selected) == 1 else []
            outcomes.append(
                {
                    "action": case.action,
                    "resource": case.resource,
                    "decision": decision,
                    "expected": case.expected,
                    "missing_context": missing,
                    "matches": decision == case.expected and not missing,
                }
            )
        return outcomes


def plan_hash(plan):
    body = plan.model_dump(
        mode="json", exclude={"hash", "status", "approval", "execution", "verification"}
    )
    return digest(body)


def exact_removal(finding, current, expected, allow):
    adjusted = deepcopy(current)
    if current.kind == "iam.role" and finding.rule == "CD-IAM-004":
        name = finding.evidence.get("policy")
        if finding.evidence.get("field") != "inline" or name not in allow.inline_policies:
            raise DriftError("The inline policy name is not explicitly reviewed and allowlisted")
        if name not in current.config["inline"] or name in expected.config["inline"]:
            raise DriftError("The current inline policy is not an unexpected addition")
        del adjusted.config["inline"][name]
        operation, arguments = "delete_role_policy", {"RoleName": current.name, "PolicyName": name}
    elif current.kind == "ec2.security-group" and finding.evidence.get("rule_key"):
        key = finding.evidence["rule_key"]
        entry = current.config["rules"].get(key)
        if not entry or key in expected.config["rules"] or len(entry["instances"]) != 1:
            raise DriftError("The rule is not one uniquely identified unexpected addition")
        instance = entry["instances"][0]
        if not instance["id"].startswith("sgr-"):
            raise DriftError("Target security group rule ID is unavailable")
        direction = entry["semantic"]["direction"]
        operation = f"revoke_security_group_{direction}"
        arguments = {"GroupId": current.id, "SecurityGroupRuleIds": [instance["id"]]}
        del adjusted.config["rules"][key]
    else:
        raise DriftError("This change requires manual review")
    if view(adjusted) != view(expected):
        raise DriftError(
            "Removing the selected addition would leave unrelated drift; review manually"
        )
    return operation, arguments


class Remediation:
    def __init__(self, service, lab_factory=None):
        self.service = service
        self.store = service.store
        self.lab = service.config.lab
        self.factory = lab_factory or LiveLab

    def check_scanner(self, plan):
        if self.store.mode == "live":
            profile = next(
                (item for item in self.service.config.profiles if item.name == plan.scan_profile),
                None,
            )
            if not profile:
                raise DriftError("The scanner profile associated with the plan is unavailable")
            identity = self.service.source.connect(profile).identity
            if (identity.account, identity.partition, identity.principal) != (
                plan.target.account,
                plan.target.partition,
                plan.scan_principal,
            ):
                raise DriftError("Scanner STS identity changed since the observation")

    def guard(self, target, scan_principal, lab_principal=None):
        lab = self.lab
        if not lab:
            raise DriftError(
                "Configure a dedicated sandbox, remediator and explicit resource allowlist"
            )
        if lab.expected_account != target.account:
            raise DriftError("Target differs from the lab expected account")
        allow = next((entry for entry in lab.targets if entry.arn == target.arn), None)
        if allow is None:
            raise DriftError("Target ARN is absent from the explicit lab allowlist")
        if lab.excludes(target.arn, target.name) or target.name == "default":
            raise DriftError("Target is a protected identity or default resource")
        if target.kind not in {"iam.role", "ec2.security-group"}:
            raise DriftError("Target type requires manual remediation")
        reader = self.factory(self.service.source, lab)
        ident = reader.identity
        if ident.account != lab.expected_account or ident.partition != target.partition:
            raise DriftError("Remediator STS identity is outside the target account or partition")
        if (
            ident.arn.endswith(":root")
            or ident.principal in {target.id, scan_principal}
            or target.id == scan_principal
        ):
            raise DriftError("Target or remediator overlaps a protected caller identity")
        if lab_principal and lab_principal != ident.principal:
            raise DriftError("Remediation principal differs from the approved preview")
        fresh = reader.read(target, allow)
        if (
            fresh.key != target.key
            or fresh.arn != target.arn
            or fresh.tags.get(lab.tag_key) != lab.tag_value
        ):
            raise DriftError("Fresh target identity or lab tag did not match")
        if fresh.kind == "iam.role":
            cfg = fresh.config
            statements = cfg["trust"]["Statement"]
            if (
                cfg["system"]
                or not cfg["path"].startswith(lab.role_path)
                or not statements
                or not all(item.get("Effect") == "Deny" for item in statements)
                or any(
                    fresh.name.casefold().startswith(prefix)
                    for prefix in (
                        "awsservicerole",
                        "awsreservedsso",
                        "admin",
                        "breakglass",
                        "break-glass",
                    )
                )
            ):
                raise DriftError("Role is not a dedicated, deny-only, non-system lab role")
            if self.store.mode == "live":
                account_principals = {
                    fresh.account,
                    f"arn:{fresh.partition}:iam::{fresh.account}:root",
                }
                if not any(
                    statements
                    == [
                        {
                            "Effect": "Deny",
                            "Action": ["sts:AssumeRole"],
                            "Principal": {"AWS": [principal]},
                        }
                    ]
                    for principal in account_principals
                ):
                    raise DriftError("Live lab role trust differs from the exact account Deny")
                boundary = cfg.get("boundary") or {}
                if (
                    not allow.permissions_boundary_arn
                    or boundary.get("arn") != allow.permissions_boundary_arn
                    or boundary.get("owner") != "customer"
                    or not denies_all(boundary)
                ):
                    raise DriftError(
                        "Live lab role requires the exact administrator-owned deny-all boundary"
                    )
            elif cfg.get("boundary"):
                raise DriftError("Fixture role must match the unbounded fixture configuration")
        else:
            if fresh.config.get("vpc") != allow.vpc_id or fresh.name == "default":
                raise DriftError("Security group is outside the designated lab VPC or is default")
        return fresh, reader, allow

    def check_baseline(self, revision, db=None):
        baseline = self.store.get("baseline", revision, Baseline, db)
        if (
            baseline.status != "approved"
            or baseline.origin != "scan"
            or baseline.hash != snapshot_hash(baseline.snapshot)
            or not baseline.snapshot.complete
        ):
            raise DriftError(
                "Rollback requires an active complete baseline approved from an observed scan"
            )
        return baseline

    def plan(self, finding_id, *, scan_id=None):
        finding = self.store.get("finding", finding_id, Finding)
        if scan_id is not None and finding.scan_id != scan_id:
            raise DriftError("Select the latest observation to preview a rollback")
        target = finding.resource
        scan = self.store.get("scan", finding.scan_id, Scan)
        snapshot = next(part for part in scan.snapshots if part.scope == finding.scope)
        context = snapshot.collector(target.segment)
        plan = Plan(
            finding_id=finding.id,
            scan_id=scan.id,
            baseline_id=finding.baseline_id or "",
            target=target,
            desired=target,
            before_hash=digest(view(target, operational=True)),
            scan_principal=context.principal,
            scan_profile=context.profile,
            operation=None,
            arguments={},
            reasons=[],
            rationale=finding.explanation,
            hash="",
            expires=now() + timedelta(minutes=self.lab.expiry_minutes if self.lab else 20),
        )
        try:
            if (
                finding.state != "open"
                or finding.evidence.get("protected")
                or not finding.baseline_id
            ):
                raise DriftError(
                    "An open, unprotected finding with a comparable baseline is required"
                )
            baseline = self.check_baseline(finding.baseline_id)
            approved = next(
                (item for item in baseline.snapshot.resources if item.key == target.key), None
            )
            if approved is None:
                raise DriftError("Resource was not present in the approved baseline")
            self.check_scanner(plan)
            fresh, reader, allow = self.guard(target, plan.scan_principal)
            if digest(view(fresh, operational=True)) != plan.before_hash:
                raise DriftError("Target changed since the scan; run a new scan before planning")
            operation, arguments = exact_removal(finding, fresh, approved, allow)
            plan.desired = approved
            plan.operation, plan.arguments = operation, arguments
            plan.lab_principal = reader.identity.principal
            plan.guard_hash = self.guard_hash()
            plan.reasons = [
                "Exact account, partition, caller, target ARN, stable ID and lab tag verified.",
                "Lab isolation verified by targeted reads.",
                "Removing only this addition restores the approved configuration.",
                "EC2 supports a native DryRun at apply time."
                if target.kind == "ec2.security-group"
                else "IAM uses an application-side preview without a native DryRun.",
            ]
        except AWS_ERRORS as exc:
            plan.status = "blocked"
            plan.reasons = [error_label(exc)]
        plan.hash = plan_hash(plan)
        with self.store.transaction() as db:
            self.store.put(db, "plan", plan.id, plan, plan.target.key)
            self.store.audit(db, "plan.created", plan.id, status=plan.status, reasons=plan.reasons)
        return plan

    def guard_hash(self):
        return digest(
            {
                "lab": self.lab.model_dump(mode="json", exclude={"enabled"}),
                "rules": [rule.model_dump(mode="json") for rule in self.service.rules],
            }
        )

    def confirm(self, plan, confirmation):
        if plan.hash != confirmation or plan.hash != plan_hash(plan):
            raise DriftError("Provide the exact preview hash")
        if plan.expires <= now():
            raise DriftError("Plan expired; run a fresh scan and preview")
        if not self.lab or self.guard_hash() != plan.guard_hash:
            raise DriftError("Current lab guard configuration differs from the preview")
        if not plan.operation or plan.status == "blocked":
            raise DriftError("This preview does not authorize a mutation")

    def current_finding(self, plan, db=None):
        latest = self.store.get("finding", plan.finding_id, Finding, db)
        scan = self.store.get("scan", plan.scan_id, Scan, db)
        observed = next((item for item in scan.findings if item.id == latest.id), None)
        if (
            observed is None
            or latest.state != "open"
            or latest.baseline_id != plan.baseline_id
            or (latest.evidence_end or latest.last) != (observed.evidence_end or observed.last)
        ):
            raise DriftError(
                "The approved observation is no longer current. Review the latest scan."
            )
        return latest

    def approve(self, plan_id, *, confirmation, operator, reason):
        with self.store.transaction() as db:
            plan = self.store.get("plan", plan_id, Plan, db)
            self.confirm(plan, confirmation)
            if plan.status != "preview" or not operator.strip() or not reason.strip():
                raise DriftError("Approval requires a new preview, operator label and reason")
            self.check_baseline(plan.baseline_id, db)
            self.current_finding(plan, db)
            plan.approval = {
                "hash": confirmation,
                "account": plan.target.account,
                "target": plan.target.arn,
                "operator": operator.strip(),
                "reason": reason.strip(),
                "time": now().isoformat(),
                "expires": plan.expires.isoformat(),
            }
            plan.status = "approved"
            self.store.put(db, "plan", plan.id, plan, plan.target.key)
            self.store.audit(db, "plan.approved", plan.id, approval=plan.approval)
        return plan

    def apply(self, plan_id, *, confirmation):
        with self.store.transaction() as db:
            plan = self.store.get("plan", plan_id, Plan, db)
            if plan.status == "attempted" and plan.hash == confirmation == plan_hash(plan):
                return plan
            self.confirm(plan, confirmation)
            if not self.lab.enabled or plan.status != "approved" or not plan.approval:
                raise DriftError(
                    "Apply requires explicitly enabled lab writes and a separate approval"
                )
            if (
                plan.approval["hash"] != plan.hash
                or plan.approval["target"] != plan.target.arn
                or plan.approval["account"] != plan.target.account
                or plan.approval["expires"] != plan.expires.isoformat()
            ):
                raise DriftError(
                    "Approval does not bind this exact plan, account, target and expiry"
                )
            self.check_baseline(plan.baseline_id, db)
            if db.execute("SELECT 1 FROM executing WHERE target=?", (plan.target.key,)).fetchone():
                raise DriftError(
                    "An execution is already in progress or was interrupted for this target"
                )
            db.execute("INSERT INTO executing VALUES (?, ?)", (plan.target.key, plan.id))
            plan.status = "applying"
            self.store.put(db, "plan", plan.id, plan, plan.target.key)
            self.store.audit(db, "plan.claimed", plan.id)
        called = False
        try:
            self.check_scanner(plan)
            fresh, reader, allow = self.guard(plan.target, plan.scan_principal, plan.lab_principal)
            finding = self.current_finding(plan)
            if digest(view(fresh, operational=True)) != plan.before_hash or exact_removal(
                finding, fresh, plan.desired, allow
            ) != (plan.operation, plan.arguments):
                raise DriftError("Approved state or exact removal no longer matches")
            preview = reader.dry_run(plan)
            # Take the final observation after native DryRun and immediately before mutation.
            fresh, reader, _ = self.guard(plan.target, plan.scan_principal, plan.lab_principal)
            if digest(view(fresh, operational=True)) != plan.before_hash:
                raise DriftError("Target changed during final preflight")
            with self.store.transaction() as db:
                self.confirm(plan, confirmation)
                self.check_baseline(plan.baseline_id, db)
                self.current_finding(plan, db)
                called = True
                result = reader.mutate(plan)
                plan.execution = {"time": now().isoformat(), "preflight": preview, **result}
                plan.status = "attempted"
                self._finish(db, plan)
        except AWS_ERRORS as exc:
            plan.status = "attempted" if called else "aborted"
            result_status = "unknown" if called else "blocked"
            if called and isinstance(exc, ClientError):
                code = exc.response["Error"]["Code"]
                if code in {
                    "AccessDenied",
                    "AccessDeniedException",
                    "UnauthorizedOperation",
                    "ValidationError",
                    "InvalidParameterValue",
                    "InvalidParameter",
                }:
                    result_status = "rejected"
            plan.execution = {
                "time": now().isoformat(),
                "status": result_status,
                "error": error_label(exc),
            }
            with self.store.transaction() as db:
                self._finish(db, plan)
        if called:
            return self.verify(plan.id)
        return plan

    def _finish(self, db, plan):
        self.store.put(db, "plan", plan.id, plan, plan.target.key)
        self.store.audit(db, "plan.executed", plan.id, **plan.execution)
        # Hold the target after any attempted write until fresh verification.
        if plan.status == "aborted":
            db.execute(
                "DELETE FROM executing WHERE target=? AND plan_id=?", (plan.target.key, plan.id)
            )

    def verify(self, plan_id, *, pause=sleep):
        plan = self.store.get("plan", plan_id, Plan)
        if plan.status not in {"attempted", "applying"} or plan.hash != plan_hash(plan):
            raise DriftError("Verification requires a recorded execution attempt")
        finding = self.store.get("finding", plan.finding_id, Finding)
        checked = []
        simulation = []
        outcome = "unverified"
        for delay in (0, 0.5, 1.0, 2.0):
            if delay:
                pause(delay)
            try:
                if not self.lab or self.guard_hash() != plan.guard_hash:
                    raise DriftError("Verification guard configuration differs from the preview")
                fresh, reader, _ = self.guard(plan.target, plan.scan_principal, plan.lab_principal)
                remaining = list(
                    evaluate(
                        self.service.rules,
                        fresh,
                        plan.desired,
                        "observed",
                        finding.scope,
                        finding.scan_id,
                        now(),
                        plan.baseline_id,
                    )
                )
                restored = view(fresh) == view(plan.desired)
                absent = not any(item.id == plan.finding_id for item in remaining)
                checked.append(
                    {
                        "observed": fresh.model_dump(mode="json"),
                        "baseline_restored": restored,
                        "target_finding_absent": absent,
                        "time": now().isoformat(),
                    }
                )
                outcome = "failed"
                if restored and absent:
                    outcome = "verified"
                    if fresh.kind == "iam.role" and self.lab.simulations:
                        try:
                            simulation = reader.simulate(fresh)
                            if not simulation or not all(item["matches"] for item in simulation):
                                outcome = "failed"
                        except AWS_ERRORS as exc:
                            simulation = [{"error": error_label(exc)}]
                            outcome = "unverified"
                    break
            except AWS_ERRORS as exc:
                outcome = "unverified"
                checked.append({"time": now().isoformat(), "error": error_label(exc)})
        plan.verification = {
            "schema_version": 1,
            "time": now().isoformat(),
            "status": outcome,
            "reads": checked,
            "simulation": simulation,
            "simulation_limit": "Selected identity policies and contexts only; full AWS authorization may differ.",
        }
        with self.store.transaction() as db:
            current = self.store.get("plan", plan_id, Plan, db)
            if current.status != plan.status:
                raise DriftError("Execution status changed during verify; retry the read")
            self.store.put(db, "plan", plan.id, plan, plan.target.key)
            self.store.audit(db, "plan.verified", plan.id, result=outcome)
            if outcome == "verified" and plan.status == "attempted":
                db.execute(
                    "DELETE FROM executing WHERE target=? AND plan_id=?", (plan.target.key, plan.id)
                )
        return plan
