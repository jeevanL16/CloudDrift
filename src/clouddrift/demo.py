"""Explicit offline data source and in-memory lab adapter."""

import json
from importlib.resources import files

from .config import Config, Lab, LabTarget, Profile, Simulation
from .model import Coverage, DriftError, Identity, Resource, Snapshot, now, uid
from .normalize import network_rule, policy
from .service import Service
from .trail import unpack


class Fixture:
    mode = "fixture"

    def __init__(self):
        self.data = json.loads(
            files("clouddrift").joinpath("data/fixture.json").read_text(encoding="utf-8")
        )
        self.identity = Identity.model_validate(self.data["identity"])
        self.remediator = Identity.model_validate(self.data["remediator"])
        self.event_records = []
        self.mutations = []
        self.region = self.data["region"]
        self.tag = {"CloudDriftLab": "fixture-only"}
        tenant = self.identity.model_dump(include={"account", "partition"})
        self.role = Resource(
            **tenant,
            **self.data["role"],
            kind="iam.role",
            region="global",
            source=self.mode,
            tags=self.tag,
            config={
                "path": "/clouddrift-lab/",
                "system": False,
                "boundary": None,
                "attachments": {},
                "trust": policy(
                    {
                        "Version": "2012-10-17",
                        "Statement": {
                            "Effect": "Deny",
                            "Principal": "*",
                            "Action": "sts:AssumeRole",
                        },
                    }
                ),
                "inline": {
                    "fixture-baseline-read": policy(
                        {
                            "Version": "2012-10-17",
                            "Statement": {
                                "Effect": "Allow",
                                "Action": "iam:GetRole",
                                "Resource": self.data["role"]["arn"],
                            },
                        }
                    )
                },
            },
        )
        group = self.data["group"]
        self.group = Resource(
            **tenant,
            id=group["id"],
            name=group["name"],
            kind="ec2.security-group",
            region=self.region,
            source=self.mode,
            tags=self.tag,
            arn=f"arn:{self.identity.partition}:ec2:{self.region}:{self.identity.account}:security-group/{group['id']}",
            config={
                "vpc": group["vpc"],
                "owner": self.identity.account,
                "description": "Unattached fixture group",
                "rules": {},
            },
        )

    def collect(self, profiles):
        segments = [self.role.segment, self.group.segment]
        return [
            Snapshot(
                identity=self.identity,
                mode=self.mode,
                segments=segments,
                resources=[
                    item.model_copy(update={"observed": now()}, deep=True)
                    for item in (self.role, self.group)
                ],
                coverage=[
                    Coverage(segment=segment, complete=True, count=1, seconds=0)
                    for segment in segments
                ],
            )
        ], {}

    def introduce(self, *, network=True):
        from .model import digest

        name = self.data["added_policy"]
        self.role.config["inline"][name] = policy(
            {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Action": "iam:ListRoles",
                    "Resource": "*",
                },
            }
        )
        self.record(
            "PutRolePolicy",
            "iam",
            self.data["event_region"],
            {
                "roleName": self.role.name,
                "policyName": name,
            },
        )
        if network:
            rule = network_rule(
                {
                    "IsEgress": False,
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "CidrIpv6": "::/0",
                }
            )
            rule_id = "sgr-0123456789abcdef0"
            self.group.config["rules"][digest(rule)] = {
                "semantic": rule,
                "instances": [{"id": rule_id, "description": None, "tags": {}}],
            }
            self.record(
                "AuthorizeSecurityGroupIngress",
                "ec2",
                self.region,
                {
                    "groupId": self.group.id,
                    "ipPermissions": {
                        "items": [
                            {
                                "ipProtocol": "tcp",
                                "fromPort": 22,
                                "toPort": 22,
                                "ipv6Ranges": {"items": [{"cidrIpv6": "::/0"}]},
                            }
                        ]
                    },
                },
                {"securityGroupRuleSet": {"items": [{"securityGroupRuleId": rule_id}]}},
            )

    def record(self, name, service, region, request, response=None):
        ident = uid()
        raw = {
            "eventID": ident,
            "eventName": name,
            "eventSource": service + ".amazonaws.com",
            "awsRegion": region,
            "recipientAccountId": self.identity.account,
            "eventType": "AwsApiCall",
            "eventTime": now().isoformat(),
            "userIdentity": self.data["event_actor"],
            "sourceIPAddress": "192.0.2.61",
            "userAgent": "CloudDrift fixture",
            "requestParameters": request,
            "responseElements": response,
        }
        self.event_records.append(
            unpack({"EventId": ident, "CloudTrailEvent": json.dumps(raw)}, self.identity, region)
        )

    def events(self, identity, resource, lower, upper):
        region = self.data["event_region"] if resource.region == "global" else resource.region
        events = [
            item
            for item in self.event_records
            if item.region == region and lower <= item.time <= upper
        ]
        return events, [
            Coverage(
                segment=f"trail:{region}",
                start=lower,
                end=upper,
                count=len(events),
                complete=True,
                seconds=0,
            )
        ]

    def config(self):
        return Config(
            profiles=[Profile(name=self.identity.profile)],
            lab=Lab(
                enabled=True,
                expected_account=self.identity.account,
                profile=self.remediator.profile,
                tag_key="CloudDriftLab",
                tag_value=self.tag["CloudDriftLab"],
                role_path="/clouddrift-lab/",
                targets=[
                    LabTarget(arn=self.role.arn, inline_policies=[self.data["added_policy"]]),
                    LabTarget(arn=self.group.arn, vpc_id=self.group.config["vpc"]),
                ],
                simulations=[
                    Simulation(action="iam:GetRole", resource=self.role.arn, expected="allowed"),
                    Simulation(action="iam:ListRoles", resource="*", expected="implicitDeny"),
                ],
            ),
        )


class FixtureLab:
    def __init__(self, source, config):
        if not isinstance(source, Fixture):
            raise DriftError("Fixture remediation requires a fixture data source")
        self.source = source
        self.identity = source.remediator

    def read(self, target, allow):
        current = self.source.role if target.kind == "iam.role" else self.source.group
        return current.model_copy(update={"observed": now()}, deep=True)

    def dry_run(self, plan):
        return "Fixture-only preflight"

    def mutate(self, plan):
        self.source.mutations.append(plan.operation)
        if plan.target.kind == "iam.role":
            del self.source.role.config["inline"][plan.arguments["PolicyName"]]
        else:
            rules = self.source.group.config["rules"]
            ids = plan.arguments["SecurityGroupRuleIds"]
            key = next(key for key, entry in rules.items() if entry["instances"][0]["id"] in ids)
            del rules[key]
        return {"status": "fixture_mutation", "source": "fixture"}

    def simulate(self, resource):
        # This fixture uses exact action selectors and resources. No emulation
        # of IAM policy evaluation is used by the live application.
        grants = [
            item
            for doc in resource.config["inline"].values()
            for item in doc["Statement"]
            if item["Effect"] == "Allow"
        ]
        outcomes = []
        for case in self.source.config().lab.simulations:
            granted = any(
                case.action in item["Action"] and case.resource in item["Resource"]
                for item in grants
            )
            decision = "allowed" if granted else "implicitDeny"
            outcomes.append(
                {
                    "source": "fixture-exact-match",
                    "action": case.action,
                    "resource": case.resource,
                    "decision": decision,
                    "expected": case.expected,
                    "matches": decision == case.expected,
                }
            )
        return outcomes


def demo(store):
    from .remediation import Remediation
    from .report import export

    source = Fixture()
    service = Service(store, source.config(), source)
    initial = service.scan()
    baseline = service.draft(initial.id)
    service.approve(
        baseline.id,
        confirmation=baseline.hash,
        operator="fixture workflow",
        reason="Review of isolated fixture baseline",
    )
    source.introduce()
    observed = service.scan()
    remediation = Remediation(service, FixtureLab)
    plans = []
    for item in observed.findings:
        if item.rule not in {"CD-IAM-004", "CD-SG-001"}:
            continue
        service.investigate(item.id)
        plan = remediation.plan(item.id)
        remediation.approve(
            plan.id,
            confirmation=plan.hash,
            operator="fixture workflow",
            reason="Remove exact added fixture configuration",
        )
        plans.append(remediation.apply(plan.id, confirmation=plan.hash))
    final = service.scan()
    return {
        "schema_version": 1,
        "mode": "DEMO / FIXTURE",
        "baseline_id": baseline.id,
        "initial_scan_id": initial.id,
        "drift_scan_id": observed.id,
        "followup_scan_id": final.id,
        "plans": [{"id": plan.id, "verification": plan.verification["status"]} for plan in plans],
        "report": export(store, observed.id, "json"),
        "markdown": export(store, observed.id, "markdown"),
    }
