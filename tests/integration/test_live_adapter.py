"""Production AWS adapters exercised through Botocore Stubber."""

import json
from datetime import timedelta
from types import SimpleNamespace

import pytest
from botocore.stub import Stubber

from clouddrift.demo import Fixture
from clouddrift.model import DriftError, Snapshot, canonical, now
from clouddrift.normalize import policy
from clouddrift.remediation import LiveLab, Remediation
from clouddrift.service import Service
from clouddrift.storage import Store


class StubbedSource:
    mode = "live"

    def __init__(self, fixture, client):
        self.fixture = fixture
        self.client = client

    def collect(self, profiles):
        snapshots, errors = self.fixture.collect(profiles)
        payload = snapshots[0].model_dump()
        payload["mode"] = self.mode
        for item in payload["resources"]:
            item["source"] = self.mode
        return [Snapshot.model_validate(payload)], errors

    def connect(self, profile):
        identity = (
            self.fixture.identity
            if profile.name == self.fixture.identity.profile
            else self.fixture.remediator
        )
        return SimpleNamespace(
            identity=identity, client=lambda service, *args, **kwargs: self.client
        )


def stub_role_read(stub, role, config, names):
    boundary = config.get("boundary")
    stub.add_response(
        "get_role",
        {
            "Role": {
                "RoleName": role.name,
                "RoleId": role.id,
                "Arn": role.arn,
                "Path": role.config["path"],
                "CreateDate": now(),
                "AssumeRolePolicyDocument": canonical(role.config["trust"]),
                "Tags": [{"Key": key, "Value": value} for key, value in role.tags.items()],
                **(
                    {
                        "PermissionsBoundary": {
                            "PermissionsBoundaryType": "Policy",
                            "PermissionsBoundaryArn": boundary["arn"],
                        }
                    }
                    if boundary
                    else {}
                ),
            }
        },
        {"RoleName": role.name},
    )
    stub.add_response(
        "list_role_policies", {"PolicyNames": names, "IsTruncated": False}, {"RoleName": role.name}
    )
    for name in names:
        stub.add_response(
            "get_role_policy",
            {
                "RoleName": role.name,
                "PolicyName": name,
                "PolicyDocument": canonical(config["inline"][name]),
            },
            {"RoleName": role.name, "PolicyName": name},
        )
    stub.add_response(
        "list_attached_role_policies",
        {"AttachedPolicies": [], "IsTruncated": False},
        {"RoleName": role.name},
    )
    if boundary:
        arn, version = boundary["arn"], boundary["version"]
        stub.add_response(
            "get_policy", {"Policy": {"Arn": arn, "DefaultVersionId": version}}, {"PolicyArn": arn}
        )
        stub.add_response(
            "get_policy_version",
            {
                "PolicyVersion": {
                    "VersionId": version,
                    "IsDefaultVersion": True,
                    "Document": canonical(boundary["document"]),
                }
            },
            {"PolicyArn": arn, "VersionId": version},
        )
    stub.add_response(
        "list_instance_profiles_for_role",
        {"InstanceProfiles": [], "IsTruncated": False},
        {"RoleName": role.name},
    )


def bounded_lab(fixture):
    account = fixture.identity.account
    arn = f"arn:aws:iam::{account}:policy/clouddrift-boundaries/fixture-deny-all"
    fixture.role.config["boundary"] = {
        "arn": arn,
        "owner": "customer",
        "version": "v1",
        "document": policy(
            {
                "Version": "2012-10-17",
                "Statement": {
                    "Sid": "DenyAllLabRolePermissions",
                    "Effect": "Deny",
                    "Action": "*",
                    "Resource": "*",
                },
            }
        ),
    }
    fixture.role.config["trust"]["Statement"][0]["Principal"] = {
        "AWS": [f"arn:aws:iam::{account}:root"]
    }
    config = fixture.config()
    config.lab.targets[0].permissions_boundary_arn = arn
    for case in config.lab.simulations:
        case.expected = "explicitDeny"
    return config


def test_live_iam_rollback_and_simulation_request(sdk, tmp_path):
    client = sdk("iam")
    fixture = Fixture()
    config = bounded_lab(fixture)
    service = Service(Store(tmp_path, "live"), config, StubbedSource(fixture, client))
    baseline = service.draft(service.scan().id)
    service.approve(baseline.id, confirmation=baseline.hash, operator="operator", reason="approved")
    fixture.introduce(network=False)
    finding = next(item for item in service.scan().findings if item.rule == "CD-IAM-004")
    assert "boundary explicitly denies all" in finding.explanation
    name = fixture.data["added_policy"]
    role = fixture.role
    role_args = {"RoleName": role.name, "PolicyName": name}
    with Stubber(client) as stub:
        for _ in range(3):
            stub_role_read(stub, role, role.config, list(role.config["inline"]))
        stub.add_response(
            "delete_role_policy",
            {
                "ResponseMetadata": {"RequestId": "fixture-request", "HTTPStatusCode": 200},
            },
            role_args,
        )
        remaining = [key for key in role.config["inline"] if key != name]
        stub_role_read(stub, role, role.config, remaining)
        for case in config.lab.simulations:
            stub.add_response(
                "simulate_custom_policy",
                {
                    "EvaluationResults": [
                        {
                            "EvalActionName": case.action,
                            "EvalResourceName": case.resource,
                            "EvalDecision": case.expected,
                            "MissingContextValues": [],
                        }
                    ],
                    "IsTruncated": False,
                },
                {
                    "ActionNames": [case.action],
                    "ResourceArns": [case.resource],
                    "ContextEntries": [],
                    "PolicyInputList": [canonical(role.config["inline"][key]) for key in remaining],
                    "PermissionsBoundaryPolicyInputList": [
                        canonical(role.config["boundary"]["document"])
                    ],
                },
            )
        remediation = Remediation(service)
        plan = remediation.plan(finding.id)
        assert plan.status == "preview"
        remediation.approve(plan.id, confirmation=plan.hash, operator="operator", reason="isolated")
        applied = remediation.apply(plan.id, confirmation=plan.hash)
        assert applied.execution["request_id"] == "fixture-request"
        assert applied.verification["status"] == "verified"
        assert len(applied.verification["simulation"]) == 2
        stub.assert_no_pending_responses()


@pytest.mark.parametrize("issue", ["unconfigured", "missing", "different", "weakened", "trust"])
def test_live_iam_blocks_changed_isolation_controls(sdk, tmp_path, issue):
    client = sdk("iam")
    fixture = Fixture()
    config = bounded_lab(fixture)
    service = Service(Store(tmp_path, "live"), config, StubbedSource(fixture, client))
    baseline = service.draft(service.scan().id)
    service.approve(baseline.id, confirmation=baseline.hash, operator="operator", reason="approved")
    fixture.introduce(network=False)
    finding = next(item for item in service.scan().findings if item.rule == "CD-IAM-004")
    role = fixture.role
    if issue == "unconfigured":
        config.lab.targets[0].permissions_boundary_arn = None
    elif issue == "missing":
        role.config["boundary"] = None
    elif issue == "different":
        role.config["boundary"]["arn"] += "-different"
    elif issue == "weakened":
        role.config["boundary"]["document"]["Statement"][0]["Action"] = ["iam:*"]
    else:
        role.config["trust"]["Statement"][0]["Principal"] = {"AWS": ["*"]}
    with Stubber(client) as stub:
        stub_role_read(stub, role, role.config, list(role.config["inline"]))
        plan = Remediation(service).plan(finding.id)
        assert plan.status == "blocked"
        assert ("trust" if issue == "trust" else "boundary") in plan.reasons[0]
        stub.assert_no_pending_responses()


def test_live_ec2_guard_blocks_attached_network_and_native_preflight(sdk):
    from clouddrift.model import Plan

    fixture = Fixture()
    client = sdk("ec2")
    source = StubbedSource(fixture, client)
    config = fixture.config().lab
    lab = LiveLab(source, config)
    target = fixture.group.model_copy(update={"source": "live"})
    allow = config.targets[1]
    with Stubber(client) as stub:
        stub.add_response(
            "describe_security_groups",
            {
                "SecurityGroups": [
                    {
                        "GroupId": target.id,
                        "GroupName": target.name,
                        "OwnerId": target.account,
                        "VpcId": allow.vpc_id,
                        "Tags": [{"Key": config.tag_key, "Value": config.tag_value}],
                    }
                ]
            },
            {"GroupIds": [target.id]},
        )
        stub.add_response(
            "describe_security_group_rules",
            {"SecurityGroupRules": []},
            {"Filters": [{"Name": "group-id", "Values": [target.id]}]},
        )
        stub.add_response(
            "describe_vpcs",
            {
                "Vpcs": [
                    {
                        "VpcId": allow.vpc_id,
                        "IsDefault": False,
                        "OwnerId": target.account,
                        "Tags": [{"Key": config.tag_key, "Value": config.tag_value}],
                    }
                ]
            },
            {"VpcIds": [allow.vpc_id]},
        )
        stub.add_response(
            "describe_network_interfaces",
            {
                "NetworkInterfaces": [
                    {"NetworkInterfaceId": "eni-0abc123"},
                ]
            },
            {"Filters": [{"Name": "group-id", "Values": [target.id]}]},
        )
        with pytest.raises(DriftError, match="attached"):
            lab.read(target, allow)
        args = {"GroupId": target.id, "SecurityGroupRuleIds": ["sgr-089abcdef12345678"]}
        plan = Plan(
            finding_id="fixture",
            baseline_id="fixture",
            target=target,
            desired=target,
            before_hash="fixture",
            scan_principal=fixture.identity.principal,
            operation="revoke_security_group_ingress",
            arguments=args,
            reasons=[],
            rationale="Fixture request shapes",
            hash="fixture",
            expires=now(),
        )
        stub.add_client_error(
            "revoke_security_group_ingress",
            "DryRunOperation",
            expected_params={**args, "DryRun": True},
        )
        assert lab.dry_run(plan) == "EC2 DryRun authorized"
        stub.add_response("revoke_security_group_ingress", {"Return": True}, args)
        assert lab.mutate(plan)["status"] == "api_returned"
        stub.assert_no_pending_responses()


def test_live_service_correlates_paginated_stored_event(drifted, sdk, tmp_path):
    fixture = Fixture()
    client = sdk("cloudtrail")
    source = StubbedSource(fixture, client)
    source_identity = source.connect
    import boto3

    def audit_connection(profile):
        conn = source_identity(profile)
        conn.session = boto3.Session()
        return conn

    source.connect = audit_connection
    svc = Service(Store(tmp_path, "live"), fixture.config(), source)
    baseline = svc.draft(svc.scan().id)
    svc.approve(baseline.id, confirmation=baseline.hash, operator="operator", reason="reviewed")
    fixture.introduce(network=False)
    scan = svc.scan()
    finding = next(item for item in scan.findings if item.rule == "CD-IAM-004")
    event = fixture.event_records[0]
    body = {
        "eventID": event.id,
        "eventName": event.name,
        "eventSource": event.service,
        "eventTime": event.time.isoformat(),
        "eventType": "AwsApiCall",
        "awsRegion": event.region,
        "recipientAccountId": event.account,
        "userIdentity": fixture.data["event_actor"],
        "requestParameters": {
            "roleName": fixture.role.name,
            "policyName": fixture.data["added_policy"],
        },
    }
    with Stubber(client) as stub:
        stub.add_response(
            "lookup_events",
            {"Events": [{"EventId": event.id, "CloudTrailEvent": json.dumps(body)}]},
        )
        assert svc.investigate(finding.id).attribution.confidence == "exact"
        stub.assert_no_pending_responses()


def test_default_unbaselined_history_window_is_complete(sdk, tmp_path, monkeypatch):
    fixture = Fixture()
    client = sdk("cloudtrail", fixture.region)
    service = Service(Store(tmp_path, "live"), fixture.config(), StubbedSource(fixture, client))
    scan = service.scan()
    finding = next(item for item in scan.findings if item.resource.kind == "ec2.security-group")
    as_of = scan.end + timedelta(seconds=10)
    monkeypatch.setattr("clouddrift.service.now", lambda: as_of)
    monkeypatch.setattr("clouddrift.trail.now", lambda: as_of + timedelta(seconds=2))
    params = {
        "StartTime": as_of - timedelta(days=service.config.trail.days),
        "EndTime": finding.evidence_end,
        "MaxResults": 50,
        "LookupAttributes": [
            {"AttributeKey": "EventSource", "AttributeValue": "ec2.amazonaws.com"}
        ],
    }
    with Stubber(client) as stub:
        stub.add_response("lookup_events", {"Events": []}, expected_params=params)
        result = service.investigate(finding.id)
        stub.assert_no_pending_responses()
    assert result.attribution.confidence == "unknown"
    assert result.attribution.coverage[0].complete
