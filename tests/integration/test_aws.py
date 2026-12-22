from types import SimpleNamespace
from uuid import uuid4

import boto3
import pytest
from botocore.stub import Stubber

from clouddrift.aws import AWS, IAM, Inventory, connect, iam_event_regions, security_groups
from clouddrift.config import Profile
from clouddrift.model import Identity

TRUST = '{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"sts:AssumeRole","Principal":"*"}}'


def context(sdk, account="111122223333", partition="aws", profile="fixture"):
    identity = Identity(
        account=account,
        partition=partition,
        profile=profile,
        arn=f"arn:{partition}:iam::{account}:role/read",
        principal_id="reader",
    )
    return SimpleNamespace(
        identity=identity, session=boto3.Session(), client=lambda service, *a, **kw: sdk[service]
    )


def entity(name, account, partition, policy_arn, **extras):
    return {
        "RoleName": name,
        "RoleId": "AROA" + uuid4().hex[:18].upper(),
        "Path": "/fixture/",
        "Arn": f"arn:{partition}:iam::{account}:role/fixture/{name}",
        "AssumeRolePolicyDocument": TRUST,
        "AttachedManagedPolicies": [{"PolicyArn": policy_arn, "PolicyName": "ReadFixture"}],
        **extras,
    }


def test_paginated_iam_documents_cached_and_relationships(sdk):
    client = sdk("iam")
    conn = context({"iam": client})
    account = conn.identity.account
    arn = "arn:aws:iam::aws:policy/ReadFixture"
    local_arn = f"arn:aws:iam::{account}:policy/Local"
    path = ["User", "Group", "Role", "LocalManagedPolicy"]
    roles = [entity(f"generated-{i}", account, "aws", arn) for i in range(110)]
    roles[0]["PermissionsBoundary"] = {
        "PermissionsBoundaryType": "Policy",
        "PermissionsBoundaryArn": arn,
    }
    doc = '{"Statement":{"Effect":"Allow","Action":"iam:GetRole","Resource":"*"}}'
    with Stubber(client) as stub:
        stub.add_response(
            "get_account_authorization_details",
            {
                "RoleDetailList": roles[:100],
                "IsTruncated": True,
                "Marker": "next",
                "UserDetailList": [
                    {
                        "UserName": "fixture-user",
                        "UserId": "AIDAEXAMPLEUSER00001",
                        "Path": "/",
                        "Arn": f"arn:aws:iam::{account}:user/fixture-user",
                        "GroupList": ["fixture-group"],
                    }
                ],
            },
            {"Filter": path},
        )
        stub.add_response(
            "get_account_authorization_details",
            {
                "RoleDetailList": roles[100:],
                "IsTruncated": False,
                "GroupDetailList": [
                    {
                        "GroupName": "fixture-group",
                        "GroupId": "AGPAEXAMPLEGRP000001",
                        "Path": "/",
                        "Arn": f"arn:aws:iam::{account}:group/fixture-group",
                        "AttachedManagedPolicies": [
                            {"PolicyName": "Local", "PolicyArn": local_arn}
                        ],
                    }
                ],
                "Policies": [
                    {
                        "PolicyName": "Local",
                        "PolicyId": "ANPAEXAMPLEPOLICY001",
                        "Arn": local_arn,
                        "Path": "/",
                        "DefaultVersionId": "v2",
                        "PolicyVersionList": [
                            {"Document": doc, "VersionId": "v2", "IsDefaultVersion": True},
                        ],
                    }
                ],
            },
            {"Filter": path, "Marker": "next"},
        )
        stub.add_response(
            "get_policy",
            {
                "Policy": {
                    "Arn": arn,
                    "PolicyName": "ReadFixture",
                    "DefaultVersionId": "v1",
                }
            },
            {"PolicyArn": arn},
        )
        stub.add_response(
            "get_policy_version",
            {
                "PolicyVersion": {
                    "Document": doc,
                    "VersionId": "v1",
                    "IsDefaultVersion": True,
                }
            },
            {"PolicyArn": arn, "VersionId": "v1"},
        )
        output = Inventory()
        IAM(conn).collect(output)
        stub.assert_no_pending_responses()
    assert len(output.resources) == 113
    assert not output.errors
    by_name = {item.name: item for item in output.resources.values()}
    assert by_name["fixture-user"].config["groups"] == ["fixture-group"]
    assert by_name["fixture-group"].config["attachments"][local_arn]["version"] == "v2"
    assert by_name["generated-0"].config["boundary"]["owner"] == "aws"


@pytest.mark.parametrize("failure", ["AccessDenied", "ExpiredToken", "ThrottlingException"])
def test_policy_reference_read_failure_is_partial(sdk, failure):
    client = sdk("iam")
    conn = context({"iam": client})
    arn = "arn:aws:iam::aws:policy/ReadFixture"
    with Stubber(client) as stub:
        stub.add_response(
            "get_account_authorization_details",
            {
                "RoleDetailList": [
                    entity("fixture", conn.identity.account, conn.identity.partition, arn)
                ],
                "IsTruncated": False,
            },
        )
        stub.add_client_error("get_policy", failure)
        inventory = Inventory()
        IAM(conn).collect(inventory)
        stub.assert_no_pending_responses()
    assert failure in inventory.errors[0]
    assert list(inventory.resources.values())[0].config == {"unknown": True}


def test_regional_pagination_and_concurrent_disappearance(sdk):
    client = sdk("ec2")
    conn = context({"ec2": client})
    gid = "sg-0a1b2c3d"
    group = {
        "GroupId": gid,
        "GroupName": "other-lab",
        "OwnerId": conn.identity.account,
        "VpcId": "vpc-fixture",
        "IpPermissions": [
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            }
        ],
        "IpPermissionsEgress": [],
    }
    rule = {
        "GroupId": gid,
        "SecurityGroupRuleId": "sgr-0abc",
        "IsEgress": False,
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "CidrIpv6": "::/0",
    }
    with Stubber(client) as stub:
        stub.add_response(
            "describe_security_groups", {"SecurityGroups": [group], "NextToken": "groups"}
        )
        stub.add_response(
            "describe_security_groups", {"SecurityGroups": [group]}, {"NextToken": "groups"}
        )
        stub.add_response(
            "describe_security_group_rules", {"SecurityGroupRules": [rule], "NextToken": "rules"}
        )
        stub.add_response(
            "describe_security_group_rules", {"SecurityGroupRules": [rule]}, {"NextToken": "rules"}
        )
        good = Inventory()
        security_groups(conn, "eu-west-2", good)
        stub.add_response("describe_security_groups", {"SecurityGroups": [group]})
        stub.add_response("describe_security_group_rules", {"SecurityGroupRules": []})
        incomplete = Inventory()
        security_groups(conn, "eu-west-2", incomplete)
        stub.assert_no_pending_responses()
    assert not good.errors and len(good.resources) == 1
    assert len(next(iter(good.resources.values())).config["rules"]) == 1
    assert incomplete.errors and incomplete.resources


def test_selected_partition_regions_and_global_collection_once(sdk):
    aws_iam, china_iam = sdk("iam"), sdk("iam", "cn-north-1")
    aws_ec2, china_ec2 = sdk("ec2"), sdk("ec2", "cn-north-1")
    a = context({"iam": aws_iam, "ec2": aws_ec2}, profile="different-one")
    b = context({"iam": china_iam, "ec2": china_ec2}, "222233334444", "aws-cn", "other-partition")
    with (
        Stubber(aws_ec2) as ra,
        Stubber(china_ec2) as rb,
        Stubber(aws_iam) as ia,
        Stubber(china_iam) as ib,
    ):
        ra.add_response(
            "describe_regions",
            {
                "Regions": [
                    {"RegionName": "eu-west-2", "OptInStatus": "opt-in-not-required"},
                    {"RegionName": "ap-east-1", "OptInStatus": "not-opted-in"},
                ]
            },
            {"AllRegions": True},
        )
        ra.add_response("describe_security_groups", {"SecurityGroups": []})
        ra.add_response("describe_security_group_rules", {"SecurityGroupRules": []})
        rb.add_response(
            "describe_regions",
            {
                "Regions": [
                    {"RegionName": "cn-north-1", "OptInStatus": "opted-in"},
                ]
            },
            {"AllRegions": True},
        )
        rb.add_response("describe_security_groups", {"SecurityGroups": []})
        rb.add_response("describe_security_group_rules", {"SecurityGroupRules": []})
        ia.add_response("get_account_authorization_details", {"IsTruncated": False})
        ib.add_response("get_account_authorization_details", {"IsTruncated": False})
        results, errors = AWS(lambda p: b if p.name == b.identity.profile else a).collect(
            [
                Profile(name=a.identity.profile, regions=["eu-west-2", "ap-east-1"]),
                Profile(name="same-account-alias", services=["iam"]),
                Profile(name=b.identity.profile, regions=["cn-north-1"]),
            ]
        )
        for stub in (ra, rb, ia, ib):
            stub.assert_no_pending_responses()
    assert not errors
    assert [item.complete for item in results] == [False, True]
    assert results[0].identity.tenant != results[1].identity.tenant
    assert not results[1].resources
    assert iam_event_regions(a, Profile(name="fixture")) == ["us-east-1"]
    assert iam_event_regions(b, Profile(name="fixture")) == ["cn-north-1"]


def test_sts_identity_and_expected_account(monkeypatch, sdk):
    from clouddrift.model import DriftError

    client = sdk("sts")
    sess = boto3.Session()
    monkeypatch.setattr(sess, "client", lambda *a, **kw: client)
    monkeypatch.setattr("clouddrift.aws.boto3.Session", lambda **kw: sess)
    response = {
        "UserId": "AROAEXAMPLESCAN0001:session",
        "Account": "111122223333",
        "Arn": "arn:aws:sts::111122223333:assumed-role/scan/session",
    }
    with Stubber(client) as stub:
        stub.add_response("get_caller_identity", response)
        stub.add_response("get_caller_identity", response)
        identity = connect(Profile(name="passed-in-profile", bootstrap_region="eu-west-2")).identity
        assert (
            identity.profile == "passed-in-profile" and identity.principal == "AROAEXAMPLESCAN0001"
        )
        with pytest.raises(DriftError, match="expected account"):
            connect(
                Profile(
                    name="passed-in-profile",
                    bootstrap_region="eu-west-2",
                    expected_account="555566667777",
                )
            )
