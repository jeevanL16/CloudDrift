from types import SimpleNamespace

import boto3
from botocore.stub import Stubber

from clouddrift.aws import AWS
from clouddrift.config import Config, Profile
from clouddrift.model import Identity
from clouddrift.service import Service
from clouddrift.storage import Store


def test_distinct_profile_principals_in_same_account_keep_segment_isolation(sdk, tmp_path):
    account = "555566667777"
    west, east = "eu-west-2", "us-west-2"
    blue = sdk("ec2", west)
    gold = sdk("ec2", east)
    iam = sdk("iam")
    session = boto3.Session()
    cfg = Config(
        profiles=[
            Profile(name="fixture-blue", regions=[west]),
            Profile(name="fixture-gold", regions=[east]),
        ]
    )
    principals = {"fixture-blue": "role-id-blue", "fixture-gold": "role-id-gold"}
    group_id = "sg-0faba123456789abc"

    def associate(profile):
        identity = Identity(
            account=account,
            partition="aws",
            profile=profile.name,
            arn=f"arn:aws:iam::{account}:role/{profile.name}",
            principal_id=principals[profile.name],
        )
        return SimpleNamespace(
            identity=identity,
            session=session,
            client=lambda kind, *a, **kw: iam
            if kind == "iam"
            else blue
            if profile.name == "fixture-blue"
            else gold,
        )

    def region_calls(stub, region, name, vpc):
        stub.add_response(
            "describe_regions",
            {
                "Regions": [
                    {"RegionName": region, "OptInStatus": "opt-in-not-required"},
                ]
            },
            {"AllRegions": True},
        )
        stub.add_response(
            "describe_security_groups",
            {
                "SecurityGroups": [
                    {
                        "GroupId": group_id,
                        "OwnerId": account,
                        "GroupName": name,
                        "VpcId": vpc,
                    }
                ]
            },
        )
        stub.add_response("describe_security_group_rules", {"SecurityGroupRules": []})

    service = Service(Store(tmp_path, "live"), cfg, AWS(associate))
    with Stubber(iam) as auth, Stubber(blue) as first, Stubber(gold) as second:
        auth.add_response("get_account_authorization_details", {"IsTruncated": False})
        region_calls(first, west, "same-name", "vpc-fixture-west")
        region_calls(second, east, "same-name", "vpc-fixture-east")
        initial = service.scan()
        one = initial.snapshots[0]
        assert len(initial.snapshots) == 1 and len({item.key for item in one.resources}) == 2
        assert one.collector(f"ec2:{east}").profile == "fixture-gold"
        assert one.collector(f"ec2:{west}").profile == "fixture-blue"
        baseline = service.draft(initial.id)
        service.approve(
            baseline.id, confirmation=baseline.hash, operator="fixture", reason="observed"
        )
        principals["fixture-gold"] = "role-id-replaced"
        auth.add_response("get_account_authorization_details", {"IsTruncated": False})
        region_calls(first, west, "renamed", "vpc-fixture-west")
        region_calls(second, east, "renamed", "vpc-fixture-east")
        comparison = service.scan()
        assert comparison.errors and len(comparison.changes) == 1
        assert comparison.changes[0].after.region == west
        for stub in (auth, first, second):
            stub.assert_no_pending_responses()
