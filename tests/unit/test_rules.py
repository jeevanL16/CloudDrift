import json
from datetime import timedelta
from urllib.parse import quote

import pytest

from clouddrift.demo import Fixture
from clouddrift.model import DriftError, digest, now
from clouddrift.normalize import network_rule, policy, view
from clouddrift.rules import evaluate, load_rules


def result(item, prior=None, comparison="observed", rules=None):
    return list(evaluate(rules or load_rules(), item, prior, comparison, "fixture", "scan", now()))


def test_normalization_reorders_only_known_unordered_fields():
    a = {
        "Statement": [
            {
                "Sid": "deny",
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:PrincipalTag/team": ["b", "a"]}},
            },
            {
                "Effect": "Allow",
                "Action": ["s3:ListBucket", "s3:GetObject"],
                "Resource": ["x"],
                "Extension": [1, 2],
            },
        ]
    }
    b = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": "x",
                "Extension": [1, 2],
            },
            {
                "Effect": "Deny",
                "Sid": "deny",
                "Action": ["*"],
                "Resource": ["*"],
                "Condition": {"StringEquals": {"aws:PrincipalTag/team": ["a", "b"]}},
            },
        ]
    }
    assert policy(a) == policy(quote(json.dumps(b)))
    b["Statement"][0]["Extension"].reverse()
    assert policy(a) != policy(b)
    with pytest.raises(DriftError):
        policy("%4malformed")


def test_iam_deny_unknown_and_allow_widening():
    role = Fixture().role
    before = role.model_copy(deep=True)
    role.config["inline"]["changed"] = policy(
        {
            "Statement": [
                {"Effect": "Deny", "Action": "*", "Resource": "*"},
                {
                    "Effect": "Allow",
                    "NotAction": "iam:CreateUser",
                    "Resource": "*",
                    "Condition": {"StringEquals": {"aws:PrincipalTag/team": "blue"}},
                },
            ]
        }
    )
    broad = [item for item in result(role, before) if item.rule == "CD-IAM-001"]
    assert len(broad) == 1 and broad[0].state == "unknown"
    key = "fixture-baseline-read"
    role.config["inline"][key]["Statement"][0]["Action"] = ["iam:Get*"]
    assert "CD-IAM-002" in {item.rule for item in result(role, before)}


def test_iam_contextual_rule_catalog():
    source = Fixture()
    before = source.role.model_copy(deep=True)
    arn = before.arn.replace(":role/", ":policy/")
    before.config["attachments"][arn] = {
        "owner": "customer",
        "version": "v1",
        "document": policy(
            {"Statement": {"Effect": "Allow", "Action": "iam:GetRole", "Resource": before.arn}}
        ),
    }
    before.config["trust"] = policy(
        {
            "Statement": {
                "Effect": "Allow",
                "Principal": {"AWS": before.arn},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": "fixture-context"}},
            }
        }
    )
    before.config["boundary"] = {"arn": arn, **before.config["attachments"][arn]}
    after = before.model_copy(deep=True)
    after.config["trust"]["Statement"][0].pop("Condition")
    after.config["attachments"][arn]["version"] = "v2"
    after.config["boundary"] = None
    found = {item.rule: item for item in result(after, before)}
    assert found["CD-IAM-003"].severity == "high"
    assert found["CD-IAM-005"].severity == "high"
    assert found["CD-IAM-006"].severity == "low"
    after.config["attachments"] = {}
    assert "CD-IAM-004" not in {item.rule for item in result(after, before)}
    before.config["attachments"] = {}
    after.config["attachments"][arn] = {
        "owner": "customer",
        "version": "v1",
        "document": policy({"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}),
    }
    assert {item.rule for item in result(after, before)} >= {"CD-IAM-001", "CD-IAM-004"}
    user = after.model_copy(update={"kind": "iam.user"}, deep=True)
    user.config = {"groups": ["reviewed"], "inline": {}, "attachments": {}}
    prior = user.model_copy(update={"config": {**user.config, "groups": []}}, deep=True)
    assert [item.rule for item in result(user, prior)] == ["CD-IAM-007"]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ({"CidrIpv4": "0.0.0.0/0", "IpProtocol": "6", "FromPort": 20, "ToPort": 40}, {"CD-SG-001"}),
        ({"CidrIpv6": "::/0", "IpProtocol": "-1"}, {"CD-SG-001", "CD-SG-002"}),
        (
            {"CidrIpv6": "::/0", "IpProtocol": "tcp", "FromPort": 3000, "ToPort": 5000},
            {"CD-SG-001", "CD-SG-002"},
        ),
        ({"CidrIpv4": "0.0.0.0/0", "IpProtocol": "icmp", "FromPort": 22, "ToPort": 22}, set()),
        ({"CidrIpv4": "0.0.0.0/0", "IpProtocol": "-1", "IsEgress": True}, set()),
        ({"PrefixListId": "pl-fixture", "IpProtocol": "-1"}, set()),
    ],
)
def test_sensitive_port_ranges_and_direction(raw, expected):
    group = Fixture().group
    rule = network_rule({"IsEgress": False, **raw})
    group.config["rules"][digest(rule)] = {"semantic": rule, "instances": [{"id": "sgr-fixture"}]}
    found = {item.rule for item in result(group)}
    assert found == expected
    recreated = group.model_copy(deep=True)
    recreated.config["rules"][digest(rule)]["instances"][0]["id"] = "sgr-recreated"
    assert view(group) == view(recreated)
    assert view(group, operational=True) != view(recreated, operational=True)


def test_overrides_exemptions_and_unknown_registry(tmp_path):
    source = Fixture()
    source.introduce()
    rule_file = tmp_path / "rules.yaml"
    rule_file.write_text(f"""
- id: CD-SG-001
  severity_override: low
  exemptions:
    - target: "{source.group.arn}"
      expires: "{(now() + timedelta(days=1)).isoformat()}"
      reason: Reviewed temporary fixture exception
- id: CD-IAM-004
  enabled: false
""")
    finding = next(
        item
        for item in result(source.group, rules=load_rules(rule_file))
        if item.rule == "CD-SG-001"
    )
    assert (finding.severity, finding.state) == ("low", "exempt")
    rule_file.write_text(
        rule_file.read_text().replace((now() + timedelta(days=1)).date().isoformat(), "2000-01-01")
    )
    finding = next(
        item
        for item in result(source.group, rules=load_rules(rule_file))
        if item.rule == "CD-SG-001"
    )
    assert finding.state == "open"
    for setting in (
        "evaluator: arbitrary",
        "parameters: {cidrs: [garbage]}",
        "severity_override: urgent",
    ):
        rule_file.write_text(f"- id: CD-SG-001\n  {setting}\n")
        with pytest.raises(DriftError):
            load_rules(rule_file)
