"""AWS identity, Region discovery and inventory adapters."""

from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache
from time import monotonic
from typing import Protocol

import boto3
from botocore.config import Config as ClientConfig
from botocore.exceptions import BotoCoreError, ClientError
from botocore.loaders import create_loader
from botocore.regions import EndpointResolver

from .config import Profile
from .model import Coverage, DriftError, Identity, Resource, Snapshot, digest
from .normalize import network_rule, policy, tags

AWS_ERRORS = (BotoCoreError, ClientError, DriftError, KeyError, ValueError, TypeError)
ENABLED = {"opt-in-not-required", "opted-in"}


@lru_cache(maxsize=1)
def endpoint_resolver():
    return EndpointResolver(create_loader().load_data("endpoints"))


def error_label(exc: Exception) -> str:
    if isinstance(exc, ClientError):
        return f"{exc.operation_name}: {exc.response['Error']['Code']}"
    if isinstance(exc, DriftError):
        return str(exc)
    return type(exc).__name__


def paged(client, operation, result, **kwargs):
    for page in client.get_paginator(operation).paginate(**kwargs):
        yield from page.get(result, [])


@dataclass
class Connection:
    identity: Identity
    session: boto3.Session
    region: str | None

    def client(self, service, region=None, *, single_attempt=False):
        return self.session.client(
            service,
            region_name=region or self.region,
            config=ClientConfig(
                connect_timeout=5,
                read_timeout=20,
                retries={"mode": "standard", "total_max_attempts": 1 if single_attempt else 4},
                ignore_configured_endpoint_urls=True,
                user_agent_extra="CloudDrift",
            ),
        )


def connect(profile: Profile) -> Connection:
    session = boto3.Session(profile_name=profile.name)
    region = profile.bootstrap_region or session.region_name
    if not region:
        # Resolve the SDK's global STS signing Region instead of embedding one.
        region = endpoint_resolver().construct_endpoint("sts", "aws-global")["credentialScope"][
            "region"
        ]
    client = Connection(None, session, region).client("sts")
    found = client.get_caller_identity()
    arn = found["Arn"]
    parts = arn.split(":", 5)
    if len(parts) != 6 or parts[4] != found["Account"]:
        raise DriftError("Unexpected STS identity format")
    identity = Identity(
        account=found["Account"],
        partition=parts[1],
        profile=profile.name,
        arn=arn,
        principal_id=found["UserId"],
    )
    if profile.expected_account and profile.expected_account != identity.account:
        raise DriftError("STS account does not match the expected account")
    if region and session.get_partition_for_region(region) != identity.partition:
        raise DriftError("Bootstrap Region does not match the STS partition")
    if arn.endswith(":root"):
        raise DriftError("Use a scoped AWS identity instead of root")
    return Connection(identity, session, region)


def enabled_regions(conn: Connection) -> tuple[set[str], set[str]]:
    supported = set(
        conn.session.get_available_regions("ec2", partition_name=conn.identity.partition)
    )
    discovered = conn.client("ec2").describe_regions(AllRegions=True)["Regions"]
    enabled = {row["RegionName"] for row in discovered if row.get("OptInStatus") in ENABLED}
    return enabled, supported


def iam_event_regions(conn: Connection, profile: Profile) -> list[str]:
    supported = set(
        conn.session.get_available_regions("cloudtrail", partition_name=conn.identity.partition)
    )
    if profile.iam_event_regions:
        configured = set(profile.iam_event_regions)
        if not configured <= supported:
            raise DriftError("IAM CloudTrail Region is outside partition SDK coverage")
        return sorted(configured)
    # Botocore's IAM global endpoint supplies the signing Region for known
    # partitions. Explicit overrides are required if no endpoint is mapped.
    endpoint = endpoint_resolver().construct_endpoint("iam", partition_name=conn.identity.partition)
    region = (endpoint or {}).get("credentialScope", {}).get("region")
    if region in supported:
        return [region]
    raise DriftError("Set iam_event_regions explicitly for this partition")


def resource(conn, kind, region, item_id, arn, name, config, resource_tags=None):
    return Resource(
        account=conn.identity.account,
        partition=conn.identity.partition,
        kind=kind,
        region=region,
        id=item_id,
        arn=arn,
        name=name,
        config=config,
        tags=resource_tags or {},
        source="live",
    )


@dataclass
class Inventory:
    resources: dict[str, Resource] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def add(self, item):
        self.resources[item.key] = item


class Collector(Protocol):
    def __call__(self, conn: Connection, region: str, output: Inventory) -> None: ...


class IAM:
    def __init__(self, conn):
        self.conn = conn
        self.client = conn.client("iam")
        self.documents = {}

    def managed(self, arn):
        if arn not in self.documents:
            meta = self.client.get_policy(PolicyArn=arn)["Policy"]
            version = self.client.get_policy_version(
                PolicyArn=arn, VersionId=meta["DefaultVersionId"]
            )["PolicyVersion"]
            if version.get("IsDefaultVersion") is not True:
                raise DriftError("Managed policy default changed during collection")
            self.documents[arn] = self.document(meta, version)
        return self.documents[arn]

    @staticmethod
    def document(meta, version):
        return {
            "version": version["VersionId"],
            "document": policy(version["Document"]),
            "owner": "aws" if meta["Arn"].split(":")[4] == "aws" else "customer",
        }

    def entity(self, kind, item):
        label = kind.title()
        boundaries = item.get("PermissionsBoundary") or {}
        boundary = boundaries.get("PermissionsBoundaryArn")
        attachments = sorted(
            {entry["PolicyArn"] for entry in item.get("AttachedManagedPolicies", [])}
        )
        config = {
            "path": item["Path"],
            "inline": {
                entry["PolicyName"]: policy(entry["PolicyDocument"])
                for entry in item.get(f"{label}PolicyList", [])
            },
            "attachments": {arn: self.managed(arn) for arn in attachments},
        }
        if kind in {"user", "role"}:
            config["boundary"] = {"arn": boundary, **self.managed(boundary)} if boundary else None
        if kind == "user":
            config["groups"] = sorted(set(item.get("GroupList", [])))
        if kind == "role":
            config["trust"] = policy(item["AssumeRolePolicyDocument"])
            config["system"] = item["Path"].startswith(
                ("/aws-service-role/", "/service-role/", "/aws-reserved/")
            )
        return resource(
            self.conn,
            "iam." + kind,
            "global",
            item[f"{label}Id"],
            item["Arn"],
            item[f"{label}Name"],
            config,
            tags(item.get("Tags")),
        )

    def role(self, name):
        item = self.client.get_role(RoleName=name)["Role"]
        item["RolePolicyList"] = [
            {
                "PolicyName": pname,
                "PolicyDocument": self.client.get_role_policy(RoleName=name, PolicyName=pname)[
                    "PolicyDocument"
                ],
            }
            for pname in paged(self.client, "list_role_policies", "PolicyNames", RoleName=name)
        ]
        item["AttachedManagedPolicies"] = list(
            paged(self.client, "list_attached_role_policies", "AttachedPolicies", RoleName=name)
        )
        return self.entity("role", item)

    def collect(self, output):
        entities = {}
        policies = {}
        try:
            for page in self.client.get_paginator("get_account_authorization_details").paginate(
                Filter=["User", "Group", "Role", "LocalManagedPolicy"]
            ):
                for kind in ("user", "group", "role"):
                    label = kind.title()
                    for item in page.get(f"{label}DetailList", []):
                        entities[kind, item[f"{label}Id"]] = item
                for item in page.get("Policies", []):
                    policies[item["Arn"]] = item
        except AWS_ERRORS as exc:
            output.errors.append(error_label(exc))
        for arn, item in policies.items():
            try:
                version = next(
                    (
                        v
                        for v in item.get("PolicyVersionList", [])
                        if v["VersionId"] == item["DefaultVersionId"] and v.get("IsDefaultVersion")
                    ),
                    None,
                )
                document = self.document(item, version) if version else self.managed(arn)
                self.documents[arn] = document
                output.add(
                    resource(
                        self.conn,
                        "iam.policy",
                        "global",
                        item["PolicyId"],
                        arn,
                        item["PolicyName"],
                        {"path": item["Path"], **document},
                        tags(item.get("Tags")),
                    )
                )
            except AWS_ERRORS as exc:
                output.errors.append(error_label(exc))
        for (kind, _), item in entities.items():
            try:
                output.add(self.entity(kind, item))
            except AWS_ERRORS as exc:
                # Keep the identity visible, but never compare an incomplete IAM segment.
                output.errors.append(error_label(exc))
                label = kind.title()
                output.add(
                    resource(
                        self.conn,
                        "iam." + kind,
                        "global",
                        item[f"{label}Id"],
                        item["Arn"],
                        item[f"{label}Name"],
                        {"unknown": True},
                        tags(item.get("Tags")),
                    )
                )


def collect_iam(conn, region, output):
    IAM(conn).collect(output)


def security_groups(conn: Connection, region: str, output: Inventory, group_id: str | None = None):
    client = conn.client("ec2", region)
    group_args = {"GroupIds": [group_id]} if group_id else {}
    rule_args = {"Filters": [{"Name": "group-id", "Values": [group_id]}]} if group_id else {}
    groups = {}
    rules = defaultdict(dict)
    try:
        for item in paged(client, "describe_security_groups", "SecurityGroups", **group_args):
            groups[item["GroupId"]] = item
    except AWS_ERRORS as exc:
        output.errors.append(error_label(exc))
    try:
        for item in paged(
            client, "describe_security_group_rules", "SecurityGroupRules", **rule_args
        ):
            try:
                rules[item["GroupId"]][item["SecurityGroupRuleId"]] = item
            except AWS_ERRORS as exc:
                output.errors.append(error_label(exc))
    except AWS_ERRORS as exc:
        output.errors.append(error_label(exc))
    if set(rules) - set(groups):
        output.errors.append("Rules reference groups absent from the group listing")
    for gid, item in groups.items():
        try:
            owner = item["OwnerId"]
            if owner != conn.identity.account:
                output.errors.append("Security group is owned by a different account")
                continue
            entries = {}
            for rid, raw in sorted(rules[gid].items()):
                if raw.get("GroupOwnerId", owner) != owner:
                    raise DriftError("Security group rule owner does not match group owner")
                semantic = network_rule(raw)
                entry = entries.setdefault(
                    digest(semantic), {"semantic": semantic, "instances": []}
                )
                entry["instances"].append(
                    {
                        "id": rid,
                        "description": raw.get("Description"),
                        "tags": tags(raw.get("Tags")),
                    }
                )

            # Cross-check Describe APIs. A concurrent edit cannot be mistaken for
            # an empty group just because one listing completed successfully.
            def signature(rule):
                semantic = network_rule(rule)
                if semantic["kind"] == "ReferencedGroupInfo":
                    semantic["target"] = semantic["target"]["GroupId"]
                return digest(semantic)

            summarized = set()
            for egress, key in ((False, "IpPermissions"), (True, "IpPermissionsEgress")):
                for permission in item.get(key, []):
                    for field, kind, value_key in (
                        ("IpRanges", "CidrIpv4", "CidrIp"),
                        ("Ipv6Ranges", "CidrIpv6", "CidrIpv6"),
                        ("UserIdGroupPairs", "ReferencedGroupInfo", None),
                        ("PrefixListIds", "PrefixListId", "PrefixListId"),
                    ):
                        for target in permission.get(field, []):
                            summarized.add(
                                signature(
                                    {
                                        **permission,
                                        "IsEgress": egress,
                                        kind: target[value_key] if value_key else target,
                                    }
                                )
                            )
            if summarized != {signature(raw) for raw in rules[gid].values()}:
                output.errors.append("Security group and rule listings disagree; retry collection")
            output.add(
                resource(
                    conn,
                    "ec2.security-group",
                    region,
                    gid,
                    f"arn:{conn.identity.partition}:ec2:{region}:{owner}:security-group/{gid}",
                    item["GroupName"],
                    {
                        "vpc": item.get("VpcId"),
                        "owner": owner,
                        "description": item.get("Description"),
                        "rules": entries,
                    },
                    tags(item.get("Tags")),
                )
            )
        except AWS_ERRORS as exc:
            output.errors.append(error_label(exc))


COLLECTORS: dict[str, Collector] = {"iam": collect_iam, "ec2": security_groups}


class AWS:
    mode = "live"

    def __init__(self, connector: Callable[[Profile], Connection] = connect):
        self.connect = connector

    def collect(self, profiles: list[Profile]):
        contexts = {}
        errors = {}
        for profile in profiles:
            try:
                conn = self.connect(profile)
                contexts.setdefault(conn.identity.tenant, []).append((conn, profile))
            except AWS_ERRORS as exc:
                errors[profile.name] = error_label(exc)
        snapshots = []
        for entries in contexts.values():
            primary = entries[0][0]
            scope = {}
            missing = {}
            for conn, profile in entries:
                if "iam" in profile.services:
                    scope.setdefault("iam:global", conn)
                if "ec2" not in profile.services:
                    continue
                try:
                    enabled, supported = enabled_regions(conn)
                    for region in set(profile.regions or enabled):
                        segment = f"ec2:{region}"
                        if region in enabled & supported:
                            scope.setdefault(segment, conn)
                        else:
                            missing[segment] = "Region is not enabled or supported by the SDK"
                except AWS_ERRORS as exc:
                    missing["ec2:discovery"] = error_label(exc)
                    for region in profile.regions or []:
                        missing[f"ec2:{region}"] = "Region eligibility could not be confirmed"
            resources = []
            coverage = [
                Coverage(segment=key, complete=False, count=0, seconds=0, errors=[value])
                for key, value in sorted(missing.items())
                if key not in scope
            ]
            for segment, conn in sorted(scope.items()):
                start = monotonic()
                service, region = segment.split(":", 1)
                inventory = Inventory()
                try:
                    COLLECTORS[service](conn, region, inventory)
                except AWS_ERRORS as exc:
                    inventory.errors.append(error_label(exc))
                resources.extend(inventory.resources.values())
                coverage.append(
                    Coverage(
                        segment=segment,
                        complete=not inventory.errors,
                        count=len(inventory.resources),
                        seconds=monotonic() - start,
                        errors=sorted(set(inventory.errors)),
                    )
                )
            if not coverage:
                errors[primary.identity.profile] = "No enabled SDK-supported collection segments"
                continue
            snapshots.append(
                Snapshot(
                    identity=primary.identity,
                    mode="live",
                    segments=sorted(item.segment for item in coverage),
                    resources=sorted(resources, key=lambda item: item.key),
                    coverage=coverage,
                    contexts={segment: conn.identity for segment, conn in scope.items()},
                )
            )
        return snapshots, errors
