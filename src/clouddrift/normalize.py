"""Canonicalize IAM documents and AWS security group rule semantics."""

import ipaddress
import json
from urllib.parse import unquote

from .model import DriftError, Resource, Snapshot, canonical, digest

POLICY_FIELDS = {"Action", "NotAction", "Resource", "NotResource"}
STATEMENT_FIELDS = POLICY_FIELDS | {"Sid", "Effect", "Principal", "NotPrincipal", "Condition"}


def unordered(value):
    values = value if isinstance(value, list) else [value]
    return sorted({canonical(entry): entry for entry in values}.values(), key=canonical)


def policy(raw) -> dict:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            try:
                raw = json.loads(unquote(raw))
            except ValueError:
                raise DriftError("IAM policy document could not be decoded") from None
    if not isinstance(raw, dict) or not isinstance(raw.get("Statement"), (dict, list)):
        raise DriftError("IAM policy has an unreadable Statement")
    result = dict(raw)
    statements = raw["Statement"]
    normalized = []
    for item in statements if isinstance(statements, list) else [statements]:
        if not isinstance(item, dict):
            raise DriftError("IAM policy contains a malformed statement")
        stmt = dict(item)
        for key in POLICY_FIELDS & item.keys():
            stmt[key] = unordered(item[key])
        for key in {"Principal", "NotPrincipal"} & item.keys():
            if isinstance(item[key], dict):
                stmt[key] = {group: unordered(members) for group, members in item[key].items()}
            elif item[key] == "*":
                stmt[key] = {"AWS": ["*"]}
        if isinstance(item.get("Condition"), dict):
            stmt["Condition"] = {
                op: {name: unordered(values) for name, values in params.items()}
                if isinstance(params, dict)
                else params
                for op, params in item["Condition"].items()
            }
        normalized.append(stmt)
    result["Statement"] = unordered(normalized)
    return result


def tags(items: list | None) -> dict[str, str]:
    return {item["Key"]: item["Value"] for item in items or []}


def denies_all(boundary: dict | None) -> bool:
    document = (boundary or {}).get("document")
    if not isinstance(document, dict):
        return False
    statements = document.get("Statement")
    if not isinstance(statements, list) or len(statements) != 1:
        return False
    statement = statements[0]
    if not isinstance(statement, dict) or not isinstance(statement.get("Sid", ""), str):
        return False
    return {**document, "Statement": [{k: v for k, v in statement.items() if k != "Sid"}]} == {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": ["*"], "Resource": ["*"]}],
    }


def network_rule(item: dict) -> dict:
    targets = [
        (name, item[name])
        for name in ("CidrIpv4", "CidrIpv6", "ReferencedGroupInfo", "PrefixListId")
        if item.get(name)
    ]
    if len(targets) != 1 or type(item.get("IsEgress")) is not bool:
        raise DriftError("Security group rule has no unambiguous direction or endpoint")
    kind, target = targets[0]
    if kind in {"CidrIpv4", "CidrIpv6"}:
        target = str(ipaddress.ip_network(target, strict=False))
    if kind == "ReferencedGroupInfo":
        if not target.get("GroupId"):
            raise DriftError("Referenced security group ID is unavailable")
        target = {key: value for key, value in target.items() if value is not None}
    proto = str(item["IpProtocol"]).lower()
    proto = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6", "all": "-1"}.get(proto, proto)
    return {
        "direction": "egress" if item["IsEgress"] else "ingress",
        "protocol": proto,
        "from": None if proto == "-1" else item.get("FromPort"),
        "to": None if proto == "-1" else item.get("ToPort"),
        "kind": kind,
        "target": target,
    }


def view(resource: Resource, *, operational: bool = False) -> dict:
    config = dict(resource.config)
    if resource.kind == "ec2.security-group" and not operational:
        config["rules"] = {key: entry["semantic"] for key, entry in config["rules"].items()}
    return {
        "key": resource.key,
        "arn": resource.arn,
        "name": resource.name,
        "tags": resource.tags,
        "config": config,
    }


def snapshot_hash(snapshot: Snapshot) -> str:
    return digest(
        [snapshot.scope, [view(item) for item in sorted(snapshot.resources, key=lambda r: r.key)]]
    )


def differences(before, after, path="") -> list[dict]:
    if before == after:
        return []
    if isinstance(before, dict) and isinstance(after, dict):
        changes = []
        for key in sorted(before.keys() | after.keys()):
            pointer = path + "/" + key.replace("~", "~0").replace("/", "~1")
            if key in before and key in after:
                changes.extend(differences(before[key], after[key], pointer))
            else:
                changes.append(
                    {
                        "path": pointer,
                        "op": "add" if key in after else "remove",
                        "before": before.get(key),
                        "after": after.get(key),
                    }
                )
        return changes
    return [{"path": path or "/", "op": "replace", "before": before, "after": after}]
