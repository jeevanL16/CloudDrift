"""CloudTrail management event history and evidence-based correlation."""

import ipaddress
import json
import re
from datetime import timedelta
from random import uniform
from time import monotonic, sleep

from botocore.exceptions import ClientError, ConnectionError, HTTPClientError

from .aws import AWS_ERRORS, error_label, iam_event_regions
from .model import Attribution, Coverage, DriftError, Event, Finding, digest, now
from .normalize import network_rule

IAM = {
    **{
        f"{verb}{kind}Policy": (kind.lower() + "Name", "policyArn")
        for verb in ("Attach", "Detach")
        for kind in ("Role", "User", "Group")
    },
    **{
        f"{verb}{kind}Policy": (kind.lower() + "Name", "policyName")
        for verb in ("Put", "Delete")
        for kind in ("Role", "User", "Group")
    },
    **{
        f"{verb}{kind}": (kind.lower() + "Name",)
        for verb in ("Create", "Delete")
        for kind in ("Role", "User", "Group")
    },
    **{
        f"{verb}{kind}PermissionsBoundary": (kind.lower() + "Name", "permissionsBoundary")
        for verb in ("Put", "Delete")
        for kind in ("Role", "User")
    },
    "CreatePolicy": ("policyName",),
    "DeletePolicy": ("policyArn",),
    "CreatePolicyVersion": ("policyArn", "versionId"),
    "SetDefaultPolicyVersion": ("policyArn", "versionId"),
    "UpdateAssumeRolePolicy": ("roleName",),
    "AddUserToGroup": ("userName", "groupName"),
    "RemoveUserFromGroup": ("userName", "groupName"),
}
EC2 = {
    "AuthorizeSecurityGroupIngress",
    "AuthorizeSecurityGroupEgress",
    "RevokeSecurityGroupIngress",
    "RevokeSecurityGroupEgress",
    "ModifySecurityGroupRules",
    "CreateSecurityGroup",
    "DeleteSecurityGroup",
    "UpdateSecurityGroupRuleDescriptionsIngress",
    "UpdateSecurityGroupRuleDescriptionsEgress",
}
SG_ID = re.compile(r"^sg-[0-9a-f]+$")
RULE_ID = re.compile(r"^sgr-[0-9a-f]+$")
SAFE_SYMBOL = re.compile(r"^[A-Za-z0-9+=,.@_:/-]{1,768}$")


def symbol(value):
    if (
        isinstance(value, str)
        and SAFE_SYMBOL.fullmatch(value)
        and not re.search(r"(?:AKIA|ASIA)[A-Z0-9]{16}", value)
    ):
        return value
    return None


def dict_or_empty(value):
    return value if isinstance(value, dict) else {}


def items(value):
    if isinstance(value, dict):
        value = value.get("items")
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def ec2_details(name, request, response):
    ids = set()
    rules = []
    groups = set()
    for source in (request, response):
        gid = source.get("groupId")
        if isinstance(gid, str) and SG_ID.fullmatch(gid):
            groups.add(gid)
        for field in ("securityGroupRuleIdSet", "securityGroupRuleSet", "securityGroupRules"):
            for item in items(source.get(field)):
                rid = item.get("securityGroupRuleId")
                if isinstance(rid, str) and RULE_ID.fullmatch(rid):
                    ids.add(rid)
    for perm in items(request.get("ipPermissions")):
        for field, kind, key in (
            ("ipRanges", "CidrIpv4", "cidrIp"),
            ("ipv6Ranges", "CidrIpv6", "cidrIpv6"),
            ("prefixListIds", "PrefixListId", "prefixListId"),
            ("groups", "ReferencedGroupInfo", "groupId"),
        ):
            for endpoint in items(perm.get(field)):
                value = endpoint.get(key)
                if not value:
                    continue
                value = {"GroupId": value} if kind == "ReferencedGroupInfo" else value
                try:
                    semantic = network_rule(
                        {
                            "IsEgress": name.endswith("Egress"),
                            "IpProtocol": perm["ipProtocol"],
                            "FromPort": perm.get("fromPort"),
                            "ToPort": perm.get("toPort"),
                            kind: value,
                        }
                    )
                    rules.append(digest(semantic))
                except (DriftError, KeyError, TypeError, ValueError):
                    continue
    return sorted(groups), {"rule_ids": sorted(ids), "rule_keys": sorted(set(rules))}


def unpack(entry, identity, region):
    raw = json.loads(entry["CloudTrailEvent"])
    if not isinstance(raw, dict):
        raise ValueError("Malformed CloudTrail event")
    name, service = raw.get("eventName"), raw.get("eventSource")
    if not (
        (service == "iam.amazonaws.com" and name in IAM)
        or (service == "ec2.amazonaws.com" and name in EC2)
    ):
        return None
    if not raw.get("recipientAccountId") or not raw.get("awsRegion"):
        raise ValueError("Event account or Region is unavailable")
    if raw["recipientAccountId"] != identity.account or raw["awsRegion"] != region:
        return None
    if raw.get("eventID") != entry.get("EventId") or not symbol(raw.get("eventID")):
        raise ValueError("Event ID mismatch")
    request = dict_or_empty(raw.get("requestParameters"))
    response = dict_or_empty(raw.get("responseElements"))
    if name in IAM:
        details = {key: [value] for key in IAM[name] if (value := symbol(request.get(key)))}
        targets = [
            value
            for key, values in details.items()
            if key not in {"versionId", "permissionsBoundary"}
            for value in values
        ]
        for key in ("role", "user", "group", "policy"):
            value = symbol(dict_or_empty(response.get(key)).get("arn"))
            if value:
                targets.append(value)
    else:
        targets, details = ec2_details(name, request, response)
    ident = dict_or_empty(raw.get("userIdentity"))
    issuer = dict_or_empty(dict_or_empty(ident.get("sessionContext")).get("sessionIssuer"))
    actor = {
        key: value
        for key in ("type", "principalId", "arn", "userName")
        if (value := symbol(ident.get(key)))
    }
    issuer_arn = symbol(issuer.get("arn"))
    if issuer_arn:
        actor["issuer"] = issuer_arn
    try:
        ip = str(ipaddress.ip_address(raw.get("sourceIPAddress")))
    except ValueError:
        ip = symbol(raw.get("sourceIPAddress"))
    agent = raw.get("userAgent")
    if not isinstance(agent, str) or not re.fullmatch(r"[\w .:/()_;,+-]{1,250}", agent):
        agent = None
    if agent and re.search(r"(?i)token|secret|password|(?:AKIA|ASIA)[A-Z0-9]{16}", agent):
        agent = None
    error = raw.get("errorCode") or raw.get("errorMessage")
    return Event(
        id=raw["eventID"],
        account=identity.account,
        partition=identity.partition,
        region=region,
        name=name,
        service=service,
        time=raw["eventTime"],
        actor=actor,
        targets=sorted(set(targets)),
        details=details,
        error=(symbol(raw.get("errorCode")) or "API error") if error else None,
        success=False if error else (True if raw.get("eventType") == "AwsApiCall" else None),
        ip=ip,
        agent=agent,
    )


def lookup_page(store, lane, client, args):
    for attempt in range(4):
        while delay := store.check_slot(lane, 0.55):
            sleep(delay)
        try:
            return client.lookup_events(**args)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
            if attempt == 3 or (
                code
                not in {
                    "Throttling",
                    "ThrottlingException",
                    "TooManyRequestsException",
                    "RequestLimitExceeded",
                    "ServiceUnavailable",
                    "InternalError",
                }
                and status < 500
            ):
                raise
        except (ConnectionError, HTTPClientError):
            if attempt == 3:
                raise
        sleep(uniform(0, min(4, 0.5 * (2**attempt))))


def retrieve(store, conn, profile, settings, resource, start, end, *, as_of=None):
    statuses = []
    events = {}
    service = "iam" if resource.region == "global" else "ec2"
    try:
        regions = iam_event_regions(conn, profile) if service == "iam" else [resource.region]
    except AWS_ERRORS as exc:
        return [], [
            Coverage(
                segment="trail:global",
                complete=False,
                count=0,
                seconds=0,
                errors=[error_label(exc)],
            )
        ]
    actual_start = max(start, (as_of or now()) - timedelta(days=settings.days))
    for region in regions:
        began = monotonic()
        errors = []
        found = set()
        try:
            if actual_start > end:
                raise DriftError(
                    "Requested observation window is outside configured Event History lookback"
                )
            client = conn.client("cloudtrail", region, single_attempt=True)
            args = {
                "StartTime": actual_start,
                "EndTime": end,
                "MaxResults": 50,
                "LookupAttributes": [
                    {"AttributeKey": "EventSource", "AttributeValue": service + ".amazonaws.com"}
                ],
            }
            tokens = set()
            for _ in range(settings.max_pages):
                page = lookup_page(store, f"{conn.identity.tenant}:{region}", client, args)
                for entry in page.get("Events", []):
                    try:
                        event = unpack(entry, conn.identity, region)
                    except AWS_ERRORS:
                        errors.append("Malformed Event History record")
                        continue
                    if event and (
                        settings.event_names is None or event.name in settings.event_names
                    ):
                        events[event.id] = event
                        found.add(event.id)
                token = page.get("NextToken")
                if not token:
                    break
                if token in tokens:
                    raise DriftError("CloudTrail returned a repeated pagination token")
                tokens.add(token)
                args["NextToken"] = token
            else:
                errors.append("Event History page cap reached")
        except AWS_ERRORS as exc:
            errors.append(error_label(exc))
        if actual_start > start:
            errors.append("Observation window clipped to the configured lookback")
        statuses.append(
            Coverage(
                segment=f"trail:{region}",
                complete=not errors,
                count=len(found),
                seconds=monotonic() - began,
                errors=sorted(set(errors)),
                start=actual_start,
                end=end,
                selected_events=settings.event_names,
            )
        )
    cached = store.list("event", Event, scope=conn.identity.tenant)
    fresh = list(events.values())
    for event in cached:
        if (
            event.region in regions
            and event.service == service + ".amazonaws.com"
            and actual_start <= event.time <= end
            and (settings.event_names is None or event.name in settings.event_names)
        ):
            events.setdefault(event.id, event)
    with store.transaction() as db:
        for event in fresh:
            store.put(
                db, "event", f"{conn.identity.tenant}:{event.id}", event, conn.identity.tenant
            )
    return list(events.values()), statuses


def correlate(
    finding: Finding, events: list[Event], coverage: list[Coverage], start, end
) -> Attribution:
    item = finding.resource
    evidence = finding.evidence
    policy = evidence.get("policy")
    rule_key = evidence.get("rule_key")
    entry = item.config.get("rules", {}).get(rule_key, {})
    rule = evidence.get("after") or evidence.get("before") or entry.get("semantic", {})
    direction = rule.get("direction") if isinstance(rule, dict) else None
    ids = {instance["id"] for instance in entry.get("instances", [])}
    candidates = []
    for event in events:
        if (
            event.partition != item.partition
            or event.account != item.account
            or not start <= event.time <= end
        ):
            continue
        lifecycle = evidence.get("comparison")
        if lifecycle in {"added", "removed"}:
            prefix = "Create" if lifecycle == "added" else "Delete"
            label = (
                "SecurityGroup"
                if item.kind == "ec2.security-group"
                else item.kind.split(".")[1].title()
            )
            if event.name != prefix + label:
                continue
        if item.region != "global":
            if (
                event.service != "ec2.amazonaws.com"
                or event.region != item.region
                or item.id not in event.targets
            ):
                continue
            if rule_key and evidence.get("before") and not evidence.get("after"):
                if not event.name.startswith(("Revoke", "Modify")):
                    continue
            elif rule_key and not event.name.startswith(("Authorize", "Modify")):
                continue
            if direction and event.name.endswith(("Ingress", "Egress")):
                if not event.name.endswith(direction.title()):
                    continue
            reasons = ["Matching security group ID and Region"]
            extra = bool(
                ids & set(event.details.get("rule_ids", []))
            ) or rule_key in event.details.get("rule_keys", [])
            if extra:
                reasons.append("Matching rule ID or normalized rule parameters")
        else:
            if event.service != "iam.amazonaws.com":
                continue
            label = item.kind.split(".")[1]
            named = item.name in event.details.get(label + "Name", [])
            if item.arn in event.targets or named:
                reasons = ["Matching IAM resource ARN or typed request target"]
            elif (
                policy
                and policy.startswith("arn:")
                and policy in event.details.get("policyArn", [])
                and "PolicyVersion" in event.name
            ):
                reasons = ["Matching managed-policy ARN associated with this finding"]
            else:
                continue
            if finding.rule == "CD-IAM-003" and event.name not in {
                "CreateRole",
                "UpdateAssumeRolePolicy",
            }:
                continue
            if finding.rule == "CD-IAM-004":
                if evidence.get("field") == "inline" and event.name != f"Put{label.title()}Policy":
                    continue
                if (
                    evidence.get("field") == "attachments"
                    and event.name != f"Attach{label.title()}Policy"
                ):
                    continue
                if not event.name.startswith(("Attach", "Put")):
                    continue
                named_policies = event.details.get("policyArn", []) + event.details.get(
                    "policyName", []
                )
                if policy and named_policies and policy not in named_policies:
                    continue
            if finding.rule == "CD-IAM-005" and not (
                "PermissionsBoundary" in event.name or "PolicyVersion" in event.name
            ):
                continue
            if finding.rule == "CD-IAM-006" and "PolicyVersion" not in event.name:
                continue
            if finding.rule == "CD-IAM-007" and event.name not in {
                "AddUserToGroup",
                "RemoveUserFromGroup",
            }:
                continue
            extra = bool(
                policy
                and policy
                in event.details.get("policyArn", []) + event.details.get("policyName", [])
            ) or finding.rule in {"CD-IAM-003", "CD-IAM-005"}
            if extra:
                reasons.append("Matching policy identifier or targeted IAM change category")
        reasons.append("Event occurred inside the observation window")
        if event.success is not True:
            reasons.append("Failed attempt or success unavailable")
        candidates.append(
            {
                "event": event.model_dump(mode="json"),
                "reasons": reasons,
                "strength": 2 if extra else 1,
            }
        )
    candidates.sort(
        key=lambda c: (c["event"]["success"] is True, c["strength"], c["event"]["time"]),
        reverse=True,
    )
    successful = [item for item in candidates if item["event"]["success"] is True]
    if not successful:
        confidence, reason = (
            "unknown",
            "No successful matching event yet; history may be delayed, incomplete or filtered.",
        )
    elif len(successful) > 1 and successful[0]["strength"] == successful[1]["strength"]:
        confidence, reason = (
            "ambiguous",
            "Multiple successful events match the strongest available evidence.",
        )
    elif (
        successful[0]["strength"] == 2
        and len(successful) == 1
        and coverage
        and all(item.complete for item in coverage)
    ):
        confidence, reason = (
            "exact",
            "One successful event matches the target and change evidence in the retrieved window.",
        )
    else:
        confidence, reason = (
            "strong",
            "The best successful event matches the target and timing; causation remains uncertain.",
        )
    return Attribution(
        confidence=confidence, reason=reason, candidates=candidates, coverage=coverage
    )
