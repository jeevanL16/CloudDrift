import json
from datetime import timedelta
from types import SimpleNamespace

import pytest
from botocore.stub import Stubber

from clouddrift.config import Profile, Trail
from clouddrift.model import Coverage, DriftError, now
from clouddrift.trail import correlate, retrieve, unpack


def aws_record(source, *, failure=None, request=None, name="PutRolePolicy", time=None):
    raw = {
        "eventID": "fixture-event",
        "eventName": name,
        "eventSource": "iam.amazonaws.com",
        "eventType": "AwsApiCall",
        "awsRegion": source.data["event_region"],
        "eventTime": (time or now()).isoformat(),
        "recipientAccountId": source.identity.account,
        "requestParameters": request
        or {
            "roleName": source.role.name,
            "policyName": source.data["added_policy"],
            "policyDocument": {"private-key": "SYNTHETIC-SECRET-PLACEHOLDER"},
        },
        "sourceIPAddress": "192.0.2.7",
        "userAgent": "fixture-actor",
        "userIdentity": source.data["event_actor"],
    }
    if failure:
        raw["errorCode"] = failure
    return {
        "EventId": raw["eventID"],
        "EventName": name,
        "EventTime": now(),
        "CloudTrailEvent": json.dumps(raw),
    }


def test_nested_event_parsing_and_actor(drifted):
    source, _, _, _, scan, finding, _ = drifted
    event = unpack(
        aws_record(source, time=scan.start), source.identity, source.data["event_region"]
    )
    assert event.actor["type"] == "AssumedRole" and "issuer" in event.actor
    assert "policyDocument" not in event.details and event.success
    assert unpack(aws_record(source), source.identity, source.region) is None
    with pytest.raises(ValueError):
        unpack({"CloudTrailEvent": "malformed"}, source.identity, source.region)
    coverage = [Coverage(segment="trail:global", count=1, complete=True, seconds=0)]
    assert correlate(finding, [event], coverage, scan.start, scan.end).confidence == "exact"
    failed = event.model_copy(update={"error": "AccessDenied", "success": False})
    assert correlate(finding, [failed], coverage, scan.start, scan.end).confidence == "unknown"
    alternate = event.model_copy(update={"id": "alternate", "actor": {"type": "IAMUser"}})
    assert (
        correlate(finding, [event, alternate], coverage, scan.start, scan.end).confidence
        == "ambiguous"
    )
    missing_target = event.model_copy(update={"targets": [], "details": {}})
    assert (
        correlate(finding, [missing_target], coverage, scan.start, scan.end).confidence == "unknown"
    )
    assert correlate(finding, [event], [], scan.start, scan.end).confidence == "strong"


def test_pending_event_can_be_reinvestigated(drifted):
    source, _, service, _, _, finding, _ = drifted
    records, source.event_records = source.event_records, []
    assert service.investigate(finding.id).attribution.confidence == "unknown"
    source.event_records = records
    assert service.investigate(finding.id).attribution.confidence == "exact"
    with pytest.raises(DriftError, match="window"):
        service.investigate(finding.id, start=now() + timedelta(days=1))


def test_unrelated_policy_changes_are_not_attributed_to_inline_addition(drifted):
    source, _, _, _, scan, finding, _ = drifted
    coverage = [Coverage(segment="trail:global", count=3, complete=True, seconds=0)]
    events = [source.event_records[0]]
    for name, request in (
        ("PutRolePolicy", {"policyName": "another-inline-policy"}),
        ("PutRolePermissionsBoundary", {"permissionsBoundary": source.role.arn}),
    ):
        events.append(
            unpack(
                aws_record(
                    source,
                    name=name,
                    request={"roleName": source.role.name, **request},
                    time=scan.start,
                ),
                source.identity,
                source.data["event_region"],
            )
        )
    result = correlate(finding, events, coverage, finding.first - timedelta(minutes=1), scan.end)
    assert result.confidence == "exact"
    assert [item["event"]["id"] for item in result.candidates] == [events[0].id]


def test_opposite_direction_event_is_not_attributed_to_security_group_rule(drifted):
    source, _, _, _, scan, _, _ = drifted
    finding = next(item for item in scan.findings if item.rule == "CD-SG-003")
    correct = next(event for event in source.event_records if event.region == source.region)
    opposite = correct.model_copy(
        update={"name": "AuthorizeSecurityGroupEgress", "id": "fixture-egress"}
    )
    coverage = [Coverage(segment=f"trail:{source.region}", count=2, complete=True, seconds=0)]
    result = correlate(finding, [opposite, correct], coverage, correct.time, scan.end)
    assert result.confidence == "exact"
    assert [item["event"]["id"] for item in result.candidates] == [correct.id]


def test_different_principal_cannot_narrow_incident_window(workflow):
    source, _, service, _ = workflow
    source.record(
        "PutRolePolicy",
        "iam",
        source.data["event_region"],
        {
            "roleName": source.role.name,
            "policyName": source.data["added_policy"],
        },
    )
    opener = source.event_records[0]
    opener = opener.model_copy(update={"time": opener.time - timedelta(microseconds=1)})
    identity = source.identity
    source.identity = identity.model_copy(update={"principal_id": "different-fixture"})
    intervening = service.scan()
    assert intervening.errors and intervening.start > opener.time
    source.identity = identity
    source.introduce(network=False)
    source.event_records = [opener]
    scan = service.scan()
    finding = next(item for item in scan.findings if item.rule == "CD-IAM-004")
    assert service.investigate(finding.id).attribution.confidence == "exact"


def test_event_lookup_throttling_dedup_malformed_and_permissions(drifted, sdk, monkeypatch):
    import boto3

    source, store, _, _, _, finding, _ = drifted
    client = sdk("cloudtrail", source.data["event_region"])
    conn = SimpleNamespace(
        identity=source.identity, session=boto3.Session(), client=lambda *args, **kwargs: client
    )
    monkeypatch.setattr("clouddrift.trail.sleep", lambda _: None)
    monkeypatch.setattr(store, "check_slot", lambda *args: 0)
    lower, upper = now() - timedelta(minutes=2), now()
    params = {
        "StartTime": lower,
        "EndTime": upper,
        "MaxResults": 50,
        "LookupAttributes": [
            {"AttributeKey": "EventSource", "AttributeValue": "iam.amazonaws.com"}
        ],
    }
    record = aws_record(source, time=lower + timedelta(seconds=1))
    with Stubber(client) as stub:
        stub.add_client_error("lookup_events", "ThrottlingException", expected_params=params)
        stub.add_response("lookup_events", {"Events": [record], "NextToken": "next"}, params)
        stub.add_response(
            "lookup_events",
            {"Events": [record, {**record, "CloudTrailEvent": "bad"}]},
            {**params, "NextToken": "next"},
        )
        stub.add_client_error("lookup_events", "AccessDeniedException", expected_params=params)
        got, statuses = retrieve(
            store,
            conn,
            Profile(name=source.identity.profile),
            Trail(),
            finding.resource,
            lower,
            upper,
        )
        denied, deny_status = retrieve(
            store,
            conn,
            Profile(name=source.identity.profile),
            Trail(),
            finding.resource,
            lower,
            upper,
        )
        stub.assert_no_pending_responses()
    assert len(got) == 1 and statuses[0].count == 1 and not statuses[0].complete
    assert [item.id for item in denied] == [got[0].id]
    assert "AccessDeniedException" in deny_status[0].errors[0] and not deny_status[0].complete
