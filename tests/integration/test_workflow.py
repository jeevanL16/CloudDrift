import json
from datetime import timedelta

import pytest
from streamlit.testing.v1 import AppTest

import clouddrift.dashboard as dashboard
from clouddrift.cli import main
from clouddrift.demo import Fixture, FixtureLab, demo
from clouddrift.model import DriftError, Finding, Plan, now
from clouddrift.remediation import Remediation
from clouddrift.report import export, verify_manifest
from clouddrift.service import Service
from clouddrift.storage import Store


def test_baseline_draft_import_revision_and_partial_deletion(workflow, monkeypatch):
    source, store, service, baseline = workflow
    initial = service.scan()
    draft = service.draft(initial.id)
    assert draft.status == "draft" and draft.hash == baseline.hash
    with pytest.raises(DriftError, match="exact draft"):
        service.approve(draft.id, confirmation="bad", operator="reviewer", reason="review")
    imported = service.import_baseline(draft.model_dump(mode="json"))
    assert imported.id not in {baseline.id, draft.id} and imported.hash == baseline.hash
    service.approve(
        imported.id, confirmation=imported.hash, operator="reviewer", reason="approved import"
    )
    assert store.get("baseline", baseline.id, type(baseline)).status == "deprecated"
    collect = source.collect

    def deleted(profiles, partial):
        snapshots, errors = collect(profiles)
        part = snapshots[0]
        part.resources = [item for item in part.resources if item.key != source.role.key]
        part.coverage[0].count = 0
        part.coverage[0].complete = not partial
        if partial:
            part.coverage[0].errors = ["AccessDenied"]
        return snapshots, errors

    monkeypatch.setattr(source, "collect", lambda profiles: deleted(profiles, True))
    uncertain = service.scan()
    assert not uncertain.changes
    with pytest.raises(DriftError, match="complete collection"):
        service.draft(uncertain.id)
    monkeypatch.setattr(source, "collect", lambda profiles: deleted(profiles, False))
    scan = service.scan()
    assert [change.type for change in scan.changes] == ["removed"]


def test_baseline_scope_and_wrong_scanner(workflow, monkeypatch):
    source, _, service, _ = workflow
    collect = source.collect

    def narrowed(profiles):
        snapshots, errors = collect(profiles)
        part = snapshots[0]
        part.segments = [source.role.segment]
        part.coverage = part.coverage[:1]
        part.resources = part.resources[:1]
        return snapshots, errors

    monkeypatch.setattr(source, "collect", narrowed)
    scan = service.scan()
    assert not scan.changes and not scan.baselines
    assert scan.findings[0].evidence["comparison"] == "unbaselined"
    monkeypatch.setattr(source, "collect", collect)
    source.identity = source.identity.model_copy(
        update={"principal_id": "changed-fixture-principal"}
    )
    changed = service.scan()
    assert changed.errors and not changed.changes and not changed.baselines


def test_repeated_findings_partial_scan_and_reopening(drifted, monkeypatch):
    source, store, service, _, scan, finding, _ = drifted
    repeat = service.scan()
    same = next(item for item in repeat.findings if item.id == finding.id)
    assert same.first == finding.first and same.last >= finding.last
    assert len([item for item in store.list("finding", Finding) if item.id == finding.id]) == 1
    collect = source.collect
    del source.role.config["inline"][source.data["added_policy"]]

    def partial(profiles):
        snapshots, errors = collect(profiles)
        snapshots[0].coverage[1].complete = False
        return snapshots, errors

    monkeypatch.setattr(source, "collect", partial)
    service.scan()
    assert store.get("finding", finding.id, Finding).state == "open"
    monkeypatch.setattr(source, "collect", collect)
    closed = service.scan()
    assert next(item for item in closed.findings if item.id == finding.id).state == "resolved"
    source.introduce(network=False)
    reopened = service.scan()
    assert next(item for item in reopened.findings if item.id == finding.id).state == "open"
    assert scan.changes and repeat.changes


def test_risky_baseline_needs_a_separate_acknowledgment(workflow):
    source, _, service, _ = workflow
    source.introduce()
    draft = service.draft(service.scan().id)
    with pytest.raises(DriftError, match="acknowledge"):
        service.approve(draft.id, confirmation=draft.hash, operator="reviewer", reason="review")
    assert (
        service.approve(
            draft.id,
            confirmation=draft.hash,
            operator="reviewer",
            reason="review",
            acknowledge_risk=True,
        ).status
        == "approved"
    )


@pytest.mark.parametrize(
    "guard",
    [
        "account",
        "partition",
        "allowlist",
        "protected",
        "principal",
        "tag",
        "trust",
        "read",
        "attached",
        "default",
    ],
)
def test_guard_failures_never_write(drifted, guard):
    source, _, service, _, scan, finding, _ = drifted
    lab = service.config.lab

    class Adapter(FixtureLab):
        def read(self, target, allow):
            if guard in {"read", "attached"}:
                raise DriftError(
                    "Read denied" if guard == "read" else "Security group has an attached interface"
                )
            return super().read(target, allow)

    if guard == "account":
        lab.expected_account = "999988887777"
    elif guard == "partition":
        source.remediator = source.remediator.model_copy(update={"partition": "aws-cn"})
    elif guard == "allowlist":
        lab.targets = lab.targets[1:]
    elif guard == "protected":
        lab.protected = [source.role.name]
    elif guard == "principal":
        source.remediator = source.identity
    elif guard == "tag":
        source.role.tags = {}
    elif guard == "trust":
        source.role.config["trust"]["Statement"][0]["Effect"] = "Allow"
    elif guard in {"attached", "default"}:
        finding = next(item for item in scan.findings if item.rule == "CD-SG-001")
        if guard == "default":
            source.group.name = "default"
            finding.resource.name = "default"
            with service.store.transaction() as db:
                service.store.put(db, "finding", finding.id, finding, finding.scope)
    remedy = Remediation(service, Adapter)
    plan = remedy.plan(finding.id)
    assert plan.status == "blocked"
    with pytest.raises(DriftError):
        remedy.apply(plan.id, confirmation=plan.hash)
    assert source.mutations == []


@pytest.mark.parametrize(
    "guard",
    ["unconfirmed", "disabled", "expired", "stale", "replaced", "changed-caller", "final-race"],
)
def test_apply_requires_current_exact_confirmed_state(drifted, guard):
    source, store, service, _, _, finding, _ = drifted

    class Adapter(FixtureLab):
        def dry_run(self, plan):
            if guard == "final-race":
                self.source.role.tags["late"] = "change"
            return super().dry_run(plan)

    remedy = Remediation(service, Adapter)
    plan = remedy.plan(finding.id)
    assert plan.status == "preview"
    if guard == "unconfirmed":
        with pytest.raises(DriftError):
            remedy.apply(plan.id, confirmation=plan.hash)
    else:
        remedy.approve(
            plan.id, confirmation=plan.hash, operator="reviewer", reason="verified rollback"
        )
        if guard == "disabled":
            service.config.lab.enabled = False
        elif guard == "expired":
            from clouddrift.remediation import plan_hash

            plan = store.get("plan", plan.id, Plan)
            plan.expires = now() - timedelta(seconds=1)
            plan.hash = plan_hash(plan)
            with store.transaction() as db:
                store.put(db, "plan", plan.id, plan, plan.target.key)
        elif guard == "stale":
            source.role.tags = {**source.role.tags, "changed": "yes"}
        elif guard == "replaced":
            revision = service.draft(service.scan().id)
            service.approve(
                revision.id,
                confirmation=revision.hash,
                operator="reviewer",
                reason="revision",
                acknowledge_risk=True,
            )
        elif guard == "changed-caller":
            source.remediator = source.remediator.model_copy(
                update={"principal_id": "different-fixture"}
            )
        if guard in {"disabled", "expired", "replaced"}:
            with pytest.raises(DriftError):
                remedy.apply(plan.id, confirmation=plan.hash)
        else:
            assert remedy.apply(plan.id, confirmation=plan.hash).status == "aborted"
    assert source.mutations == []


@pytest.mark.parametrize("reopened", [False, True])
def test_approval_is_bound_to_one_drift_occurrence(drifted, reopened):
    source, _, service, _, scan, finding, remedy = drifted
    preview = remedy.plan(finding.id, scan_id=scan.id)
    remedy.approve(preview.id, confirmation=preview.hash, operator="reviewer", reason="reviewed")
    if reopened:
        source.role.config["inline"].pop(source.data["added_policy"])
        service.scan()
        source.introduce(network=False)
    current = service.scan()
    assert any(item.id == finding.id and item.state == "open" for item in current.findings)
    with pytest.raises(DriftError, match="latest observation"):
        service.investigate(finding.id, scan_id=scan.id)
    with pytest.raises(DriftError, match="latest observation"):
        remedy.plan(finding.id, scan_id=scan.id)
    result = remedy.apply(preview.id, confirmation=preview.hash)
    if reopened:
        assert result.status == "aborted" and source.mutations == []
    else:
        assert result.verification["status"] == "verified" and len(source.mutations) == 1


@pytest.mark.parametrize(
    ("case", "status"),
    [
        ("delayed", "verified"),
        ("uncertain", "verified"),
        ("api-failure", "failed"),
        ("read-denied", "unverified"),
        ("unchanged", "failed"),
    ],
)
def test_write_result_and_fresh_verification(drifted, monkeypatch, case, status):
    source, _, service, _, _, finding, _ = drifted
    from botocore.exceptions import ClientError, ReadTimeoutError

    class Adapter(FixtureLab):
        calls = 0
        deferred = None

        def mutate(self, plan):
            self.__class__.calls += 1
            if case == "api-failure":
                raise ClientError({"Error": {"Code": "AccessDenied"}}, "DeleteRolePolicy")
            if case == "delayed":
                self.__class__.deferred = plan
                return {"status": "accepted"}
            if case == "unchanged":
                return {"status": "accepted"}
            result = super().mutate(plan)
            if case == "uncertain":
                raise ReadTimeoutError(endpoint_url="https://fixture.invalid")
            return result

        def read(self, target, allow):
            if case == "read-denied" and self.calls:
                raise DriftError("Read denied after attempted mutation")
            return super().read(target, allow)

    def verify_foreground(remedy, ident, **kwargs):
        def advance(_):
            if Adapter.deferred:
                FixtureLab(source, service.config.lab).mutate(Adapter.deferred)
                Adapter.deferred = None

        return original(remedy, ident, pause=advance)

    original = Remediation.verify
    monkeypatch.setattr(Remediation, "verify", verify_foreground)
    remedy = Remediation(service, Adapter)
    plan = remedy.plan(finding.id)
    remedy.approve(plan.id, confirmation=plan.hash, operator="reviewer", reason="reviewed")
    applied = remedy.apply(plan.id, confirmation=plan.hash)
    assert applied.verification["status"] == status
    assert remedy.apply(plan.id, confirmation=plan.hash).id == applied.id
    assert Adapter.calls == 1
    if case == "delayed":
        assert len(applied.verification["reads"]) == 2
    if case == "uncertain":
        assert applied.execution["status"] == "unknown"


def test_fixture_demo_report_and_isolation(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(
        "clouddrift.aws.boto3.Session", lambda **kw: pytest.fail("Demo called AWS SDK")
    )
    assert main(["demo", "--fixtures", "--data-dir", str(tmp_path)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["mode"] == "DEMO / FIXTURE"
    assert {item["verification"] for item in result["plans"]} == {"verified"}
    assert len(result["plans"]) == 2
    store = Store(tmp_path, "fixture")
    report = tmp_path / "fixture" / "exports" / result["report"]["id"]
    assert verify_manifest(report)
    parsed = json.loads((report / "report.json").read_text())
    assert len(parsed["plans"]) == 2 and parsed["schema_version"] == 1
    assert {finding["attribution"]["confidence"] for finding in parsed["findings"]} >= {"exact"}
    persisted = export(store, result["drift_scan_id"], "markdown", public=True)
    safe_report = tmp_path / "fixture" / "exports" / persisted["id"] / "report.md"
    safe = safe_report.read_text(encoding="utf-8")
    assert "111122223333" not in safe and "192.0.2.61" not in safe and "DEMO / FIXTURE" in safe
    assert Store(tmp_path, "live").list("finding", Finding) == []
    (report / "report.json").write_text("changed")
    assert not verify_manifest(report)
    manifest = report / "manifest.json"
    manifest.write_text(
        json.dumps({"schema_version": 1, "algorithm": "SHA-256", "files": {"../outside": "bad"}})
    )
    with pytest.raises(DriftError, match="Unsafe"):
        verify_manifest(report)


def test_dashboard_pages_filters_empty_and_errors(monkeypatch, tmp_path):
    monkeypatch.setenv("CLOUDDRIFT_UI_ROOT", str(tmp_path))
    monkeypatch.setenv("CLOUDDRIFT_UI_MODE", "fixture")
    test = AppTest.from_file(dashboard.__file__, default_timeout=20)
    test.run()
    assert not test.exception and any("No saved fixture" in item.value for item in test.info)
    result = demo(Store(tmp_path, "fixture"))
    test.run()
    assert not test.exception and test.metric[0].value == "2"
    assert test.metric[3].label == "Complete segments" and test.metric[3].value == "2/2"
    test.radio[0].set_value("Resource Inventory").run()
    test.text_input[0].set_value("not-a-resource").run()
    assert any("No resources match" in item.value for item in test.info)
    test.text_input[0].set_value("fixture-isolated").run()
    assert not test.exception and len(test.dataframe) == 2
    scan_widget = next(item for item in test.selectbox if item.label == "Scan")
    scan_widget.set_value(result["drift_scan_id"]).run()
    for page in dashboard.PAGES:
        test.radio[0].set_value(page).run()
        assert not test.exception, page
        if page == "Drift Findings":
            assert [tab.label for tab in test.tabs] == [
                "Change list",
                "Approved baseline",
                "Observed",
            ]
    test.button[0].click().run()
    assert not test.exception and test.success
    monkeypatch.setenv("CLOUDDRIFT_UI_MODE", "live")
    monkeypatch.setenv("CLOUDDRIFT_UI_CONFIG", str(tmp_path / "missing.yaml"))
    test.run()
    assert test.error


def test_invalid_config_cli_and_inventory_storage(tmp_path, capsys):
    from clouddrift.config import load_config

    bad = tmp_path / "local.yaml"
    bad.write_text("profiles: [{name: fixture, bootstrap_region: bad}]")
    with pytest.raises(DriftError):
        load_config(bad)
    assert main(["scan", "--config", str(bad), "--data-dir", str(tmp_path)]) == 1
    assert "bootstrap_region" in capsys.readouterr().err
    assert main(["scans", "--data-dir", str(tmp_path)]) == 0
    assert json.loads(capsys.readouterr().out) == []
    store = Store(tmp_path, "fixture")
    with pytest.raises(DriftError):
        Service(store, Fixture().config())
    with store.transaction() as db:
        db.execute("UPDATE metadata SET value='live' WHERE key='mode'")
    with pytest.raises(DriftError, match="mode"):
        Store(tmp_path, "fixture")
