"""Installed CLI for local CloudDrift workflows."""

import argparse
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

from pydantic import AwareDatetime, TypeAdapter, ValidationError

from .aws import AWS_ERRORS, connect, error_label
from .config import Profile, load_config
from .demo import Fixture, demo
from .model import Baseline, DriftError, Finding, Plan, Record, Scan
from .remediation import Remediation
from .report import export, verify_manifest
from .service import Service
from .storage import Store

ROOT = Path(".clouddrift")


def parser():
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--config", type=Path, help="Path to CloudDrift YAML")
    shared.add_argument("--data-dir", type=Path, default=ROOT, help="Local storage root")
    shared.add_argument("--mode", choices=("live", "fixture"), default="live", help="Storage mode")
    cli = argparse.ArgumentParser(
        prog="clouddrift", description="AWS security configuration drift console", parents=[shared]
    )
    groups = cli.add_subparsers(dest="command", required=True)
    auth = groups.add_parser("auth", help="Check the external AWS profile")
    auth.add_subparsers(dest="action", required=True).add_parser("check").add_argument(
        "--profile", required=True
    )
    groups.add_parser("scan", help="Read AWS configuration and compare approved scope")
    scans = groups.add_parser("scans", help="Read saved scan runs")
    scans.add_argument("--scan-id")
    base = groups.add_parser("baseline", help="Review and approve immutable snapshots")
    baselines = base.add_subparsers(dest="action", required=True)
    create = baselines.add_parser("create")
    create.add_argument("--scan-id", required=True)
    create.add_argument("--scope")
    baselines.add_parser("list")
    baselines.add_parser("show").add_argument("--baseline-id", required=True)
    baselines.add_parser("import").add_argument("--file", required=True, type=Path)
    approve = baselines.add_parser("approve")
    approval_arguments(approve, "baseline")
    approve.add_argument("--acknowledge-risk", action="store_true")
    findings = groups.add_parser("findings", help="List observations and their latest status")
    listing = findings.add_subparsers(dest="action", required=True).add_parser("list")
    listing.add_argument("--status", choices=("open", "resolved", "exempt", "unknown"))
    listing.add_argument("--account")
    investigate = groups.add_parser("investigate", help="Retrieve and correlate management events")
    investigate.add_argument("--finding-id", required=True)
    investigate.add_argument(
        "--start", help="Lower time bound as an ISO 8601 timestamp with timezone"
    )
    investigate.add_argument(
        "--end", help="Upper time bound as an ISO 8601 timestamp with timezone"
    )
    remedy = groups.add_parser("remediate", help="Preview, approve or apply an exact lab rollback")
    remediations = remedy.add_subparsers(dest="action", required=True)
    remediations.add_parser("plan").add_argument("--finding-id", required=True)
    remediations.add_parser("list")
    approval_arguments(remediations.add_parser("approve"), "plan")
    apply = remediations.add_parser("apply")
    apply.add_argument("--plan-id", required=True)
    apply.add_argument("--confirm", required=True, help="Exact approved plan hash")
    groups.add_parser("verify", help="Recheck a recorded execution attempt").add_argument(
        "--plan-id", required=True
    )
    reports = groups.add_parser("report", help="Export or check local evidence")
    report_actions = reports.add_subparsers(dest="action", required=True)
    output = report_actions.add_parser("export")
    output.add_argument("--scan-id", required=True)
    output.add_argument("--format", dest="format_name", choices=("json", "markdown"), required=True)
    output.add_argument("--public", action="store_true", help="Pseudonymize identifying data")
    report_actions.add_parser("check").add_argument("--folder", required=True, type=Path)
    dash = groups.add_parser("dashboard", help="Start the loopback-only browser console")
    dash.add_argument("--port", type=int, default=8501)
    dash.add_argument("--assets", type=Path, default=Path("web/dist"), help="Built console assets")
    dash.add_argument("--legacy", action="store_true", help="Open the previous Streamlit dashboard")
    exercise = groups.add_parser("demo", help="Run the end-to-end offline fixture workflow")
    exercise.add_argument("--fixtures", action="store_true", required=True)
    return cli, shared


def approval_arguments(command, kind):
    command.add_argument(f"--{kind}-id", required=True)
    command.add_argument("--confirm", required=True, help="Exact preview or snapshot hash")
    command.add_argument("--operator", required=True)
    command.add_argument("--reason", required=True)


def summary(scan):
    return {
        **scan.model_dump(mode="json", exclude={"snapshots", "changes", "findings"}),
        "scopes": [
            {
                "scope": part.scope,
                "identity": part.identity.model_dump(mode="json"),
                "complete": part.complete,
                "coverage": [item.model_dump(mode="json") for item in part.coverage],
                "collection_profiles": {
                    item.segment: part.collector(item.segment).profile for item in part.coverage
                },
                "resources": len(part.resources),
            }
            for part in scan.snapshots
        ],
        "changes": len(scan.changes),
        "observed_findings": len(scan.findings),
    }


def run(args):
    command = args.command
    if command == "report" and args.action == "check":
        valid = verify_manifest(args.folder)
        return {"schema_version": 1, "valid": valid}, 0 if valid else 1
    if command == "dashboard":
        if not args.legacy:
            from .console import serve

            if not 1024 <= args.port <= 65535:
                raise DriftError("Select a dashboard port in 1024..65535")
            serve(args.data_dir, args.mode, args.config, args.port, args.assets)
            return None, 0
        if not 1024 <= args.port <= 65535:
            raise DriftError("Select a dashboard port in 1024..65535")
        env = {
            **os.environ,
            "CLOUDDRIFT_UI_MODE": args.mode,
            "CLOUDDRIFT_UI_ROOT": str(args.data_dir.resolve()),
            "CLOUDDRIFT_UI_CONFIG": str(args.config.resolve()) if args.config else "",
        }
        app = Path(__file__).with_name("dashboard.py")
        code = subprocess.call(
            [
                sys.executable,
                "-m",
                "streamlit",
                "run",
                str(app),
                "--server.address=127.0.0.1",
                f"--server.port={args.port}",
                "--server.headless=true",
                "--browser.gatherUsageStats=false",
                "--server.enableCORS=true",
                "--server.enableXsrfProtection=true",
            ],
            env=env,
        )
        return None, code
    mode = "fixture" if command == "demo" else args.mode
    store = Store(args.data_dir, mode)
    if command == "demo":
        return demo(store), 0
    if command == "auth":
        if mode != "live":
            raise DriftError("AWS authentication is unavailable in fixture mode")
        config = load_config(args.config)
        profile = next((item for item in config.profiles if item.name == args.profile), None)
        if profile is None and args.config:
            raise DriftError("Profile is absent from the supplied scanner configuration")
        return connect(profile or Profile(name=args.profile)).identity, 0
    if command == "scans":
        if args.scan_id:
            return store.get("scan", args.scan_id, Scan), 0
        return [summary(scan) for scan in store.list("scan", Scan)], 0
    if command == "findings":
        return [
            item
            for item in store.list("finding", Finding)
            if (not args.status or item.state == args.status)
            and (not args.account or args.account == item.resource.account)
        ], 0
    if command == "report":
        return export(store, args.scan_id, args.format_name, args.public), 0
    if command == "remediate" and args.action == "list":
        return store.list("plan", Plan), 0

    if mode == "fixture":
        if command != "baseline":
            raise DriftError("Run 'demo --fixtures' to generate a complete offline workflow")
        source = Fixture()
        service = Service(store, source.config(), source)
    else:
        service = Service(store, load_config(args.config))
    if command == "scan":
        scan = service.scan()
        return summary(scan), 3 if scan.errors or any(
            not part.complete for part in scan.snapshots
        ) else 0
    if command == "baseline":
        if args.action == "create":
            return service.draft(args.scan_id, args.scope), 0
        if args.action == "list":
            return store.list("baseline", Baseline), 0
        if args.action == "show":
            baseline = store.get("baseline", args.baseline_id, Baseline)
            return {"baseline": baseline, "posture_to_review": service.baseline_risks(baseline)}, 0
        if args.action == "import":
            if args.file.stat().st_size > 50_000_000:
                raise DriftError("Baseline import exceeds 50 MB")
            payload = json.loads(args.file.read_text(encoding="utf-8-sig"))
            return service.import_baseline(
                payload.get("baseline", payload) if isinstance(payload, dict) else payload
            ), 0
        return service.approve(
            args.baseline_id,
            confirmation=args.confirm,
            operator=args.operator,
            reason=args.reason,
            acknowledge_risk=args.acknowledge_risk,
        ), 0
    if command == "investigate":
        aware = TypeAdapter(AwareDatetime)
        start = aware.validate_python(args.start) if args.start else None
        end = aware.validate_python(args.end) if args.end else None
        finding = service.investigate(args.finding_id, start=start, end=end)
        return finding, 3 if any(not item.complete for item in finding.attribution.coverage) else 0
    remediation = Remediation(service)
    if command == "verify":
        plan = remediation.verify(args.plan_id)
        return plan, 0 if plan.verification["status"] == "verified" else 4
    if args.action == "plan":
        plan = remediation.plan(args.finding_id)
        return plan, 4 if plan.status == "blocked" else 0
    if args.action == "approve":
        return remediation.approve(
            args.plan_id, confirmation=args.confirm, operator=args.operator, reason=args.reason
        ), 0
    plan = remediation.apply(args.plan_id, confirmation=args.confirm)
    done = plan.verification and plan.verification["status"] == "verified"
    return plan, 0 if done else 4


def encode(value):
    if isinstance(value, Record):
        return value.model_dump(mode="json")
    raise TypeError(f"Cannot serialize {type(value).__name__}")


def main(argv=None):
    cli, shared = parser()
    options, remaining = shared.parse_known_args(argv)
    args = cli.parse_args(remaining, namespace=options)
    try:
        result, status = run(args)
        if result is not None:
            print(json.dumps(result, ensure_ascii=True, indent=2, default=encode))
        return status
    except (ValidationError, json.JSONDecodeError, sqlite3.Error, OSError) as exc:
        print(json.dumps({"error": type(exc).__name__}), file=sys.stderr)
        return 1
    except AWS_ERRORS as exc:
        print(json.dumps({"error": error_label(exc)}), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
