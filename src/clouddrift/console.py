"""Same-origin loopback adapter for the browser console."""

import json
import mimetypes
import re
import sqlite3
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.parse import urlsplit

from pydantic import ValidationError

from .config import load_config
from .model import Baseline, DriftError, Finding, Scan, digest
from .remediation import Remediation
from .report import export, report_data, sanitize, verify_manifest
from .service import Service
from .storage import Store

IDENT = re.compile(r"[a-f0-9]{32}")
SCOPE = re.compile(r"[a-f0-9]{64}")
REPORT_FILES = {"report.json", "report.md", "manifest.json"}


def masked(account):
    return "•••• " + account[-4:]


def resource_view(value, key):
    if value is not None:
        value.update(key=digest(key), account=masked(value["account"]))
    return value


def scan_head(scan):
    return {
        "id": scan.id,
        "start": scan.start.isoformat(),
        "end": scan.end.isoformat() if scan.end else None,
        "complete": bool(scan.end and scan.snapshots and not scan.errors)
        and all(s.complete for s in scan.snapshots),
        "resources": sum(len(part.resources) for part in scan.snapshots),
        "open": sum(item.state == "open" for item in scan.findings),
        "changes": len(scan.changes),
        "scopes": [part.scope for part in scan.snapshots],
        "activity": [
            {"scope": f.scope, "region": f.resource.region}
            for f in scan.findings
            if f.state == "open"
        ],
    }


def required_id(value, pattern=IDENT):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise DriftError("Invalid record identifier")
    return value


class Console:
    def __init__(self, store, config_path, data_dir):
        self.store = store
        self.config_path = config_path
        self.data_dir = data_dir
        self.write_lock = Lock()

    def service(self):
        if self.store.mode != "live":
            raise DriftError("This operation requires the AWS-backed workspace")
        return Service(self.store, load_config(self.config_path))

    def state(self):
        return {
            "mode": self.store.mode,
            "scans": [scan_head(scan) for scan in self.store.list("scan", Scan)],
            "profiles": [p.name for p in load_config(self.config_path).profiles]
            if self.store.mode == "live"
            else [],
            "cli": {
                "config": str(self.config_path) if self.config_path else None,
                "data_dir": str(self.data_dir),
            },
        }

    def details(self, scan_id):
        scan = self.store.get("scan", scan_id, Scan)
        report = report_data(self.store, scan_id)
        payload = sanitize(report)
        for snapshot, part in zip(payload["scan"]["snapshots"], scan.snapshots, strict=True):
            snapshot["scope"] = part.scope
            snapshot["identity"] = {
                "account": masked(part.identity.account),
                "profile": sanitize(part.identity.profile),
                "partition": part.identity.partition,
            }
            snapshot.pop("contexts", None)
            for resource, item in zip(snapshot["resources"], part.resources, strict=True):
                resource_view(resource, item.key)
        for finding, original in zip(payload["findings"], scan.findings, strict=True):
            resource_view(finding["resource"], original.resource.key)
            try:
                latest = self.store.get("finding", original.id, Finding)
                finding["current"] = latest.scan_id == scan_id
            except DriftError:
                finding["current"] = False
        for change, original in zip(payload["scan"]["changes"], scan.changes, strict=True):
            change["key"] = digest(original.key)
            resource_view(change["before"], original.key)
            resource_view(change["after"], original.key)
        for plan in payload["plans"]:
            plan.pop("scan_principal", None)
            plan.pop("lab_principal", None)
            for name in ("target", "desired"):
                plan[name]["account"] = masked(plan[name]["account"])
        payload["baseline_keys"] = {
            scope: [
                digest(item.key)
                for item in self.store.get("baseline", ident, Baseline).snapshot.resources
            ]
            for scope, ident in scan.baselines.items()
        }
        payload["exports"] = [
            {key: entry.get(key) for key in ("id", "created", "files", "public")}
            for row in self.store.raw("export", scope=scan_id)
            if (entry := json.loads(row))
        ]
        return payload

    def baselines(self):
        return [
            {
                **sanitize(item.model_dump(mode="json", exclude={"snapshot"})),
                "scope": item.snapshot.scope,
                "account": masked(item.snapshot.identity.account),
                "resources": len(item.snapshot.resources),
                "segments": item.snapshot.segments,
            }
            for item in self.store.list("baseline", Baseline)
        ]

    def baseline_detail(self, ident):
        item = self.store.get("baseline", ident, Baseline)
        resources = [
            resource_view(sanitize(resource.model_dump(mode="json")), resource.key)
            for resource in item.snapshot.resources
        ]
        risks = self.service().baseline_risks(item) if self.store.mode == "live" else []
        return {"resources": resources, "risks": sanitize([risk.title for risk in risks])}

    def export_folder(self, ident):
        required_id(ident)
        folder = self.store.root / "exports" / ident
        if folder.resolve() != folder or not folder.is_dir():
            raise DriftError("Evidence bundle is unavailable")
        return folder

    def post(self, operation, body):
        expected = {
            "scan": set(),
            "investigate": {"scan_id", "finding_id"},
            "preview": {"scan_id", "finding_id"},
            "export": {"scan_id", "format", "public"},
            "draft": {"scan_id", "scope"},
            "approve-baseline": {"id", "hash", "operator", "reason", "acknowledge"},
        }
        if (
            operation not in expected
            or not isinstance(body, dict)
            or body.keys() != expected[operation]
        ):
            raise DriftError("Invalid console request")
        if not self.write_lock.acquire(blocking=False):
            raise DriftError("Another console operation is in progress")
        try:
            return self._post(operation, body)
        finally:
            self.write_lock.release()

    def _post(self, operation, body):
        if operation == "scan":
            return {"id": self.service().scan().id}
        if operation == "approve-baseline":
            for field, limit in (("operator", 128), ("reason", 1000)):
                if not isinstance(body[field], str) or not 0 < len(body[field].strip()) <= limit:
                    raise DriftError(f"Invalid baseline {field}")
            if type(body["acknowledge"]) is not bool:
                raise DriftError("Invalid posture acknowledgment")
            result = self.service().approve(
                required_id(body["id"]),
                confirmation=required_id(body["hash"], SCOPE),
                operator=body["operator"],
                reason=body["reason"],
                acknowledge_risk=body["acknowledge"],
            )
            return {"id": result.id}
        scan_id = required_id(body["scan_id"])
        if operation == "export":
            if body["format"] not in ("json", "markdown") or type(body["public"]) is not bool:
                raise DriftError("Invalid evidence export options")
            result = export(self.store, scan_id, body["format"], public=body["public"])
            return {"id": result["id"]}
        if operation == "draft":
            return {"id": self.service().draft(scan_id, required_id(body["scope"], SCOPE)).id}
        finding_id = required_id(body["finding_id"])
        service = self.service()
        if operation == "investigate":
            return {"id": service.investigate(finding_id, scan_id=scan_id).id}
        return {"id": Remediation(service).plan(finding_id, scan_id=scan_id).id}


def handler(console, assets, port):
    site = f"127.0.0.1:{port}"

    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, *_):
            pass

        def send_body(self, status, body, kind, filename=None):
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            )
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            try:
                self.end_headers()
                self.wfile.write(body)
            except ConnectionError:
                pass

        def send_json(self, value, status=HTTPStatus.OK):
            self.send_body(status, json.dumps(value).encode(), "application/json")

        def dispatch(self, operation):
            if (
                self.headers.get("Host") != site
                or self.headers.get("Sec-Fetch-Site") == "cross-site"
            ):
                self.send_json({"error": "Loopback origin required"}, HTTPStatus.FORBIDDEN)
                return
            try:
                operation()
            except DriftError as exc:
                self.send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            except (ValueError, ValidationError, OSError, sqlite3.Error):
                self.send_json(
                    {"error": "CloudDrift could not read or save this request."},
                    HTTPStatus.BAD_REQUEST,
                )

        def do_GET(self):
            self.dispatch(self.get)

        def do_POST(self):
            self.dispatch(self.post)

        def post(self):
            parts = urlsplit(self.path).path.strip("/").split("/")
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if 0 < length <= 16_384 else b""
            if (
                self.headers.get("Origin") != f"http://{site}"
                or self.headers.get("X-CloudDrift-Request") != "console"
                or self.headers.get_content_type() != "application/json"
            ):
                self.send_json({"error": "Same-origin JSON request required"}, HTTPStatus.FORBIDDEN)
                return
            if len(parts) != 2 or parts[0] != "api":
                self.send_json({"error": "No such operation"}, HTTPStatus.NOT_FOUND)
                return
            if not raw or len(raw) != length:
                raise DriftError("Invalid request size")
            self.send_json(console.post(parts[1], json.loads(raw)))

        def get(self):
            path = urlsplit(self.path).path
            parts = path.strip("/").split("/")
            if path == "/api/state":
                self.send_json(console.state())
            elif path == "/api/baselines":
                self.send_json(console.baselines())
            elif len(parts) == 3 and parts[:2] == ["api", "baselines"]:
                self.send_json(console.baseline_detail(required_id(parts[2])))
            elif len(parts) == 3 and parts[:2] == ["api", "scans"]:
                self.send_json(console.details(required_id(parts[2])))
            elif len(parts) == 4 and parts[:2] == ["api", "exports"]:
                folder = console.export_folder(parts[2])
                name = parts[3]
                if name == "integrity":
                    self.send_json({"valid": verify_manifest(folder)})
                elif name in REPORT_FILES and (folder / name).resolve() == folder / name:
                    self.send_body(
                        HTTPStatus.OK,
                        (folder / name).read_bytes(),
                        "application/octet-stream",
                        name,
                    )
                else:
                    raise DriftError("Invalid report filename")
            elif path.startswith("/api/"):
                self.send_json({"error": "No such endpoint"}, HTTPStatus.NOT_FOUND)
            else:
                file = (assets / path.lstrip("/")).resolve()
                if not file.is_relative_to(assets):
                    raise DriftError("Invalid asset path")
                if not file.is_file():
                    if path.startswith("/assets/"):
                        self.send_json({"error": "Asset missing"}, HTTPStatus.NOT_FOUND)
                        return
                    file = assets / "index.html"
                kind = mimetypes.guess_type(file)[0] or "application/octet-stream"
                if file.suffix == ".js":
                    kind = "text/javascript"
                self.send_body(HTTPStatus.OK, file.read_bytes(), kind)

    return Handler


def serve(data_dir: Path, mode, config_path: Path | None, port: int, assets: Path):
    assets = assets.resolve()
    if not (assets / "index.html").is_file():
        raise DriftError(
            "Build the console with npm ci and npm run build in web/, or use dashboard --legacy"
        )
    console = Console(
        Store(data_dir, mode), config_path.resolve() if config_path else None, data_dir.resolve()
    )
    with ThreadingHTTPServer(("127.0.0.1", port), handler(console, assets, port)) as server:
        print(f"CloudDrift console · http://127.0.0.1:{port}", flush=True)
        server.serve_forever()
