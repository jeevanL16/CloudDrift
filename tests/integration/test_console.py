import json
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from clouddrift.console import Console, handler
from clouddrift.demo import Fixture, demo
from clouddrift.model import Baseline, DriftError, Snapshot
from clouddrift.service import Service
from clouddrift.storage import Store


@pytest.fixture
def console_server(tmp_path):
    store = Store(tmp_path / "data", "fixture")
    fixture = demo(store)
    assets = tmp_path / "assets"
    assets.mkdir()
    (assets / "index.html").write_text('<meta charset="utf-8"><title>CloudDrift test</title>')
    with ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler) as server:
        port = server.server_port
        server.RequestHandlerClass = handler(Console(store, None, tmp_path / "data"), assets, port)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        yield port, fixture["drift_scan_id"]
        server.shutdown()
        thread.join(timeout=5)


def request(port, path, *, body=None, headers=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        connection.request("GET" if body is None else "POST", path, body, headers or {})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def test_console_fixture_reads_and_verified_exports(console_server):
    port, scan = console_server
    status, headers, page = request(port, "/investigation")
    assert status == 200 and b"CloudDrift test" in page
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    status, _, encoded = request(port, f"/api/scans/{scan}")
    assert status == 200
    record = json.loads(encoded)
    assert record["mode"] == "DEMO / FIXTURE"
    assert record["findings"] and record["scan"]["changes"] and record["plans"]
    assert record["scan"]["snapshots"][0]["identity"]["account"].startswith("••••")
    headers = {
        "Origin": f"http://127.0.0.1:{port}",
        "Content-Type": "application/json",
        "X-CloudDrift-Request": "console",
    }
    status, _, encoded = request(
        port,
        "/api/export",
        body=json.dumps(
            {
                "scan_id": scan,
                "format": "markdown",
                "public": True,
            }
        ),
        headers=headers,
    )
    assert status == 200
    ident = json.loads(encoded)["id"]
    status, _, encoded = request(port, f"/api/exports/{ident}/integrity")
    assert status == 200 and json.loads(encoded)["valid"]
    status, disposition, markdown = request(port, f"/api/exports/{ident}/report.md")
    assert status == 200 and "attachment" in disposition["Content-Disposition"]
    assert b"DEMO / FIXTURE" in markdown and b"111122223333" not in markdown


def test_console_blocks_cross_origin_and_execution(console_server):
    port, _ = console_server
    for address in ["http://example.test", "http://localhost:9999"]:
        status, _, _ = request(
            port,
            "/api/scan",
            body="{}",
            headers={
                "Origin": address,
                "Content-Type": "application/json",
                "X-CloudDrift-Request": "console",
            },
        )
        assert status == 403
    assert request(port, "/api/state", headers={"Host": f"example.test:{port}"})[0] == 403
    headers = {
        "Origin": f"http://127.0.0.1:{port}",
        "Content-Type": "application/json",
        "X-CloudDrift-Request": "console",
    }
    assert request(port, "/api/scan", body="{}", headers=headers)[0] == 400
    assert request(port, "/api/apply", body="{}", headers=headers)[0] == 400
    assert (
        request(port, "/api/exports/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/../history.sqlite3")[0] == 404
    )


def test_console_local_baseline_approval_uses_exact_snapshot_hash(tmp_path, monkeypatch):
    fixture = Fixture()

    class RecordedSource:
        mode = "live"

        def collect(self, profiles):
            snapshots, errors = fixture.collect(profiles)
            observed = snapshots[0].model_dump()
            observed["mode"] = "live"
            for row in observed["resources"]:
                row["source"] = "live"
            return [Snapshot.model_validate(observed)], errors

    store = Store(tmp_path, "live")
    console = Console(store, None, tmp_path)
    service = Service(store, fixture.config(), RecordedSource())
    monkeypatch.setattr(console, "service", lambda: service)
    scan = service.scan()
    result = console.post("draft", {"scan_id": scan.id, "scope": scan.snapshots[0].scope})
    draft = store.get("baseline", result["id"], Baseline)
    body = {
        "id": draft.id,
        "hash": "0" * 64,
        "operator": "Reviewer",
        "reason": "Reviewed local snapshot",
        "acknowledge": False,
    }
    with pytest.raises(DriftError):
        console.post("approve-baseline", body)
    assert store.get("baseline", draft.id, Baseline).status == "draft"
    console.post("approve-baseline", {**body, "hash": draft.hash})
    assert console.baselines()[0]["status"] == "approved"
