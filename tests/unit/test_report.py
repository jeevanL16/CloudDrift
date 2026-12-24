import json

import pytest

from clouddrift.model import DriftError
from clouddrift.report import sanitize, verify_manifest


def test_default_scrubs_sensitive_fields_and_credential_shapes():
    contents = {
        "account": "111122223333",
        "tags": {"credential": "fixture data"},
        "condition": {"sts:ExternalId": "fixture context"},
        "message": "Authorization bearer synthetic-test-token",
        "snippet": "-----BEGIN PRIVATE KEY-----",
        "details": {"password": "fixture-password"},
    }
    cleaned = sanitize(contents)
    assert cleaned["account"] == contents["account"]
    assert cleaned["tags"] == cleaned["message"] == cleaned["snippet"] == "[redacted]"
    assert cleaned["details"]["password"] == cleaned["condition"]["sts:ExternalId"] == "[redacted]"


def test_public_pseudonyms_are_consistent_within_export():
    raw = {
        "resource": {"name": "fixture-role"},
        "findings": [{"name": "fixture-role", "severity": "high"}],
    }
    redacted = sanitize(raw, public=True, salt=b"fixture pseudonym test")
    assert redacted["resource"]["name"] == redacted["findings"][0]["name"]
    assert redacted["resource"]["name"] != raw["resource"]["name"]
    assert redacted["findings"][0]["severity"] == "high"


def test_manifest_rejects_malformed_digest(tmp_path):
    manifest = {"schema_version": 1, "algorithm": "SHA-256", "files": {"report.json": "123"}}
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(DriftError, match="Unsafe"):
        verify_manifest(tmp_path)
