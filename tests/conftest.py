import boto3
import pytest
from botocore.config import Config

from clouddrift.demo import Fixture, FixtureLab
from clouddrift.remediation import Remediation
from clouddrift.service import Service
from clouddrift.storage import Store


@pytest.fixture(autouse=True)
def no_ambient_aws(monkeypatch):
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_CONFIG_FILE", "__nonexistent_fixture_config__")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", "__nonexistent_fixture_credentials__")


@pytest.fixture
def sdk():
    def client(service, region="eu-west-2"):
        return boto3.client(
            service,
            region_name=region,
            aws_access_key_id="fixture-key",
            aws_secret_access_key="fixture-secret",
            config=Config(retries={"total_max_attempts": 1}),
        )

    return client


@pytest.fixture
def workflow(tmp_path):
    source = Fixture()
    store = Store(tmp_path, "fixture")
    service = Service(store, source.config(), source)
    scan = service.scan()
    baseline = service.draft(scan.id)
    service.approve(
        baseline.id, confirmation=baseline.hash, operator="reviewer", reason="Fixture reviewed"
    )
    return source, store, service, baseline


@pytest.fixture
def drifted(workflow):
    source, store, service, baseline = workflow
    source.introduce()
    scan = service.scan()
    finding = next(item for item in scan.findings if item.rule == "CD-IAM-004")
    return source, store, service, baseline, scan, finding, Remediation(service, FixtureLab)
