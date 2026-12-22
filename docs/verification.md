# Release verification

Initial release checks ran on Windows with CPython 3.11.9, the locked dependencies and Terraform 1.13.5.

| Gate | Result |
| --- | --- |
| Python package | Installed the pinned dependency set and editable package in a clean virtual environment. `pip check` passed. |
| Python tests | 55 passed. Statement coverage was 87.2%, above the 80% gate. Tests used fixtures and Botocore Stubber. |
| Code checks | Ruff lint and format checks passed. |
| Offline workflow | The installed CLI approved a fixture baseline, detected IAM and SG drift, attributed the changes, verified two exact fixture rollbacks, and generated JSON and Markdown evidence. |
| Dashboard | Streamlit started on 127.0.0.1. HTTP root and health checks succeeded. AppTest exercised all six pages, filters, evidence export, and empty and error states. |
| Terraform | `fmt -check`, `validate`, and the mocked plan test passed. Verified the Terraform and provider archives against HashiCorp's signed release checksums. [HashiCorp verification](https://developer.hashicorp.com/terraform/tutorials/cli/verify-archive) |
| Repository hygiene | Inspected Git-visible files for private evidence, cloud configuration, key material, state and account-shaped identifiers. Matched account and key-shaped text appeared only in fixtures and tests. |
| GitHub CI | Added Windows and Linux Python checks and a Terraform validation job. Hosted execution is pending. |

The security review corrected three issues found during development. Segment-specific scanner credentials now prevent comparison after an identity change. Incomplete and ambiguous audit evidence retains its coverage and provenance. The dependency lock uses a Streamlit version with the fix for the Windows credential exposure advisory. [Streamlit advisory](https://github.com/streamlit/streamlit/security/advisories/GHSA-7p48-42j8-8846)

## Specification acceptance

| Item | Evidence |
| --- | --- |
| Install and actual CLI commands | Fresh Windows environment, CLI help and fixture execution |
| Dynamic accounts, partitions, profiles, Regions and names | STS and collection tests with generated IDs and distinct credential contexts |
| Paginated scoped AWS inventory and explicit errors | IAM and EC2 Stubber tests, document deduplication and partial-policy tests |
| No production cloud constants | Account-shaped records are explicitly labeled fixture inputs and test assertions |
| Baseline lifecycle and complete-scope comparisons | Draft, approval, import, revision, deprecation, mismatch and partial-read tests |
| Configurable rules and honest severity | Typed YAML overrides, evidence, unsupported policy semantics, exemptions and network ranges |
| CloudTrail investigation | Nested, malformed, late, denied, throttled, cached and ambiguous event cases |
| Read-only scan and gated writes | Dedicated lab profile, exact target, explicit approvals, fresh state and zero-write guard tests |
| Independent verification | Stubbed native requests, delayed and denied read-back, timeout, repeated plan and simulation tests |
| JSON and Markdown evidence | Schema-aware exports, redaction, manifest validation and tamper tests |
| Mode separation | Fixture-only adapter, separate stores, mode metadata and persistent badge |
| Functional dashboard | Loopback server smoke and AppTest interaction |
| Test and lint gates | Full suite, coverage and Ruff results above |
| Terraform | Local syntax, real provider schema validation and mocked isolated plan; no AWS resources created |
| Documentation | Setup on Windows and Unix, permission examples, cost, troubleshooting, teardown and extension guide |
| No private cloud data or state in Git-visible project files | Git ignore rules and candidate-file inspection |

The initial release checks used fixtures and Stubber for AWS behavior. Statement coverage was lowest in CLI dispatch, provider error handling and journal recovery. The runbook describes the benchmark procedure.

## Live read-only validation on 2026-12-20

CloudDrift used the existing `clouddrift` AWS CLI login profile directly through Boto3 1.45.5 and Botocore 1.45.5. The installed SDK initially raised `MissingDependencyException` because the login provider requires AWS CRT. The project and lockfile now include Boto3's CRT extra and the compatible `awscrt` 0.38.0. STS verified a non-root IAM user in the commercial AWS partition. [Boto3 login credential provider](https://docs.aws.amazon.com/boto3/latest/guide/credentials.html#login-with-console-credentials)

| Check | Observed result |
| --- | --- |
| Dynamic scope | AWS reported 17 enabled Regions and 18 Regions requiring opt-in that the account had not enabled. With `regions` omitted, the scan covered all 17 enabled Regions plus global IAM. All 18 collection segments completed without errors. |
| IAM inventory | 3 roles, 1 user, 1 group and 4 customer-managed policies. Independent `ListRoles` and `GetAccountAuthorizationDetails` calls matched saved IDs, and the role trust documents matched the normalized AWS responses. |
| EC2 security groups | 21 security groups and 40 rule IDs across the enabled Regions. `ap-south-1` had 1 group and 2 rules. `eu-north-1` had 4 groups and `us-east-1` had 2. Each other enabled Region had 1 group. Independent regional Describe calls matched the saved group and rule IDs. |
| Initial posture | 30 informational unbaselined observations and 2 high-severity `CD-SG-001` findings in `eu-north-1` and `us-east-1`. The two findings describe existing broad-source ingress on sensitive ports. Workload reachability was outside this validation. |
| CloudTrail | 21 investigations completed across all 17 EC2 Regions and the IAM lookup in `us-east-1` using a bounded 89-day window. IAM returned 7 supported management events. Four successful events matched the IAM group observation, so confidence was `ambiguous`. An independent lookup by event ID confirmed one candidate. Both high-severity security-group findings had `unknown` attribution after complete lookups returned no matching events. [CloudTrail LookupEvents](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html) |
| Baseline and SQLite | Reviewed the two high-severity observations and explicitly acknowledged them when approving a baseline in the isolated validation database. The second scan completed all segments with zero configuration changes. It resolved the 30 unbaselined observations and retained the 2 open posture findings. Both scans, the baseline, the 7 cached events and the 21 attributions survived reopening the database. SQLite `PRAGMA integrity_check` returned `ok`. |
| Dashboard | The loopback root and health endpoints returned HTTP 200. All six pages rendered from the live database. The overview counts, inventory search, persisted attribution and report generation were checked through Streamlit AppTest. |
| Evidence | Exported pseudonymized JSON and Markdown for both scans. The CLI verified all four SHA-256 manifests. Export checks confirmed the saved counts and attribution and verified that the AWS account ID, caller identity and resource IDs and ARNs were absent from the shareable reports. |
| Automated checks | 55 tests passed with 87.46% statement coverage. Ruff lint, Ruff formatting and `pip check` passed. |

The validation used the scoped IAM user for read-only AWS API calls and made all baseline and evidence writes in an isolated data directory under `.clouddrift/`. Existing Event History supplied the live correlation evidence. Intentional drift, policy simulation and rollback remain covered by the offline tests.

