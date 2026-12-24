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

## Release candidate checks on 2026-12-23

| Gate | Observed result |
| --- | --- |
| Scoped live scan | Complete global IAM and `ap-south-1` EC2 segments. The CLI observed 14 IAM resources and one security group with zero collection errors. The private SQLite store passed `integrity_check`. |
| Live investigation | For one IAM policy observation, the application processed 26 supported events in `us-east-1` and identified four candidates. Attribution remained `ambiguous`. |
| Lab preflight | The 15:32 UTC run passed 52 of 53 checks. After the access owner narrowed the scanner, the 15:44 UTC rerun passed all 53. The installed scanner policy matched the repository's seven-action policy and had no additional managed grants. A new live CloudDrift scan completed the global IAM and `ap-south-1` EC2 segments, and both CloudTrail Event History probes passed. |
| Offline demonstration | Two observed configuration changes, three open findings, two verified rollbacks and zero changes on the follow-up scan. JSON and Markdown manifest checks passed. Desktop and narrow-width fixture dashboard views were checked in Chromium. |
| Local release checks | 67 tests passed with 87% statement coverage. The wheel build, `pip check`, Ruff lint and format, Terraform format and validation, and the mocked Terraform plan test passed. Hosted CI is pending. |
| Git and dependencies | Redacted Gitleaks scans found no secrets in the Git-visible worktree, index or two historical commits. The release updates pinned pytest and setuptools to patched versions. One Pillow advisory remained without a fixed PyPI release. CloudDrift provides no feature that evaluates ImageMath expressions. [Pillow advisory](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) |

The live lab deployment, controlled changes, live rollbacks and cleanup require the documented approvals. The **$0** incremental estimate applies to the proposed lab footprint and existing Event History. The billing owner verifies actual charges and budget status separately. [Controlled lab](controlled-lab.md) · [Costs](cost-and-cleanup.md)

## React console verification

| Gate | Observed result |
| --- | --- |
| Python and local API | 70 tests passed with 86.36% statement coverage. Ruff lint, Ruff format and `pip check` passed. The API tests exercised request protections, exact-hash local baseline approval, pseudonymized exports and manifest verification. |
| Frontend | TypeScript, ESLint and the Vite production build passed. `npm audit` reported zero advisories for the frontend dependency tree. |
| Browser | Seven Playwright tests passed. Chromium opened all 11 routes at seven viewport sizes without horizontal page overflow or browser errors. Tests exercised navigation, keyboard search, filters, table controls, map controls, the configuration diff, CloudTrail details, remediation read-back, evidence export and print, and loading, empty, partial and error states. |
| Windows launcher | PowerShell started the frontend and loopback API from the saved fixture store. The API returned all three fixture scans. |
| Accessibility | Automated axe checks found zero violations on the desktop overview and mobile light-theme Findings view. Manual screen-reader testing was outside this run. |
| Saved AWS records | Chromium rendered two previously collected AWS scans and 15 resources from the local SQLite store. Browser requests stayed on loopback. The console run made zero new AWS calls. |
| Deployment gate | The console work preserved the saved plan with SHA-256 `69e705e7885e359219cf53313016376291903a20e3ac228850a483a08cfab9a7`. |

The [screenshots](screenshots/) use labeled fixtures. The [walkthrough](demo-walkthrough.md) covers the fixture workflow in two minutes.

## Controlled lab deployment on 2026-12-24

| Gate | Observed result |
| --- | --- |
| Fresh preflight | 53 of 53 passed for the intended sandbox account and `ap-south-1`. The read-only scanner and scoped provisioner independently confirmed the same stable, explicit deny-all boundary. |
| Exact deployment | Terraform applied the reviewed saved plan after confirming its SHA-256. AWS resources added by the plan were the IAM role, its inline baseline policy, the VPC and the custom security group. Terraform reported four adds, zero updates and zero deletes. |
| Isolation read-back | The role had deny-only trust, the exact `CloudDriftLabDenyAllBoundary` boundary, one expected inline baseline policy, zero managed policy attachments and zero instance profiles. The unattached security group had zero ingress and egress rules. The private VPC had no subnets, network interfaces, internet gateways, VPC endpoints or IPv6 associations. DNS support and hostnames were disabled, and the only route was local. |
| Baseline and comparison | Two read-only scans completed global IAM and `ap-south-1` with 18 observed resources, including the exact lab IAM role and security group. The baseline was approved locally by its snapshot hash. The follow-up scan used that baseline and recorded zero configuration changes. SQLite passed its integrity check. |
| Dashboard | Chromium displayed both saved AWS scans, both exact lab targets, the approved baseline and zero configuration changes on the follow-up. The Evidence page verified four manifests. All browser requests stayed on loopback. |
| Evidence | Four pseudonymized JSON and Markdown bundle manifests verified. The apply log, state, isolation read-back, baseline and evidence bundles are stored under the private `.clouddrift/` deployment directory. |

The IAM drill adds a policy document to the isolated role. Its deny-only trust and explicit deny-all boundary continue to deny effective access. The staged security group drill adds one TCP 443 egress rule to a private `/32` in the empty lab VPC. Drift injection, remediation and destroy each require explicit approval. The **$0** incremental estimate applies to this footprint and Event History. [Controlled lab](controlled-lab.md) · [Cost and cleanup](cost-and-cleanup.md)

## Live IAM policy-document drill on 2026-12-24

| Check | Observed result |
| --- | --- |
| Approved change | One `PutRolePolicy` operation added the staged inline document. The approved baseline document remained in place. |
| Drift detection | The read-only scan completed both segments and observed 18 resources. It recorded one configuration change and an open medium-severity `CD-IAM-004` finding for the added document. |
| CloudTrail | Event History initially had no matching event. A subsequent lookup returned one successful `PutRolePolicy` event in `us-east-1` at 05:53:45 UTC. CloudDrift recorded exact attribution. A lookup by event ID independently matched the write response's request ID. |
| Effective permissions | Targeted read-back verified the exact deny-only trust and unchanged explicit deny-all permissions boundary before and after the addition. The declared Allow did not change effective permissions. |
| Rollback review | Removing only the added inline document would restore the exact approved baseline. CloudDrift recorded a blocked preview because the separate `clouddrift-remediate` profile had not been configured. Approval and execution remain pending. |
| Dashboard and evidence | Chromium captured five pseudonymized views of the live finding, comparison, event, rollback review and evidence center. The JSON and Markdown bundle manifests verified in the evidence store and in the dashboard. |

The private deployment record contains the live read-back, normalized CloudTrail records and exact rollback proposal. The academic evidence bundles use pseudonyms. The security-group drill and cleanup remain pending separate approval.

