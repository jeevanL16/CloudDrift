# CloudDrift — Complete Codex implementation brief

**Project:** AWS Security Configuration Drift Detection, Investigation & Verified Remediation  
**Owner:** Jeevan L | MCA, Chanakya University  
**Goal:** Build a genuine, reproducible, resume-ready cloud security engineering project, using real AWS APIs, with a zero-cost-first design.  
**Time budget:** One week for the initial release.  
**Deliverable:** A working repository, not a concept, a generated mockup, or a set of placeholder files.

---

## 1. Instructions to Codex (read before coding)

Act as a senior cloud security engineer, Python backend engineer, test engineer, and pragmatic product designer. Implement the complete project described here. Begin by inspecting the current repository, operating system, installed tools, existing files, and applicable AGENTS.md instructions. If it is a new repository, initialize a sensible structure. Do not overwrite unrelated user work.

Use a phased approach: design contracts and safety constraints; implement the core; write tests alongside it; integrate AWS collectors; implement controlled remediation; implement the UI; run checks; document actual behavior and limitations. Keep a short progress checklist in the repository. Do not stop after scaffolding or replace working code with pseudocode.

**The most important requirement: NO hardcoded cloud data.** All accounts, Regions, resource IDs, names, ARNs, configurations, policy documents, findings, event attribution, charts, risk scores, dates, statuses, and counts must originate from actual API responses, validated configuration, persisted records, or explicitly labeled fixtures. The same application must work unchanged when used with a different authorized AWS account, profile, Region, role name, or resource identifier. All credentials and account-specific settings are supplied externally.

Do not claim support for every AWS service: AWS has hundreds of resource types. Version 1 must discover and handle **all accessible resources of its documented supported types**, across the operator's selected account profiles and enabled Regions, with an extensible collector/rule architecture. New service support must not require rewriting the core engine.

Ask for human action only when necessary (e.g. AWS sign-in, cloud resource creation approval, an unavailable dependency). Continue implementing and testing offline if cloud credentials are not available. Do not request secrets in chat. Never run a real cloud write, Terraform apply/destroy, or otherwise incur resource costs without the operator's explicit, informed approval. Do not deploy intentionally unsafe resources into an existing shared or production environment.

### Definition of success

A user signs into their own AWS account using a standard credential mechanism, selects a profile and scan scope, discovers their actual resources, explicitly approves an initial baseline, scans again, gets genuine findings from differences, investigates a relevant AWS audit event, previews a narrowly scoped remediation, approves it, verifies the live configuration, and exports factual evidence. The project also supports a clearly labeled offline demonstration using realistic fixtures and has automated tests for both success and failure cases.

---

## 2. Problem and positioning

Terraform can already identify changes between infrastructure state and deployed resources. CloudDrift focuses on a different operational workflow: identifying security-sensitive deviations from an approved baseline, assigning contextual risk, attributing changes using available CloudTrail evidence, guiding controlled remediation, and checking that the configuration was restored.

It complements PipelineGuard (CI/CD workflow security) by demonstrating runtime posture management, identity security, network configuration, audit-log correlation, remediation safety, testing, and cloud engineering.

Do not market this as an enterprise CSPM replacement, SIEM, real-time detection system, complete IAM authorization evaluator, automatic compliance certification, or guaranteed attack prevention tool. Call it a tested portfolio-grade prototype.

---

## 3. Scope and prioritization

### Required for v1 (implement first)

- AWS authentication and identity discovery; configurable profiles; account and Region isolation.
- Dynamic IAM inventory: roles, users, groups, inline policies, managed policy associations and current default policy documents, trust policies, and available permissions boundaries. Include user group memberships and group policy relationships. Inventory AWS-managed policy documents only as relevant to discovered attachments; cache/deduplicate repeated policy lookups.
- Dynamic EC2/VPC security group and rule inventory in enabled selected Regions, including IPv4, IPv6, protocol, port ranges, referenced security groups, prefix lists, ingress/egress, tags and VPC context.
- Baseline lifecycle, deterministic normalization, changes and security-aware findings.
- CloudTrail management event retrieval, attribution with confidence and evidence.
- Persistent scan history, security findings, remediation plans, audit history, verification.
- Operator-driven lab-only remediation for explicitly supported changes; unknown or sensitive cases remain recommendation-only.
- CLI plus a clean local Streamlit dashboard, JSON/Markdown report export.
- Complete tests, setup/teardown documentation, safe reproducible Terraform lab, GitHub Actions CI, architecture and threat model.

### Stretch only after required features pass tests

- Read-only S3 public-access configuration collector (bucket and account-level protection, policy status; report unreadable/unknown accurately; distinguish disabled protection from actual public access). Do not create a publicly accessible bucket or upload sensitive data.
- Scheduled scans via a local command with configurable intervals (no always-on cloud services).
- Additional export formats, extra service collectors, visual permission diff or resource relationship graph.

### Out of scope

Multi-cloud, broad AWS Organizations traversal without explicit configuration, cross-account discovery without supplied authorized profiles/role configuration, Kubernetes, paid security products, long-lived hosted services, vulnerability scanning of arbitrary external systems, automatic execution of arbitrary policies, LLM-powered security judgments, credential collection, or attack execution. No live public endpoints are necessary.

---

## 4. Technology and repository architecture

- Python 3.11+ (choose and test a specific supported version; document compatibility). Prefer simple, maintainable dependencies.
- Boto3/botocore, Typer or argparse CLI, Pydantic configuration/models (or typed dataclasses), SQLite with migrations or a lightweight repository layer, Streamlit, Pytest, Ruff, optional mypy, Terraform CLI, GitHub Actions.
- Standard-library hashing, datetime, JSON and pathlib where practical.
- Use a package installed via `pyproject.toml`, pinned/locked tested dependencies, a documented Python virtual environment, Windows PowerShell and macOS/Linux setup instructions.
- Local-only UI by default. Bind to loopback; no public hosting, arbitrary remote command execution, or credential storage.
- Avoid over-engineering: no Docker requirement, Kubernetes, external DB, message queue or microservices. Optional Docker only if the core is already working and credentials remain external.

Suggested layout (adapt without losing responsibilities):

```text
CloudDrift/
  pyproject.toml
  README.md
  LICENSE
  .gitignore
  .env.example
  config/
    example.yaml
    rules.yaml
  src/clouddrift/
    cli.py
    config.py
    models.py
    aws/
      session.py
      regions.py
      collectors/
        base.py
        iam.py
        security_groups.py
      cloudtrail.py
    core/
      normalize.py
      baseline.py
      diff.py
      rules.py
      severity.py
      correlate.py
      scan.py
    remediation/
      planner.py
      guardrails.py
      executor.py
      verification.py
    storage/
      database.py
      repositories.py
      migrations/
    reports/
      export.py
    dashboard/
      app.py
  terraform/
    lab/
      versions.tf
      variables.tf
      main.tf
      outputs.tf
      README.md
  tests/
    unit/
    integration/
    fixtures/
  scripts/
  docs/
    architecture.md
    threat-model.md
    aws-permissions.md
    rules.md
    remediation.md
    runbook.md
    cost-and-cleanup.md
  .github/workflows/ci.yml
```

Separate collectors, rules, storage, application services, UI, and AWS write interfaces. No AWS discovery or mutation code in the dashboard itself. CLI and dashboard must use the same underlying application services. Use a registry/interface for collectors and rule evaluators; new supported resource types use an adapter rather than a hardcoded if/else chain spread through the application.

---

## 5. AWS account/Region and credential discovery — critical

1. Use Boto3's normal credential provider chain: named AWS CLI profiles, IAM Identity Center/SSO, or other supported temporary-credential mechanisms. No application fields for AWS secret access key, no root credentials, no credentials committed or stored in SQLite.
2. Resolve the authorized identity with STS GetCallerIdentity. Display the discovered account, partition and principal context locally, redacting sensitive details in public exports. The expected account may be user-configured as a safety check, not as a built-in resource.
3. Let the operator select one or more authorized profiles in configuration. A profile alias is only a selector; use returned account/partition identifiers for actual data isolation. Do not enumerate unrelated accounts or attempt to assume unknown roles.
4. Resolve Regions dynamically using AWS APIs and the SDK's supported Regions for the selected partition. Use enabled Regions by default (or an explicit configurable subset); do not enable Regions automatically. IAM is global: collect once per authorized account, not once per Region.
5. Use a documented partition-aware lookup strategy for global IAM CloudTrail events, plus Region-specific event lookup for regional resources. In the standard commercial partition IAM global events are generally recorded in us-east-1; verify current AWS behavior and do not assume every partition/cloud event uses that Region.
6. Paginate all list operations. Handle throttling, backoff/jitter, timeout, AccessDenied, expired credentials, region opt-in errors, and partial collection failures. Cache shared policy documents and avoid duplicate inventory. For CloudTrail LookupEvents, rate-limit to AWS's documented per-account/per-Region limit (currently two requests per second); implement bounded lookback and honest coverage reporting.
7. Return explicit per-account, per-service and per-Region collection status, elapsed time, number of resources actually examined, errors, and partial/incomplete flags. Permission failures never equal zero findings, missing resources, or successful verification.
8. Use account + partition + service/type + Region/global scope + stable actual resource ID/ARN as composite identity; avoid collisions across accounts and Regions.

---

## 6. Data model and approved baseline

Use typed, validated models; schema version all serialized records. Include UTC timestamps and stable IDs from UUIDs or deterministic hashes, not simulated times.

Minimum persisted records:

- Account/profile context and scan runs, scope, collection status, start/end, errors.
- Resources: stable key, resource type, region, ARN/ID, tags, normalized configuration, observation timestamp and source.
- Baselines: immutable revision ID, schema/normalizer version, intended scope, source, created/approved time, approval reason/operator label, canonical snapshot hash.
- Drift: previous and observed values, structured diff, resource key, baseline revision, scan ID, change type.
- Findings: rule ID/version, severity, explanation, evidence, status, first/last observed, and affected resource(s).
- CloudTrail events: event ID, event name/source, account, Region, time, identity context, affected target, redacted relevant request details, errors, attribution confidence.
- Remediation plans: exact resource, pre-change fingerprint, selected baseline revision, before/after desired change, required guardrails, approval and expiry, execution outcome, verification evidence.
- Audit journal and exported evidence manifest.

Baseline creation must be a deliberate command/action, not a side effect of scanning. Newly discovered resources without an approved baseline are 'unbaselined'; run posture checks independently and invite the operator to review. Do not label everything initially discovered as compliant. Do not automatically approve risky configurations. Keep baseline revisions separate per account and scope; no silent overwrites. A baseline cannot be approved from partial collection without explicitly resolving the missing portions or narrowing the scope. Configuration changes approved by the user generate a new immutable revision.

Support a baseline from a complete live snapshot, or an explicitly validated imported baseline compatible with the schema. Terraform is used for the lab and optional intended-state workflow; do not claim arbitrary Terraform-to-policy semantic equivalence unless actually implemented. A first scan without baseline reports posture only, not drift.

---

## 7. Collectors and normalization

### IAM collector

Use paginated APIs such as GetAccountAuthorizationDetails or relevant list/get APIs. Retrieve policy documents related to discovered identities, handling decoded objects or URL-encoded JSON defensively. Identify the current default managed policy version. Capture inline and attached policies, user-group relationships, group policies, role trust policy, and available boundaries. Separate AWS-managed from customer-managed policies and service-linked/system roles from customer-controlled roles. Support missing fields without guessing.

Normalize JSON deterministically: stable object keys, canonical lists only where order is semantically irrelevant, preserve conditions, effects, actions, resources, principals, policy version, statement identifiers when present and meaningful fields. Treat string versus list forms consistently for supported policy fields. Normalize URL encoding and JSON whitespace. Avoid reporting list reorder/formatting-only changes as privilege drift. Preserve unknown/unsupported constructs for review; never erase them.

A policy document change is not necessarily an effective privilege change. Distinguish syntactic policy changes, risky grants, and tested authorization differences. Explicit deny, conditions, boundaries, resource policies, session policies, SCPs and cross-account authorization affect actual permissions. Do not claim complete effective access evaluation. An IAM role trust-policy principal may have context-sensitive restrictions; don't classify all wildcards as actual public access. No bypass/exploit demonstrations.

### Network collector

Use paginated DescribeSecurityGroups and DescribeSecurityGroupRules, deduplicate records, track security-group rule IDs and normalized semantic rule keys. Preserve source/destination CIDRs, referenced group or prefix list, protocol, port ranges, direction, VPC and tags. Normalize IPv4/IPv6 safely using the standard library ipaddress module. Track rule ID separately from semantic identity so recreating an equivalent rule does not appear as new exposure. Do not claim a security group rule is reachable from the internet without routing, public address and workload context. Detect configuration exposure, not live reachability. No network probing, EC2 launches, or public IPs.

### Coverage and deletions

Detect added/removed/modified resources and configurations only within comparable complete baseline/current scopes. A failed API read, excluded Region, different credentials or partial listing must not be interpreted as deletion. If a resource disappears between calls, record a retry/unknown state where appropriate. A policy reference that cannot be fetched is unknown. Preserve explicit errors for operator review.

---

## 8. Detection engine (config-driven, no fabricated severity)

Implement independent drift comparison and posture checks. Rules use stable IDs, supported resource types, a version, a description, applicability, severity, evidence fields, and remediation guidance. Load/validate rules from YAML or JSON with a safe loader and an allowlisted evaluator registry. For rule parameters allow configurable CIDRs, sensitive ports, policy categories, protected identities, exemptions, rule enabled flags, thresholds, and severity overrides. No eval, exec, arbitrary rule code from configuration, or shell interpolation. Use typed evaluator functions for complex semantics.

Default rule catalog:

| ID | Condition | Default severity | Action |
| --- | --- | --- | --- |
| CD-IAM-001 | Newly introduced clearly broad allow grant or administrator-equivalent policy attachment, subject to qualifiers | Critical/high | Investigate; plan only narrowly safe rollback |
| CD-IAM-002 | Newly broadened action/resource patterns in an Allow statement | High | Review scope and effective-access limitations |
| CD-IAM-003 | Trust-policy change broadening principal or weakening supported restrictions | High | Review-only unless a safe known restore is approved |
| CD-IAM-004 | Attachment or inline policy introduced relative to baseline | Medium/high depending on policy | Investigate and plan exact approved removal if eligible |
| CD-IAM-005 | Permissions boundary removed/changed | High | Review-only in v1 |
| CD-IAM-006 | Attached managed-policy default document changes | Contextual | Review blast radius; no global policy edit |
| CD-IAM-007 | User/group membership changes | Contextual | Review-only in v1 |
| CD-SG-001 | New or broadened public IPv4/IPv6 ingress for sensitive configured ports (default SSH 22, RDP 3389) | High | Plan targeted removal if eligible |
| CD-SG-002 | New broad ingress across all protocols or large port range | High | Review exact semantic rule |
| CD-SG-003 | Unexpected ingress/egress rule changes | Contextual | Diff, classification and review |
| CD-BASE-001 | Complete-scope resource addition, removal or lack of baseline | Informational/contextual | Baseline review, never silent approval |

Rules must handle protocol '-1', port ranges, IPv6, explicit Deny versus Allow, NotAction/NotResource and conditions conservatively. Unsupported cases return unknown/review, not pass or a definitive attack claim. Don't count wildcard in a Deny as new access. Do not treat every managed policy attachment or every security group with CIDR 0.0.0.0/0 as confirmed compromise. Explain severity confounding factors, protect system identities, support reasoned exemptions with expiry. Implement rule examples and unit tests.

Deduplicate persistent findings by account/resource/rule and meaningful change fingerprint. Keep first/last seen and status transitions. Do not create infinite repeated copies for identical drift. Mark resolved only via successful comparable scans, and never implicitly close findings on partial scans. No hardcoded findings, percent risk, dashboards, or metrics for empty scans.

---

## 9. CloudTrail investigation and correlation

Use CloudTrail Event History through LookupEvents, not CloudTrail Lake or an automatically created trail. Accept configurable lookback (within history retention), time scope, selected events and Region coverage. Respect API limits, paginate, deduplicate by event ID, parse the nested CloudTrailEvent JSON robustly. Cache processed events locally.

Relevant management event categories include IAM policy attachments/detachments, inline policy edits, policy version/default changes, role trust updates, boundary updates, user/group relationship changes, security group rule authorization/revocation/modification, and resource create/delete events. Use documented actual event names and event-specific request parameter schemas; parse defensively rather than assuming each event has the same shape.

For each finding try to correlate by account, Region/global scope, resource ID/ARN, relevant event type, event time since last observation/baseline and relevant policy/rule details. IAM role sessions can be attributed only as far as the log supports (role/session, session issuer, principal), not necessarily to a human. Use time and identifiers as evidence; timestamps alone are not sufficient attribution. Candidate events may be unrelated or multiple. Show best match and alternatives, confidence (exact/strong/ambiguous/unknown), matching reasons, event source and ID, timestamp UTC, actor context, success/failure, and source IP/user agent where present and authorized for viewing.

Account for delayed event availability and eventual consistency. A scan can detect drift before audit evidence arrives; preserve the finding with attribution pending and support re-investigation. Don't call polling real-time. Do not fabricate 'attacker', IP, identity, time, or attribution when unavailable. Treat failed/denied API events as attempted changes, not successful modifications. Handle the 90-day management history limitation and absence of data events; indicate covered windows/Regions and incomplete retrieval. Do not assume absence of an event proves absence of change.

---

## 10. Safe remediation — non-negotiable

Default mode is READ ONLY. Producing a plan, pressing scan, or opening the UI must never mutate cloud resources. Cloud writes must be separately explicitly enabled by the operator, require an approval step, and use a separate narrowly scoped authorized lab-remediation identity/profile.

### Guardrails for a write

- Restrict to operator-designated sandbox account with independently checked expected account identity, explicit resource allowlist and a dedicated lab tag/path where supported. Never trust a tag alone. Verify actual target identity, tags, lab isolation and account via read APIs before planning/applying.
- Exclude root, the current scanner/remediator principal, production/shared resources, service-linked roles, protected/system/default network resources, admin/break-glass identities, and anything not confirmed eligible. Document how to maintain this exclusion list.
- Only modify exactly the resource and change referenced by approved plan. Plan must include before-state hash, baseline revision, intended minimal change, rationale, API mutation description, eligibility checks and expiry.
- Approvals are explicit, tied to plan ID/hash and resource, account, and current state. Show the target and possible effects. Prefer CLI confirmation or a genuinely connected confirmation view; no one-click broad APPLY ALL.
- Re-read immediately before apply. Abort if live state differs from approved plan (race/stale plan), scope or credentials differ, plan expires, read incomplete, or eligibility uncertain. AWS APIs do not provide universal atomic compare-and-swap; document residual race limitations and do not claim atomic cloud rollback.
- Use appropriate native DryRun where supported; for APIs without it, provide application-side plan-only preview and say it is a preview, not AWS DryRun. No arbitrary execution of CLI strings or shell commands.
- Recommended initial safe write handlers: remove an explicitly unexpected inline/managed policy association from an allowlisted, isolated non-assumable lab role; remove one specific unauthorized added security-group rule from a lab security group with no attached workloads. Prefer removing only the newly introduced grant/rule. Confirm the exact baseline diff and dependency conditions before use.
- Do not automatically add permissions back, update shared policy versions, alter account-wide settings, modify trust policies, delete cloud identities/resources, create credentials, disable security tooling, modify organization controls, or restore unrelated changes. Such cases receive actionable manual recommendations only. Verify no workload interface is attached before security group remediation; fail closed if that check cannot be performed.
- If there is any potential to remove required legitimate privileges, mark manual-only unless known lab baseline and reviewed test cases confirm the exact rollback. Preserve safe approved state; never derive arbitrary least-privilege policy from incomplete audit history.
- Track apply response and read-back separately. If timeout or partial failure means outcome is unknown, re-read rather than retry blindly. Idempotency: repeated approved plan must become no-op or require a new review, not duplicate action.
- Verification after apply requires successful fresh read and relevant rule re-evaluation. Use bounded retry for eventual consistency. If still inconsistent, show failed/unverified. Do not mark fixed just because an API returned success.
- For selected IAM demo cases, run IAM policy simulation against clearly scoped required/forbidden actions, resources and explicit contexts using SimulateCustomPolicy or appropriately authorized simulator calls if available. Record allowed/denied decision and limitations. Simulation is not equivalent to full live authorization or production workload success.
- Maintain auditable plan, approval, result, verification, and error history; store snapshots/relevant events. Sanitize logs/exports. Never send raw audit records to third-party services.

The offline test suite must prove that guardrail failures result in **zero mutation calls**.

---

## 11. CLI and local dashboard

Implement all commands in a real installed `clouddrift` CLI, with consistent help, config handling, machine-readable outputs, and documented exit codes. Suggested command contract (adapt names if needed and keep documentation in sync):

```bash
clouddrift auth check --profile <your-profile>
clouddrift scan --config config/local.yaml
clouddrift baseline create --scan-id <real-scan-id>
clouddrift baseline approve --baseline-id <real-draft-id>
clouddrift findings list
clouddrift investigate --finding-id <real-finding-id>
clouddrift remediate plan --finding-id <real-finding-id>
clouddrift remediate apply --plan-id <real-plan-id>
clouddrift verify --plan-id <real-plan-id>
clouddrift report export --scan-id <real-scan-id> --format json
clouddrift report export --scan-id <real-scan-id> --format markdown
clouddrift dashboard
clouddrift demo --fixtures
```

Use actual returned IDs, not the illustrative placeholder strings. Document options and confirmations exactly as implemented. A CI scan mode can use fixtures or an explicitly configured authorized read-only profile. CI must not require live AWS credentials.

Dashboard pages:

1. Overview — live/fixture mode, account/scan scope and credential/coverage status, actual resource counts, severity counts, findings by type, baseline age, scan history.
2. Resource Inventory — search, filter account/Region/resource type, tags, config, collection errors, baseline state.
3. Drift Findings — filters, target, rule, severity, reason, before/after diff, status, confidence, dates.
4. Investigation — related CloudTrail events, candidate/evidence match details, chronological history, pending/unknown reasons.
5. Remediation — plan preview, blocked reasons, approval history, result and fresh verification; default read-only.
6. Reports — JSON/Markdown export to safe local paths and history.

Design a professional security console using neutral colors, restrained severity colors, functional tables, accessible contrast, clear empty/loading/error states, responsive layout, and no decorative filler. No fake charts or invented counts. Derive every displayed metric from database queries/current scan scope; dates and statuses reflect actual data. Do not mix fixtures with live collection in the same database or view. A persistent obvious DEMO/FIXTURE badge must appear on demo mode; real mode must never silently fall back to fixtures. Avoid showing raw credential strings or unsanitized CloudTrail payloads. Bind UI to local loopback.

---

## 12. Free-cost-first AWS lab

Create a separate Terraform module with configurable names, prefix, tags, Region, CIDR and account guard; unique resource IDs derived from Terraform outputs/AWS. The planned demo resources are isolated lab roles with no usable trust/assumption path (validated before apply; do not accidentally create a role assumable by a broad principal or service), limited baseline policies, and an isolated custom VPC/security group with no active network interfaces or workloads. No EC2 instances, public IPs, internet-facing endpoints, S3 data, NAT gateways or managed databases. The scanner need not depend on the lab module; it must discover other permitted resources dynamically.

Supply readable Terraform plan/preview instructions, variables, expected cost scope, cleanup instructions, and a least-privilege scanner policy plus a separate lab remediator policy example with explained resource conditions where AWS supports them. Verify IAM and EC2 action authorization compatibility with current AWS docs; some read APIs require Resource "*" and unsupported tag conditions cannot be assumed effective for every action. Never instruct the user to give the application full AdministratorAccess as the normal workflow. Use temporary credentials and MFA where applicable. Keep Terraform state out of Git; do not output credentials.

No automatic AWS apply or destroy. User explicitly runs reviewed commands in their own sandbox. Simulate unsafe policy changes locally first; if a real cloud change is necessary for the audit demo, only use non-assumable isolated roles and unattached test security groups, with operator confirmation and a cleanup plan. Never enable public access or establish a route to a workload. For live tests, require an explicit opt-in and verify expected sandbox account and resource scope before any API write.

Use standard IAM, CloudTrail Event History, and basic no-additional-charge Access Analyzer validation if needed. VPC/security groups can be modeled without launching billable connectivity components; verify current service prices and account plan. Avoid CloudTrail Lake, new trails with S3 storage, GuardDuty, Security Hub, paid Access Analyzer internal/unused/custom checks, VPC network/reachability analyzers, NAT, IPAM, public IPv4, EC2, EKS, RDS and any unexpected billable AWS resources. Billing budgets/alerts are useful but are not a real-time spending cap. Document checks of billing, existing AWS account type, and cleanup. Target zero project-related charges, never promise universal zero billing.

---

## 13. Testing and quality gates

Write tests while implementing. Do not report fake tests, coverage, costs or benchmarks. Use pytest plus botocore Stubber and deterministic fixtures rather than calling AWS from automated tests. Optional authorized live tests use a distinct marker, explicit opt-in and a safe sandbox. Fixtures must be realistic and anonymized, clearly labeled, not hardcoded production output.

Minimum test cases:

- Different account IDs, partitions, profile names, generated role names, SG IDs, Region subsets and same-named resources; no code changes required.
- Empty AWS account, zero findings, large paginated responses, duplicate documents, retry/throttling, expired credentials, AccessDenied and partial inventory.
- JSON canonicalization; reordered equivalent fields/lists and scalar/list forms; URL-encoded policy, explicit Deny and complex conditions; actual permission drift vs unsupported semantics.
- Newly added/removed policy attachment, changed default managed version, role trust change, boundary and user-group change; baseline scope mismatch and missing data.
- IPv4/IPv6 all-source rules, SSH/RDP range matching, protocol all, direction, close/reopened or equivalent recreated network rule, default SG exclusion.
- Baseline missing/draft/approved/revised/deprecated, incomplete baseline refusal, stable hashes, resource disappearance only with complete coverage.
- CloudTrail nested JSON, malformed events, failed actions, missing or late events, ambiguous actor/target matches, session identities, regional lookup and deduplication.
- Severity override and custom rule schema validation, expired exemption, unsupported field result unknown, persistent finding deduplication/resolution.
- Remediation blocked for wrong account, absent allowlist, protected role, non-lab target, attached SG, read errors, stale plan, expired approval, unconfirmed apply and newly changed state. Assert zero writes in every blocked case.
- Successful approved removal, idempotent repeat, API failure, uncertain response, delayed readback, verification failure and partial re-scan.
- Report generation, schema-versioned JSON, redaction of credentials/identifiers, evidence manifest hash checks, no unsafe output paths, separate demo/live stores, dashboard smoke test and empty/error states.
- At least one end-to-end offline workflow from fixture collection through approved baseline, drift, correlated event, plan, mocked authorized verification and exported evidence. Verify the demo never invokes live AWS.

Quality gates: install in fresh virtual environment, lint/format, pytest with coverage (set a useful target such as 80% for core logic; report actual results and untested modules), type checking where practical, CLI smoke tests, Terraform fmt/validate (init if allowed, no apply), dashboard startup and interactive sanity checks, CI green if actually run. No hidden credential dependency. Every dependency should be justified and compatible. If a test fails, fix the underlying issue; never skip or weaken it merely to claim success.

---

## 14. Reporting, evidence and README

Generate reports from real records. Each report includes account/scope (redacted if requested), scan ID, baseline revision, collection coverage/errors, timestamps, rule versions, observed vs expected security values, risk and reasoning, event attribution and confidence, remediation plan/outcome, verification status and limitations. Export canonical JSON and readable Markdown. Include SHA-256 manifest over exported evidence files for integrity checking; describe it as tamper-evident only if the manifest is independently trusted, not proof of legal authenticity or identity. No claim of chain of custody unless implemented.

Redact access keys, tokens, credentials, secret values and sensitive request details by default. Public-safe export mode anonymizes identifiers, IPs, principal names and other account-specific metadata consistently. Never commit raw cloud data, local DB files, credentials, state files or private evidence. Create .gitignore and redact test fixtures. No generated screenshots claiming real AWS tests unless actually captured from the authorized run.

README must explain:

- Problem and unique contribution compared with Terraform drift detection and stock scanners.
- Architecture diagram (Mermaid acceptable), supported AWS types and explicit unsupported areas.
- Quick start from clean clone for Windows PowerShell and macOS/Linux; AWS CLI profile login, expected-account setup and safe credential flow.
- Configuration schema, dynamic discovery, Region/profile selection, rules and exclusions, sample workflow and CLI usage.
- Offline fixture demo vs real authorized AWS demo; clearly identify which screenshots/data are fixtures.
- Terraform plan/review/apply/cleanup instructions and cloud cost assumptions.
- Read-only scan permission example and tightly scoped lab-only write permission example.
- Threat model: sensitive data, permission leakage, wrong-account targeting, stale plans, log delays, race conditions, trust boundaries, denial-of-service from repeated scans.
- How detection, confidence, severity and verified remediation work, known gaps and simulator limitations.
- Actual test commands/results, real benchmark procedure and measured results if performed, license, contribution/extension guide, cleanup and troubleshooting.

Include a short demo script: approved baseline → deliberate safe lab change or clearly labeled fixture change → detect → investigate → preview → approve → re-scan → verify → report. Do not invent measurements or promise job outcomes. In the README, describe the educational prototype honestly.

---

## 15. Seven-day execution plan

Day 1: repository, configuration/models, SQLite migrations, exceptions, authentication and dynamic discovery, paginated IAM/SG collectors; safe Terraform plan.

Day 2: snapshot normalization, baseline lifecycle and comparisons, security rule registry, core unit tests.

Day 3: CloudTrail client, regional/global lookup strategy, bounded retrieval, correlation and incident history, tests.

Day 4: remediation planner, approval and guardrails, narrow explicit write handlers and fresh verification, failure/rollback tests.

Day 5: end-to-end CLI, report generation, evidence redaction/hashes, real-lab smoke test only with explicit operator authorization and access.

Day 6: Streamlit UI, data filters, diff and investigation pages, smoke tests, CI, dependency/quality checks.

Day 7: usability and reproducibility fixes, README/architecture/threat model/runbook, cleanup instructions, verified demo. If time is tight, keep fully working IAM + report/CLI as fallback and record unfinished SG/UI features honestly; do not present partially implemented scope as complete. Prioritize the required version and explicit known limitations over adding S3 or more services.

---

## 16. Release acceptance checklist (Codex must execute, not merely list)

- [ ] Core code installed successfully; actual CLI help and commands work.
- [ ] Dynamic resources from distinct fixture accounts/Regions/names are detected without source edits.
- [ ] All supported AWS resources are paginated and queried within authorized scopes; global entities collected once; coverage/errors visible.
- [ ] No account-specific hardcoded IDs, fake AWS findings, fabricated actors, credentials, counts, or timestamps outside fixtures.
- [ ] Baseline revision lifecycle and complete-scope diff work; incomplete scans cannot report false deletions or successful verification.
- [ ] Rules configurable; security findings contain real evidence and honest contextual severity.
- [ ] CloudTrail correlation works, preserves uncertainty and handles delays, errors, and failed events.
- [ ] Default scans cause no mutations; remediation enforces account/scope, resource eligibility, explicit approval and stale-state protection.
- [ ] Verification checks live/mock readback separate from API write result.
- [ ] JSON and Markdown reports reflect database records, coverage and limitations; exports are sanitized.
- [ ] Demo offline with persistent DEMO label; live mode never silently uses fixture data.
- [ ] Dashboard starts, filters and views work, shows actual data and meaningful errors.
- [ ] Automated tests/lint/format pass; actual counts and coverage reported.
- [ ] Terraform is validated; live apply/destroy never done without explicit operator confirmation.
- [ ] README complete with accurate commands; fresh-clone setup and cleanup documented.
- [ ] Repository contains no secrets, sensitive cloud evidence, Terraform state or private identifiers.

When done, provide a concise completion summary with actual files built, tested functionality, command results, unresolved limitations, exact next steps for user to run on their own AWS sandbox, and what was not tested due to absent credentials or permissions. Never claim actual live AWS testing unless it was really executed and verified. If a blocker remains, surface it and deliver the maximum complete tested offline implementation rather than faking a success.

---

## 17. Official technical references (check current docs before implementation)

- Boto3 IAM inventory/pagination: <https://docs.aws.amazon.com/boto3/latest/reference/services/iam/client/get_account_authorization_details.html>
- IAM paginator: <https://docs.aws.amazon.com/boto3/latest/reference/services/iam/paginator/GetAccountAuthorizationDetails.html>
- Boto3 Region discovery: <https://docs.aws.amazon.com/boto3/latest/reference/services/ec2/client/describe_regions.html>
- Boto3 security group rules paginator: <https://docs.aws.amazon.com/boto3/latest/reference/services/ec2/paginator/DescribeSecurityGroupRules.html>
- CloudTrail LookupEvents (retention, pagination, throttling): <https://docs.aws.amazon.com/boto3/latest/reference/services/cloudtrail/client/lookup_events.html>
- CloudTrail concepts / global service events: <https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-concepts.html>
- CloudTrail Event History: <https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html>
- CloudTrail pricing: <https://aws.amazon.com/cloudtrail/pricing/>
- IAM authorization evaluation logic: <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html>
- IAM policy simulator and limitations: <https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html>
- IAM Access Analyzer pricing: <https://aws.amazon.com/iam/access-analyzer/pricing/>
- IAM best practices: <https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html>
- VPC pricing and design: <https://docs.aws.amazon.com/vpc/latest/userguide/what-is-amazon-vpc.html>
- Terraform resource drift: <https://developer.hashicorp.com/terraform/tutorials/state/resource-drift>
- AWS incident response playbook guidance: <https://docs.aws.amazon.com/wellarchitected/latest/framework/sec10-bp03.html>

End of build brief. Begin implementation now in the project directory; do not merely paraphrase this document.
