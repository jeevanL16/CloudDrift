# Architecture

The CLI and dashboard call the same application services. AWS adapters resolve credentials, discover scope and return typed resources with explicit coverage. The principal returned by STS is recorded for each collection segment. The scan engine keys observations by partition, account, resource type, Region and stable AWS ID. IAM uses one global segment per account. EC2 uses one segment per selected Region. A failed or inconsistent read marks its segment incomplete.

SQLite transactions persist versioned JSON records under scoped indexes. Baselines keep the snapshot hash, schema and normalizer version, approval time, operator and rationale. Approve a new revision to deprecate the previous one for the same scope. Imported snapshots enter as drafts and require compatible normalized data. Lab rollback requires an approved observed snapshot. Changes compare complete compatible segments. Resolution requires a complete comparable scan. The finding ID hashes the rule, resource key, scope and relevant evidence. Scan records preserve historical findings.

CloudTrail investigation filters by event source, normalizes event-specific fields and stores sanitized details. The throttle is shared by the tenant and Region within the same data directory. Candidate matching checks account, Region or global service, target, observed interval and expected change. Delayed or incomplete retrieval can be retried without mutating cloud state.

Commercial IAM global events are recorded in US East (N. Virginia). CloudDrift derives the lookup Region from the SDK IAM endpoint metadata for each partition. Specify `iam_event_regions` when the route is missing or needs an operator-verified override. EC2 events use the resource Region. Lookup retries and pagination share an account and Region limiter. Cached events can still be displayed when a fresh lookup is incomplete. [CloudTrail global event behavior](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-concepts.html), [LookupEvents limits](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html)

The lab write adapter uses a separate profile. The local journal durably records an execution claim before the exact write. The verifier reads fresh state under the same guardrails and evaluates the applicable rules independently of the response. Reports bundle canonical JSON or Markdown and a SHA-256 evidence manifest.

## Browser console

The Vite production build in `web/dist` contains React, TypeScript, locally bundled Inter and JetBrains Mono, and the CloudDrift design tokens and iconography. `clouddrift dashboard` serves it on `127.0.0.1` from the Python standard-library HTTP server. The browser navigates via the History API. The scan, scope, Region, filters and selected observations are addressable in the URL. Local storage holds theme, sidebar and column preferences. The Streamlit interface remains available with `dashboard --legacy`.

`console.py` adapts the Store and application services without introducing a second inventory or remediation engine. Saved scans and attribution are joined by scan ID. The adapter masks account labels, sanitizes data through the report redactor, and checks that downloads stay in the export directory. The relationship map groups observations by account and Region. Its child nodes come from recorded IAM policy attachments, inline policies, boundaries, security-group rules and VPC references. The map does not infer effective permissions, network reachability or attack paths.

The adapter validates the local host and accepts state-changing HTTP requests only with the same origin, a console header and bounded JSON. Operations cover read-only AWS collection and investigation, a fresh rollback preview, local baseline drafts and approvals, and evidence export. AWS execution and rollback approval remain CLI workflows. Browser artifact checks use the existing manifest verifier. The console runs without remote telemetry or third-party resources. [Fixture walkthrough](demo-walkthrough.md)

The scan button shows an in-progress status while the Python call runs. Per-API progress is unavailable. A historical observation is always labeled as stored AWS data or fixture data. Partial coverage stays visible in the application shell and coverage records.

## Extension

Add service adapters to the collector registry and register resource types in the model. Adapters should implement stable identity, deterministic configuration, pagination, timeouts and precise error coverage. Add typed evaluators to the allowlisted rule registry and document the evidence and limitations. Include fixture and Stubber tests for reordering, missing and inconsistent data, deletion and credential changes. For a persisted representation change, introduce a migration and update the schema or normalizer version.

