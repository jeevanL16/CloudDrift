# Threat model

| Trust boundary | Failure mode | Control and limitation |
| --- | --- | --- |
| Credentials and routing | Wrong account, root credentials, custom endpoints | STS account and partition checks, scoped temporary profiles, and configured SDK endpoint overrides disabled. Protect the local AWS config and trusted certificate settings. |
| Inventory | Partial reads look like deletions | Per-segment coverage, targeted Region discovery, SG API cross-check and credential-aware baseline comparisons. AWS APIs remain eventually consistent. |
| Audit evidence | Delays, ambiguous sessions, failed attempts | Typed request targets, event categories, time bounds, explicit confidence and separate API success status. |
| Mutation | Wrong resource, stale approval or competing writes | Dedicated identity, exact ARN, lab isolation, protected targets, approvals, fresh digest and durable target claim. AWS has no general atomic compare-and-swap. |
| Storage | Local tampering or private data disclosure | Mode-specific SQLite, local ACLs, loopback-only UI and XSRF protection. Local database writers are inside the trust boundary. |
| Sharing | Credentials or identifying metadata in exports | Allowlisted CloudTrail fields, redaction and per-export public pseudonyms. Review bundles before sharing them. |
| Availability | Repeated scans and API throttling | Bounded timeouts, retries, rate and page limits, and explicit partial results. Independent data directories and AWS tools do not share the limiter. |

The SHA-256 manifest detects modifications when checked against a trusted copy. The local dashboard is intended for one operator. Anyone with access to the loopback application can view its records and request read operations.

