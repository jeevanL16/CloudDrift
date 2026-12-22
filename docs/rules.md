# Detection and uncertainty

| Rule | Evidence |
| --- | --- |
| CD-IAM-001 | Broad Allow selectors and policy qualifiers |
| CD-IAM-002 | Broadened supported action or resource patterns |
| CD-IAM-003 | Changed trust principals, restrictions or removed trust Deny |
| CD-IAM-004 | Newly introduced inline policy or attached policy association |
| CD-IAM-005 | Boundary removal, replacement or changed default document |
| CD-IAM-006 | Managed policy default version or document changed |
| CD-IAM-007 | User group membership changed |
| CD-SG-001 | Broad-source ingress intersects configured sensitive ports |
| CD-SG-002 | Broad-source ingress spans all protocols or a large port range |
| CD-SG-003 | Added or removed semantic network rules |
| CD-BASE-001 | Resource addition, removal, absent baseline or incomplete scope |

Posture checks run independently. Baseline comparisons require complete comparable segments. Broad unqualified Allow defaults to critical. Conditions, boundaries and explicit denies qualify the result. Unsupported selectors and ambiguous trust changes require review. IAM authorization also depends on session policies, resource policies and organizational controls. Broad network rules represent configured scope. Live reachability also depends on routing and workloads. [IAM evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)

Set `rules: rules.yaml` in local config to load the example overrides. An override can set `enabled`, `severity_override`, `version`, `description`, `guidance`, `kinds` or `parameters`. Parameters include `sensitive_ports`, `cidrs`, `range_threshold`, `policy_categories` (`aws`, `customer`, `inline`) and `protected` ARN patterns. Exemptions require a `target` ARN pattern, a `reason`, and an `expires` timestamp with timezone. Exempt observations stay visible and cannot authorize rollback.

An observed network CIDR matches when it includes a configured CIDR of the same family. Equivalent rule recreation preserves semantic identity. Operational IDs are retained for exact rollback.

