# Verified lab remediation

Cloud writes start disabled. Configure the `lab` section of local YAML using `terraform output -json lab_scope`. Copy the output's `expected_account`, `tag_key`, `tag_value`, `role_path` and `targets` fields. Set `profile` to a separate remediation identity and `bootstrap_region` if needed. Start with `enabled: false`. Use `protected` glob patterns for administrator, break-glass, production and shared resources. Limit exact ARNs to the isolated Terraform resources.

The live IAM handler removes one allowlisted unexpected inline policy on a tagged role under the approved path with no instance profile. It checks the exact deny-only trust, the target's `permissions_boundary_arn` supplied by `lab_scope`, and the administrator boundary's default deny-all document. This rollback changes a policy document and preserves the role's effective denial of access. IAM uses an application preview. The EC2 handler revokes one exact unexpected rule ID from a tagged non-default group in the designated tagged VPC with no attached interfaces. EC2 uses native DryRun before the write. Managed associations, shared policies, trust edits, boundary changes, identity deletion and restoration of permissions require manual review. [IAM DeleteRolePolicy](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteRolePolicy.html) · [EC2 RevokeSecurityGroupEgress](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RevokeSecurityGroupEgress.html)

Use an actual finding ID in `$FindingId` to generate a preview from PowerShell.

```powershell
$plan = clouddrift remediate plan --finding-id $FindingId --config config/local.yaml | ConvertFrom-Json
$plan | ConvertTo-Json -Depth 20
```

Review the target, exact removal, eligibility, expiry and effect. After explicitly authorizing the reviewed write, enable lab writes locally and apply with the exact approved hash.

```powershell
clouddrift remediate approve --plan-id $plan.id --confirm $plan.hash --operator $env:USERNAME --reason 'Reviewed exact isolated lab rollback' --config config/local.yaml
clouddrift remediate apply --plan-id $plan.id --confirm $plan.hash --config config/local.yaml
clouddrift scan --config config/local.yaml
clouddrift verify --plan-id $plan.id --config config/local.yaml
```

An approval is tied to one drift occurrence. If a complete scan resolves the finding and the same configuration change later reappears, create and approve a new preview. An AWS timeout is recorded as uncertain. The app takes fresh reads and evaluates the rule without repeating the write. Verification can be invoked again after read permissions recover. A durable target claim prevents competing app executions. If execution was interrupted or read-back remains unverified, inspect the journal and reconcile the current AWS state before starting another change. AWS clients outside the app can change state after the final read.

Optional `simulations` entries require explicit `action`, `resource` and `expected` (`allowed`, `implicitDeny` or `explicitDeny`). Set `context` to a map from IAM key name to a pair with the context type and a list of string values. The simulator receives the boundary document when the role has one. For the deny-all lab, both a retained action and the removed action have expected decision `explicitDeny`. Results include decision and missing context. Resource policies, sessions, SCPs and workload behavior require separate evidence. [Simulator limitations](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html)

