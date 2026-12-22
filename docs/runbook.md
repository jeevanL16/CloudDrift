# Operator runbook

## Offline demonstration

1. Run `clouddrift demo --fixtures`. It prints the initial and drift scan IDs, approved revision, rollback results, follow-up scan and both evidence bundles.
2. Run `clouddrift --mode fixture dashboard` and select the drift scan. Review the IAM and SG differences, investigation and recorded verification. Select the follow-up scan to review resolved findings.
3. Pass a bundle path to `clouddrift report check --folder`. For a public-safe bundle, run `clouddrift --mode fixture report export --format markdown --public --scan-id` with the returned drift scan ID.

## Authorized live workflow

1. Check scope with STS, scan inventory and explicitly approve a reviewed complete baseline.
2. If the sandbox owner approves an intentional change, use an explicitly reviewed narrow read-only policy addition on the deny-only lab role, under the output-configured policy name. Keep the VPC and group unattached. Use fixtures for broad-source network changes.
3. Scan again, select a finding and investigate its CloudTrail Event History. Check event target and success, observation window, coverage and alternatives. Repeat later if history is delayed. [AWS Event History](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)
4. Preview, review and approve one exact rollback. Apply it with the separate lab identity, re-scan and verify. Export the drift scan after read-back to capture outcome and evidence. [Remediation](remediation.md)
5. Review and destroy authorized Terraform resources with the provisioning profile. [Lab teardown](../terraform/lab/README.md)

| Symptom | Action |
| --- | --- |
| Missing or expired profile | Check AWS CLI locally and refresh SSO login. |
| Wrong account or partition | Correct the profile or bootstrap Region and rerun auth check. |
| AccessDenied or inconsistent collection | Review the scoped permissions and retry. Narrow the scope if it satisfies your review goal. |
| Missing baseline scope | Supply the exact scope hash from `scan` or `scans`. |
| Unknown attribution | Check lookup Region, dates and page cap, and retry after publication delay. |
| Blocked or stale preview | Review the recorded reason and scan fresh state before making another preview. |
| Unverified execution | Read the API outcome and verification records. Correct access and repeat verification without resending the mutation. |
| Dashboard port unavailable | Use `dashboard --port 8502` and open the displayed loopback URL. |

Save `baseline show` output privately to move a snapshot. Load it with `baseline import --file`, then review and approve the new draft. Imports support comparison. Lab writes require an observed approved baseline.

To benchmark, record Python version, OS, CPU, data size, Regions, repetitions and elapsed time. Separate fixture timing from AWS API latency. On Windows use `Measure-Command { clouddrift demo --fixtures }`. On macOS/Linux use `time clouddrift demo --fixtures`. Choose a fresh data directory each time when comparing cold runs.

