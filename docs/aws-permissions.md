# AWS credentials and permissions

Use IAM Identity Center, an authorized assume-role profile, or another temporary SDK provider. AWS documents that STS GetCallerIdentity does not require an explicit allow. [STS identity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)

For a named profile configured by `aws login`, CloudDrift uses Boto3's login credential provider. Install the project dependencies to include the compatible AWS Common Runtime (CRT), then run `clouddrift auth check --profile clouddrift`. If your session expires, sign in again with `aws login --profile clouddrift` using a scoped IAM identity. [Boto3 login credentials](https://docs.aws.amazon.com/boto3/latest/guide/credentials.html#login-with-console-credentials)

## Scanner

Use [scanner-policy.json](../config/scanner-policy.json) for supported inventory and Event History. Account-level IAM inventory and the EC2 Describe and CloudTrail Lookup operations in this workflow require wildcard resource scope. Managed-policy reference reads can be narrowed to authorized policy ARNs. An unavailable policy reference makes the IAM segment incomplete. EC2 Region conditions may be added where they match bootstrap and selected scope. [IAM actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iam.html), [EC2 actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html), [CloudTrail actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscloudtrail.html)

Review both direct and inherited grants on a dedicated scanner identity. The inventory APIs and existing Event History require no IAM write or policy-simulation permissions. STS caller identity requires no inline allow. Keep credential management separate from the scanner's inventory permissions. [STS GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)

CloudDrift discovers roles through paginated `iam:GetAccountAuthorizationDetails`. The scanner policy leaves `iam:ListRoles` outside its scope. To verify role discovery using the scoped profile, run the same IAM API with the role filter. [IAM GetAccountAuthorizationDetails](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetAccountAuthorizationDetails.html)

```powershell
aws iam get-account-authorization-details --filter Role --query 'RoleDetailList[].RoleName' --profile clouddrift-scanner
```

## Lab remediator

Retrieve `terraform output -raw remediator_policy` after authorized provisioning. IAM role reads and DeleteRolePolicy are scoped to the exact role ARN. The application separately checks the allowed policy name. EC2 Describe uses wildcard resource with a Region condition. Revoke permissions use the exact group ARN, Region, VPC and resource tag. The application independently checks account, VPC and workload attachment. [IAM actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iam.html), [EC2 actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html)

For an IAM-only rollback, use the IAM statements from the rendered policy and omit `ReadLabNetwork` and `RevokeExactGroupRules`. The only Allow that changes AWS state is `iam:DeleteRolePolicy` under the exact boundary and lab-tag conditions. AWS authorizes this action at role scope. CloudDrift's allowlist and hash-bound preview enforce the exact inline policy name. [IAM authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iam.html)

The lab role uses an administrator-owned managed policy as its deny-all permissions boundary. Both write identities can read the exact boundary document and have explicit denies on boundary changes and trust edits. The controlled lab grants egress rollback and omits optional policy simulation. The [controlled lab runbook](controlled-lab.md) supplies the separate provisioning permissions and short-lived egress drill grant. [IAM permissions boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)

