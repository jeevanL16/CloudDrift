# AWS credentials and permissions

Use IAM Identity Center, an authorized assume-role profile, or another temporary SDK provider. AWS documents that STS GetCallerIdentity does not require an explicit allow. [STS identity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)

For a named profile configured by `aws login`, CloudDrift uses Boto3's login credential provider. Install the project dependencies to include the compatible AWS Common Runtime (CRT), then run `clouddrift auth check --profile clouddrift`. If your session expires, sign in again with `aws login --profile clouddrift` using a scoped IAM identity. [Boto3 login credentials](https://docs.aws.amazon.com/boto3/latest/guide/credentials.html#login-with-console-credentials)

## Scanner

Use [scanner-policy.json](../config/scanner-policy.json) for supported inventory and Event History. Account-level IAM inventory and the EC2 Describe and CloudTrail Lookup operations in this workflow require wildcard resource scope. Managed-policy reference reads can be narrowed to authorized policy ARNs. An unavailable policy reference makes the IAM segment incomplete. EC2 Region conditions may be added where they match bootstrap and selected scope. [IAM actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iam.html), [EC2 actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html), [CloudTrail actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscloudtrail.html)

## Lab remediator

Retrieve `terraform output -raw remediator_policy` after authorized provisioning. IAM role reads and DeleteRolePolicy are scoped to the exact role ARN. The application separately checks the allowed policy name. EC2 Describe uses wildcard resource with a Region condition. Revoke permissions use the exact group ARN, Region, VPC and resource tag. The application independently checks account, VPC and workload attachment. [IAM actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iam.html), [EC2 actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html)

The lab role uses an administrator-owned managed policy as its deny-all permissions boundary. Both write identities can read the exact boundary document and have explicit denies on boundary changes and trust edits. The controlled lab grants egress rollback and omits optional policy simulation. The [controlled lab runbook](controlled-lab.md) supplies the separate provisioning permissions and short-lived egress drill grant. [IAM permissions boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)

