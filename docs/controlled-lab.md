# Controlled AWS lab approval plan

The proposed lab uses `ap-south-1`, a unique `clouddrift-<UTC timestamp>` prefix, and the private CIDR `10.72.0.0/24` in the account you explicitly approve. Use a fresh local Terraform state and a separate CloudDrift database for this run. The resource table is based on the repository's mocked Terraform plan. The account-specific saved plan is the approval artifact for provisioning.

Local verification used Terraform 1.17.3 with AWS provider 6.16.0. Formatting, validation and the mocked plan test passed. The plan showed four creates, zero updates and zero deletes. The scoped operator policies still need confirmation against the approved account's authorization controls.

| Terraform resource | Proposed configuration | Estimated AWS charge |
| --- | --- | --- |
| `aws_iam_role.lab` | One role named `<prefix>-isolated` under `/clouddrift-lab/`. Trust contains one account Deny and zero grants. The role has zero instance profiles and managed attachments and requires the exact administrator-owned deny-all permissions boundary. | $0 |
| `aws_iam_role_policy.baseline` | One inline policy named `<prefix>-baseline-read` permitting only `iam:GetRole` on the lab role ARN. | $0 |
| `aws_vpc.lab` | One new non-default IPv4 VPC. It contains a main route table with only a local route, a default network ACL and a default security group created by AWS. It has zero subnets, network interfaces, gateways, endpoints or public addresses. DNS support, DNS hostnames and IPv6 are off. | $0 |
| `aws_security_group.lab` | One tagged, unattached custom security group named `<prefix>-isolated`. Terraform removes the EC2 API's initial default egress rule. The approved baseline has zero ingress and egress rules on this custom group. | $0 |

**Estimated incremental total is USD $0** for the listed resources, standard IAM/STS, and existing CloudTrail regional management Event History. The estimate excludes existing account activity. This plan creates no trail, event data store, workload, public IP, NAT gateway, or other metered network component. [IAM pricing](https://docs.aws.amazon.com/IAM/latest/UserGuide/introduction.html#intro-cost) · [VPC pricing](https://aws.amazon.com/vpc/pricing/) · [VPC user guide](https://docs.aws.amazon.com/vpc/latest/userguide/what-is-amazon-vpc.html) · [CloudTrail pricing](https://aws.amazon.com/cloudtrail/pricing/)

## Identities and permissions

| Profile | Scope |
| --- | --- |
| `clouddrift` | Keep the existing scanner identity and permissions. It reads IAM inventory, regional security groups, and CloudTrail Event History. |
| `clouddrift-provision` | Use a distinct temporary identity with the rendered [provisioner policy](../terraform/lab/provisioner-policy.json.tmpl). Its IAM writes require one exact role ARN. EC2 writes require the approved account, Region, and unique lab tag. EC2 tagging is limited to creation. Terraform requires the scoped egress revoke to remove the custom group's automatic default rule. |
| `clouddrift-remediate` | Use a distinct temporary identity with the `remediator_policy` output after the exact IDs exist. It reads the exact IAM role and uses regional read APIs for network safety checks. Writes are `iam:DeleteRolePolicy` on the exact tagged role and `ec2:RevokeSecurityGroupEgress` on the exact tagged group and VPC. |

Have the account's access owner issue temporary identities through the approved access mechanism. Reserve the deny-only lab role for the drift exercise. Use dedicated operator sessions with only the listed grants. Regional EC2 list reads use wildcard resource scope, and `DescribeVpcAttribute` uses the tagged VPC scope. IAM inline role policies have no separate resource ARN for `DeleteRolePolicy`. CloudDrift checks the exact policy name and its absence from the approved baseline before removal. [IAM action reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iam.html) · [EC2 action reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html)

### Administrator-owned boundary

The sandbox administrator owns the customer-managed deny-all boundary. Set Terraform's `permissions_boundary_arn` input and render the provisioner policy using the exact ARN verified in AWS. The provisioner requires that ARN through `iam:PermissionsBoundary` for `CreateRole` and denies `CreateRole` and `PutRolePolicy` when the ARN is missing or different. Both operators have explicit denies on replacing or removing the role boundary, editing the trust, passing the role, and creating, deleting or changing the boundary policy or its versions. Do not give the operators administrative access through another identity. The reviewable plan contains four creates. The existing administrator policy is a separate prerequisite whose default version must be verified before any apply. [IAM condition keys](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iam.html) · [Permissions boundary evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)

Load the boundary ARN from the saved plan as shown below and inspect its default version and ownership before proceeding. For a sandbox without an administrator-owned deny-all policy, an approved, distinct, non-root administrator can create a dedicated policy using the following optional setup. Use the ARN returned by AWS for the Terraform input and policy rendering.

```powershell
$AdminProfile = Read-Host 'Existing non-root IAM administration profile'
$Admin = aws sts get-caller-identity --profile $AdminProfile --output json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $Admin.Account -ne $LabAccount -or $Admin.Arn -match ':root$') {
  throw 'Use the approved sandbox IAM administrator'
}
$BoundaryFile = (Resolve-Path -LiteralPath 'terraform/lab/deny-all-boundary.json').Path
# Run only after authorization to create the separate administrator policy.
$CreatedBoundary = aws iam create-policy --policy-name "$LabPrefix-deny-all" --path /clouddrift-boundaries/ `
  --policy-document "file://$BoundaryFile" --profile $AdminProfile --output json --no-cli-pager | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Verify policy ownership and contents before continuing' }
$BoundaryArn = $CreatedBoundary.Policy.Arn
```

Run the read-only preflight with the provisioner before applying or injecting drift. `$AdminProfile` is never used by CloudDrift or Terraform. If the default version differs or the document contains another statement or condition, stop. The exact trust is one account-scoped `Deny` on `sts:AssumeRole` with zero `Allow` statements. AWS can return the numeric account principal in its canonical account-ARN form.

```powershell
$BoundaryMeta = aws iam get-policy --policy-arn $BoundaryArn --profile clouddrift-provision --output json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $BoundaryMeta.Policy.Arn -ne $BoundaryArn) { throw 'Exact boundary is required' }
$BoundaryVersion = aws iam get-policy-version --policy-arn $BoundaryArn --version-id $BoundaryMeta.Policy.DefaultVersionId `
  --profile clouddrift-provision --output json | ConvertFrom-Json
$Doc = $BoundaryVersion.PolicyVersion.Document
$Statement = @($Doc.Statement)
$ActionFields = @($Statement[0].PSObject.Properties.Name | Where-Object { $_ -cne 'Sid' } | Sort-Object) -join ','
if ($LASTEXITCODE -ne 0 -or -not $BoundaryVersion.PolicyVersion.IsDefaultVersion -or
    $Doc.Version -ne '2012-10-17' -or @($Doc.PSObject.Properties).Count -ne 2 -or
    $Statement.Count -ne 1 -or $ActionFields -cne 'Action,Effect,Resource' -or
    $Statement[0].Effect -cne 'Deny' -or (@($Statement[0].Action) -join ',') -ne '*' -or
    (@($Statement[0].Resource) -join ',') -ne '*') { throw 'Boundary default policy must explicitly deny every action on every resource' }
```

### EC2 authorization review

| Actions | Supported scope and conditions used |
| --- | --- |
| `DescribeVpcs`, `DescribeSecurityGroups`, `DescribeSecurityGroupRules`, `DescribeNetworkAcls`, `DescribeRouteTables`, `DescribeSubnets`, `DescribeNetworkInterfaces`, `DescribeInternetGateways`, `DescribeVpcEndpoints` | `Resource: "*"` and `ec2:Region` for list reads. |
| `DescribeVpcAttribute`, `ModifyVpcAttribute`, `DeleteVpc` | VPC ARN scoped by account and Region, with `aws:ResourceTag/CloudDriftLab` and `ec2:Region`. The attribute read uses the VPC resource type separately from list reads. |
| `CreateVpc` | VPC ARN scoped by account and Region, with `aws:RequestTag/CloudDriftLab` and `ec2:Region`. |
| `CreateSecurityGroup` | New group ARN with the request tag and Region, plus a separate VPC authorization using the existing VPC tag and Region. |
| `CreateTags` | VPC and security group ARN patterns, the required request tag and permitted tag key, and `ec2:CreateAction` limited to `CreateVpc` and `CreateSecurityGroup`. |
| `DeleteSecurityGroup`, `RevokeSecurityGroupEgress`, `AuthorizeSecurityGroupEgress` | Security-group ARN and supported Region and resource-tag conditions. Drill and rollback permissions bind the exact group and add the `ec2:Vpc` condition. The reviewed drill command controls the private CIDR and port. CloudDrift validates the exact rule ID before revoke. |

[EC2 Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) · [Tag authorization on creation](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/supported-iam-actions-tagging.html)

### Create and configure the two operator profiles

The account access owner performs these steps after authorization to create operator access. Operator assignments are separate from the four Terraform lab resources. Start with the rendered `provisioner-policy.json` in the saved plan's parent run directory. Set up the remediator once `remediator-policy.json` has been exported from the approved lab deployment. Until then the exact VPC and group IDs are pending.

When working from an already saved plan, load its variables from the same run so its policy, account and prefix stay aligned.

```powershell
$Run = (Resolve-Path -LiteralPath (Read-Host 'Directory containing provisioner-policy.json')).Path
$Tf = Join-Path $Run 'terraform'
$PlanInputs = Get-Content -LiteralPath (Join-Path $Tf 'sandbox.tfvars.json') -Raw | ConvertFrom-Json
$LabAccount = $PlanInputs.expected_account
$LabRegion = $PlanInputs.region
$LabPrefix = $PlanInputs.prefix
$BoundaryArn = $PlanInputs.permissions_boundary_arn
```

**With an existing IAM Identity Center organization instance**

1. In **Multi-account permissions → Permission sets → Create permission set**, choose **Custom permission set**. Paste the rendered `provisioner-policy.json` under **Inline policy**, select a one-hour session, and give the permission set a unique name such as `CDProvision-<UTC timestamp>`. Leave other permission attachments empty.
2. In **AWS accounts**, select only the approved sandbox account and choose **Assign users or groups**. Assign the new permission set only to the designated provisioning operator. Repeat with a different permission set named `CDRemediate-<UTC timestamp>` using the exact `remediator-policy.json`, and assign it to the designated remediation operator. [Create permission sets](https://docs.aws.amazon.com/singlesignon/latest/userguide/howtocreatepermissionset.html) · [Assign account access](https://docs.aws.amazon.com/singlesignon/latest/userguide/assignusers.html)
3. Configure the CLI aliases in the corresponding operators' local sessions. At the wizard, enter the organization's SSO start URL and IAM Identity Center Region, keep the `sso:account:access` registration scope, and select the approved account and corresponding permission set. Set the default CLI Region to `ap-south-1`. The Identity Center Region can differ from the CLI Region. [AWS CLI Identity Center configuration](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html)

```powershell
aws configure sso --profile clouddrift-provision
aws sso login --profile clouddrift-provision
aws sts get-caller-identity --profile clouddrift-provision

# Once the account owner has assigned the exact-ID remediator policy:
aws configure sso --profile clouddrift-remediate
aws sso login --profile clouddrift-remediate
aws sts get-caller-identity --profile clouddrift-remediate
```

**With an existing IAM role administration path**

Use these PowerShell commands if the account uses federated or named IAM operators outside Identity Center. Set `$Run` to the directory containing the rendered provisioner policy and `$LabAccount` to the approved account from `terraform/sandbox.tfvars.json` in that directory. The administrator and operators use existing named, authenticated profiles. Enter the exact same-account IAM user ARN or IAM role ARN of the authorized operator as the trust principal. Use the underlying IAM role ARN for a federated operator. The approved operator source session must be entitled to assume its assigned new role. [IAM trust policies](https://aws.amazon.com/blogs/security/how-to-use-trust-policies-with-iam-roles/) · [CLI role profiles](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-role.html)

```powershell
$AdminProfile = Read-Host 'Existing non-root IAM administration profile'
$Admin = aws sts get-caller-identity --profile $AdminProfile --output json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $Admin.Account -ne $LabAccount -or $Admin.Arn -match ':root$') {
  throw 'Use the approved sandbox IAM administrator'
}

function New-LabOperatorRole($Name, $TrustedArn, $PolicyFile) {
  if ($TrustedArn -notmatch "^arn:aws:iam::${LabAccount}:(user|role)/[A-Za-z0-9+=,.@_/-]+$" -or
      -not (Test-Path -LiteralPath $PolicyFile -PathType Leaf)) {
    throw 'Use an exact same-account operator ARN and a rendered policy file'
  }
  $Trust = Join-Path $Run "$Name-trust.json"
  @{ Version = '2012-10-17'; Statement = @(@{
    Effect = 'Allow'; Principal = @{ AWS = $TrustedArn }; Action = 'sts:AssumeRole'
  }) } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Trust -Encoding ascii
  aws iam create-role --role-name $Name --path /clouddrift-operators/ --max-session-duration 3600 `
    --assume-role-policy-document "file://$Trust" --profile $AdminProfile --no-cli-pager
  if ($LASTEXITCODE -ne 0) { throw 'Operator role creation failed' }
  aws iam put-role-policy --role-name $Name --policy-name CloudDriftLabScope `
    --policy-document "file://$PolicyFile" --profile $AdminProfile --no-cli-pager
  if ($LASTEXITCODE -ne 0) { throw 'Operator role policy installation failed' }
}

$ProvisionRole = "$LabPrefix-provision"
New-LabOperatorRole $ProvisionRole (Read-Host 'Provisioning operator IAM ARN') (Join-Path $Run 'provisioner-policy.json')

# After an approved deployment has produced the resource IDs and remediator policy:
$RemediateRole = "$LabPrefix-remediate"
New-LabOperatorRole $RemediateRole (Read-Host 'Remediation operator IAM ARN') (Join-Path $Run 'remediator-policy.json')
```

Configure each profile in the corresponding operator's shell. For source profiles authenticated by `aws login`, the separate CLI session profile allows AWS CLI v2 to obtain the role credentials. The final profile uses the CLI as a credential process, which also works with the lab's pinned AWS provider. This configuration stores profile metadata, while the CLI manages the temporary credentials. The source profile must be distinct from `clouddrift` and from these aliases. [AWS CLI credential process](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sign-in.html#cli-configure-sign-in-credential-process)

```powershell
function Set-LabOperatorProfile($AliasName, $OperatorRole, $OperatorSource) {
  $SessionProfile = "$AliasName-session"
  $AwsPath = (Get-Command aws.exe -ErrorAction Stop).Source
  aws configure set role_arn "arn:aws:iam::${LabAccount}:role/clouddrift-operators/$OperatorRole" --profile $SessionProfile
  aws configure set source_profile $OperatorSource --profile $SessionProfile
  aws configure set region ap-south-1 --profile $SessionProfile
  aws configure set credential_process "`"$AwsPath`" configure export-credentials --profile $SessionProfile --format process" --profile $AliasName
  aws configure set region ap-south-1 --profile $AliasName
  aws sts get-caller-identity --profile $AliasName
  if ($LASTEXITCODE -ne 0) { throw 'Check the operator sign-in and role trust' }
}
Set-LabOperatorProfile 'clouddrift-provision' $ProvisionRole (Read-Host 'Existing provisioning operator source profile')
# After creating the remediation role and attaching its exact-ID policy:
Set-LabOperatorProfile 'clouddrift-remediate' $RemediateRole (Read-Host 'Existing remediation operator source profile')
```

Confirm that both STS results are in the approved account and identify the two distinct operator roles. Leave the scanner profile assigned to independent reads. For temporary access created via standalone IAM roles, separately approve removing each inline policy and deleting each operator role after lab cleanup. For Identity Center, remove each lab assignment through the access owner after cleanup.

## Prepare and review the saved Terraform plan

Run the PowerShell blocks from the repository root in one session. Preparation is local through rendering the provisioner policy. Use the exact account shown in your intended sandbox and keep the generated files private.

```powershell
$LabAccount = Read-Host 'Approved 12-digit AWS account ID'
if ($LabAccount -notmatch '^\d{12}$') { throw 'Enter a 12-digit account ID' }
$LabRegion = 'ap-south-1'
$LabPrefix = 'clouddrift-' + [DateTime]::UtcNow.ToString('yyyyMMddHHmmss')
$LabCidr = '10.72.0.0/24'
$BoundaryArn = Read-Host 'Verified administrator-owned deny-all boundary ARN'
if ($BoundaryArn -notmatch "^arn:aws:iam::${LabAccount}:policy/[A-Za-z0-9+=,.@_/-]+$") { throw 'Use the exact policy ARN in the sandbox account' }
$Run = Join-Path (Get-Location).Path ".clouddrift\$LabPrefix"
if (Test-Path -LiteralPath $Run) { throw 'Choose a fresh lab prefix' }
$Tf = Join-Path $Run 'terraform'
New-Item -ItemType Directory -Path $Tf -Force | Out-Null
Copy-Item -LiteralPath @('terraform/lab/main.tf','terraform/lab/outputs.tf',
  'terraform/lab/variables.tf','terraform/lab/versions.tf',
  'terraform/lab/.terraform.lock.hcl') -Destination $Tf

@{ expected_account = $LabAccount; region = $LabRegion; prefix = $LabPrefix; cidr = $LabCidr; permissions_boundary_arn = $BoundaryArn } |
  ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Tf 'sandbox.tfvars.json') -Encoding ascii
(Get-Content -LiteralPath 'terraform/lab/provisioner-policy.json.tmpl' -Raw).
  Replace('__ACCOUNT__', $LabAccount).Replace('__REGION__', $LabRegion).Replace('__PREFIX__', $LabPrefix).Replace('__BOUNDARY_ARN__', $BoundaryArn) |
  Set-Content -LiteralPath (Join-Path $Run 'provisioner-policy.json') -Encoding ascii

function AwsJson {
  $result = & aws @args --output json --no-cli-pager
  if ($LASTEXITCODE -ne 0) { throw 'AWS command failed. Inspect the error before proceeding.' }
  $result | ConvertFrom-Json
}
```

Once the authorized provisioner session is available, run the following read-only checks. The IAM role lookup must return `NoSuchEntity`, and both EC2 queries must return empty lists. The rendered provisioner policy allows `iam:GetRole` for the exact role name at the root path as well as the expected lab path. In live preflight, AWS evaluated the unused name at the root path. All role writes remain scoped to `/clouddrift-lab/`. Stop on any other error or collision. The access owner can select a different private CIDR if the selected network conflicts with sandbox addressing policy.

```powershell
$Scanner = AwsJson sts get-caller-identity --profile clouddrift
$Provisioner = AwsJson sts get-caller-identity --profile clouddrift-provision
if ($Scanner.Account -ne $LabAccount -or $Provisioner.Account -ne $LabAccount -or
    $Scanner.Arn -match ':root$' -or $Provisioner.Arn -match ':root$' -or
    ($Scanner.UserId -split ':')[0] -eq ($Provisioner.UserId -split ':')[0]) {
  throw 'Expected separate non-root scanner and provisioner principals in the approved account'
}
$Enabled = AwsJson ec2 describe-regions --region $LabRegion --profile clouddrift
if ($LabRegion -notin $Enabled.Regions.RegionName) { throw 'Region must already be enabled' }
$RoleName = "$LabPrefix-isolated"
$RoleLookup = & aws iam get-role --role-name $RoleName --profile clouddrift-provision --no-cli-pager 2>&1
if ($LASTEXITCODE -eq 0 -or ($RoleLookup | Out-String) -notmatch '\bNoSuchEntity\b') {
  $RoleLookup | Out-Host
  throw 'Expected NoSuchEntity for the proposed role name'
}
$VpcMatches = AwsJson ec2 describe-vpcs --filters "Name=tag:CloudDriftLab,Values=$LabPrefix" --region $LabRegion --profile clouddrift-provision
$GroupMatches = AwsJson ec2 describe-security-groups --filters "Name=tag:CloudDriftLab,Values=$LabPrefix" --region $LabRegion --profile clouddrift-provision
if ($VpcMatches.Vpcs -or $GroupMatches.SecurityGroups) { throw 'Lab tag already in use' }
```

For Terraform, set the provisioner profile in this process and clear any ambient key overrides. A saved initial plan must show exactly the four creates in the resource table and zero updates, replacements or deletions. Review the deny-only trust, private CIDR and empty group rules. Record the displayed plan hash when approving the saved file. [Terraform saved plans](https://developer.hashicorp.com/terraform/cli/commands/plan#out-filename)

```powershell
Remove-Item Env:AWS_ACCESS_KEY_ID,Env:AWS_SECRET_ACCESS_KEY,Env:AWS_SESSION_TOKEN,Env:AWS_SECURITY_TOKEN -ErrorAction SilentlyContinue
$env:AWS_PROFILE = 'clouddrift-provision'
$env:AWS_DEFAULT_PROFILE = 'clouddrift-provision'
$env:AWS_EC2_METADATA_DISABLED = 'true'
function LabTerraform {
  & terraform "-chdir=$Tf" @args
  if ($LASTEXITCODE -ne 0) { throw 'Terraform command failed. Review the state before continuing.' }
}
LabTerraform init -backend=false -input=false
LabTerraform validate
LabTerraform plan -input=false -var-file=sandbox.tfvars.json -out=lab.tfplan
LabTerraform show lab.tfplan
Get-FileHash -LiteralPath (Join-Path $Tf 'lab.tfplan') -Algorithm SHA256
```

## Provision only after approval

After the account owner approves the exact plan, verify its hash and rerun the administrator boundary preflight with `clouddrift-provision`. Run only the approved saved plan after those checks pass. Stop on a partial apply and reconcile the exact created resources in this run's state before proceeding. Save the outputs for the access owner and for the subsequent exact-target checks.

```powershell
LabTerraform apply lab.tfplan
$Scope = LabTerraform output -json lab_scope | ConvertFrom-Json
LabTerraform output -raw remediator_policy |
  Set-Content -LiteralPath (Join-Path $Run 'remediator-policy.json') -Encoding ascii
LabTerraform output -raw egress_drill_policy |
  Set-Content -LiteralPath (Join-Path $Run 'egress-drill-policy.json') -Encoding ascii
$IamTarget = $Scope.targets | Where-Object { $_.inline_policies }
$SgTarget = $Scope.targets | Where-Object { $_.vpc_id }
$VpcId = $Scope.vpc_id
$GroupId = $Scope.security_group
$InlineName = $IamTarget.inline_policies[0]
$RoleName = $Scope.role_name
```

Check the remediator's STS account and distinct principal after its exact policy is issued. Check isolation with the provisioner before accepting the baseline, before injecting each change, and again before rollback. The custom group and role must have the exact expected IDs and markers. The VPC must have an empty IPv6 association list, zero workload interfaces, subnets, attached internet gateways or VPC endpoints, and only local routes. The role must show the exact deny-only trust, the verified deny-all boundary ARN, zero managed policy attachments and instance profiles, and the one baseline inline policy before injection. [IAM trust policies](https://aws.amazon.com/blogs/security/how-to-use-trust-policies-with-iam-roles/) · [VPC route tables](https://docs.aws.amazon.com/vpc/latest/userguide/subnet-route-tables.html)

```powershell
$Remediator = AwsJson sts get-caller-identity --profile clouddrift-remediate
if ($Remediator.Account -ne $LabAccount -or $Remediator.Arn -match ':root$' -or
    ($Remediator.UserId -split ':')[0] -in @(($Provisioner.UserId -split ':')[0], ($Scanner.UserId -split ':')[0])) {
  throw 'Remediator must be a separate non-root principal in the lab account'
}
$Network = @('--region', $LabRegion, '--profile', 'clouddrift-provision')
$Iam = @('--profile', 'clouddrift-provision')
AwsJson iam get-role --role-name $RoleName @Iam
AwsJson iam list-role-policies --role-name $RoleName @Iam
AwsJson iam list-instance-profiles-for-role --role-name $RoleName @Iam
AwsJson iam list-attached-role-policies --role-name $RoleName @Iam
AwsJson ec2 describe-vpcs --vpc-ids $VpcId @Network
AwsJson ec2 describe-security-groups --group-ids $GroupId @Network
AwsJson ec2 describe-security-group-rules --filters "Name=group-id,Values=$GroupId" @Network
AwsJson ec2 describe-network-interfaces --filters "Name=vpc-id,Values=$VpcId" @Network
AwsJson ec2 describe-subnets --filters "Name=vpc-id,Values=$VpcId" @Network
AwsJson ec2 describe-internet-gateways --filters "Name=attachment.vpc-id,Values=$VpcId" @Network
AwsJson ec2 describe-vpc-endpoints --filters "Name=vpc-id,Values=$VpcId" @Network
AwsJson ec2 describe-route-tables --filters "Name=vpc-id,Values=$VpcId" @Network
```

## Establish the baseline and run the two drift exercises

Create a lab-only CloudDrift configuration from the outputs. Keep writes disabled throughout baseline setup, drift detection and preview. The scanner sees the account's ordinary IAM and selected regional inventory. Only the two Terraform output ARNs are rollback targets.

```powershell
$Config = Join-Path $Run 'config.yaml'
$Data = Join-Path $Run 'evidence'
@"
profiles:
  - name: clouddrift
    expected_account: '$LabAccount'
    regions: [$LabRegion]
    services: [iam, ec2]
trail:
  days: 2
  max_pages: 50
lab:
  enabled: false
  profile: clouddrift-remediate
  bootstrap_region: $LabRegion
  expected_account: '$LabAccount'
  tag_key: $($Scope.tag_key)
  tag_value: $($Scope.tag_value)
  role_path: $($Scope.role_path)
  expiry_minutes: 20
  protected: ['*admin*', '*break-glass*', '*production*', '*shared*']
  targets:
    - arn: '$($IamTarget.arn)'
      inline_policies: ['$InlineName']
      permissions_boundary_arn: '$($IamTarget.permissions_boundary_arn)'
    - arn: '$($SgTarget.arn)'
      vpc_id: '$VpcId'
"@ | Set-Content -LiteralPath $Config -Encoding ascii

$DriftExe = (Resolve-Path '.venv/Scripts/clouddrift.exe').Path
function DriftJson {
  $result = & $DriftExe @args --config $Config --data-dir $Data
  $status = $LASTEXITCODE
  if ($status -ne 0) { $result | Out-Host; throw "CloudDrift exit $status. Inspect the result." }
  $result | ConvertFrom-Json
}
$Initial = DriftJson scan
$Draft = DriftJson baseline create --scan-id $Initial.id --scope $Initial.scopes[0].scope
DriftJson baseline show --baseline-id $Draft.id | ConvertTo-Json -Depth 30
```

Review the complete observed snapshot, scope and any posture observations before running local baseline approval. If the CLI reports high-risk or unknown posture, review it separately before deciding whether to append `--acknowledge-risk`. Keep any unrelated observations out of the exercise.

```powershell
$Baseline = DriftJson baseline approve --baseline-id $Draft.id --confirm $Draft.hash --operator $env:USERNAME --reason 'Reviewed isolated lab baseline'
```

### IAM exercise

After explicit approval to add drift, run only this scoped `PutRolePolicy` using the provisioner. The added document declares `Allow` for `iam:ListRolePolicies` on the test role. This is **policy-document drift**. The deny-all boundary overrides the allow statement, and the role trust grants no assumption. Effective AWS access stays denied before and after the documented change and rollback. Verify the boundary and initial inline policy list before the write. Use a fresh scan after the write becomes visible. The expected open finding is `CD-IAM-004` on the exact role and inline policy name. In `us-east-1`, look for a successful `PutRolePolicy` matching both. Complete the rollback workflow below before starting the network exercise.

```powershell
$IamDocument = Join-Path $Run 'iam-drift.json'
@{ Version = '2012-10-17'; Statement = @(@{
    Effect = 'Allow'; Action = 'iam:ListRolePolicies'; Resource = $IamTarget.arn
  }) } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $IamDocument -Encoding ascii
aws iam put-role-policy --role-name $RoleName --policy-name $InlineName --policy-document "file://$IamDocument" @Iam --no-cli-pager
if ($LASTEXITCODE -ne 0) { throw 'IAM write failed; reconcile AWS state before retrying' }
$DriftScan = DriftJson scan
$Finding = @(DriftJson findings list --status open | Where-Object {
  $_.scan_id -eq $DriftScan.id -and $_.resource.arn -eq $IamTarget.arn -and
  $_.rule -eq 'CD-IAM-004' -and $_.evidence.policy -eq $InlineName
})
```

### Security group exercise

After explicit approval, have the access owner grant `egress-drill-policy.json` to a short-lived provisioner session for this step. This grants one API on the exact tagged group and VPC. IAM scopes the group ARN, Region and tag. The approved command supplies the protocol, port and private destination. Confirm the same provisioner principal in the approved account and rerun isolation checks before executing. Approve only one egress rule to a private `/32` inside the proposed VPC. If a different VPC CIDR was approved, select a private host within that CIDR and review the command again. The expected open finding is `CD-SG-003`; correlate a successful `AuthorizeSecurityGroupEgress` in `ap-south-1` to the group and captured rule ID or normalized parameters.

```powershell
$RuleWrite = AwsJson ec2 authorize-security-group-egress --group-id $GroupId `
  --ip-permissions 'IpProtocol=tcp,FromPort=443,ToPort=443,IpRanges=[{CidrIp=10.72.0.42/32}]' @Network
$DriftRuleId = $RuleWrite.SecurityGroupRules[0].SecurityGroupRuleId
if ($DriftRuleId -notmatch '^sgr-[0-9a-f]+$') { throw 'Reconcile the write and rule ID before proceeding' }
$DriftScan = DriftJson scan
$Finding = @(DriftJson findings list --status open | Where-Object {
  $_.scan_id -eq $DriftScan.id -and $_.resource.arn -eq $SgTarget.arn -and
  $_.rule -eq 'CD-SG-003' -and $_.evidence.after.direction -eq 'egress'
})
```

### Investigate, approve, and verify each rollback

Use this procedure once per exercise. Require one matching finding and confirm the successful event name, actor, time, target and change evidence. The loop checks for a matching successful event up to seven times, with about eight minutes of waiting plus API time. It stops on ambiguous evidence or incomplete coverage and preserves the last result. Event History delivery can take longer than the retry window. Retain `unknown` if the event is still absent and reopen the investigation later. [CloudTrail Event History](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)

```powershell
if ($Finding.Count -ne 1) { throw 'Expected exactly one open finding on the intended target' }
foreach ($delay in @(0, 15, 30, 60, 120, 120, 120)) {
  if ($delay) { Start-Sleep -Seconds $delay }
  $raw = & $DriftExe investigate --finding-id $Finding[0].id --config $Config --data-dir $Data
  $status = $LASTEXITCODE
  if ($status -notin @(0, 3)) { throw "Investigation failed with exit $status" }
  $Context = $raw | ConvertFrom-Json
  if ($status -eq 3 -or $Context.attribution.confidence -ne 'unknown') { break }
}
$Context.attribution | ConvertTo-Json -Depth 20
$Preview = DriftJson remediate plan --finding-id $Finding[0].id
$Preview | ConvertTo-Json -Depth 20
```

Review that the preview is unexpired, has status `preview`, and proposes only the exact inline policy removal or exact `$DriftRuleId` removal from `$GroupId`. Check the approved baseline revision and repeat the isolation reads. Have the operator explicitly approve the preview hash. Then change `lab.enabled` to `true` in `$Config` for this one apply. IAM uses an application preview. EC2 requires a successful native `DryRun` authorization response before the actual revoke. If an apply is interrupted or uncertain, inspect the journal and run read-back verification rather than repeating the write.

```powershell
DriftJson remediate approve --plan-id $Preview.id --confirm $Preview.hash --operator $env:USERNAME --reason 'Reviewed exact isolated lab rollback'
# Set lab.enabled to true in $Config after the approved hash is recorded.
$Outcome = DriftJson remediate apply --plan-id $Preview.id --confirm $Preview.hash
DriftJson verify --plan-id $Preview.id | Select-Object -ExpandProperty verification
# Set lab.enabled back to false in $Config.
$After = DriftJson scan
DriftJson findings list --status resolved | Where-Object { $_.id -eq $Finding[0].id }
$JsonEvidence = DriftJson report export --scan-id $DriftScan.id --format json --public
$MarkdownEvidence = DriftJson report export --scan-id $DriftScan.id --format markdown --public
DriftJson report check --folder $JsonEvidence.folder
DriftJson report check --folder $MarkdownEvidence.folder
```

Acceptance requires `verified` from fresh read-back, only the baseline inline policy or an empty custom group rule list as appropriate, and a resolved finding in the new scan. Use the preceding AWS describe and list commands to confirm the state independently. After both exercises, the final scan should show no changes on either lab target. The loopback dashboard can display the two drift scans and their investigation, approval, execution and verification records.

```powershell
& $DriftExe dashboard --config $Config --data-dir $Data
```

## Cleanup after separate approval

Disable app writes, save the redacted evidence you need, and use the same private Terraform state and provisioner. Review the state addresses, exact account and resource IDs before requesting a destroy plan. The saved plan must delete only this run's lab inline policy, role, custom group and VPC. Review the dependencies and any failed apply journal. If AWS reports an unexpected dependency, stop and investigate its owner. Preserve the state for reconciliation.

```powershell
LabTerraform state list
LabTerraform plan -destroy -input=false -var-file=sandbox.tfvars.json -out=cleanup.tfplan
LabTerraform show cleanup.tfplan
Get-FileHash -LiteralPath (Join-Path $Tf 'cleanup.tfplan') -Algorithm SHA256
# After the account owner approves this exact destroy plan and hash:
LabTerraform apply cleanup.tfplan
LabTerraform state list
aws iam get-role --role-name $RoleName @Iam --no-cli-pager
AwsJson ec2 describe-vpcs --filters "Name=vpc-id,Values=$VpcId" @Network
AwsJson ec2 describe-security-groups --filters "Name=group-id,Values=$GroupId" @Network
```

Expect empty Terraform state, `NoSuchEntity` for the exact role, and empty VPC and group lists. End the temporary write sessions through the access owner and recheck account billing after reporting catches up. Keep exported evidence and Terraform state private according to your retention needs.

If the administrator created a dedicated policy solely for this run, the administrator can separately check its users and roles (`aws iam list-entities-for-policy --policy-arn $BoundaryArn --policy-usage-filter PermissionsBoundary --profile $AdminProfile`) and remove the unused policy after separate cleanup approval. Retain a shared administrator policy for other authorized labs.
