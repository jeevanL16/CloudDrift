# Isolated AWS sandbox lab

Use the [controlled lab runbook](../../docs/controlled-lab.md) for the resource and cost plan, scoped identities, exact setup commands, drift exercises, approvals and cleanup. The [provisioner policy template](provisioner-policy.json.tmpl) is rendered using the approved account, Region and unique lab prefix. Terraform outputs the exact resource IDs, the remediator policy, and the separate grant for injecting the private egress rule.

Local checks from this directory use a mocked AWS provider and a plan-only test. They can run while cloud approval is pending.

```powershell
terraform init -backend=false -input=false
terraform fmt -check -recursive
terraform validate
terraform test -verbose
```
