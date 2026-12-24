# Costs and cleanup

CloudDrift uses standard inventory APIs, existing CloudTrail Event History and local storage. AWS documents no charge to view its 90-day regional management Event History. The [controlled lab plan](controlled-lab.md) lists the proposed resources and estimated incremental AWS charges. [CloudTrail pricing](https://aws.amazon.com/cloudtrail/pricing/) · [VPC pricing](https://aws.amazon.com/vpc/pricing/) · [Event History](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)

Ask the billing owner to review current month-to-date charges and the existing budget before approving the lab, then check the bill again after cleanup and the next billing data refresh. Budget notifications can arrive after spend crosses a threshold. Billing access is kept separate from the scanner and lab operator permissions. [AWS Budgets timing](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html)

Review the Terraform plan for only the dedicated role, inline baseline policy, VPC and security group. AWS creates default VPC components. Keep the VPC empty and check billing afterward. Billing alerts can be delayed. [AWS Budgets](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html)

Review a destroy plan in the same sandbox before approving it. Confirm resource absence and billing afterward. Close the dashboard, revoke temporary access as appropriate, and remove local config, database and reports after saving the evidence you need. Retain Terraform state until teardown is complete. [Lab instructions](../terraform/lab/README.md)

