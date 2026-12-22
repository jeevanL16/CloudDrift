mock_provider "aws" {}

variables {
  expected_account         = "111122223333"
  region                   = "ap-south-1"
  prefix                   = "test-fixture"
  cidr                     = "10.72.0.0/24"
  permissions_boundary_arn = "arn:aws:iam::111122223333:policy/CloudDriftLabDenyAllBoundary"
}

run "isolated_plan" {
  command = plan

  assert {
    condition     = aws_iam_role.lab.permissions_boundary == var.permissions_boundary_arn
    error_message = "Role creation requires the exact administrator-owned boundary."
  }

  assert {
    condition     = jsondecode(file("${path.module}/deny-all-boundary.json")).Statement == jsondecode("[{\"Effect\":\"Deny\",\"Action\":\"*\",\"Resource\":\"*\"}]")
    error_message = "The administrator boundary document must explicitly deny all actions on all resources."
  }

  assert {
    condition = alltrue([
      for statement in jsondecode(file("${path.module}/provisioner-policy.json.tmpl")).Statement :
      statement.Condition.ArnEquals["iam:PermissionsBoundary"] == "__BOUNDARY_ARN__"
      if statement.Sid == "CreateExactTaggedLabRole"
      ]) && length([
      for statement in jsondecode(file("${path.module}/provisioner-policy.json.tmpl")).Statement : statement if statement.Sid == "CreateExactTaggedLabRole"
    ]) == 1
    error_message = "Provisioner policy must require the exact boundary during role creation."
  }

  assert {
    condition = jsondecode(aws_iam_role.lab.assume_role_policy).Statement == jsondecode(jsonencode([{
      Effect    = "Deny"
      Action    = "sts:AssumeRole"
      Principal = { AWS = var.expected_account }
    }]))
    error_message = "Lab role trust must grant no permissions."
  }

  assert {
    condition     = aws_security_group.lab.tags.CloudDriftLab == var.prefix && aws_vpc.lab.tags.CloudDriftLab == var.prefix
    error_message = "The dedicated lab marker must be present on the network resources."
  }

  assert {
    condition     = !aws_vpc.lab.enable_dns_support && !aws_vpc.lab.enable_dns_hostnames && !aws_vpc.lab.assign_generated_ipv6_cidr_block
    error_message = "The lab VPC must have no IPv6 or DNS support."
  }

  assert {
    condition     = length(aws_security_group.lab.ingress) == 0 && length(aws_security_group.lab.egress) == 0
    error_message = "The lab security group must start with zero rules."
  }
}

