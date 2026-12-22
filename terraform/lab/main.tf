locals {
  role_path       = "/clouddrift-lab/"
  lab_tag_key     = "CloudDriftLab"
  reviewed_inline = "${var.prefix}-extra-review"
  tags            = merge(var.tags, { (local.lab_tag_key) = var.prefix })
  lab_trust_statements = [{
    Effect    = "Deny"
    Action    = "sts:AssumeRole"
    Principal = { AWS = var.expected_account }
  }]
}

resource "aws_iam_role" "lab" {
  name                 = "${var.prefix}-isolated"
  path                 = local.role_path
  tags                 = local.tags
  permissions_boundary = var.permissions_boundary_arn
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.lab_trust_statements
  })

  lifecycle {
    precondition {
      condition = length(local.lab_trust_statements) > 0 && alltrue([
        for statement in local.lab_trust_statements : statement.Effect == "Deny"
      ])
      error_message = "This lab role must have deny-only trust."
    }
  }
}

resource "aws_iam_role_policy" "baseline" {
  name = "${var.prefix}-baseline-read"
  role = aws_iam_role.lab.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "iam:GetRole"
      Resource = aws_iam_role.lab.arn
    }]
  })
}

resource "aws_vpc" "lab" {
  cidr_block                       = var.cidr
  enable_dns_support               = false
  enable_dns_hostnames             = false
  assign_generated_ipv6_cidr_block = false
  tags                             = local.tags
}

resource "aws_security_group" "lab" {
  name        = "${var.prefix}-isolated"
  description = "CloudDrift isolated lab group with no attached workloads"
  vpc_id      = aws_vpc.lab.id
  tags        = local.tags
  ingress     = []
  egress      = []
}

