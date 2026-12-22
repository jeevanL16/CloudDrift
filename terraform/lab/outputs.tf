output "lab_scope" {
  description = "Source of exact lab IDs and target selection settings"
  value = {
    expected_account = var.expected_account
    region           = var.region
    tag_key          = local.lab_tag_key
    tag_value        = var.prefix
    role_path        = local.role_path
    role_name        = aws_iam_role.lab.name
    vpc_id           = aws_vpc.lab.id
    security_group   = aws_security_group.lab.id
    targets = [
      {
        arn                      = aws_iam_role.lab.arn
        inline_policies          = [local.reviewed_inline]
        permissions_boundary_arn = var.permissions_boundary_arn
      },
      { arn = aws_security_group.lab.arn, vpc_id = aws_vpc.lab.id },
    ]
  }
}

output "remediator_policy" {
  description = "Identity policy for a separate temporary lab-remediation principal"
  value = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadLabRole"
        Effect = "Allow"
        Action = [
          "iam:GetRole", "iam:ListRolePolicies", "iam:GetRolePolicy",
          "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole"
        ]
        Resource = aws_iam_role.lab.arn
      },
      {
        Sid      = "ReadExactBoundary"
        Effect   = "Allow"
        Action   = ["iam:GetPolicy", "iam:GetPolicyVersion"]
        Resource = var.permissions_boundary_arn
      },
      {
        Sid      = "ProtectLabRoleControls"
        Effect   = "Deny"
        Action   = ["iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary", "iam:UpdateAssumeRolePolicy", "iam:PassRole"]
        Resource = aws_iam_role.lab.arn
      },
      {
        Sid      = "ProtectBoundaryPolicy"
        Effect   = "Deny"
        Action   = ["iam:CreatePolicy", "iam:DeletePolicy", "iam:CreatePolicyVersion", "iam:DeletePolicyVersion", "iam:SetDefaultPolicyVersion"]
        Resource = var.permissions_boundary_arn
      },
      {
        Sid      = "RemoveUnexpectedInlinePolicy"
        Effect   = "Allow"
        Action   = "iam:DeleteRolePolicy"
        Resource = aws_iam_role.lab.arn
        Condition = {
          ArnEquals    = { "iam:PermissionsBoundary" = var.permissions_boundary_arn }
          StringEquals = { "aws:ResourceTag/${local.lab_tag_key}" = var.prefix }
        }
      },
      {
        Sid    = "ReadLabNetwork"
        Effect = "Allow"
        Action = [
          "ec2:DescribeSecurityGroups", "ec2:DescribeSecurityGroupRules",
          "ec2:DescribeNetworkInterfaces", "ec2:DescribeVpcs"
        ]
        Resource  = "*"
        Condition = { StringEquals = { "ec2:Region" = var.region } }
      },
      {
        Sid      = "RevokeExactGroupRules"
        Effect   = "Allow"
        Action   = "ec2:RevokeSecurityGroupEgress"
        Resource = aws_security_group.lab.arn
        Condition = {
          StringEquals = {
            "aws:ResourceTag/${local.lab_tag_key}" = var.prefix
            "ec2:Region"                           = var.region
            "ec2:Vpc"                              = aws_vpc.lab.arn
          }
        }
      }
    ]
  })
}

output "egress_drill_policy" {
  description = "Grant for a separate approved drift injection session after the lab group exists"
  value = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "AddRuleToExactLabGroup"
      Effect   = "Allow"
      Action   = "ec2:AuthorizeSecurityGroupEgress"
      Resource = aws_security_group.lab.arn
      Condition = {
        StringEquals = {
          "aws:ResourceTag/${local.lab_tag_key}" = var.prefix
          "ec2:Region"                           = var.region
          "ec2:Vpc"                              = aws_vpc.lab.arn
        }
      }
    }]
  })
}

