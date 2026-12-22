variable "expected_account" {
  description = "Explicit sandbox AWS account ID"
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.expected_account))
    error_message = "Enter a 12-digit sandbox account ID."
  }
}

variable "region" {
  description = "Enabled AWS Region of the isolated VPC"
  type        = string
}

variable "permissions_boundary_arn" {
  description = "Exact ARN of the administrator-verified deny-all boundary"
  type        = string
  nullable    = false
  validation {
    condition     = can(regex("^arn:aws:iam::${var.expected_account}:policy/[A-Za-z0-9+=,.@_/-]+$", var.permissions_boundary_arn))
    error_message = "Supply an exact customer-managed IAM policy ARN in the sandbox account."
  }
}

variable "prefix" {
  description = "Unique lab identifier within the sandbox"
  type        = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,30}$", var.prefix))
    error_message = "Use 3 to 31 lowercase letters, numbers or hyphens, starting with a letter."
  }
}

variable "cidr" {
  description = "Private IPv4 block for the empty VPC"
  type        = string
  validation {
    condition = can(cidrnetmask(var.cidr)) && can(regex(
      "^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)", var.cidr
    ))
    error_message = "Select a private RFC 1918 IPv4 CIDR."
  }
}

variable "tags" {
  description = "Additional resource tags. Lab selection tags are reserved."
  type        = map(string)
  default     = {}
}

