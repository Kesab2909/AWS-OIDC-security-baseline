terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "github_org" {
  type        = string
  default     = "acme-corp"
  description = "GitHub organization or user login name."

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+$", var.github_org))
    error_message = "github_org must contain only valid GitHub login characters ([A-Za-z0-9_.-])."
  }
}

variable "github_org_id" {
  type        = string
  default     = "1048576"
  description = "Immutable numeric GitHub organization or user ID."

  validation {
    condition     = can(regex("^[0-9]+$", var.github_org_id))
    error_message = "github_org_id must be a strictly numeric GitHub owner ID."
  }
}

variable "github_repo" {
  type        = string
  default     = "payments-api"
  description = "GitHub repository name."

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+$", var.github_repo))
    error_message = "github_repo must contain only valid GitHub repository characters ([A-Za-z0-9_.-])."
  }
}

variable "github_repo_id" {
  type        = string
  default     = "9876543"
  description = "Immutable numeric GitHub repository ID."

  validation {
    condition     = can(regex("^[0-9]+$", var.github_repo_id))
    error_message = "github_repo_id must be a strictly numeric GitHub repository ID."
  }
}

variable "allowed_ref" {
  type        = string
  default     = "refs/heads/main"
  description = "Exact Git ref permitted to assume the ephemeral sandbox STS test role."

  validation {
    condition     = can(regex("^refs/(heads|tags)/[A-Za-z0-9_./-]+$", var.allowed_ref))
    error_message = "allowed_ref must be a concrete branch or tag ref under refs/heads/ or refs/tags/ with no wildcards."
  }
}

variable "create_oidc_provider" {
  type        = bool
  default     = false
  description = "When false, looks up the existing account GitHub Actions OIDC provider; when true, creates the provider resource."
}

variable "test_custom_claim_keys" {
  type        = bool
  default     = true
  description = "Tests whether token.actions.githubusercontent.com:repository_id and repository_owner_id are exposed by the AWS OIDC provider."
}

data "aws_iam_openid_connect_provider" "existing" {
  count = var.create_oidc_provider ? 0 : 1
  url   = "https://token.actions.githubusercontent.com"
}

# AWS verifies GitHub's TLS certificates directly against trusted root CAs;
# thumbprint_list is only an API schema field here and not a security boundary.
resource "aws_iam_openid_connect_provider" "created" {
  count           = var.create_oidc_provider ? 1 : 0
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]

  tags = {
    Purpose   = "Ephemeral-OIDC-Verification"
    ManagedBy = "Terraform"
  }
}

locals {
  oidc_provider_arn  = var.create_oidc_provider ? aws_iam_openid_connect_provider.created[0].arn : data.aws_iam_openid_connect_provider.existing[0].arn
  expected_sub_claim = "repo:${var.github_org}@${var.github_org_id}/${var.github_repo}@${var.github_repo_id}:ref:${var.allowed_ref}"
}

data "aws_iam_policy_document" "sandbox_trust" {
  statement {
    sid     = "SandboxOIDCVerificationTrust"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [local.oidc_provider_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = [local.expected_sub_claim]
    }

    dynamic "condition" {
      for_each = var.test_custom_claim_keys ? [1] : []
      content {
        test     = "StringEquals"
        variable = "token.actions.githubusercontent.com:repository_owner_id"
        values   = [var.github_org_id]
      }
    }

    dynamic "condition" {
      for_each = var.test_custom_claim_keys ? [1] : []
      content {
        test     = "StringEquals"
        variable = "token.actions.githubusercontent.com:repository_id"
        values   = [var.github_repo_id]
      }
    }

    condition {
      test     = "StringLike"
      variable = "sts:RoleSessionName"
      values   = ["gh-sandbox-*"]
    }
  }
}

# Strictly authentication-only STS test role: zero IAM permission policies attached.
resource "aws_iam_role" "sandbox_oidc_test" {
  name                 = "gh-oidc-sandbox-verify-${var.github_repo}"
  description          = "Ephemeral zero-permission STS role for empirical GitHub OIDC claim verification."
  assume_role_policy   = data.aws_iam_policy_document.sandbox_trust.json
  max_session_duration = 3600

  tags = {
    Purpose   = "Ephemeral-OIDC-Verification"
    ManagedBy = "Terraform"
  }
}

output "sandbox_role_arn" {
  description = "ARN of the ephemeral zero-permission sandbox OIDC verification role."
  value       = aws_iam_role.sandbox_oidc_test.arn
}

output "expected_sub_claim" {
  description = "Exact July 2026 immutable sub claim enforced by the sandbox trust policy."
  value       = local.expected_sub_claim
}
