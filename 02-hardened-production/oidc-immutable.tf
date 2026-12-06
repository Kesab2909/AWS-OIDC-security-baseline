variable "github_org" {
  type        = string
  default     = "acme-corp"
  description = "GitHub organization login name."

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+$", var.github_org))
    error_message = "github_org must contain only valid GitHub login characters ([A-Za-z0-9_.-])."
  }
}

variable "github_org_id" {
  type        = string
  default     = "1048576"
  description = "Immutable numeric GitHub organization ID (survives org renames)."

  validation {
    condition     = can(regex("^[0-9]+$", var.github_org_id))
    error_message = "github_org_id must be a strictly numeric GitHub organization ID."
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
  description = "Immutable numeric GitHub repository ID (survives repo renames and transfers)."

  validation {
    condition     = can(regex("^[0-9]+$", var.github_repo_id))
    error_message = "github_repo_id must be a strictly numeric GitHub repository ID."
  }
}

variable "allowed_ref" {
  type        = string
  default     = "refs/heads/main"
  description = "Exact Git ref permitted to assume the production deployment role."

  validation {
    condition     = can(regex("^refs/(heads|tags)/[A-Za-z0-9_./-]+$", var.allowed_ref))
    error_message = "allowed_ref must be a concrete branch or tag ref under refs/heads/ or refs/tags/ with no wildcards."
  }
}

variable "migration_phase" {
  type        = string
  default     = "immutable_strict"
  description = "Cutover mode: 'dual_stack' accepts both July 2026 immutable @<id> and classic name-based sub claims during rollout; 'immutable_strict' enforces numeric @<id> claims only."

  validation {
    condition     = contains(["dual_stack", "immutable_strict"], var.migration_phase)
    error_message = "migration_phase must be either 'dual_stack' or 'immutable_strict'."
  }
}

variable "enforce_belt_and_braces_id_claims" {
  type        = bool
  default     = false
  description = "Disabled by default because standard AWS IAM OIDC providers expose sub and aud out-of-the-box, whereas repository_id and repository_owner_id require AWS custom OIDC claim mapping to be enabled first (otherwise StringEquals fails closed with AccessDenied). Enable only after confirming custom claim mapping in your AWS account."
}

variable "dual_stack_expires_on" {
  type        = string
  default     = "2027-01-15"
  description = "ISO-8601 date (YYYY-MM-DD) after which migration_phase = 'dual_stack' is flagged as expired and must be cut over to 'immutable_strict'."

  validation {
    condition     = can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}$", var.dual_stack_expires_on))
    error_message = "dual_stack_expires_on must be an ISO-8601 date in YYYY-MM-DD format."
  }
}

check "dual_stack_cutover_window" {
  assert {
    condition     = var.migration_phase != "dual_stack" || tonumber(formatdate("YYYYMMDD", timestamp())) <= tonumber(replace(var.dual_stack_expires_on, "-", ""))
    error_message = "migration_phase = 'dual_stack' has passed dual_stack_expires_on. Cut over to 'immutable_strict' to eliminate classic name-based sub trust."
  }
}

locals {
  immutable_sub = "repo:${var.github_org}@${var.github_org_id}/${var.github_repo}@${var.github_repo_id}:ref:${var.allowed_ref}"
  classic_sub   = "repo:${var.github_org}/${var.github_repo}:ref:${var.allowed_ref}"
  allowed_subs  = var.migration_phase == "dual_stack" ? [local.immutable_sub, local.classic_sub] : [local.immutable_sub]
}

# AWS verifies GitHub TLS certificates via trusted root CAs directly;
# thumbprint_list is retained solely for AWS provider ~> 5.0 schema compatibility.
resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1", "1c58a3a8518e8759bf075b76b750d4f2df264fcd"]

  tags = {
    ManagedBy       = "Terraform"
    SecurityControl = "SOC2-CC6.1-OIDC"
  }
}

data "aws_iam_policy_document" "github_oidc_trust" {
  statement {
    sid     = "GitHubActionsImmutableOIDCTrust"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = local.allowed_subs
    }

    dynamic "condition" {
      for_each = var.enforce_belt_and_braces_id_claims ? [1] : []
      content {
        test     = "StringEquals"
        variable = "token.actions.githubusercontent.com:repository_owner_id"
        values   = [var.github_org_id]
      }
    }

    dynamic "condition" {
      for_each = var.enforce_belt_and_braces_id_claims ? [1] : []
      content {
        test     = "StringEquals"
        variable = "token.actions.githubusercontent.com:repository_id"
        values   = [var.github_repo_id]
      }
    }

    condition {
      test     = "StringLike"
      variable = "sts:RoleSessionName"
      values   = ["gh-${var.github_repo}-*"]
    }
  }
}

resource "aws_iam_role" "github_deploy" {
  name                 = "gh-actions-${var.github_repo}-prod"
  description          = "Least-privilege GitHub Actions OIDC deployment role pinned to immutable numeric org/repo IDs."
  assume_role_policy   = data.aws_iam_policy_document.github_oidc_trust.json
  max_session_duration = 3600

  tags = {
    ManagedBy       = "Terraform"
    Environment     = "production"
    SecurityControl = "SOC2-CC6.1-CC7.2"
  }
}

output "deploy_role_arn" {
  description = "ARN of the hardened GitHub Actions production deployment IAM role."
  value       = aws_iam_role.github_deploy.arn
}

output "active_migration_phase" {
  description = "Active OIDC cutover mode ('dual_stack' or 'immutable_strict')."
  value       = var.migration_phase
}

output "trusted_subject_claims" {
  description = "Exact OIDC subject claims currently permitted to assume the production deployment role."
  value       = local.allowed_subs
}
