data "aws_iam_policy_document" "github_deploy_permissions" {
  statement {
    sid    = "ScopedS3ArtifactUpload"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:GetObject",
      "s3:AbortMultipartUpload",
    ]
    resources = [
      "arn:aws:s3:::acme-corp-prod-artifacts-123456789012/${var.github_repo}/*",
    ]
  }

  statement {
    sid    = "ScopedECSServiceUpdate"
    effect = "Allow"
    actions = [
      "ecs:UpdateService",
      "ecs:DescribeServices",
    ]
    resources = [
      "arn:aws:ecs:us-east-1:123456789012:service/prod-cluster/${var.github_repo}",
    ]
  }

  statement {
    sid    = "ScopedECSTaskDefinitionRegistration"
    effect = "Allow"
    actions = [
      "ecs:RegisterTaskDefinition",
      "ecs:DescribeTaskDefinition",
    ]
    resources = [
      "arn:aws:ecs:us-east-1:123456789012:task-definition/${var.github_repo}:*",
    ]
  }

  statement {
    sid    = "ScopedECSTaskExecutionPassRole"
    effect = "Allow"
    actions = [
      "iam:PassRole",
    ]
    resources = [
      "arn:aws:iam::123456789012:role/ecsTaskExecutionRole",
    ]

    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "github_deploy_least_privilege" {
  name   = "gh-actions-${var.github_repo}-deploy-least-privilege"
  role   = aws_iam_role.github_deploy.id
  policy = data.aws_iam_policy_document.github_deploy_permissions.json
}
