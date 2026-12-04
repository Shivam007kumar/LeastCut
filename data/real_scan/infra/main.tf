# LeastCut multi-plane demo: AWS IAM + Bedrock FinOps + GitHub OIDC.
#
# Planes:
#   1. Cloud IAM  — ai-agent role with lambda-001 privesc (PassRole + Create/Invoke)
#   2. FinOps     — ai-agent invokes Bedrock but has NO owner tag
#   3. OIDC       — github-deploy role trusts StringLike repo:acme/* (broad org)
#                   and itself carries iam-001 (cross-plane workflow → rule)
#   4. Clean      — app-worker with s3:GetObject only

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

# ── Plane 1 + 2: AI agent role (privesc + missing owner tag) ──────────────

resource "aws_iam_policy" "ai-agent-policy" {
  name        = "ai-agent-policy"
  path        = "/"
  description = "Bedrock invocation + (unintended) lambda privesc"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "BedrockInvoke"
        Effect = "Allow"
        Action = ["bedrock:InvokeModel*", "bedrock:ListFoundationModels"]
        Resource = "*"
      },
      {
        Sid    = "LambdaDeploy"
        Effect = "Allow"
        Action = ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role" "ai-agent" {
  name = "ai-agent"
  # NOTE: no `tags` block — the owner email is missing (FinOps finding).
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Sid    = ""
        Principal = {
          AWS = "arn:aws:iam::123456789012:role/deployment-pipeline"
        }
      },
    ]
  })
}

resource "aws_iam_role_policy_attachment" "ai-agent-attach" {
  role       = aws_iam_role.ai-agent.name
  policy_arn = aws_iam_policy.ai-agent-policy.arn
}

# ── Plane 3: GitHub OIDC deploy role (broad org trust + iam-001) ──────────

resource "aws_iam_policy" "github-deploy-policy" {
  name        = "github-deploy-policy"
  path        = "/"
  description = "Deploy role policy (unintended iam-001)"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "PolicyVersioning"
        Effect = "Allow"
        Action = ["iam:CreatePolicyVersion"]
        Resource = "arn:aws:iam::123456789012:policy/*"
      },
      {
        Sid    = "S3ReadDeploy"
        Effect = "Allow"
        Action = ["s3:GetObject"]
        Resource = "arn:aws:s3:::acme-artifacts/*"
      }
    ]
  })
}

resource "aws_iam_role" "github-deploy" {
  name = "github-deploy"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRoleWithWebIdentity"
        Effect = "Allow"
        Sid    = "GitHubOIDC"
        Principal = {
          Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
        }
        Condition = {
          StringEquals = {
            "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          }
          StringLike = {
            "token.actions.githubusercontent.com:sub" = "repo:acme/*"
          }
        }
      },
    ]
  })
}

resource "aws_iam_role_policy_attachment" "github-deploy-attach" {
  role       = aws_iam_role.github-deploy.name
  policy_arn = aws_iam_policy.github-deploy-policy.arn
}

# ── Plane 4: clean app worker ─────────────────────────────────────────────

resource "aws_iam_policy" "app-worker-policy" {
  name        = "app-worker-policy"
  path        = "/"
  description = "Read-only app worker"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "S3Read"
        Effect = "Allow"
        Action = ["s3:GetObject"]
        Resource = "arn:aws:s3:::acme-data/*"
      }
    ]
  })
}

resource "aws_iam_role" "app-worker" {
  name = "app-worker"
  tags = {
    owner = "app-team@acme.example"
  }
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Sid    = ""
        Principal = {
          AWS = "arn:aws:iam::123456789012:root"
        }
      },
    ]
  })
}

resource "aws_iam_role_policy_attachment" "app-worker-attach" {
  role       = aws_iam_role.app-worker.name
  policy_arn = aws_iam_policy.app-worker-policy.arn
}
