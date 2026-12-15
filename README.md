# terraform-provider-alb

[![CI](https://github.com/winebarrel/terraform-provider-alb/actions/workflows/ci.yml/badge.svg)](https://github.com/winebarrel/terraform-provider-alb/actions/workflows/ci.yml)
[![terraform docs](https://img.shields.io/badge/terraform-docs-%35835CC?logo=terraform)](https://registry.terraform.io/providers/winebarrel/alb/latest/docs)
[![codecov](https://codecov.io/gh/winebarrel/terraform-provider-alb/graph/badge.svg)](https://codecov.io/gh/winebarrel/terraform-provider-alb)
[![AI Generated](https://img.shields.io/badge/AI%20Generated-Claude-orange?logo=anthropic)](https://claude.com/claude-code)

> [!NOTE]
> This provider is a stopgap until [hashicorp/terraform-provider-aws#50351](https://github.com/hashicorp/terraform-provider-aws/pull/50351) is merged.
> Once it is released, use `aws_lb_listener_rule` of the AWS provider instead.

Terraform provider for Application Load Balancer listener rules with OIDC authentication,
without storing the client secret in the Terraform state.

`aws_lb_listener_rule` of the AWS provider requires `client_secret` in its `authenticate_oidc`
block and stores it in the state
([hashicorp/terraform-provider-aws#49499](https://github.com/hashicorp/terraform-provider-aws/issues/49499)).
`alb_listener_rule` takes it as a write-only argument, `client_secret_wo`, instead.

The schema follows `aws_lb_listener_rule`, so a rule can move back once the AWS provider supports
write-only secrets. Supported actions are `authenticate-oidc` and `forward`.

## Usage

```tf
terraform {
  required_providers {
    alb = {
      source  = "winebarrel/alb"
      version = ">= 0.1"
    }
  }
}

provider "alb" {
  # region  = "ap-northeast-1"
  # profile = "default"
}

ephemeral "aws_secretsmanager_secret_version" "oidc" {
  secret_id = "alb/oidc-client-secret"
}

resource "alb_listener_rule" "app" {
  listener_arn = aws_lb_listener.https.arn
  priority     = 100

  condition {
    source_ip {
      values = ["203.0.113.0/24"]
    }
  }

  action {
    type = "authenticate-oidc"

    authenticate_oidc {
      issuer                 = "https://idp.example.com"
      authorization_endpoint = "https://idp.example.com/authorize"
      token_endpoint         = "https://idp.example.com/token"
      user_info_endpoint     = "https://idp.example.com/userinfo"
      client_id              = "my-client-id"

      client_secret_wo         = ephemeral.aws_secretsmanager_secret_version.oidc.secret_string
      client_secret_wo_version = 1
    }
  }

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
```

Write-only arguments need Terraform 1.11 or later.

## Client secret

The secret is sent when the rule is created and when `client_secret_wo_version` changes.
Any other change reuses the secret already set on the rule (`UseExistingClientSecret`).
To rotate the secret, update it in Secrets Manager and bump `client_secret_wo_version`.

## Migrating from aws_lb_listener_rule

Drop the existing resource from the state without deleting the rule, and import the rule into
`alb_listener_rule`:

```tf
removed {
  from = aws_lb_listener_rule.app

  lifecycle {
    destroy = false
  }
}

import {
  to = alb_listener_rule.app
  id = "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:listener-rule/app/my-lb/0123456789abcdef/abcdef0123456789/456789abcdef1234"
}
```

The client secret version is not known after an import, so the first apply sends the secret again
if `client_secret_wo_version` is set.

Old state versions still contain the client secret. Rotate it after migrating.

## Verifying releases

`terraform init` gets both the packages and the key that signs them through the Terraform Registry.
To check a package without relying on the registry, use the hashes published in the GitHub release.
Each release since v0.1.1 has a `terraform-provider-alb_<version>.terraform.lock.hcl` file with the
`h1:` and `zh:` hashes for all platforms:

```sh
gh release download v0.1.1 -R winebarrel/terraform-provider-alb -p '*.terraform.lock.hcl'
gh attestation verify terraform-provider-alb_0.1.1.terraform.lock.hcl -R winebarrel/terraform-provider-alb
```

Add its `provider` block to `.terraform.lock.hcl` before running `terraform init`. Terraform then
refuses a package that does not match. The attestation shows that the file was built by the release
workflow of this repository. The zip files and `SHA256SUMS` have attestations too.

## Run locally for development

```sh
cp alb.tf.sample alb.tf
make
make tf-plan
make tf-apply
```

## Test

Tests run Terraform against an in-memory fake of the ELBv2 API. They need a `terraform` binary,
but no AWS account.

```sh
make test
```
