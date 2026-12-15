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

      # Not stored in the state. Bump the version to send a new secret.
      client_secret_wo         = ephemeral.aws_secretsmanager_secret_version.oidc.secret_string
      client_secret_wo_version = 1
    }
  }

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
