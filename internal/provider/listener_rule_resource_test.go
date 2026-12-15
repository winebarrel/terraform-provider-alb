package provider

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

const resourceName = "alb_listener_rule.test"

func oidcConfig(secret string, version int, scope string) string {
	return fmt.Sprintf(`
resource "alb_listener_rule" "test" {
  listener_arn = %[1]q
  priority     = 100

  condition {
    source_ip {
      values = ["203.0.113.0/24"]
    }
  }

  action {
    type = "authenticate-oidc"

    authenticate_oidc {
      issuer                   = "https://idp.example.com"
      authorization_endpoint   = "https://idp.example.com/authorize"
      token_endpoint           = "https://idp.example.com/token"
      user_info_endpoint       = "https://idp.example.com/userinfo"
      client_id                = "client-id"
      client_secret_wo         = %[2]q
      client_secret_wo_version = %[3]d
      scope                    = %[4]q
    }
  }

  action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:targetgroup/app/0123456789abcdef"
  }
}
`, testListenerARN, secret, version, scope)
}

// checkSecretNotInState fails when the secret appears in any attribute of the state.
func checkSecretNotInState(secret string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		for name, rs := range s.RootModule().Resources {
			for k, v := range rs.Primary.Attributes {
				if strings.Contains(v, secret) {
					return fmt.Errorf("secret found in state: %s.%s", name, k)
				}
			}
		}

		return nil
	}
}

// errRegexp matches a message even where Terraform wrapped its lines.
func errRegexp(msg string) *regexp.Regexp {
	return regexp.MustCompile(strings.ReplaceAll(regexp.QuoteMeta(msg), " ", `[\s│]+`))
}

func checkFake(f func() error) resource.TestCheckFunc {
	return func(*terraform.State) error { return f() }
}

func TestListenerRule_oidcSecret(t *testing.T) {
	fake := newFakeELBv2()

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.providerFactories(),
		Steps: []resource.TestStep{
			{
				Config: oidcConfig("secret-1", 1, "openid"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrPair(resourceName, "id", resourceName, "arn"),
					resource.TestCheckResourceAttr(resourceName, "listener_arn", testListenerARN),
					resource.TestCheckResourceAttr(resourceName, "priority", "100"),
					resource.TestCheckResourceAttr(resourceName, "action.#", "2"),
					resource.TestCheckResourceAttr(resourceName, "action.0.type", "authenticate-oidc"),
					resource.TestCheckResourceAttr(resourceName, "action.0.order", "1"),
					resource.TestCheckResourceAttr(resourceName, "action.0.authenticate_oidc.0.issuer", "https://idp.example.com"),
					resource.TestCheckResourceAttr(resourceName, "action.0.authenticate_oidc.0.client_id", "client-id"),
					resource.TestCheckNoResourceAttr(resourceName, "action.0.authenticate_oidc.0.client_secret_wo"),
					resource.TestCheckResourceAttr(resourceName, "action.0.authenticate_oidc.0.client_secret_wo_version", "1"),
					resource.TestCheckResourceAttr(resourceName, "action.0.authenticate_oidc.0.scope", "openid"),
					resource.TestCheckResourceAttr(resourceName, "action.0.authenticate_oidc.0.session_cookie_name", "AWSELBAuthSessionCookie"),
					resource.TestCheckResourceAttr(resourceName, "action.0.authenticate_oidc.0.session_timeout", "604800"),
					resource.TestCheckResourceAttr(resourceName, "action.0.authenticate_oidc.0.on_unauthenticated_request", "authenticate"),
					resource.TestCheckResourceAttr(resourceName, "action.1.type", "forward"),
					resource.TestCheckResourceAttr(resourceName, "action.1.order", "2"),
					resource.TestCheckResourceAttr(resourceName, "action.1.target_group_arn", "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:targetgroup/app/0123456789abcdef"),
					resource.TestCheckResourceAttr(resourceName, "action.1.forward.#", "0"),
					resource.TestCheckResourceAttr(resourceName, "condition.#", "1"),
					resource.TestCheckTypeSetElemAttr(resourceName, "condition.*.source_ip.0.values.*", "203.0.113.0/24"),
					checkSecretNotInState("secret-1"),
					checkFake(func() error {
						if got := fake.secret(fake.onlyRuleARN()); got != "secret-1" {
							return fmt.Errorf("secret on the rule: want secret-1, got %q", got)
						}

						if got := fake.sends(); got != 1 {
							return fmt.Errorf("secret sends: want 1, got %d", got)
						}

						return nil
					}),
				),
			},
			// The secret changes but its version does not: the rule keeps the
			// secret it has, and the other change is still applied.
			{
				Config: oidcConfig("secret-2", 1, "openid email"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "action.0.authenticate_oidc.0.scope", "openid email"),
					checkSecretNotInState("secret-2"),
					checkFake(func() error {
						if got := fake.secret(fake.onlyRuleARN()); got != "secret-1" {
							return fmt.Errorf("secret on the rule: want secret-1, got %q", got)
						}

						if got := fake.sends(); got != 1 {
							return fmt.Errorf("secret sends: want 1, got %d", got)
						}

						in := fake.lastModify()
						oidc := in.Actions[0].AuthenticateOidcConfig

						if oidc.ClientSecret != nil || !aws.ToBool(oidc.UseExistingClientSecret) {
							return fmt.Errorf("ModifyRule should reuse the existing secret: %+v", oidc)
						}

						return nil
					}),
				),
			},
			// A new version sends the secret again.
			{
				Config: oidcConfig("secret-2", 2, "openid email"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "action.0.authenticate_oidc.0.client_secret_wo_version", "2"),
					checkSecretNotInState("secret-2"),
					checkFake(func() error {
						if got := fake.secret(fake.onlyRuleARN()); got != "secret-2" {
							return fmt.Errorf("secret on the rule: want secret-2, got %q", got)
						}

						if got := fake.sends(); got != 2 {
							return fmt.Errorf("secret sends: want 2, got %d", got)
						}

						return nil
					}),
				),
			},
			// No change: no ModifyRule call.
			{
				Config: oidcConfig("secret-2", 2, "openid email"),
				Check: checkFake(func() error {
					if got := fake.modifyCount(); got != 2 {
						return fmt.Errorf("ModifyRule calls: want 2, got %d", got)
					}

					return nil
				}),
			},
			{
				ResourceName:            resourceName,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"action.0.authenticate_oidc.0.client_secret_wo_version"},
			},
		},
	})
}

func TestListenerRule_oidcOptionalAttributes(t *testing.T) {
	fake := newFakeELBv2()

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.providerFactories(),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "alb_listener_rule" "test" {
  listener_arn = %q
  priority     = 1

  condition {
    path_pattern {
      values = ["/*"]
    }
  }

  action {
    type = "authenticate-oidc"

    authenticate_oidc {
      issuer                     = "https://idp.example.com"
      authorization_endpoint     = "https://idp.example.com/authorize"
      token_endpoint             = "https://idp.example.com/token"
      user_info_endpoint         = "https://idp.example.com/userinfo"
      client_id                  = "client-id"
      client_secret_wo           = "secret"
      on_unauthenticated_request = "deny"
      scope                      = "openid profile"
      session_cookie_name        = "my-cookie"
      session_timeout            = 3600

      authentication_request_extra_params = {
        prompt = "login"
      }
    }
  }

  action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:targetgroup/app/0123456789abcdef"
  }
}
`, testListenerARN),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "action.0.authenticate_oidc.0.on_unauthenticated_request", "deny"),
					resource.TestCheckResourceAttr(resourceName, "action.0.authenticate_oidc.0.scope", "openid profile"),
					resource.TestCheckResourceAttr(resourceName, "action.0.authenticate_oidc.0.session_cookie_name", "my-cookie"),
					resource.TestCheckResourceAttr(resourceName, "action.0.authenticate_oidc.0.session_timeout", "3600"),
					resource.TestCheckResourceAttr(resourceName, "action.0.authenticate_oidc.0.authentication_request_extra_params.prompt", "login"),
					resource.TestCheckNoResourceAttr(resourceName, "action.0.authenticate_oidc.0.client_secret_wo_version"),
					checkSecretNotInState("secret"),
				),
			},
			{
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func forwardOnlyConfig(forward string) string {
	return fmt.Sprintf(`
resource "alb_listener_rule" "test" {
  listener_arn = %q
  priority     = 10

  condition {
    host_header {
      values = ["example.com"]
    }
  }

  action {
    type = "forward"
    %s
  }
}
`, testListenerARN, forward)
}

func TestListenerRule_forward(t *testing.T) {
	fake := newFakeELBv2()

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.providerFactories(),
		Steps: []resource.TestStep{
			{
				Config: forwardOnlyConfig(`
    forward {
      target_group {
        arn    = "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:targetgroup/blue/0123456789abcdef"
        weight = 80
      }

      target_group {
        arn    = "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:targetgroup/green/0123456789abcdef"
        weight = 20
      }

      stickiness {
        enabled  = true
        duration = 3600
      }
    }`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "action.#", "1"),
					resource.TestCheckNoResourceAttr(resourceName, "action.0.target_group_arn"),
					resource.TestCheckResourceAttr(resourceName, "action.0.forward.0.target_group.#", "2"),
					resource.TestCheckTypeSetElemNestedAttrs(resourceName, "action.0.forward.0.target_group.*", map[string]string{
						"arn":    "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:targetgroup/blue/0123456789abcdef",
						"weight": "80",
					}),
					resource.TestCheckTypeSetElemNestedAttrs(resourceName, "action.0.forward.0.target_group.*", map[string]string{
						"arn":    "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:targetgroup/green/0123456789abcdef",
						"weight": "20",
					}),
					resource.TestCheckResourceAttr(resourceName, "action.0.forward.0.stickiness.0.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "action.0.forward.0.stickiness.0.duration", "3600"),
				),
			},
			{
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
			// A forward block with one target group and no stickiness.
			{
				Config: forwardOnlyConfig(`
    forward {
      target_group {
        arn = "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:targetgroup/blue/0123456789abcdef"
      }
    }`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(resourceName, "action.0.target_group_arn"),
					resource.TestCheckResourceAttr(resourceName, "action.0.forward.0.target_group.#", "1"),
					resource.TestCheckResourceAttr(resourceName, "action.0.forward.0.target_group.0.weight", "1"),
					resource.TestCheckResourceAttr(resourceName, "action.0.forward.0.stickiness.#", "0"),
				),
			},
			{
				Config: forwardOnlyConfig(`target_group_arn = "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:targetgroup/green/0123456789abcdef"`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "action.0.target_group_arn", "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:targetgroup/green/0123456789abcdef"),
					resource.TestCheckResourceAttr(resourceName, "action.0.forward.#", "0"),
				),
			},
			{
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func TestListenerRule_conditions(t *testing.T) {
	fake := newFakeELBv2()

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.providerFactories(),
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "alb_listener_rule" "test" {
  listener_arn = %q
  priority     = 1

  condition {
    host_header {
      values = ["example.com", "*.example.com"]
    }
  }

  condition {
    http_header {
      http_header_name = "X-Forwarded-For"
      values           = ["192.0.2.*"]
    }
  }

  condition {
    http_request_method {
      values = ["GET", "HEAD"]
    }
  }

  condition {
    path_pattern {
      regex_values = ["^/api/v[0-9]+/.*$"]
    }
  }

  condition {
    query_string {
      key   = "health"
      value = "check"
    }

    query_string {
      value = "bar"
    }
  }

  condition {
    source_ip {
      values = ["192.0.2.0/24", "2001:db8::/32"]
    }
  }

  action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:targetgroup/app/0123456789abcdef"
  }
}
`, testListenerARN),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "condition.#", "6"),
					resource.TestCheckTypeSetElemAttr(resourceName, "condition.*.host_header.0.values.*", "*.example.com"),
					resource.TestCheckTypeSetElemNestedAttrs(resourceName, "condition.*.http_header.*", map[string]string{
						"http_header_name": "X-Forwarded-For",
					}),
					resource.TestCheckTypeSetElemAttr(resourceName, "condition.*.http_request_method.0.values.*", "HEAD"),
					resource.TestCheckTypeSetElemAttr(resourceName, "condition.*.path_pattern.0.regex_values.*", "^/api/v[0-9]+/.*$"),
					resource.TestCheckTypeSetElemNestedAttrs(resourceName, "condition.*.query_string.*", map[string]string{
						"key":   "health",
						"value": "check",
					}),
					resource.TestCheckTypeSetElemAttr(resourceName, "condition.*.source_ip.0.values.*", "2001:db8::/32"),
				),
			},
			{
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				Config: fmt.Sprintf(`
resource "alb_listener_rule" "test" {
  listener_arn = %q
  priority     = 1

  condition {
    host_header {
      regex_values = ["^example\\.com:8443$"]
    }
  }

  condition {
    http_header {
      http_header_name = "User-Agent"
      regex_values     = ["^curl/.*$"]
    }
  }

  action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:targetgroup/app/0123456789abcdef"
  }
}
`, testListenerARN),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "condition.#", "2"),
					resource.TestCheckTypeSetElemAttr(resourceName, "condition.*.host_header.0.regex_values.*", `^example\.com:8443$`),
					resource.TestCheckTypeSetElemAttr(resourceName, "condition.*.http_header.0.regex_values.*", "^curl/.*$"),
					checkFake(func() error {
						if got := len(fake.rule(fake.onlyRuleARN()).Conditions); got != 2 {
							return fmt.Errorf("conditions on the rule: want 2, got %d", got)
						}

						return nil
					}),
				),
			},
		},
	})
}

func priorityConfig(priority string, tags string) string {
	return fmt.Sprintf(`
resource "alb_listener_rule" "test" {
  listener_arn = %q
  %s
  %s

  condition {
    path_pattern {
      values = ["/app/*"]
    }
  }

  action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:targetgroup/app/0123456789abcdef"
  }
}
`, testListenerARN, priority, tags)
}

func TestListenerRule_priority(t *testing.T) {
	fake := newFakeELBv2()
	fake.addRule(5)
	fake.addRule(10)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.providerFactories(),
		Steps: []resource.TestStep{
			// Without a priority, the rule takes the next one after the highest.
			{
				Config: priorityConfig("", ""),
				Check:  resource.TestCheckResourceAttr(resourceName, "priority", "11"),
			},
			{
				Config: priorityConfig("priority = 20", ""),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "priority", "20"),
					checkFake(func() error {
						if got := fake.modifyCount(); got != 0 {
							return fmt.Errorf("ModifyRule calls: want 0, got %d", got)
						}

						return nil
					}),
				),
			},
			{
				Config:      priorityConfig("priority = 5", ""),
				ExpectError: regexp.MustCompile(`currently in use`),
			},
		},
	})
}

func TestListenerRule_tags(t *testing.T) {
	fake := newFakeELBv2()

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.providerFactories(),
		Steps: []resource.TestStep{
			{
				Config: priorityConfig("priority = 1", `tags = { Name = "app", Env = "dev" }`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "tags.%", "2"),
					resource.TestCheckResourceAttr(resourceName, "tags.Name", "app"),
					resource.TestCheckResourceAttr(resourceName, "tags.Env", "dev"),
				),
			},
			{
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				Config: priorityConfig("priority = 1", `tags = { Name = "app", Team = "web" }`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "tags.%", "2"),
					resource.TestCheckResourceAttr(resourceName, "tags.Team", "web"),
					resource.TestCheckNoResourceAttr(resourceName, "tags.Env"),
				),
			},
			{
				Config: priorityConfig("priority = 1", ""),
				Check:  resource.TestCheckNoResourceAttr(resourceName, "tags.%"),
			},
		},
	})
}

func TestListenerRule_disappears(t *testing.T) {
	fake := newFakeELBv2()
	var firstARN string

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.providerFactories(),
		Steps: []resource.TestStep{
			{
				Config: oidcConfig("secret", 1, "openid"),
				Check: checkFake(func() error {
					firstARN = fake.onlyRuleARN()
					return nil
				}),
			},
			// The rule is deleted outside of Terraform: it is created again,
			// and the secret is sent with it.
			{
				PreConfig: func() { fake.deleteOutside(firstARN) },
				Config:    oidcConfig("secret", 1, "openid"),
				Check: checkFake(func() error {
					arn := fake.onlyRuleARN()

					if arn == firstARN {
						return fmt.Errorf("rule should have been created again")
					}

					if got := fake.secret(arn); got != "secret" {
						return fmt.Errorf("secret on the rule: want secret, got %q", got)
					}

					return nil
				}),
			},
		},
	})
}

func targetGroups(n int) string {
	var b strings.Builder

	for i := range n {
		fmt.Fprintf(&b, "target_group {\n arn = \"tg-%d\"\n }\n", i)
	}

	return b.String()
}

func TestListenerRule_requiredBlocksAndPriority(t *testing.T) {
	cases := map[string]struct{ config, err string }{
		"no action":         {config: ruleConfig(testPathCondition), err: "action must have a configuration value"},
		"no condition":      {config: ruleConfig(testForwardAction), err: "condition must have a configuration value"},
		"priority too low":  {config: priorityConfig("priority = 0", ""), err: "must be between 1 and 50000"},
		"priority too high": {config: priorityConfig("priority = 50001", ""), err: "must be between 1 and 50000"},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			runSteps(t, newFakeELBv2(), resource.TestStep{Config: c.config, PlanOnly: true, ExpectError: errRegexp(c.err)})
		})
	}
}

func TestListenerRule_validation(t *testing.T) {
	const tg = `"arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:targetgroup/app/0123456789abcdef"`
	const oidc = `
    authenticate_oidc {
      issuer                 = "https://idp.example.com"
      authorization_endpoint = "https://idp.example.com/authorize"
      token_endpoint         = "https://idp.example.com/token"
      user_info_endpoint     = "https://idp.example.com/userinfo"
      client_id              = "client-id"
      client_secret_wo       = "secret"
    }`

	cases := map[string]struct {
		conditions string
		actions    string
		err        string
	}{
		"two forward actions": {
			actions: `
  action {
    type             = "forward"
    target_group_arn = ` + tg + `
  }

  action {
    type             = "forward"
    target_group_arn = ` + tg + `
  }`,
			err: "exactly one `forward` action",
		},
		"oidc only": {
			actions: `
  action {
    type = "authenticate-oidc"
` + oidc + `
  }`,
			err: "exactly one `forward` action",
		},
		"oidc without block": {
			actions: `
  action {
    type = "authenticate-oidc"
  }

  action {
    type             = "forward"
    target_group_arn = ` + tg + `
  }`,
			err: "`authenticate_oidc` must be specified",
		},
		"oidc after forward": {
			actions: `
  action {
    type             = "forward"
    target_group_arn = ` + tg + `
  }

  action {
    type = "authenticate-oidc"
` + oidc + `
  }`,
			err: "must be performed before the `forward` action",
		},
		"forward with both forms": {
			actions: `
  action {
    type             = "forward"
    target_group_arn = ` + tg + `

    forward {
      target_group {
        arn = ` + tg + `
      }
    }
  }`,
			err: "Exactly one of `target_group_arn` or `forward`",
		},
		"forward without target": {
			actions: `
  action {
    type = "forward"
  }`,
			err: "Exactly one of `target_group_arn` or `forward`",
		},
		"forward with oidc block": {
			actions: `
  action {
    type             = "forward"
    target_group_arn = ` + tg + `
` + oidc + `
  }`,
			err: "can only be specified when `type` is `authenticate-oidc`",
		},
		"unsupported action type": {
			actions: `
  action {
    type = "redirect"
  }`,
			err: `value must be one of`,
		},
		"condition with two types": {
			conditions: `
  condition {
    host_header {
      values = ["example.com"]
    }

    path_pattern {
      values = ["/*"]
    }
  }`,
			err: "must set exactly one of",
		},
		"empty condition": {
			conditions: `
  condition {
  }`,
			err: "must set exactly one of",
		},
		"host header with values and regex": {
			conditions: `
  condition {
    host_header {
      values       = ["example.com"]
      regex_values = ["^example$"]
    }
  }`,
			err: "Exactly one of `values` or `regex_values`",
		},
		"two oidc actions": {
			actions: oidcAction("a") + oidcAction("b") + testForwardAction,
			err:     "at most one `authenticate-oidc` action",
		},
		"three actions": {
			actions: oidcAction("a") + oidcAction("b") + testForwardAction,
			err:     "at most 2 elements",
		},
		"same order": {
			actions: strings.Replace(oidcAction("a"), "action {", "action {\n order = 2", 1) + testForwardAction,
			err:     "must be performed before the `forward` action",
		},
		"oidc with target group": {
			actions: strings.Replace(oidcAction("a"), "action {", "action {\n target_group_arn = "+strconv.Quote(testTargetGroupARN), 1) + testForwardAction,
			err:     "can only be specified when `type` is `forward`",
		},
		"oidc without secret": {
			actions: strings.Replace(oidcAction("a"), `client_secret_wo       = "a"`, "", 1) + testForwardAction,
			err:     `The argument "client_secret_wo" is required`,
		},
		"invalid on_unauthenticated_request": {
			actions: oidcAction("a", `on_unauthenticated_request = "reject"`) + testForwardAction,
			err:     "value must be one of",
		},
		"too many extra params": {
			actions: oidcAction("a", `authentication_request_extra_params = { for i in range(11) : "k${i}" => "v" }`) + testForwardAction,
			err:     "at most 10 elements",
		},
		"order out of range": {
			actions: strings.Replace(testForwardAction, "action {", "action {\n order = 50001", 1),
			err:     "must be between 1 and 50000",
		},
		"too many target groups": {
			actions: "action {\n type = \"forward\"\n forward {\n" + targetGroups(6) + "}\n }",
			err:     "at most 5 elements",
		},
		"forward block without target group": {
			actions: "action {\n type = \"forward\"\n forward {\n }\n }",
			err:     "must have a configuration value",
		},
		"weight out of range": {
			actions: "action {\n type = \"forward\"\n forward {\n target_group {\n arn = \"a\"\n weight = 1000\n }\n }\n }",
			err:     "must be between 0 and 999",
		},
		"stickiness duration out of range": {
			actions: "action {\n type = \"forward\"\n forward {\n target_group {\n arn = \"a\"\n }\n stickiness {\n duration = 604801\n }\n }\n }",
			err:     "must be between 1 and 604800",
		},
		"path pattern without values": {
			conditions: "condition {\n path_pattern {\n }\n }",
			err:        "Exactly one of `values` or `regex_values`",
		},
		"http header with values and regex": {
			conditions: "condition {\n http_header {\n http_header_name = \"X-A\"\n values = [\"a\"]\n regex_values = [\"a\"]\n }\n }",
			err:        "Exactly one of `values` or `regex_values`",
		},
		"invalid http header name": {
			conditions: "condition {\n http_header {\n http_header_name = \"X A\"\n values = [\"a\"]\n }\n }",
			err:        "must be 1 to 40 characters",
		},
		"invalid http request method": {
			conditions: "condition {\n http_request_method {\n values = [\"GET*\"]\n }\n }",
			err:        "must be 1 to 40 characters",
		},
		"empty values": {
			conditions: "condition {\n source_ip {\n values = []\n }\n }",
			err:        "at least 1 elements",
		},
		"pattern too long": {
			conditions: "condition {\n path_pattern {\n values = [\"/" + strings.Repeat("a", 128) + "\"]\n }\n }",
			err:        "string length must be between 1 and 128",
		},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			conditions := c.conditions

			if conditions == "" {
				conditions = `
  condition {
    path_pattern {
      values = ["/*"]
    }
  }`
			}

			actions := c.actions

			if actions == "" {
				actions = `
  action {
    type             = "forward"
    target_group_arn = ` + tg + `
  }`
			}

			fake := newFakeELBv2()

			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: fake.providerFactories(),
				Steps: []resource.TestStep{
					{
						Config: fmt.Sprintf(`
resource "alb_listener_rule" "test" {
  listener_arn = %q
  priority     = 1
%s
%s
}
`, testListenerARN, conditions, actions),
						PlanOnly:    true,
						ExpectError: errRegexp(c.err),
					},
				},
			})
		})
	}
}
