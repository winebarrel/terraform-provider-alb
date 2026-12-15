package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	awstypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

const (
	testTargetGroupARN      = "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:targetgroup/app/0123456789abcdef"
	testOtherListenerARN    = "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:listener/app/test/0123456789abcdef/fedcba9876543210"
	testPathCondition       = "condition {\n path_pattern {\n values = [\"/app/*\"]\n }\n }\n"
	testForwardAction       = "action {\n type = \"forward\"\n target_group_arn = \"" + testTargetGroupARN + "\"\n }\n"
	errAccessDenied         = "AccessDenied: not authorized"
	actionUpdate            = plancheck.ResourceActionUpdate
	actionReplace           = plancheck.ResourceActionReplace
	actionDestroyThenCreate = plancheck.ResourceActionDestroyBeforeCreate
)

// ruleConfig returns a rule with priority 1 and the given blocks and arguments.
func ruleConfig(body ...string) string {
	return fmt.Sprintf("resource \"alb_listener_rule\" \"test\" {\n listener_arn = %q\n priority = 1\n %s\n}\n",
		testListenerARN, strings.Join(body, "\n"))
}

// oidcAction returns an authenticate-oidc action. extra is added to its
// authenticate_oidc block.
func oidcAction(secret string, extra ...string) string {
	return fmt.Sprintf(`
  action {
    type = "authenticate-oidc"

    authenticate_oidc {
      issuer                 = "https://idp.example.com"
      authorization_endpoint = "https://idp.example.com/authorize"
      token_endpoint         = "https://idp.example.com/token"
      user_info_endpoint     = "https://idp.example.com/userinfo"
      client_id              = "client-id"
      client_secret_wo       = %q
      %s
    }
  }
`, secret, strings.Join(extra, "\n"))
}

func expectAction(action plancheck.ResourceActionType) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{
		PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(resourceName, action)},
	}
}

func expectNoChange() resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{
		PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
	}
}

func checkSecret(fake *fakeELBv2, secret string, sends int) resource.TestCheckFunc {
	return checkFake(func() error {
		if got := fake.secret(fake.onlyRuleARN()); got != secret {
			return fmt.Errorf("secret on the rule: want %q, got %q", secret, got)
		}

		if got := fake.sends(); got != sends {
			return fmt.Errorf("secret sends: want %d, got %d", sends, got)
		}

		return nil
	})
}

func runSteps(t *testing.T, fake *fakeELBv2, steps ...resource.TestStep) {
	t.Helper()

	others := fake.ruleCount()

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.providerFactories(),
		Steps:                    steps,
		CheckDestroy: func(*terraform.State) error {
			if got := fake.ruleCount(); got > others {
				return fmt.Errorf("rules left after destroy: want at most %d, got %d", others, got)
			}

			return nil
		},
	})
}

// Adding OIDC to an existing rule must send the secret: the rule has none to reuse.
func TestListenerRule_addAndRemoveOIDC(t *testing.T) {
	fake := newFakeELBv2()

	runSteps(t, fake,
		resource.TestStep{Config: ruleConfig(testPathCondition, testForwardAction)},
		resource.TestStep{
			Config:           ruleConfig(testPathCondition, oidcAction("secret-1"), testForwardAction),
			ConfigPlanChecks: expectAction(actionUpdate),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(resourceName, "action.0.type", "authenticate-oidc"),
				resource.TestCheckResourceAttr(resourceName, "action.1.type", "forward"),
				checkSecret(fake, "secret-1", 1),
			),
		},
		resource.TestStep{
			Config: ruleConfig(testPathCondition, testForwardAction),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(resourceName, "action.#", "1"),
				resource.TestCheckResourceAttr(resourceName, "action.0.type", "forward"),
			),
		},
		resource.TestStep{
			Config: ruleConfig(testPathCondition, oidcAction("secret-2"), testForwardAction),
			Check:  checkSecret(fake, "secret-2", 2),
		},
	)
}

func TestListenerRule_secretWithoutVersion(t *testing.T) {
	fake := newFakeELBv2()

	runSteps(t, fake,
		resource.TestStep{
			Config: ruleConfig(testPathCondition, oidcAction("secret-1"), testForwardAction),
			Check:  checkSecret(fake, "secret-1", 1),
		},
		// Terraform cannot see a change of the secret alone.
		resource.TestStep{
			Config:           ruleConfig(testPathCondition, oidcAction("secret-2"), testForwardAction),
			ConfigPlanChecks: expectNoChange(),
			Check:            checkSecret(fake, "secret-1", 1),
		},
		resource.TestStep{
			Config: ruleConfig(testPathCondition, oidcAction("secret-2", "client_secret_wo_version = 1"), testForwardAction),
			Check:  checkSecret(fake, "secret-2", 2),
		},
	)
}

// The use case of this provider: the secret comes from an ephemeral value.
func TestListenerRule_ephemeralSecret(t *testing.T) {
	fake := newFakeELBv2()
	config := "variable \"secret\" {\n type = string\n ephemeral = true\n default = \"ephemeral-secret\"\n}\n" +
		strings.Replace(ruleConfig(testPathCondition, oidcAction("SECRET"), testForwardAction), `"SECRET"`, "var.secret", 1)

	runSteps(t, fake, resource.TestStep{
		Config: config,
		Check: resource.ComposeAggregateTestCheckFunc(
			checkSecret(fake, "ephemeral-secret", 1),
			checkSecretNotInState("ephemeral-secret"),
		),
	})
}

// When sending a new secret fails, the next apply has to send it again.
func TestListenerRule_secretResentAfterFailure(t *testing.T) {
	fake := newFakeELBv2()
	rotated := oidcConfig("secret-2", 2, "openid")

	runSteps(t, fake,
		resource.TestStep{Config: oidcConfig("secret-1", 1, "openid")},
		resource.TestStep{
			PreConfig:   func() { fake.failNext("ModifyRule", errors.New(errAccessDenied)) },
			Config:      rotated,
			ExpectError: regexp.MustCompile("Failed to modify listener rule"),
		},
		resource.TestStep{
			Config: rotated,
			Check:  checkSecret(fake, "secret-2", 2),
		},
	)
}

// Removing an optional argument goes back to its default.
func TestListenerRule_oidcDefaultsRestored(t *testing.T) {
	fake := newFakeELBv2()

	runSteps(t, fake,
		resource.TestStep{
			Config: ruleConfig(testPathCondition, oidcAction("secret",
				`scope = "openid email"`,
				`session_cookie_name = "my-cookie"`,
				`session_timeout = 60`,
				`on_unauthenticated_request = "allow"`,
				`authentication_request_extra_params = { prompt = "login" }`,
			), testForwardAction),
		},
		resource.TestStep{
			Config: ruleConfig(testPathCondition, oidcAction("secret"), testForwardAction),
			Check: checkFake(func() error {
				c := fake.rule(fake.onlyRuleARN()).Actions[0].AuthenticateOidcConfig

				if aws.ToString(c.Scope) != "openid" || aws.ToString(c.SessionCookieName) != "AWSELBAuthSessionCookie" ||
					aws.ToInt64(c.SessionTimeout) != 604800 || c.OnUnauthenticatedRequest != "authenticate" ||
					len(c.AuthenticationRequestExtraParams) != 0 {
					return fmt.Errorf("rule should have the default OIDC settings: %+v", c)
				}

				return nil
			}),
		},
	)
}

func TestListenerRule_actionOrder(t *testing.T) {
	ordered := func(action string, order int) string {
		return strings.Replace(action, "action {", fmt.Sprintf("action {\n order = %d", order), 1)
	}

	t.Run("explicit", func(t *testing.T) {
		fake := newFakeELBv2()

		runSteps(t, fake, resource.TestStep{
			Config: ruleConfig(testPathCondition, ordered(oidcAction("secret"), 10), ordered(testForwardAction, 20)),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(resourceName, "action.0.order", "10"),
				resource.TestCheckResourceAttr(resourceName, "action.1.order", "20"),
			),
		})
	})

	// order decides which action runs first, not the position of the block.
	t.Run("written in reverse", func(t *testing.T) {
		fake := newFakeELBv2()
		config := ruleConfig(testPathCondition, ordered(testForwardAction, 2), ordered(oidcAction("secret"), 1))

		runSteps(t, fake,
			resource.TestStep{
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "action.0.type", "forward"),
					resource.TestCheckResourceAttr(resourceName, "action.1.type", "authenticate-oidc"),
					checkSecret(fake, "secret", 1),
				),
			},
			resource.TestStep{Config: config, ConfigPlanChecks: expectNoChange()},
		)
	})

	// Without order, an action takes its position even if the state has
	// another value for that position.
	t.Run("removed", func(t *testing.T) {
		fake := newFakeELBv2()

		runSteps(t, fake,
			resource.TestStep{Config: ruleConfig(testPathCondition, ordered(testForwardAction, 5))},
			resource.TestStep{
				Config: ruleConfig(testPathCondition, oidcAction("secret"), testForwardAction),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "action.0.order", "1"),
					resource.TestCheckResourceAttr(resourceName, "action.1.order", "2"),
				),
			},
		)
	})
}

func TestListenerRule_listenerChangeReplaces(t *testing.T) {
	fake := newFakeELBv2()
	config := ruleConfig(testPathCondition, testForwardAction)

	runSteps(t, fake,
		resource.TestStep{Config: config},
		resource.TestStep{
			Config:           strings.Replace(config, testListenerARN, testOtherListenerARN, 1),
			ConfigPlanChecks: expectAction(actionReplace),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(resourceName, "listener_arn", testOtherListenerARN),
				checkFake(func() error {
					if got := fake.ruleCount(); got != 1 {
						return fmt.Errorf("rules: want 1, got %d", got)
					}

					return nil
				}),
			),
		},
	)
}

// Changes made outside of Terraform are detected and reverted.
func TestListenerRule_drift(t *testing.T) {
	config := ruleConfig(`tags = { Name = "app" }`, testPathCondition, oidcAction("secret"), testForwardAction)

	cases := map[string]struct {
		change func(*fakeRule)
		check  resource.TestCheckFunc
	}{
		"oidc setting": {
			change: func(r *fakeRule) { r.rule.Actions[0].AuthenticateOidcConfig.Scope = aws.String("openid phone") },
			check:  resource.TestCheckResourceAttr(resourceName, "action.0.authenticate_oidc.0.scope", "openid"),
		},
		"oidc action removed": {
			change: func(r *fakeRule) { r.rule.Actions, r.secret = r.rule.Actions[1:], "" },
			check:  resource.TestCheckResourceAttr(resourceName, "action.#", "2"),
		},
		"condition": {
			change: func(r *fakeRule) {
				r.rule.Conditions = []awstypes.RuleCondition{{
					Field:             aws.String("path-pattern"),
					PathPatternConfig: &awstypes.PathPatternConditionConfig{Values: []string{"/other/*"}},
				}}
			},
			check: resource.TestCheckTypeSetElemAttr(resourceName, "condition.*.path_pattern.0.values.*", "/app/*"),
		},
		"priority": {
			change: func(r *fakeRule) { r.rule.Priority = aws.String("30") },
			check:  resource.TestCheckResourceAttr(resourceName, "priority", "1"),
		},
		"tags": {
			change: func(r *fakeRule) { r.tags = map[string]string{"Name": "changed", "Extra": "x"} },
			check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(resourceName, "tags.%", "1"),
				resource.TestCheckResourceAttr(resourceName, "tags.Name", "app"),
			),
		},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			fake := newFakeELBv2()

			runSteps(t, fake,
				resource.TestStep{Config: config},
				resource.TestStep{
					PreConfig:        func() { fake.changeOutside(fake.onlyRuleARN(), c.change) },
					Config:           config,
					ConfigPlanChecks: expectAction(actionUpdate),
					Check: resource.ComposeAggregateTestCheckFunc(
						c.check,
						checkFake(func() error {
							if got := fake.secret(fake.onlyRuleARN()); got != "secret" {
								return fmt.Errorf("secret on the rule: want secret, got %q", got)
							}

							return nil
						}),
					),
				},
			)
		})
	}
}

func TestListenerRule_emptyTags(t *testing.T) {
	fake := newFakeELBv2()

	runSteps(t, fake, resource.TestStep{
		Config: ruleConfig("tags = {}", testPathCondition, testForwardAction),
		Check:  resource.TestCheckResourceAttr(resourceName, "tags.%", "0"),
	})
}

func TestListenerRule_stickinessDisabled(t *testing.T) {
	fake := newFakeELBv2()
	forward := func(stickiness string) string {
		return fmt.Sprintf("action {\n type = \"forward\"\n forward {\n target_group {\n arn = %q\n }\n %s\n }\n }", testTargetGroupARN, stickiness)
	}

	runSteps(t, fake,
		resource.TestStep{
			Config: ruleConfig(testPathCondition, forward("stickiness {\n duration = 600\n }")),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(resourceName, "action.0.forward.0.stickiness.0.enabled", "false"),
				resource.TestCheckResourceAttr(resourceName, "action.0.forward.0.stickiness.0.duration", "600"),
			),
		},
		resource.TestStep{
			Config: ruleConfig(testPathCondition, forward("")),
			Check:  resource.TestCheckResourceAttr(resourceName, "action.0.forward.0.stickiness.#", "0"),
		},
	)
}

// createOutside creates an OIDC rule like the one of oidcConfig outside of Terraform.
func createOutside(t *testing.T, fake *fakeELBv2) string {
	t.Helper()

	output, err := fake.CreateRule(context.Background(), &elasticloadbalancingv2.CreateRuleInput{
		ListenerArn: aws.String(testListenerARN),
		Priority:    aws.Int32(100),
		Conditions: []awstypes.RuleCondition{{
			Field:          aws.String("source-ip"),
			SourceIpConfig: &awstypes.SourceIpConditionConfig{Values: []string{"203.0.113.0/24"}},
		}},
		Actions: []awstypes.Action{
			{
				Type:  awstypes.ActionTypeEnumAuthenticateOidc,
				Order: aws.Int32(1),
				AuthenticateOidcConfig: &awstypes.AuthenticateOidcActionConfig{
					Issuer:                aws.String("https://idp.example.com"),
					AuthorizationEndpoint: aws.String("https://idp.example.com/authorize"),
					TokenEndpoint:         aws.String("https://idp.example.com/token"),
					UserInfoEndpoint:      aws.String("https://idp.example.com/userinfo"),
					ClientId:              aws.String("client-id"),
					ClientSecret:          aws.String("old-secret"),
				},
			},
			{Type: awstypes.ActionTypeEnumForward, Order: aws.Int32(2), TargetGroupArn: aws.String(testTargetGroupARN)},
		},
	})

	if err != nil {
		t.Fatal(err)
	}

	return aws.ToString(output.Rules[0].RuleArn)
}

// The migration described in the README: import a rule made by another tool.
func TestListenerRule_importExistingRule(t *testing.T) {
	withVersion := oidcConfig("new-secret", 1, "openid")
	withoutVersion := strings.Replace(withVersion, "client_secret_wo_version = 1", "", 1)

	importStep := func(arn, config string) resource.TestStep {
		return resource.TestStep{
			Config:             config,
			ResourceName:       resourceName,
			ImportState:        true,
			ImportStateId:      arn,
			ImportStatePersist: true,
		}
	}

	t.Run("with a secret version", func(t *testing.T) {
		fake := newFakeELBv2()
		arn := createOutside(t, fake)

		runSteps(t, fake,
			importStep(arn, withVersion),
			resource.TestStep{
				Config:           withVersion,
				ConfigPlanChecks: expectAction(actionUpdate),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "id", arn),
					checkSecret(fake, "new-secret", 2),
				),
			},
		)
	})

	t.Run("without a secret version", func(t *testing.T) {
		fake := newFakeELBv2()
		arn := createOutside(t, fake)

		runSteps(t, fake,
			importStep(arn, withoutVersion),
			resource.TestStep{
				Config:           withoutVersion,
				ConfigPlanChecks: expectNoChange(),
				Check:            checkSecret(fake, "old-secret", 1),
			},
		)
	})
}

func TestListenerRule_importErrors(t *testing.T) {
	config := ruleConfig(testPathCondition, testForwardAction)
	fake := newFakeELBv2()
	arn := createOutside(t, fake)
	fake.changeOutside(arn, func(r *fakeRule) {
		r.rule.Priority = aws.String("default")
		r.rule.IsDefault = aws.Bool(true)
	})

	runSteps(t, fake,
		resource.TestStep{
			Config:        config,
			ResourceName:  resourceName,
			ImportState:   true,
			ImportStateId: arn + "-missing",
			ExpectError:   regexp.MustCompile("Cannot import non-existent remote object"),
		},
		resource.TestStep{
			Config:        config,
			ResourceName:  resourceName,
			ImportState:   true,
			ImportStateId: arn,
			ExpectError:   errRegexp("the default rule cannot be managed"),
		},
	)
}

func TestListenerRule_priorityRace(t *testing.T) {
	t.Run("retried", func(t *testing.T) {
		fake := newFakeELBv2()
		fake.addRule(5)
		// Another rule takes priority 6 after it was chosen.
		fake.beforeCreate = func() { fake.addRule(6) }

		runSteps(t, fake, resource.TestStep{
			Config: priorityConfig("", ""),
			Check:  resource.TestCheckResourceAttr(resourceName, "priority", "7"),
		})
	})

	t.Run("gives up", func(t *testing.T) {
		fake := newFakeELBv2()

		for range createRetries {
			fake.failNext("CreateRule", &awstypes.PriorityInUseException{Message: aws.String("priority is currently in use")})
		}

		runSteps(t, fake, resource.TestStep{
			Config:      priorityConfig("", ""),
			ExpectError: errRegexp("priority is currently in use"),
		})
	})
}

func TestListenerRule_createErrors(t *testing.T) {
	cases := map[string]struct {
		op, config, err string
	}{
		"create": {
			op: "CreateRule", config: priorityConfig("priority = 1", ""), err: "Failed to create listener rule",
		},
		"choose priority": {
			op: "DescribeRules", config: priorityConfig("", ""), err: "Failed to create listener rule",
		},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			fake := newFakeELBv2()
			fake.failNext(c.op, errors.New(errAccessDenied))

			runSteps(t, fake,
				resource.TestStep{Config: c.config, ExpectError: errRegexp(c.err)},
				resource.TestStep{Config: c.config},
			)
		})
	}
}

// When the rule is created but cannot be read back, it must stay in the state
// so that the next apply replaces it instead of leaving it behind.
func TestListenerRule_createdButNotRead(t *testing.T) {
	cases := map[string]struct {
		op  string
		err error
		msg string
	}{
		"read fails":      {op: "DescribeRules", err: errors.New(errAccessDenied), msg: "Failed to read listener rule"},
		"tags read fails": {op: "DescribeTags", err: errors.New(errAccessDenied), msg: "Failed to read listener rule tags"},
		"not found":       {op: "DescribeRules", err: notFound("rule"), msg: "was not found after it was created"},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			fake := newFakeELBv2()
			fake.failNext(c.op, c.err)
			config := oidcConfig("secret", 1, "openid")

			runSteps(t, fake,
				resource.TestStep{Config: config, ExpectError: errRegexp(c.msg)},
				resource.TestStep{
					Config:           config,
					ConfigPlanChecks: expectAction(actionDestroyThenCreate),
					Check:            checkSecret(fake, "secret", 2),
				},
			)
		})
	}
}

// A failed update is reported, and the next apply completes it.
func TestListenerRule_updateErrors(t *testing.T) {
	before := strings.Replace(ruleConfig(`tags = { Name = "app", Env = "dev" }`, testPathCondition, testForwardAction), "priority = 1", "priority = 2", 1)
	after := ruleConfig(`tags = { Name = "new" }`, strings.Replace(testPathCondition, "/app/*", "/new/*", 1), testForwardAction)

	cases := map[string]string{
		"SetRulePriorities": "Failed to set listener rule priority",
		"ModifyRule":        "Failed to modify listener rule",
		"RemoveTags":        "Failed to remove listener rule tags",
		"AddTags":           "Failed to add listener rule tags",
	}

	for op, msg := range cases {
		t.Run(op, func(t *testing.T) {
			fake := newFakeELBv2()

			runSteps(t, fake,
				resource.TestStep{Config: before},
				resource.TestStep{
					PreConfig:   func() { fake.failNext(op, errors.New(errAccessDenied)) },
					Config:      after,
					ExpectError: errRegexp(msg),
				},
				resource.TestStep{
					Config: after,
					Check: resource.ComposeAggregateTestCheckFunc(
						resource.TestCheckResourceAttr(resourceName, "priority", "1"),
						resource.TestCheckTypeSetElemAttr(resourceName, "condition.*.path_pattern.0.values.*", "/new/*"),
						resource.TestCheckResourceAttr(resourceName, "tags.%", "1"),
						resource.TestCheckResourceAttr(resourceName, "tags.Name", "new"),
					),
				},
			)
		})
	}
}

func TestListenerRule_refreshErrors(t *testing.T) {
	config := ruleConfig(testPathCondition, testForwardAction)

	for op, msg := range map[string]string{
		"DescribeRules": "Failed to read listener rule",
		"DescribeTags":  "Failed to read listener rule tags",
	} {
		t.Run(op, func(t *testing.T) {
			fake := newFakeELBv2()

			runSteps(t, fake,
				resource.TestStep{Config: config},
				resource.TestStep{
					PreConfig:   func() { fake.failNext(op, errors.New(errAccessDenied)) },
					Config:      config,
					ExpectError: errRegexp(msg),
				},
				// An error other than "not found" must not drop the rule from the state.
				resource.TestStep{Config: config, ConfigPlanChecks: expectNoChange()},
			)
		})
	}
}

func TestListenerRule_deleteErrors(t *testing.T) {
	config := ruleConfig(testPathCondition, testForwardAction)

	t.Run("reported", func(t *testing.T) {
		fake := newFakeELBv2()

		runSteps(t, fake,
			resource.TestStep{Config: config},
			resource.TestStep{
				PreConfig:   func() { fake.failNext("DeleteRule", errors.New(errAccessDenied)) },
				Config:      config,
				Destroy:     true,
				ExpectError: errRegexp("Failed to delete listener rule"),
			},
			resource.TestStep{Config: config, ConfigPlanChecks: expectNoChange()},
		)
	})

	// Someone else deletes the rule between the refresh and the delete.
	t.Run("already deleted", func(t *testing.T) {
		fake := newFakeELBv2()

		runSteps(t, fake,
			resource.TestStep{Config: config},
			resource.TestStep{
				PreConfig: func() {
					arn := fake.onlyRuleARN()
					fake.beforeDelete = func() { fake.deleteOutside(arn) }
				},
				Config:  config,
				Destroy: true,
			},
		)
	})
}

// Values that are only known at apply time must not be rejected at plan time.
func TestListenerRule_unknownValues(t *testing.T) {
	// The output of a terraform_data resource is unknown until it is created.
	unknown := func(value string) string {
		return "resource \"terraform_data\" \"x\" {\n input = " + value + "\n}\n"
	}

	t.Run("accepted", func(t *testing.T) {
		cases := map[string]struct{ config, attr, want string }{
			"target group": {
				config: unknown(`"`+testTargetGroupARN+`"`) +
					ruleConfig(testPathCondition, "action {\n type = \"forward\"\n target_group_arn = terraform_data.x.output\n }"),
				attr: "action.0.target_group_arn", want: testTargetGroupARN,
			},
			"action type": {
				config: unknown(`"forward"`) +
					ruleConfig(testPathCondition, strings.Replace(testForwardAction, `"forward"`, "terraform_data.x.output", 1)),
				attr: "action.0.type", want: "forward",
			},
			"order": {
				config: unknown("9") + ruleConfig(testPathCondition, oidcAction("secret"),
					strings.Replace(testForwardAction, "action {", "action {\n order = terraform_data.x.output", 1)),
				attr: "action.1.order", want: "9",
			},
			"condition values": {
				config: unknown(`["/x/*"]`) + ruleConfig("condition {\n path_pattern {\n values = terraform_data.x.output\n }\n }", testForwardAction),
				attr:   "condition.0.path_pattern.0.values.0", want: "/x/*",
			},
			"dynamic block": {
				config: unknown(`["/x/*"]`) + ruleConfig("dynamic \"condition\" {\n for_each = terraform_data.x.output\n content {\n path_pattern {\n values = [condition.value]\n }\n }\n }", testForwardAction),
				attr:   "condition.0.path_pattern.0.values.0", want: "/x/*",
			},
			"dynamic action": {
				config: unknown(`["`+testTargetGroupARN+`"]`) + ruleConfig(testPathCondition, "dynamic \"action\" {\n for_each = terraform_data.x.output\n content {\n type = \"forward\"\n target_group_arn = action.value\n }\n }"),
				attr:   "action.0.target_group_arn", want: testTargetGroupARN,
			},
		}

		for name, c := range cases {
			t.Run(name, func(t *testing.T) {
				runSteps(t, newFakeELBv2(), resource.TestStep{
					Config: c.config,
					Check:  resource.TestCheckResourceAttr(resourceName, c.attr, c.want),
				})
			})
		}
	})

	// Once known, the values are validated before any API call.
	t.Run("rejected at apply", func(t *testing.T) {
		fake := newFakeELBv2()

		runSteps(t, fake, resource.TestStep{
			Config: unknown("1") + ruleConfig(testPathCondition, oidcAction("secret"),
				strings.Replace(testForwardAction, "action {", "action {\n order = terraform_data.x.output", 1)),
			ExpectError: errRegexp("must be performed before the `forward` action"),
		})
	})
}
