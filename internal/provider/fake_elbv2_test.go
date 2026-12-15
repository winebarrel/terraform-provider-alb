package provider

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	awstypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

const testListenerARN = "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:listener/app/test/0123456789abcdef/abcdef0123456789"

// fakePageSize is the number of rules DescribeRules returns per page.
const fakePageSize = 2

type fakeRule struct {
	rule     awstypes.Rule
	listener string
	secret   string
	tags     map[string]string
}

// fakeELBv2 is an in-memory fake of the ELBv2 rule API. Like the real API, it
// never returns the OIDC client secret, and it fills in the values that AWS
// returns for omitted fields.
type fakeELBv2 struct {
	mu     sync.Mutex
	seq    int
	rules  map[string]*fakeRule
	order  []string
	modify []*elasticloadbalancingv2.ModifyRuleInput
	// secretSends counts the requests that carried a client secret.
	secretSends int
	// errs holds the errors to return from the next calls of each operation.
	errs map[string][]error
	// beforeCreate, when set, runs once at the start of the next CreateRule.
	beforeCreate func()
	// beforeDelete is the same for DeleteRule.
	beforeDelete func()
}

var _ ELBv2API = &fakeELBv2{}

func newFakeELBv2() *fakeELBv2 {
	return &fakeELBv2{rules: map[string]*fakeRule{}, errs: map[string][]error{}}
}

func (f *fakeELBv2) providerFactories() map[string]func() (tfprotov6.ProviderServer, error) {
	return map[string]func() (tfprotov6.ProviderServer, error){
		"alb": providerserver.NewProtocol6WithError(&AlbProvider{version: "test", client: f}),
	}
}

// failNext makes the next calls of an operation return errs, one per call.
func (f *fakeELBv2) failNext(op string, errs ...error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.errs[op] = append(f.errs[op], errs...)
}

func (f *fakeELBv2) popErr(op string) error {
	if len(f.errs[op]) == 0 {
		return nil
	}

	err := f.errs[op][0]
	f.errs[op] = f.errs[op][1:]

	return err
}

// changeOutside changes a rule as if someone edited it outside of Terraform.
func (f *fakeELBv2) changeOutside(arn string, change func(*fakeRule)) {
	f.mu.Lock()
	defer f.mu.Unlock()

	change(f.rules[arn])
}

// ruleCount returns the number of rules made with CreateRule, without those
// added by addRule.
func (f *fakeELBv2) ruleCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	n := 0

	for arn := range f.rules {
		if strings.Contains(arn, "/rule") {
			n++
		}
	}

	return n
}

func (f *fakeELBv2) secret(arn string) string {
	f.mu.Lock()
	defer f.mu.Unlock()

	if r, ok := f.rules[arn]; ok {
		return r.secret
	}

	return ""
}

func (f *fakeELBv2) onlyRuleARN() string {
	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.order) != 1 {
		panic(fmt.Sprintf("expected exactly one rule, got %d", len(f.order)))
	}

	return f.order[0]
}

func (f *fakeELBv2) rule(arn string) awstypes.Rule {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.rules[arn].rule
}

func (f *fakeELBv2) modifyCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.modify)
}

func (f *fakeELBv2) lastModify() *elasticloadbalancingv2.ModifyRuleInput {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.modify[len(f.modify)-1]
}

func (f *fakeELBv2) sends() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.secretSends
}

// addRule adds a rule created outside of Terraform.
func (f *fakeELBv2) addRule(priority int) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.seq++
	arn := strings.Replace(testListenerARN, ":listener/", ":listener-rule/", 1) + "/other" + strconv.Itoa(f.seq)
	f.rules[arn] = &fakeRule{
		rule:     awstypes.Rule{RuleArn: aws.String(arn), Priority: aws.String(strconv.Itoa(priority)), IsDefault: aws.Bool(false)},
		listener: testListenerARN,
		tags:     map[string]string{},
	}
	f.order = append(f.order, arn)
}

// deleteOutside deletes a rule as if someone removed it outside of Terraform.
func (f *fakeELBv2) deleteOutside(arn string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	delete(f.rules, arn)
	f.removeOrder(arn)
}

func (f *fakeELBv2) removeOrder(arn string) {
	for i, a := range f.order {
		if a == arn {
			f.order = append(f.order[:i], f.order[i+1:]...)
			return
		}
	}
}

func notFound(arn string) error {
	return &awstypes.RuleNotFoundException{Message: aws.String("One or more rules not found: " + arn)}
}

func invalid(msg string) error {
	return &awstypes.InvalidConfigurationRequestException{Message: aws.String(msg)}
}

// normalizeActions stores actions the way AWS returns them and returns the
// client secret sent with them. existing is the secret already on the rule.
func (f *fakeELBv2) normalizeActions(actions []awstypes.Action, existing string, create bool) ([]awstypes.Action, string, error) {
	secret := existing
	orders := map[int32]bool{}
	var last awstypes.Action

	for _, a := range actions {
		if orders[aws.ToInt32(a.Order)] {
			return nil, "", invalid("Action orders must be unique")
		}

		orders[aws.ToInt32(a.Order)] = true

		if aws.ToInt32(a.Order) > aws.ToInt32(last.Order) {
			last = a
		}
	}

	if last.Type != awstypes.ActionTypeEnumForward {
		return nil, "", invalid("The last action must be a routing action")
	}

	out := make([]awstypes.Action, 0, len(actions))

	for _, a := range actions {
		switch a.Type {
		case awstypes.ActionTypeEnumAuthenticateOidc:
			c := *a.AuthenticateOidcConfig

			switch {
			case c.ClientSecret != nil:
				secret = *c.ClientSecret
				f.secretSends++
			case aws.ToBool(c.UseExistingClientSecret) && !create && existing != "":
			default:
				return nil, "", invalid("ClientSecret is required")
			}

			c.ClientSecret = nil
			c.UseExistingClientSecret = nil

			if c.Scope == nil {
				c.Scope = aws.String("openid")
			}

			if c.SessionCookieName == nil {
				c.SessionCookieName = aws.String("AWSELBAuthSessionCookie")
			}

			if c.SessionTimeout == nil {
				c.SessionTimeout = aws.Int64(604800)
			}

			if c.OnUnauthenticatedRequest == "" {
				c.OnUnauthenticatedRequest = awstypes.AuthenticateOidcActionConditionalBehaviorEnumAuthenticate
			}

			a.AuthenticateOidcConfig = &c
		case awstypes.ActionTypeEnumForward:
			fc := &awstypes.ForwardActionConfig{}

			if a.ForwardConfig != nil {
				fc.TargetGroups = append(fc.TargetGroups, a.ForwardConfig.TargetGroups...)
				fc.TargetGroupStickinessConfig = a.ForwardConfig.TargetGroupStickinessConfig
			} else if a.TargetGroupArn != nil {
				fc.TargetGroups = []awstypes.TargetGroupTuple{{TargetGroupArn: a.TargetGroupArn}}
			}

			for i := range fc.TargetGroups {
				if fc.TargetGroups[i].Weight == nil {
					fc.TargetGroups[i].Weight = aws.Int32(1)
				}
			}

			if fc.TargetGroupStickinessConfig == nil {
				fc.TargetGroupStickinessConfig = &awstypes.TargetGroupStickinessConfig{Enabled: aws.Bool(false)}
			}

			if len(fc.TargetGroups) == 1 {
				a.TargetGroupArn = fc.TargetGroups[0].TargetGroupArn
			} else {
				a.TargetGroupArn = nil
			}

			a.ForwardConfig = fc
		}

		out = append(out, a)
	}

	return out, secret, nil
}

func (f *fakeELBv2) priorityInUse(listener string, priority string, except string) bool {
	for arn, r := range f.rules {
		if arn != except && r.listener == listener && aws.ToString(r.rule.Priority) == priority {
			return true
		}
	}

	return false
}

func (f *fakeELBv2) CreateRule(ctx context.Context, params *elasticloadbalancingv2.CreateRuleInput, optFns ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.CreateRuleOutput, error) {
	if hook := f.beforeCreate; hook != nil {
		f.beforeCreate = nil
		hook()
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.popErr("CreateRule"); err != nil {
		return nil, err
	}

	if params.Priority == nil {
		return nil, invalid("Priority is required")
	}

	priority := strconv.Itoa(int(*params.Priority))

	if f.priorityInUse(aws.ToString(params.ListenerArn), priority, "") {
		return nil, &awstypes.PriorityInUseException{Message: aws.String("Priority '" + priority + "' is currently in use")}
	}

	actions, secret, err := f.normalizeActions(params.Actions, "", true)

	if err != nil {
		return nil, err
	}

	f.seq++
	arn := strings.Replace(aws.ToString(params.ListenerArn), ":listener/", ":listener-rule/", 1) + "/rule" + strconv.Itoa(f.seq)
	tags := map[string]string{}

	for _, t := range params.Tags {
		tags[aws.ToString(t.Key)] = aws.ToString(t.Value)
	}

	f.rules[arn] = &fakeRule{
		rule: awstypes.Rule{
			RuleArn:    aws.String(arn),
			Priority:   aws.String(priority),
			IsDefault:  aws.Bool(false),
			Actions:    actions,
			Conditions: params.Conditions,
		},
		listener: aws.ToString(params.ListenerArn),
		secret:   secret,
		tags:     tags,
	}
	f.order = append(f.order, arn)

	return &elasticloadbalancingv2.CreateRuleOutput{Rules: []awstypes.Rule{f.rules[arn].rule}}, nil
}

func (f *fakeELBv2) DescribeRules(ctx context.Context, params *elasticloadbalancingv2.DescribeRulesInput, optFns ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeRulesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.popErr("DescribeRules"); err != nil {
		return nil, err
	}

	output := &elasticloadbalancingv2.DescribeRulesOutput{}

	if params.ListenerArn != nil {
		// Every listener has a default rule.
		rules := []awstypes.Rule{{
			RuleArn:   aws.String(strings.Replace(aws.ToString(params.ListenerArn), ":listener/", ":listener-rule/", 1) + "/default"),
			Priority:  aws.String("default"),
			IsDefault: aws.Bool(true),
		}}

		for _, arn := range f.order {
			if r := f.rules[arn]; r.listener == aws.ToString(params.ListenerArn) {
				rules = append(rules, r.rule)
			}
		}

		start, _ := strconv.Atoi(aws.ToString(params.Marker))
		end := min(start+fakePageSize, len(rules))
		output.Rules = rules[start:end]

		if end < len(rules) {
			output.NextMarker = aws.String(strconv.Itoa(end))
		}

		return output, nil
	}

	for _, arn := range params.RuleArns {
		r, ok := f.rules[arn]

		if !ok {
			return nil, notFound(arn)
		}

		output.Rules = append(output.Rules, r.rule)
	}

	return output, nil
}

func (f *fakeELBv2) ModifyRule(ctx context.Context, params *elasticloadbalancingv2.ModifyRuleInput, optFns ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.ModifyRuleOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.popErr("ModifyRule"); err != nil {
		return nil, err
	}

	f.modify = append(f.modify, params)
	arn := aws.ToString(params.RuleArn)
	r, ok := f.rules[arn]

	if !ok {
		return nil, notFound(arn)
	}

	if params.Actions != nil {
		actions, secret, err := f.normalizeActions(params.Actions, r.secret, false)

		if err != nil {
			return nil, err
		}

		r.rule.Actions = actions
		r.secret = secret
	}

	if params.Conditions != nil {
		r.rule.Conditions = params.Conditions
	}

	return &elasticloadbalancingv2.ModifyRuleOutput{Rules: []awstypes.Rule{r.rule}}, nil
}

func (f *fakeELBv2) DeleteRule(ctx context.Context, params *elasticloadbalancingv2.DeleteRuleInput, optFns ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DeleteRuleOutput, error) {
	if hook := f.beforeDelete; hook != nil {
		f.beforeDelete = nil
		hook()
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.popErr("DeleteRule"); err != nil {
		return nil, err
	}

	arn := aws.ToString(params.RuleArn)

	if _, ok := f.rules[arn]; !ok {
		return nil, notFound(arn)
	}

	delete(f.rules, arn)
	f.removeOrder(arn)

	return &elasticloadbalancingv2.DeleteRuleOutput{}, nil
}

func (f *fakeELBv2) SetRulePriorities(ctx context.Context, params *elasticloadbalancingv2.SetRulePrioritiesInput, optFns ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.SetRulePrioritiesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.popErr("SetRulePriorities"); err != nil {
		return nil, err
	}

	output := &elasticloadbalancingv2.SetRulePrioritiesOutput{}

	for _, p := range params.RulePriorities {
		arn := aws.ToString(p.RuleArn)
		r, ok := f.rules[arn]

		if !ok {
			return nil, notFound(arn)
		}

		priority := strconv.Itoa(int(aws.ToInt32(p.Priority)))

		if f.priorityInUse(r.listener, priority, arn) {
			return nil, &awstypes.PriorityInUseException{Message: aws.String("Priority '" + priority + "' is currently in use")}
		}

		r.rule.Priority = aws.String(priority)
		output.Rules = append(output.Rules, r.rule)
	}

	return output, nil
}

func (f *fakeELBv2) DescribeTags(ctx context.Context, params *elasticloadbalancingv2.DescribeTagsInput, optFns ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeTagsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.popErr("DescribeTags"); err != nil {
		return nil, err
	}

	output := &elasticloadbalancingv2.DescribeTagsOutput{}

	for _, arn := range params.ResourceArns {
		r, ok := f.rules[arn]

		if !ok {
			return nil, notFound(arn)
		}

		td := awstypes.TagDescription{ResourceArn: aws.String(arn)}
		td.Tags = toAPITags(r.tags)
		output.TagDescriptions = append(output.TagDescriptions, td)
	}

	return output, nil
}

func (f *fakeELBv2) AddTags(ctx context.Context, params *elasticloadbalancingv2.AddTagsInput, optFns ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.AddTagsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.popErr("AddTags"); err != nil {
		return nil, err
	}

	for _, arn := range params.ResourceArns {
		r, ok := f.rules[arn]

		if !ok {
			return nil, notFound(arn)
		}

		for _, t := range params.Tags {
			r.tags[aws.ToString(t.Key)] = aws.ToString(t.Value)
		}
	}

	return &elasticloadbalancingv2.AddTagsOutput{}, nil
}

func (f *fakeELBv2) RemoveTags(ctx context.Context, params *elasticloadbalancingv2.RemoveTagsInput, optFns ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.RemoveTagsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.popErr("RemoveTags"); err != nil {
		return nil, err
	}

	for _, arn := range params.ResourceArns {
		r, ok := f.rules[arn]

		if !ok {
			return nil, notFound(arn)
		}

		for _, k := range params.TagKeys {
			delete(r.tags, k)
		}
	}

	return &elasticloadbalancingv2.RemoveTagsOutput{}, nil
}
