package provider

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/aws"
	awstypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

const (
	actionTypeForward          = string(awstypes.ActionTypeEnumForward)
	actionTypeAuthenticateOIDC = string(awstypes.ActionTypeEnumAuthenticateOidc)

	defaultOIDCScope                    = "openid"
	defaultOIDCSessionCookieName        = "AWSELBAuthSessionCookie"
	defaultOIDCSessionTimeout           = 604800
	defaultOIDCOnUnauthenticatedRequest = string(awstypes.AuthenticateOidcActionConditionalBehaviorEnumAuthenticate)
	defaultTargetGroupWeight            = 1
)

type listenerRuleModel struct {
	ID          types.String     `tfsdk:"id"`
	ARN         types.String     `tfsdk:"arn"`
	ListenerARN types.String     `tfsdk:"listener_arn"`
	Priority    types.Int64      `tfsdk:"priority"`
	Tags        types.Map        `tfsdk:"tags"`
	Action      []actionModel    `tfsdk:"action"`
	Condition   []conditionModel `tfsdk:"condition"`
}

type actionModel struct {
	Type             types.String            `tfsdk:"type"`
	Order            types.Int64             `tfsdk:"order"`
	TargetGroupARN   types.String            `tfsdk:"target_group_arn"`
	Forward          []forwardModel          `tfsdk:"forward"`
	AuthenticateOIDC []authenticateOIDCModel `tfsdk:"authenticate_oidc"`
}

type forwardModel struct {
	TargetGroup []targetGroupModel `tfsdk:"target_group"`
	Stickiness  []stickinessModel  `tfsdk:"stickiness"`
}

type targetGroupModel struct {
	ARN    types.String `tfsdk:"arn"`
	Weight types.Int64  `tfsdk:"weight"`
}

type stickinessModel struct {
	Duration types.Int64 `tfsdk:"duration"`
	Enabled  types.Bool  `tfsdk:"enabled"`
}

type authenticateOIDCModel struct {
	AuthenticationRequestExtraParams types.Map    `tfsdk:"authentication_request_extra_params"`
	AuthorizationEndpoint            types.String `tfsdk:"authorization_endpoint"`
	ClientID                         types.String `tfsdk:"client_id"`
	ClientSecretWO                   types.String `tfsdk:"client_secret_wo"`
	ClientSecretWOVersion            types.Int64  `tfsdk:"client_secret_wo_version"`
	Issuer                           types.String `tfsdk:"issuer"`
	OnUnauthenticatedRequest         types.String `tfsdk:"on_unauthenticated_request"`
	Scope                            types.String `tfsdk:"scope"`
	SessionCookieName                types.String `tfsdk:"session_cookie_name"`
	SessionTimeout                   types.Int64  `tfsdk:"session_timeout"`
	TokenEndpoint                    types.String `tfsdk:"token_endpoint"`
	UserInfoEndpoint                 types.String `tfsdk:"user_info_endpoint"`
}

type conditionModel struct {
	HostHeader        []hostHeaderModel        `tfsdk:"host_header"`
	HTTPHeader        []httpHeaderModel        `tfsdk:"http_header"`
	HTTPRequestMethod []httpRequestMethodModel `tfsdk:"http_request_method"`
	PathPattern       []pathPatternModel       `tfsdk:"path_pattern"`
	QueryString       []queryStringModel       `tfsdk:"query_string"`
	SourceIP          []sourceIPModel          `tfsdk:"source_ip"`
}

type hostHeaderModel struct {
	Values      types.Set `tfsdk:"values"`
	RegexValues types.Set `tfsdk:"regex_values"`
}

type httpHeaderModel struct {
	HTTPHeaderName types.String `tfsdk:"http_header_name"`
	Values         types.Set    `tfsdk:"values"`
	RegexValues    types.Set    `tfsdk:"regex_values"`
}

type httpRequestMethodModel struct {
	Values types.Set `tfsdk:"values"`
}

type pathPatternModel struct {
	Values      types.Set `tfsdk:"values"`
	RegexValues types.Set `tfsdk:"regex_values"`
}

type queryStringModel struct {
	Key   types.String `tfsdk:"key"`
	Value types.String `tfsdk:"value"`
}

type sourceIPModel struct {
	Values types.Set `tfsdk:"values"`
}

// clientSecrets maps an action index to the OIDC client secret to send for it.
// An action without an entry reuses the client secret already set on the rule.
type clientSecrets map[int]string

// actionOrder returns the order of the action: its configured value, or its
// position in the list when it is not set.
func actionOrder(a actionModel, i int) int64 {
	if !a.Order.IsNull() && !a.Order.IsUnknown() {
		return a.Order.ValueInt64()
	}

	return int64(i + 1)
}

func expandActions(ctx context.Context, actions []actionModel, secrets clientSecrets) ([]awstypes.Action, diag.Diagnostics) {
	var diags diag.Diagnostics
	apiObjects := make([]awstypes.Action, 0, len(actions))

	for i, a := range actions {
		apiObject := awstypes.Action{
			Type:  awstypes.ActionTypeEnum(a.Type.ValueString()),
			Order: aws.Int32(int32(actionOrder(a, i))),
		}

		switch a.Type.ValueString() {
		case actionTypeForward:
			if v := a.TargetGroupARN.ValueString(); v != "" {
				apiObject.TargetGroupArn = aws.String(v)
			}

			if len(a.Forward) > 0 {
				apiObject.ForwardConfig = expandForwardConfig(a.Forward[0])
			}
		case actionTypeAuthenticateOIDC:
			if len(a.AuthenticateOIDC) > 0 {
				config, d := expandAuthenticateOIDCConfig(ctx, a.AuthenticateOIDC[0])
				diags.Append(d...)

				if secret, ok := secrets[i]; ok {
					config.ClientSecret = aws.String(secret)
				} else {
					config.UseExistingClientSecret = aws.Bool(true)
				}

				apiObject.AuthenticateOidcConfig = config
			}
		}

		apiObjects = append(apiObjects, apiObject)
	}

	return apiObjects, diags
}

func expandForwardConfig(f forwardModel) *awstypes.ForwardActionConfig {
	config := &awstypes.ForwardActionConfig{}

	for _, tg := range f.TargetGroup {
		tuple := awstypes.TargetGroupTuple{
			TargetGroupArn: aws.String(tg.ARN.ValueString()),
		}

		if !tg.Weight.IsNull() && !tg.Weight.IsUnknown() {
			tuple.Weight = aws.Int32(int32(tg.Weight.ValueInt64()))
		}

		config.TargetGroups = append(config.TargetGroups, tuple)
	}

	if len(f.Stickiness) > 0 {
		s := f.Stickiness[0]
		config.TargetGroupStickinessConfig = &awstypes.TargetGroupStickinessConfig{
			Enabled:         aws.Bool(s.Enabled.ValueBool()),
			DurationSeconds: aws.Int32(int32(s.Duration.ValueInt64())),
		}
	}

	return config
}

func expandAuthenticateOIDCConfig(ctx context.Context, o authenticateOIDCModel) (*awstypes.AuthenticateOidcActionConfig, diag.Diagnostics) {
	var diags diag.Diagnostics

	config := &awstypes.AuthenticateOidcActionConfig{
		AuthorizationEndpoint: aws.String(o.AuthorizationEndpoint.ValueString()),
		ClientId:              aws.String(o.ClientID.ValueString()),
		Issuer:                aws.String(o.Issuer.ValueString()),
		TokenEndpoint:         aws.String(o.TokenEndpoint.ValueString()),
		UserInfoEndpoint:      aws.String(o.UserInfoEndpoint.ValueString()),
	}

	if !o.AuthenticationRequestExtraParams.IsNull() && !o.AuthenticationRequestExtraParams.IsUnknown() {
		params := map[string]string{}
		diags.Append(o.AuthenticationRequestExtraParams.ElementsAs(ctx, &params, false)...)
		config.AuthenticationRequestExtraParams = params
	}

	if v := o.OnUnauthenticatedRequest.ValueString(); v != "" {
		config.OnUnauthenticatedRequest = awstypes.AuthenticateOidcActionConditionalBehaviorEnum(v)
	}

	if v := o.Scope.ValueString(); v != "" {
		config.Scope = aws.String(v)
	}

	if v := o.SessionCookieName.ValueString(); v != "" {
		config.SessionCookieName = aws.String(v)
	}

	if !o.SessionTimeout.IsNull() && !o.SessionTimeout.IsUnknown() {
		config.SessionTimeout = aws.Int64(o.SessionTimeout.ValueInt64())
	}

	return config, diags
}

func expandStringSet(ctx context.Context, s types.Set, diags *diag.Diagnostics) []string {
	if s.IsNull() || s.IsUnknown() {
		return nil
	}

	var values []string
	diags.Append(s.ElementsAs(ctx, &values, false)...)

	return values
}

func expandConditions(ctx context.Context, conditions []conditionModel) ([]awstypes.RuleCondition, diag.Diagnostics) {
	var diags diag.Diagnostics
	apiObjects := make([]awstypes.RuleCondition, 0, len(conditions))

	for _, c := range conditions {
		var apiObject awstypes.RuleCondition

		switch {
		case len(c.HostHeader) > 0:
			apiObject.Field = aws.String("host-header")
			apiObject.HostHeaderConfig = &awstypes.HostHeaderConditionConfig{
				Values:      expandStringSet(ctx, c.HostHeader[0].Values, &diags),
				RegexValues: expandStringSet(ctx, c.HostHeader[0].RegexValues, &diags),
			}
		case len(c.HTTPHeader) > 0:
			apiObject.Field = aws.String("http-header")
			apiObject.HttpHeaderConfig = &awstypes.HttpHeaderConditionConfig{
				HttpHeaderName: aws.String(c.HTTPHeader[0].HTTPHeaderName.ValueString()),
				Values:         expandStringSet(ctx, c.HTTPHeader[0].Values, &diags),
				RegexValues:    expandStringSet(ctx, c.HTTPHeader[0].RegexValues, &diags),
			}
		case len(c.HTTPRequestMethod) > 0:
			apiObject.Field = aws.String("http-request-method")
			apiObject.HttpRequestMethodConfig = &awstypes.HttpRequestMethodConditionConfig{
				Values: expandStringSet(ctx, c.HTTPRequestMethod[0].Values, &diags),
			}
		case len(c.PathPattern) > 0:
			apiObject.Field = aws.String("path-pattern")
			apiObject.PathPatternConfig = &awstypes.PathPatternConditionConfig{
				Values:      expandStringSet(ctx, c.PathPattern[0].Values, &diags),
				RegexValues: expandStringSet(ctx, c.PathPattern[0].RegexValues, &diags),
			}
		case len(c.QueryString) > 0:
			apiObject.Field = aws.String("query-string")
			apiObject.QueryStringConfig = &awstypes.QueryStringConditionConfig{}

			for _, q := range c.QueryString {
				pair := awstypes.QueryStringKeyValuePair{
					Value: aws.String(q.Value.ValueString()),
				}

				if v := q.Key.ValueString(); v != "" {
					pair.Key = aws.String(v)
				}

				apiObject.QueryStringConfig.Values = append(apiObject.QueryStringConfig.Values, pair)
			}
		case len(c.SourceIP) > 0:
			apiObject.Field = aws.String("source-ip")
			apiObject.SourceIpConfig = &awstypes.SourceIpConditionConfig{
				Values: expandStringSet(ctx, c.SourceIP[0].Values, &diags),
			}
		}

		apiObjects = append(apiObjects, apiObject)
	}

	return apiObjects, diags
}

func expandTags(ctx context.Context, m types.Map, diags *diag.Diagnostics) map[string]string {
	tags := map[string]string{}

	if m.IsNull() || m.IsUnknown() {
		return tags
	}

	diags.Append(m.ElementsAs(ctx, &tags, false)...)

	return tags
}

func toAPITags(tags map[string]string) []awstypes.Tag {
	keys := make([]string, 0, len(tags))

	for k := range tags {
		keys = append(keys, k)
	}

	slices.Sort(keys)
	apiTags := make([]awstypes.Tag, 0, len(keys))

	for _, k := range keys {
		apiTags = append(apiTags, awstypes.Tag{Key: aws.String(k), Value: aws.String(tags[k])})
	}

	return apiTags
}

func flattenStringSet(values []string) types.Set {
	if len(values) == 0 {
		return types.SetNull(types.StringType)
	}

	elems := make([]string, len(values))
	copy(elems, values)
	v, _ := types.SetValueFrom(context.Background(), types.StringType, elems)

	return v
}

func flattenStringMap(m map[string]string) types.Map {
	if len(m) == 0 {
		return types.MapNull(types.StringType)
	}

	v, _ := types.MapValueFrom(context.Background(), types.StringType, m)

	return v
}

// flattenRule converts an API rule into the resource model. prior is the
// model the rule was planned or last read from. It carries what the API does
// not return: the client secret version, and whether a forward action was
// written with target_group_arn or a forward block.
func flattenRule(rule awstypes.Rule, tags map[string]string, prior *listenerRuleModel) (listenerRuleModel, error) {
	ruleARN := aws.ToString(rule.RuleArn)
	m := listenerRuleModel{
		ID:          types.StringValue(ruleARN),
		ARN:         types.StringValue(ruleARN),
		ListenerARN: types.StringValue(listenerARNFromRuleARN(ruleARN)),
		Tags:        flattenStringMap(tags),
	}

	if prior != nil && !prior.ListenerARN.IsNull() && !prior.ListenerARN.IsUnknown() && m.ListenerARN.ValueString() == "" {
		m.ListenerARN = prior.ListenerARN
	}

	priority, err := strconv.ParseInt(aws.ToString(rule.Priority), 10, 64)

	if err != nil {
		return m, fmt.Errorf("rule %s has priority %q, which is not a number (the default rule cannot be managed): %w", ruleARN, aws.ToString(rule.Priority), err)
	}

	m.Priority = types.Int64Value(priority)

	var priorActions []actionModel

	if prior != nil {
		priorActions = prior.Action
	}

	// A rule has at most one action of each type, so the type identifies it.
	priorIndex := func(a awstypes.Action) int {
		return slices.IndexFunc(priorActions, func(p actionModel) bool {
			return p.Type.ValueString() == string(a.Type)
		})
	}

	actions := slices.Clone(rule.Actions)
	// Keep the order in which the blocks are written. It can differ from the
	// order in which the actions are performed.
	keepPosition := !slices.ContainsFunc(actions, func(a awstypes.Action) bool { return priorIndex(a) < 0 })
	slices.SortStableFunc(actions, func(a, b awstypes.Action) int {
		if keepPosition {
			return cmp.Compare(priorIndex(a), priorIndex(b))
		}

		return cmp.Compare(aws.ToInt32(a.Order), aws.ToInt32(b.Order))
	})

	for _, a := range actions {
		var priorAction *actionModel

		if i := priorIndex(a); i >= 0 {
			priorAction = &priorActions[i]
		}

		m.Action = append(m.Action, flattenAction(a, priorAction))
	}

	for _, c := range rule.Conditions {
		m.Condition = append(m.Condition, flattenCondition(c))
	}

	return m, nil
}

func flattenAction(a awstypes.Action, prior *actionModel) actionModel {
	m := actionModel{
		Type:           types.StringValue(string(a.Type)),
		Order:          types.Int64Value(int64(aws.ToInt32(a.Order))),
		TargetGroupARN: types.StringNull(),
	}

	switch string(a.Type) {
	case actionTypeForward:
		useForwardBlock := false

		if prior != nil {
			useForwardBlock = len(prior.Forward) > 0
		} else {
			// On import there is nothing to tell which form was used. The API
			// returns both forms for a single target group, so use the forward
			// block only when target_group_arn cannot express the action.
			useForwardBlock = needsForwardBlock(a)
		}

		if useForwardBlock {
			var priorForward *forwardModel

			if prior != nil {
				priorForward = &prior.Forward[0]
			}

			m.Forward = []forwardModel{flattenForwardConfig(a, priorForward)}
		} else {
			arn := aws.ToString(a.TargetGroupArn)

			if arn == "" && a.ForwardConfig != nil && len(a.ForwardConfig.TargetGroups) == 1 {
				arn = aws.ToString(a.ForwardConfig.TargetGroups[0].TargetGroupArn)
			}

			m.TargetGroupARN = types.StringValue(arn)
		}
	case actionTypeAuthenticateOIDC:
		var priorOIDC *authenticateOIDCModel

		if prior != nil && len(prior.AuthenticateOIDC) > 0 {
			priorOIDC = &prior.AuthenticateOIDC[0]
		}

		m.AuthenticateOIDC = []authenticateOIDCModel{flattenAuthenticateOIDCConfig(a.AuthenticateOidcConfig, priorOIDC)}
	}

	return m
}

func needsForwardBlock(a awstypes.Action) bool {
	fc := a.ForwardConfig

	if fc == nil {
		return false
	}

	if len(fc.TargetGroups) != 1 {
		return true
	}

	if w := fc.TargetGroups[0].Weight; w != nil && *w != defaultTargetGroupWeight {
		return true
	}

	return fc.TargetGroupStickinessConfig != nil && aws.ToBool(fc.TargetGroupStickinessConfig.Enabled)
}

func flattenForwardConfig(a awstypes.Action, prior *forwardModel) forwardModel {
	m := forwardModel{}
	fc := a.ForwardConfig

	if fc == nil {
		if arn := aws.ToString(a.TargetGroupArn); arn != "" {
			m.TargetGroup = []targetGroupModel{{ARN: types.StringValue(arn), Weight: types.Int64Value(defaultTargetGroupWeight)}}
		}

		return m
	}

	for _, tg := range fc.TargetGroups {
		weight := int64(defaultTargetGroupWeight)

		if tg.Weight != nil {
			weight = int64(*tg.Weight)
		}

		m.TargetGroup = append(m.TargetGroup, targetGroupModel{
			ARN:    types.StringValue(aws.ToString(tg.TargetGroupArn)),
			Weight: types.Int64Value(weight),
		})
	}

	if s := fc.TargetGroupStickinessConfig; s != nil {
		// The API returns a disabled stickiness config even when none was set.
		// Keep the block only when it was configured or is enabled.
		if (prior != nil && len(prior.Stickiness) > 0) || aws.ToBool(s.Enabled) {
			m.Stickiness = []stickinessModel{{
				Enabled:  types.BoolValue(aws.ToBool(s.Enabled)),
				Duration: types.Int64Value(int64(aws.ToInt32(s.DurationSeconds))),
			}}
		}
	}

	return m
}

func flattenAuthenticateOIDCConfig(c *awstypes.AuthenticateOidcActionConfig, prior *authenticateOIDCModel) authenticateOIDCModel {
	m := authenticateOIDCModel{
		AuthenticationRequestExtraParams: types.MapNull(types.StringType),
		// The secret is write-only: it is never stored in the state.
		ClientSecretWO:        types.StringNull(),
		ClientSecretWOVersion: types.Int64Null(),
	}

	if prior != nil {
		m.ClientSecretWOVersion = prior.ClientSecretWOVersion
	}

	if c == nil {
		return m
	}

	m.AuthenticationRequestExtraParams = flattenStringMap(c.AuthenticationRequestExtraParams)
	m.AuthorizationEndpoint = types.StringValue(aws.ToString(c.AuthorizationEndpoint))
	m.ClientID = types.StringValue(aws.ToString(c.ClientId))
	m.Issuer = types.StringValue(aws.ToString(c.Issuer))
	m.TokenEndpoint = types.StringValue(aws.ToString(c.TokenEndpoint))
	m.UserInfoEndpoint = types.StringValue(aws.ToString(c.UserInfoEndpoint))
	m.OnUnauthenticatedRequest = types.StringValue(cmp.Or(string(c.OnUnauthenticatedRequest), defaultOIDCOnUnauthenticatedRequest))
	m.Scope = types.StringValue(cmp.Or(aws.ToString(c.Scope), defaultOIDCScope))
	m.SessionCookieName = types.StringValue(cmp.Or(aws.ToString(c.SessionCookieName), defaultOIDCSessionCookieName))
	m.SessionTimeout = types.Int64Value(cmp.Or(aws.ToInt64(c.SessionTimeout), defaultOIDCSessionTimeout))

	return m
}

func flattenCondition(c awstypes.RuleCondition) conditionModel {
	m := conditionModel{}

	switch aws.ToString(c.Field) {
	case "host-header":
		h := hostHeaderModel{Values: flattenStringSet(c.Values), RegexValues: types.SetNull(types.StringType)}

		if cfg := c.HostHeaderConfig; cfg != nil {
			h.Values = flattenStringSet(cfg.Values)
			h.RegexValues = flattenStringSet(cfg.RegexValues)
		}

		m.HostHeader = []hostHeaderModel{h}
	case "http-header":
		h := httpHeaderModel{
			HTTPHeaderName: types.StringNull(),
			Values:         types.SetNull(types.StringType),
			RegexValues:    types.SetNull(types.StringType),
		}

		if cfg := c.HttpHeaderConfig; cfg != nil {
			h.HTTPHeaderName = types.StringValue(aws.ToString(cfg.HttpHeaderName))
			h.Values = flattenStringSet(cfg.Values)
			h.RegexValues = flattenStringSet(cfg.RegexValues)
		}

		m.HTTPHeader = []httpHeaderModel{h}
	case "http-request-method":
		h := httpRequestMethodModel{Values: types.SetNull(types.StringType)}

		if cfg := c.HttpRequestMethodConfig; cfg != nil {
			h.Values = flattenStringSet(cfg.Values)
		}

		m.HTTPRequestMethod = []httpRequestMethodModel{h}
	case "path-pattern":
		p := pathPatternModel{Values: flattenStringSet(c.Values), RegexValues: types.SetNull(types.StringType)}

		if cfg := c.PathPatternConfig; cfg != nil {
			p.Values = flattenStringSet(cfg.Values)
			p.RegexValues = flattenStringSet(cfg.RegexValues)
		}

		m.PathPattern = []pathPatternModel{p}
	case "query-string":
		if cfg := c.QueryStringConfig; cfg != nil {
			for _, v := range cfg.Values {
				key := types.StringNull()

				if v.Key != nil {
					key = types.StringValue(aws.ToString(v.Key))
				}

				m.QueryString = append(m.QueryString, queryStringModel{Key: key, Value: types.StringValue(aws.ToString(v.Value))})
			}
		}
	case "source-ip":
		s := sourceIPModel{Values: types.SetNull(types.StringType)}

		if cfg := c.SourceIpConfig; cfg != nil {
			s.Values = flattenStringSet(cfg.Values)
		}

		m.SourceIP = []sourceIPModel{s}
	}

	return m
}

var listenerARNFromRuleARNRegexp = regexp.MustCompile(`^(arn:.+:listener)-rule(/.+)/[^/]+$`)

// listenerARNFromRuleARN derives the listener ARN from a rule ARN:
// arn:aws:elasticloadbalancing:<region>:<account>:listener-rule/app/<lb>/<lb-id>/<listener-id>/<rule-id>
// becomes arn:aws:elasticloadbalancing:<region>:<account>:listener/app/<lb>/<lb-id>/<listener-id>.
func listenerARNFromRuleARN(ruleARN string) string {
	if m := listenerARNFromRuleARNRegexp.FindStringSubmatch(ruleARN); len(m) == 3 {
		return m[1] + m[2]
	}

	return ""
}
