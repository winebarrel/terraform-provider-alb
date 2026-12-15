package provider

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	awstypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

const (
	priorityMin = 1
	priorityMax = 50000
	// createRetries bounds the retries when an automatically chosen priority
	// is taken by another rule created at the same time.
	createRetries = 10
)

var (
	_ resource.Resource                   = &ListenerRuleResource{}
	_ resource.ResourceWithConfigure      = &ListenerRuleResource{}
	_ resource.ResourceWithImportState    = &ListenerRuleResource{}
	_ resource.ResourceWithModifyPlan     = &ListenerRuleResource{}
	_ resource.ResourceWithValidateConfig = &ListenerRuleResource{}
)

func NewListenerRuleResource() resource.Resource {
	return &ListenerRuleResource{}
}

type ListenerRuleResource struct {
	client ELBv2API
}

func (r *ListenerRuleResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_listener_rule"
}

func stringValuesSet(description string, required bool, elem ...validator.String) schema.SetAttribute {
	return schema.SetAttribute{
		ElementType: types.StringType,
		Required:    required,
		Optional:    !required,
		Description: description,
		Validators: []validator.Set{
			setvalidator.SizeAtLeast(1),
			setvalidator.ValueStringsAre(elem...),
		},
	}
}

func (r *ListenerRuleResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	patternLength := stringvalidator.LengthBetween(1, 128)

	resp.Schema = schema.Schema{
		Description: "Manages an Application Load Balancer listener rule. The schema follows `aws_lb_listener_rule` of the AWS provider, " +
			"limited to the `authenticate-oidc` and `forward` actions. The OIDC client secret is a write-only argument and is never stored in the state.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "ARN of the rule (matches `arn`).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"arn": schema.StringAttribute{
				Computed:    true,
				Description: "ARN of the rule (matches `id`).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"listener_arn": schema.StringAttribute{
				Required:    true,
				Description: "ARN of the listener to which to attach the rule.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"priority": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				Description: "Priority for the rule between `1` and `50000`. Leaving it unset will automatically set the rule " +
					"with next available priority after currently existing highest rule.",
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
				},
				Validators: []validator.Int64{
					int64validator.Between(priorityMin, priorityMax),
				},
			},
			"tags": schema.MapAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Description: "Map of tags to assign to the resource.",
			},
		},
		Blocks: map[string]schema.Block{
			"action": schema.ListNestedBlock{
				Description: "Action blocks. Either a single `forward` action, or an `authenticate-oidc` action followed by a `forward` action.",
				Validators: []validator.List{
					listvalidator.IsRequired(),
					listvalidator.SizeBetween(1, 2),
				},
				NestedObject: schema.NestedBlockObject{
					Attributes: map[string]schema.Attribute{
						"type": schema.StringAttribute{
							Required:    true,
							Description: "Type of routing action. Valid values are `forward` and `authenticate-oidc`.",
							Validators: []validator.String{
								stringvalidator.OneOf(actionTypeForward, actionTypeAuthenticateOIDC),
							},
						},
						"order": schema.Int64Attribute{
							Optional: true,
							Computed: true,
							Description: "Order for the action. The action with the lowest value for order is performed first. " +
								"Valid values are between `1` and `50000`. Defaults to the position in the list of actions.",
							Validators: []validator.Int64{
								int64validator.Between(1, 50000),
							},
						},
						"target_group_arn": schema.StringAttribute{
							Optional: true,
							Description: "ARN of the Target Group to which to route traffic. Specify only if `type` is `forward` and you want " +
								"to route to a single target group. To route to one or more target groups, use a `forward` block instead. " +
								"Cannot be specified with `forward`.",
						},
					},
					Blocks: map[string]schema.Block{
						"forward": schema.ListNestedBlock{
							Description: "Configuration block for creating an action that distributes requests among one or more target groups. " +
								"Specify only if `type` is `forward`. Cannot be specified with `target_group_arn`.",
							Validators: []validator.List{
								listvalidator.SizeAtMost(1),
							},
							NestedObject: schema.NestedBlockObject{
								Blocks: map[string]schema.Block{
									"target_group": schema.SetNestedBlock{
										Description: "One or more target group blocks.",
										Validators: []validator.Set{
											setvalidator.IsRequired(),
											setvalidator.SizeBetween(1, 5),
										},
										NestedObject: schema.NestedBlockObject{
											Attributes: map[string]schema.Attribute{
												"arn": schema.StringAttribute{
													Required:    true,
													Description: "ARN of the target group.",
												},
												"weight": schema.Int64Attribute{
													Optional:    true,
													Computed:    true,
													Default:     int64default.StaticInt64(defaultTargetGroupWeight),
													Description: "Weight. The range is 0 to 999. Defaults to `1`.",
													Validators: []validator.Int64{
														int64validator.Between(0, 999),
													},
												},
											},
										},
									},
									"stickiness": schema.ListNestedBlock{
										Description: "Target group stickiness for the rule.",
										Validators: []validator.List{
											listvalidator.SizeAtMost(1),
										},
										NestedObject: schema.NestedBlockObject{
											Attributes: map[string]schema.Attribute{
												"duration": schema.Int64Attribute{
													Required: true,
													Description: "Time period, in seconds, during which requests from a client should be routed " +
														"to the same target group. The range is 1-604800 seconds (7 days).",
													Validators: []validator.Int64{
														int64validator.Between(1, 604800),
													},
												},
												"enabled": schema.BoolAttribute{
													Optional:    true,
													Computed:    true,
													Default:     booldefault.StaticBool(false),
													Description: "Whether target group stickiness is enabled. Defaults to `false`.",
												},
											},
										},
									},
								},
							},
						},
						"authenticate_oidc": schema.ListNestedBlock{
							Description: "Information for creating an authenticate action using OIDC. Required if `type` is `authenticate-oidc`.",
							Validators: []validator.List{
								listvalidator.SizeAtMost(1),
							},
							NestedObject: schema.NestedBlockObject{
								Attributes: map[string]schema.Attribute{
									"authentication_request_extra_params": schema.MapAttribute{
										ElementType: types.StringType,
										Optional:    true,
										Description: "Query parameters to include in the redirect request to the authorization endpoint. Max: 10.",
										Validators: []validator.Map{
											mapvalidator.SizeBetween(1, 10),
										},
									},
									"authorization_endpoint": schema.StringAttribute{
										Required:    true,
										Description: "Authorization endpoint of the IdP.",
									},
									"client_id": schema.StringAttribute{
										Required:    true,
										Description: "OAuth 2.0 client identifier.",
									},
									"client_secret_wo": schema.StringAttribute{
										Required:  true,
										WriteOnly: true,
										Sensitive: true,
										Description: "OAuth 2.0 client secret. This is a write-only argument: it is never stored in the state. " +
											"It is sent when the rule is created and when `client_secret_wo_version` changes.",
									},
									"client_secret_wo_version": schema.Int64Attribute{
										Optional: true,
										Description: "Version of the client secret. Change it to send `client_secret_wo` again, " +
											"for example after rotating the secret.",
									},
									"issuer": schema.StringAttribute{
										Required:    true,
										Description: "OIDC issuer identifier of the IdP.",
									},
									"on_unauthenticated_request": schema.StringAttribute{
										Optional:    true,
										Computed:    true,
										Default:     stringdefault.StaticString(defaultOIDCOnUnauthenticatedRequest),
										Description: "Behavior if the user is not authenticated. Valid values: `deny`, `allow` and `authenticate`. Defaults to `authenticate`.",
										Validators: []validator.String{
											stringvalidator.OneOf("deny", "allow", "authenticate"),
										},
									},
									"scope": schema.StringAttribute{
										Optional:    true,
										Computed:    true,
										Default:     stringdefault.StaticString(defaultOIDCScope),
										Description: "Set of user claims to be requested from the IdP. Defaults to `openid`.",
									},
									"session_cookie_name": schema.StringAttribute{
										Optional:    true,
										Computed:    true,
										Default:     stringdefault.StaticString(defaultOIDCSessionCookieName),
										Description: "Name of the cookie used to maintain session information. Defaults to `AWSELBAuthSessionCookie`.",
									},
									"session_timeout": schema.Int64Attribute{
										Optional:    true,
										Computed:    true,
										Default:     int64default.StaticInt64(defaultOIDCSessionTimeout),
										Description: "Maximum duration of the authentication session, in seconds. Defaults to `604800` (7 days).",
									},
									"token_endpoint": schema.StringAttribute{
										Required:    true,
										Description: "Token endpoint of the IdP.",
									},
									"user_info_endpoint": schema.StringAttribute{
										Required:    true,
										Description: "User info endpoint of the IdP.",
									},
								},
							},
						},
					},
				},
			},
			"condition": schema.SetNestedBlock{
				Description: "Condition blocks. Multiple condition blocks of different types can be set and all must be satisfied for the rule to match. " +
					"Each block sets exactly one of `host_header`, `http_header`, `http_request_method`, `path_pattern`, `query_string` and `source_ip`.",
				Validators: []validator.Set{
					setvalidator.IsRequired(),
					setvalidator.SizeAtLeast(1),
				},
				NestedObject: schema.NestedBlockObject{
					Blocks: map[string]schema.Block{
						"host_header": schema.ListNestedBlock{
							Description: "Host header patterns to match.",
							Validators:  []validator.List{listvalidator.SizeAtMost(1)},
							NestedObject: schema.NestedBlockObject{
								Attributes: map[string]schema.Attribute{
									"values":       stringValuesSet("List of host header value patterns to match. Conflicts with `regex_values`.", false, patternLength),
									"regex_values": stringValuesSet("List of regular expressions to compare against the host header. Conflicts with `values`.", false, patternLength),
								},
							},
						},
						"http_header": schema.ListNestedBlock{
							Description: "HTTP headers to match.",
							Validators:  []validator.List{listvalidator.SizeAtMost(1)},
							NestedObject: schema.NestedBlockObject{
								Attributes: map[string]schema.Attribute{
									"http_header_name": schema.StringAttribute{
										Required:    true,
										Description: "Name of HTTP header to search.",
										Validators: []validator.String{
											stringvalidator.RegexMatches(httpHeaderNameRegexp, "must be 1 to 40 characters of RFC7230 token characters"),
										},
									},
									"values":       stringValuesSet("List of header value patterns to match. Conflicts with `regex_values`.", false, patternLength),
									"regex_values": stringValuesSet("List of regular expressions to compare against the HTTP header. Conflicts with `values`.", false, patternLength),
								},
							},
						},
						"http_request_method": schema.ListNestedBlock{
							Description: "HTTP request methods or verbs to match.",
							Validators:  []validator.List{listvalidator.SizeAtMost(1)},
							NestedObject: schema.NestedBlockObject{
								Attributes: map[string]schema.Attribute{
									"values": stringValuesSet("List of HTTP request methods or verbs to match.", true,
										stringvalidator.RegexMatches(httpRequestMethodRegexp, "must be 1 to 40 characters of A-Z, a-z, hyphen and underscore")),
								},
							},
						},
						"path_pattern": schema.ListNestedBlock{
							Description: "Path patterns to match against the request URL.",
							Validators:  []validator.List{listvalidator.SizeAtMost(1)},
							NestedObject: schema.NestedBlockObject{
								Attributes: map[string]schema.Attribute{
									"values":       stringValuesSet("List of path patterns to compare against the request URL. Conflicts with `regex_values`.", false, patternLength),
									"regex_values": stringValuesSet("List of regular expressions to compare against the request URL. Conflicts with `values`.", false, patternLength),
								},
							},
						},
						"query_string": schema.SetNestedBlock{
							Description: "Query strings to match.",
							NestedObject: schema.NestedBlockObject{
								Attributes: map[string]schema.Attribute{
									"key": schema.StringAttribute{
										Optional:    true,
										Description: "Query string key pattern to match.",
									},
									"value": schema.StringAttribute{
										Required:    true,
										Description: "Query string value pattern to match.",
										Validators:  []validator.String{patternLength},
									},
								},
							},
						},
						"source_ip": schema.ListNestedBlock{
							Description: "Source IP address to match.",
							Validators:  []validator.List{listvalidator.SizeAtMost(1)},
							NestedObject: schema.NestedBlockObject{
								Attributes: map[string]schema.Attribute{
									"values": stringValuesSet("List of source IP addresses in CIDR format.", true),
								},
							},
						},
					},
				},
			},
		},
	}
}

func (r *ListenerRuleResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}

	client, ok := req.ProviderData.(ELBv2API)

	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected ELBv2API, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)
		return
	}

	r.client = client
}

// ModifyPlan sets the order of the actions that do not configure one to their
// position in the list. A schema default cannot depend on the position.
func (r *ListenerRuleResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	// Nothing to plan on destroy.
	if req.Plan.Raw.IsNull() {
		return
	}

	var actions types.List
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("action"), &actions)...)

	// The number of actions is unknown with a dynamic block over an unknown value.
	if resp.Diagnostics.HasError() || actions.IsUnknown() {
		return
	}

	for i := range actions.Elements() {
		orderPath := path.Root("action").AtListIndex(i).AtName("order")

		var order types.Int64
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, orderPath, &order)...)

		if order.IsNull() {
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, orderPath, int64(i+1))...)
		}
	}
}

func (r *ListenerRuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan listenerRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// On create every OIDC action sends its secret.
	secrets := r.configSecrets(ctx, req.Config, plan.Action, func(int) bool { return true }, &resp.Diagnostics)
	actions, diags := expandActions(ctx, plan.Action, secrets)
	resp.Diagnostics.Append(diags...)
	conditions, diags := expandConditions(ctx, plan.Condition)
	resp.Diagnostics.Append(diags...)
	tags := expandTags(ctx, plan.Tags, &resp.Diagnostics)

	if resp.Diagnostics.HasError() {
		return
	}

	input := &elasticloadbalancingv2.CreateRuleInput{
		ListenerArn: aws.String(plan.ListenerARN.ValueString()),
		Actions:     actions,
		Conditions:  conditions,
	}

	if len(tags) > 0 {
		input.Tags = toAPITags(tags)
	}

	output, err := r.createRule(ctx, input, plan.Priority)

	if err != nil {
		resp.Diagnostics.AddError("Failed to create listener rule", err.Error())
		return
	}

	if len(output.Rules) == 0 {
		resp.Diagnostics.AddError("Failed to create listener rule", "CreateRule returned no rules")
		return
	}

	ruleARN := aws.ToString(output.Rules[0].RuleArn)
	// Save the ARN first so that a failed read does not leave the rule unmanaged.
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), ruleARN)...)

	state, found := r.read(ctx, ruleARN, &plan, &resp.Diagnostics)

	if resp.Diagnostics.HasError() {
		return
	}

	if !found {
		resp.Diagnostics.AddError("Failed to read listener rule", fmt.Sprintf("rule %s was not found after it was created", ruleARN))
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *ListenerRuleResource) createRule(ctx context.Context, input *elasticloadbalancingv2.CreateRuleInput, priority types.Int64) (*elasticloadbalancingv2.CreateRuleOutput, error) {
	if !priority.IsNull() && !priority.IsUnknown() {
		input.Priority = aws.Int32(int32(priority.ValueInt64()))
		return r.client.CreateRule(ctx, input)
	}

	var lastErr error

	for range createRetries {
		highest, err := r.highestPriority(ctx, aws.ToString(input.ListenerArn))

		if err != nil {
			return nil, err
		}

		input.Priority = aws.Int32(highest + 1)
		output, err := r.client.CreateRule(ctx, input)

		var inUse *awstypes.PriorityInUseException

		if errors.As(err, &inUse) {
			lastErr = err
			continue
		}

		return output, err
	}

	return nil, lastErr
}

func (r *ListenerRuleResource) highestPriority(ctx context.Context, listenerARN string) (int32, error) {
	var highest int32
	paginator := elasticloadbalancingv2.NewDescribeRulesPaginator(r.client, &elasticloadbalancingv2.DescribeRulesInput{
		ListenerArn: aws.String(listenerARN),
	})

	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)

		if err != nil {
			return 0, err
		}

		for _, rule := range page.Rules {
			if aws.ToBool(rule.IsDefault) {
				continue
			}

			p, err := strconv.ParseInt(aws.ToString(rule.Priority), 10, 32)

			if err != nil {
				continue
			}

			highest = max(highest, int32(p))
		}
	}

	return highest, nil
}

func (r *ListenerRuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var prior listenerRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)

	if resp.Diagnostics.HasError() {
		return
	}

	state, found := r.read(ctx, prior.ID.ValueString(), &prior, &resp.Diagnostics)

	if resp.Diagnostics.HasError() {
		return
	}

	if !found {
		resp.State.RemoveResource(ctx)
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

// read returns the rule as a resource model, and false when the rule does not exist.
func (r *ListenerRuleResource) read(ctx context.Context, ruleARN string, prior *listenerRuleModel, diags *diag.Diagnostics) (listenerRuleModel, bool) {
	output, err := r.client.DescribeRules(ctx, &elasticloadbalancingv2.DescribeRulesInput{
		RuleArns: []string{ruleARN},
	})

	var notFound *awstypes.RuleNotFoundException

	if errors.As(err, &notFound) {
		return listenerRuleModel{}, false
	}

	if err != nil {
		diags.AddError("Failed to read listener rule", err.Error())
		return listenerRuleModel{}, false
	}

	if len(output.Rules) == 0 {
		return listenerRuleModel{}, false
	}

	tagsOutput, err := r.client.DescribeTags(ctx, &elasticloadbalancingv2.DescribeTagsInput{
		ResourceArns: []string{ruleARN},
	})

	if err != nil {
		diags.AddError("Failed to read listener rule tags", err.Error())
		return listenerRuleModel{}, false
	}

	tags := map[string]string{}

	for _, td := range tagsOutput.TagDescriptions {
		for _, t := range td.Tags {
			tags[aws.ToString(t.Key)] = aws.ToString(t.Value)
		}
	}

	state, err := flattenRule(output.Rules[0], tags, prior)

	if err != nil {
		diags.AddError("Failed to read listener rule", err.Error())
		return listenerRuleModel{}, false
	}

	// An empty tags map in the configuration reads back as no tags.
	if len(tags) == 0 && prior != nil && !prior.Tags.IsNull() && !prior.Tags.IsUnknown() && len(prior.Tags.Elements()) == 0 {
		state.Tags = prior.Tags
	}

	return state, true
}

func (r *ListenerRuleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, prior listenerRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)

	if resp.Diagnostics.HasError() {
		return
	}

	ruleARN := prior.ID.ValueString()

	if !plan.Priority.IsUnknown() && !plan.Priority.Equal(prior.Priority) {
		_, err := r.client.SetRulePriorities(ctx, &elasticloadbalancingv2.SetRulePrioritiesInput{
			RulePriorities: []awstypes.RulePriorityPair{{
				RuleArn:  aws.String(ruleARN),
				Priority: aws.Int32(int32(plan.Priority.ValueInt64())),
			}},
		})

		if err != nil {
			resp.Diagnostics.AddError("Failed to set listener rule priority", err.Error())
			return
		}
	}

	if !reflect.DeepEqual(plan.Action, prior.Action) || !reflect.DeepEqual(plan.Condition, prior.Condition) {
		priorOIDC := findOIDC(prior.Action)
		// Send the secret only for a new OIDC action or a changed secret
		// version. Otherwise the rule keeps the secret it already has.
		secrets := r.configSecrets(ctx, req.Config, plan.Action, func(i int) bool {
			return priorOIDC == nil || !plan.Action[i].AuthenticateOIDC[0].ClientSecretWOVersion.Equal(priorOIDC.ClientSecretWOVersion)
		}, &resp.Diagnostics)
		actions, diags := expandActions(ctx, plan.Action, secrets)
		resp.Diagnostics.Append(diags...)
		conditions, diags := expandConditions(ctx, plan.Condition)
		resp.Diagnostics.Append(diags...)

		if resp.Diagnostics.HasError() {
			return
		}

		_, err := r.client.ModifyRule(ctx, &elasticloadbalancingv2.ModifyRuleInput{
			RuleArn:    aws.String(ruleARN),
			Actions:    actions,
			Conditions: conditions,
		})

		if err != nil {
			resp.Diagnostics.AddError("Failed to modify listener rule", err.Error())
			return
		}
	}

	r.updateTags(ctx, ruleARN, prior.Tags, plan.Tags, &resp.Diagnostics)

	if resp.Diagnostics.HasError() {
		return
	}

	state, found := r.read(ctx, ruleARN, &plan, &resp.Diagnostics)

	if resp.Diagnostics.HasError() {
		return
	}

	if !found {
		resp.Diagnostics.AddError("Failed to read listener rule", fmt.Sprintf("rule %s was not found after it was updated", ruleARN))
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *ListenerRuleResource) updateTags(ctx context.Context, ruleARN string, oldTags, newTags types.Map, diags *diag.Diagnostics) {
	oldMap := expandTags(ctx, oldTags, diags)
	newMap := expandTags(ctx, newTags, diags)

	if diags.HasError() {
		return
	}

	var removed []string

	for k := range oldMap {
		if _, ok := newMap[k]; !ok {
			removed = append(removed, k)
		}
	}

	if len(removed) > 0 {
		_, err := r.client.RemoveTags(ctx, &elasticloadbalancingv2.RemoveTagsInput{
			ResourceArns: []string{ruleARN},
			TagKeys:      removed,
		})

		if err != nil {
			diags.AddError("Failed to remove listener rule tags", err.Error())
			return
		}
	}

	added := map[string]string{}

	for k, v := range newMap {
		if old, ok := oldMap[k]; !ok || old != v {
			added[k] = v
		}
	}

	if len(added) > 0 {
		_, err := r.client.AddTags(ctx, &elasticloadbalancingv2.AddTagsInput{
			ResourceArns: []string{ruleARN},
			Tags:         toAPITags(added),
		})

		if err != nil {
			diags.AddError("Failed to add listener rule tags", err.Error())
		}
	}
}

func (r *ListenerRuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state listenerRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)

	if resp.Diagnostics.HasError() {
		return
	}

	_, err := r.client.DeleteRule(ctx, &elasticloadbalancingv2.DeleteRuleInput{
		RuleArn: aws.String(state.ID.ValueString()),
	})

	var notFound *awstypes.RuleNotFoundException

	if errors.As(err, &notFound) {
		return
	}

	if err != nil {
		resp.Diagnostics.AddError("Failed to delete listener rule", err.Error())
	}
}

func (r *ListenerRuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// configSecrets reads the client secrets of the OIDC actions for which send
// returns true. Write-only values are only available in the configuration.
func (r *ListenerRuleResource) configSecrets(ctx context.Context, config interface {
	GetAttribute(context.Context, path.Path, any) diag.Diagnostics
}, actions []actionModel, send func(int) bool, diags *diag.Diagnostics) clientSecrets {
	secrets := clientSecrets{}

	for i, a := range actions {
		if a.Type.ValueString() != actionTypeAuthenticateOIDC || len(a.AuthenticateOIDC) == 0 || !send(i) {
			continue
		}

		var secret types.String
		diags.Append(config.GetAttribute(ctx, path.Root("action").AtListIndex(i).AtName("authenticate_oidc").AtListIndex(0).AtName("client_secret_wo"), &secret)...)
		secrets[i] = secret.ValueString()
	}

	return secrets
}

func findOIDC(actions []actionModel) *authenticateOIDCModel {
	for _, a := range actions {
		if a.Type.ValueString() == actionTypeAuthenticateOIDC && len(a.AuthenticateOIDC) > 0 {
			return &a.AuthenticateOIDC[0]
		}
	}

	return nil
}
