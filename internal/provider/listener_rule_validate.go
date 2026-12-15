package provider

import (
	"context"
	"fmt"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	httpHeaderNameRegexp    = regexp.MustCompile("^[0-9A-Za-z_!#$%&'*+,.^`|~-]{1,40}$")
	httpRequestMethodRegexp = regexp.MustCompile(`^[A-Za-z-_]{1,40}$`)
)

func (r *ListenerRuleResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config listenerRuleModel

	// The configuration may hold unknown blocks (e.g. a dynamic block over an
	// unknown value). Those are validated again at apply time.
	if diags := req.Config.Get(ctx, &config); diags.HasError() {
		return
	}

	validateActions(config.Action, &resp.Diagnostics)

	for _, c := range config.Condition {
		validateCondition(c, &resp.Diagnostics)
	}
}

func isSet(v interface{ IsNull() bool }) bool {
	return !v.IsNull()
}

func validateActions(actions []actionModel, diags *diag.Diagnostics) {
	var forwardIdx, oidcIdx []int

	for i, a := range actions {
		if a.Type.IsUnknown() || a.Type.IsNull() {
			return
		}

		p := path.Root("action").AtListIndex(i)
		hasTargetGroupARN := isSet(a.TargetGroupARN)
		hasForward := len(a.Forward) > 0
		hasOIDC := len(a.AuthenticateOIDC) > 0

		switch a.Type.ValueString() {
		case actionTypeForward:
			forwardIdx = append(forwardIdx, i)

			if hasTargetGroupARN == hasForward {
				diags.AddAttributeError(p, "Invalid Attribute Combination",
					"Exactly one of `target_group_arn` or `forward` must be specified when `type` is `forward`.")
			}

			if hasOIDC {
				diags.AddAttributeError(p.AtName("authenticate_oidc"), "Invalid Attribute Combination",
					"`authenticate_oidc` can only be specified when `type` is `authenticate-oidc`.")
			}
		case actionTypeAuthenticateOIDC:
			oidcIdx = append(oidcIdx, i)

			if !hasOIDC {
				diags.AddAttributeError(p.AtName("authenticate_oidc"), "Missing Attribute Configuration",
					"`authenticate_oidc` must be specified when `type` is `authenticate-oidc`.")
			}

			if hasTargetGroupARN || hasForward {
				diags.AddAttributeError(p, "Invalid Attribute Combination",
					"`target_group_arn` and `forward` can only be specified when `type` is `forward`.")
			}
		}
	}

	if len(forwardIdx) != 1 {
		diags.AddAttributeError(path.Root("action"), "Invalid Actions",
			fmt.Sprintf("A rule must have exactly one `forward` action, got %d.", len(forwardIdx)))
		return
	}

	if len(oidcIdx) > 1 {
		diags.AddAttributeError(path.Root("action"), "Invalid Actions",
			fmt.Sprintf("A rule can have at most one `authenticate-oidc` action, got %d.", len(oidcIdx)))
		return
	}

	if len(oidcIdx) == 1 {
		fwd, oidc := actions[forwardIdx[0]], actions[oidcIdx[0]]

		if fwd.Order.IsUnknown() || oidc.Order.IsUnknown() {
			return
		}

		if actionOrder(oidc, oidcIdx[0]) >= actionOrder(fwd, forwardIdx[0]) {
			diags.AddAttributeError(path.Root("action"), "Invalid Actions",
				"The `authenticate-oidc` action must be performed before the `forward` action.")
		}
	}
}

func validateValuesOrRegex(p path.Path, values, regexValues types.Set, diags *diag.Diagnostics) {
	if values.IsUnknown() || regexValues.IsUnknown() {
		return
	}

	if isSet(values) == isSet(regexValues) {
		diags.AddAttributeError(p, "Invalid Attribute Combination",
			"Exactly one of `values` or `regex_values` must be specified.")
	}
}

func validateCondition(c conditionModel, diags *diag.Diagnostics) {
	p := path.Root("condition")
	n := 0

	for _, set := range []bool{
		len(c.HostHeader) > 0,
		len(c.HTTPHeader) > 0,
		len(c.HTTPRequestMethod) > 0,
		len(c.PathPattern) > 0,
		len(c.QueryString) > 0,
		len(c.SourceIP) > 0,
	} {
		if set {
			n++
		}
	}

	if n != 1 {
		diags.AddAttributeError(p, "Invalid Condition",
			"Each `condition` block must set exactly one of `host_header`, `http_header`, `http_request_method`, `path_pattern`, `query_string` and `source_ip`.")
		return
	}

	switch {
	case len(c.HostHeader) > 0:
		validateValuesOrRegex(p.AtName("host_header"), c.HostHeader[0].Values, c.HostHeader[0].RegexValues, diags)
	case len(c.HTTPHeader) > 0:
		validateValuesOrRegex(p.AtName("http_header"), c.HTTPHeader[0].Values, c.HTTPHeader[0].RegexValues, diags)
	case len(c.PathPattern) > 0:
		validateValuesOrRegex(p.AtName("path_pattern"), c.PathPattern[0].Values, c.PathPattern[0].RegexValues, diags)
	}
}
