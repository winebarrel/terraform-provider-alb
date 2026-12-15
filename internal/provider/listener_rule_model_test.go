package provider

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awstypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListenerARNFromRuleARN(t *testing.T) {
	assert.Equal(t,
		"arn:aws:elasticloadbalancing:us-east-1:012345678912:listener/app/name/0123456789abcdef/abcdef0123456789",
		listenerARNFromRuleARN("arn:aws:elasticloadbalancing:us-east-1:012345678912:listener-rule/app/name/0123456789abcdef/abcdef0123456789/456789abcedf1234"),
	)
	assert.Equal(t, "", listenerARNFromRuleARN("not-an-arn"))
}

func TestNeedsForwardBlock(t *testing.T) {
	tg := func(arn string, weight int32) awstypes.TargetGroupTuple {
		return awstypes.TargetGroupTuple{TargetGroupArn: aws.String(arn), Weight: aws.Int32(weight)}
	}

	cases := map[string]struct {
		action awstypes.Action
		want   bool
	}{
		"no forward config": {
			action: awstypes.Action{TargetGroupArn: aws.String("a")},
			want:   false,
		},
		"single target group": {
			action: awstypes.Action{ForwardConfig: &awstypes.ForwardActionConfig{
				TargetGroups:                []awstypes.TargetGroupTuple{tg("a", 1)},
				TargetGroupStickinessConfig: &awstypes.TargetGroupStickinessConfig{Enabled: aws.Bool(false)},
			}},
			want: false,
		},
		"two target groups": {
			action: awstypes.Action{ForwardConfig: &awstypes.ForwardActionConfig{
				TargetGroups: []awstypes.TargetGroupTuple{tg("a", 1), tg("b", 1)},
			}},
			want: true,
		},
		"weight": {
			action: awstypes.Action{ForwardConfig: &awstypes.ForwardActionConfig{
				TargetGroups: []awstypes.TargetGroupTuple{tg("a", 5)},
			}},
			want: true,
		},
		"stickiness": {
			action: awstypes.Action{ForwardConfig: &awstypes.ForwardActionConfig{
				TargetGroups:                []awstypes.TargetGroupTuple{tg("a", 1)},
				TargetGroupStickinessConfig: &awstypes.TargetGroupStickinessConfig{Enabled: aws.Bool(true), DurationSeconds: aws.Int32(60)},
			}},
			want: true,
		},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, c.want, needsForwardBlock(c.action))
		})
	}
}

func TestFlattenRule_defaultRule(t *testing.T) {
	_, err := flattenRule(awstypes.Rule{RuleArn: aws.String("arn"), Priority: aws.String("default")}, nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "default rule")
}

func TestFlattenAuthenticateOIDCConfig_keepsVersionDropsSecret(t *testing.T) {
	prior := &authenticateOIDCModel{
		ClientSecretWO:        types.StringValue("secret"),
		ClientSecretWOVersion: types.Int64Value(3),
	}

	m := flattenAuthenticateOIDCConfig(&awstypes.AuthenticateOidcActionConfig{
		Issuer:       aws.String("https://idp.example.com"),
		ClientSecret: aws.String("secret"),
	}, prior)

	assert.True(t, m.ClientSecretWO.IsNull())
	assert.Equal(t, int64(3), m.ClientSecretWOVersion.ValueInt64())
	assert.Equal(t, "openid", m.Scope.ValueString())
	assert.Equal(t, "AWSELBAuthSessionCookie", m.SessionCookieName.ValueString())
	assert.Equal(t, int64(604800), m.SessionTimeout.ValueInt64())
	assert.Equal(t, "authenticate", m.OnUnauthenticatedRequest.ValueString())
}

// Both TargetGroupArn and ForwardConfig are optional in the API response. A
// rule with one target group reads the same whichever of them is returned.
func TestFlattenAction_singleTargetGroup(t *testing.T) {
	responses := map[string]awstypes.Action{
		"target group ARN only": {
			Type: awstypes.ActionTypeEnumForward, TargetGroupArn: aws.String("tg"),
		},
		"forward config only": {
			Type: awstypes.ActionTypeEnumForward,
			ForwardConfig: &awstypes.ForwardActionConfig{
				TargetGroups: []awstypes.TargetGroupTuple{{TargetGroupArn: aws.String("tg")}},
			},
		},
	}

	for name, a := range responses {
		t.Run(name, func(t *testing.T) {
			m := flattenAction(a, &actionModel{TargetGroupARN: types.StringValue("tg")})
			assert.Equal(t, "tg", m.TargetGroupARN.ValueString())
			assert.Empty(t, m.Forward)

			m = flattenAction(a, &actionModel{Forward: []forwardModel{{}}})
			assert.True(t, m.TargetGroupARN.IsNull())
			require.Len(t, m.Forward, 1)
			assert.Equal(t, []targetGroupModel{{ARN: types.StringValue("tg"), Weight: types.Int64Value(1)}}, m.Forward[0].TargetGroup)
		})
	}
}
