package provider

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// configureProvider configures the provider with the given arguments. An
// empty string leaves the argument unset.
func configureProvider(t *testing.T, region, profile string) provider.ConfigureResponse {
	t.Helper()

	ctx := context.Background()
	p := New("test")()
	schemaResp := provider.SchemaResponse{}
	p.Schema(ctx, provider.SchemaRequest{}, &schemaResp)

	value := func(s string) tftypes.Value {
		if s == "" {
			return tftypes.NewValue(tftypes.String, nil)
		}

		return tftypes.NewValue(tftypes.String, s)
	}

	resp := provider.ConfigureResponse{}
	p.Configure(ctx, provider.ConfigureRequest{
		Config: tfsdk.Config{
			Schema: schemaResp.Schema,
			Raw: tftypes.NewValue(schemaResp.Schema.Type().TerraformType(ctx), map[string]tftypes.Value{
				"region":  value(region),
				"profile": value(profile),
			}),
		},
	}, &resp)

	return resp
}

func TestProvider_Configure(t *testing.T) {
	configFile := filepath.Join(t.TempDir(), "config")
	require.NoError(t, os.WriteFile(configFile, []byte(`
[default]
region = us-east-1

[profile tokyo]
region = ap-northeast-1
aws_access_key_id = tokyo-key
aws_secret_access_key = tokyo-secret
`), 0o600))

	// Keep the AWS settings of the machine running the tests out.
	for _, name := range []string{"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"} {
		t.Setenv(name, "")
	}

	t.Setenv("AWS_CONFIG_FILE", configFile)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))

	cases := map[string]struct {
		region, profile, want string
	}{
		"defaults to the AWS config":   {want: "us-east-1"},
		"region":                       {region: "eu-west-1", want: "eu-west-1"},
		"profile":                      {profile: "tokyo", want: "ap-northeast-1"},
		"region overrides the profile": {region: "eu-west-1", profile: "tokyo", want: "eu-west-1"},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			resp := configureProvider(t, c.region, c.profile)
			require.False(t, resp.Diagnostics.HasError(), "%v", resp.Diagnostics)

			client, ok := resp.ResourceData.(*elasticloadbalancingv2.Client)
			require.True(t, ok)
			assert.Equal(t, c.want, client.Options().Region)

			if c.profile != "" {
				creds, err := client.Options().Credentials.Retrieve(context.Background())
				require.NoError(t, err)
				assert.Equal(t, "tokyo-key", creds.AccessKeyID)
			}
		})
	}

	t.Run("missing profile", func(t *testing.T) {
		resp := configureProvider(t, "", "missing")
		require.True(t, resp.Diagnostics.HasError())
		assert.Equal(t, "Unable to load AWS config", resp.Diagnostics[0].Summary())
	})
}

func TestListenerRuleResource_Configure_wrongType(t *testing.T) {
	r := &ListenerRuleResource{}
	resp := resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: "not a client"}, &resp)

	require.True(t, resp.Diagnostics.HasError())
	assert.Contains(t, resp.Diagnostics[0].Detail(), "got: string")
}
