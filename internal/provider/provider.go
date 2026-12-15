package provider

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ provider.Provider = &AlbProvider{}

type AlbProvider struct {
	version string
	// client, when set, is used instead of a client built from the AWS config.
	client ELBv2API
}

type AlbProviderModel struct {
	Region  types.String `tfsdk:"region"`
	Profile types.String `tfsdk:"profile"`
}

func (p *AlbProvider) Metadata(ctx context.Context, req provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "alb"
	resp.Version = p.version
}

func (p *AlbProvider) Schema(ctx context.Context, req provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages Application Load Balancer listener rules without storing the OIDC client secret in the Terraform state.",
		Attributes: map[string]schema.Attribute{
			"region": schema.StringAttribute{
				Optional:    true,
				Description: "The AWS region to use. Defaults to the region of the AWS SDK default configuration.",
			},
			"profile": schema.StringAttribute{
				Optional:    true,
				Description: "The AWS shared config profile to use. Defaults to the AWS SDK default configuration.",
			},
		},
	}
}

func (p *AlbProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var data AlbProviderModel

	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	client := p.client

	if client == nil {
		options := []func(*config.LoadOptions) error{}

		if v := data.Region.ValueString(); v != "" {
			options = append(options, config.WithRegion(v))
		}

		if v := data.Profile.ValueString(); v != "" {
			options = append(options, config.WithSharedConfigProfile(v))
		}

		cfg, err := config.LoadDefaultConfig(ctx, options...)

		if err != nil {
			resp.Diagnostics.AddError("Unable to load AWS config", err.Error())
			return
		}

		client = elasticloadbalancingv2.NewFromConfig(cfg)
	}

	resp.DataSourceData = client
	resp.ResourceData = client
}

func (p *AlbProvider) Resources(ctx context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewListenerRuleResource,
	}
}

func (p *AlbProvider) DataSources(ctx context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{}
}

func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &AlbProvider{
			version: version,
		}
	}
}
