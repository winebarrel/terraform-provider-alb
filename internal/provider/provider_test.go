package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProvider_Metadata(t *testing.T) {
	p := New("1.2.3")()
	resp := provider.MetadataResponse{}
	p.Metadata(context.Background(), provider.MetadataRequest{}, &resp)

	assert.Equal(t, "alb", resp.TypeName)
	assert.Equal(t, "1.2.3", resp.Version)
}

func TestProvider_Schema(t *testing.T) {
	p := New("test")()
	resp := provider.SchemaResponse{}
	p.Schema(context.Background(), provider.SchemaRequest{}, &resp)
	require.False(t, resp.Diagnostics.HasError(), "%v", resp.Diagnostics)

	diags := resp.Schema.ValidateImplementation(context.Background())
	require.False(t, diags.HasError(), "%v", diags)
}

func TestProvider_Resources(t *testing.T) {
	p := New("test")()
	ctx := context.Background()

	var typeNames []string

	for _, f := range p.Resources(ctx) {
		r := f()

		resp := resource.MetadataResponse{}
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "alb"}, &resp)
		typeNames = append(typeNames, resp.TypeName)

		schemaResp := resource.SchemaResponse{}
		r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
		require.False(t, schemaResp.Diagnostics.HasError(), "%v", schemaResp.Diagnostics)

		diags := schemaResp.Schema.ValidateImplementation(ctx)
		require.False(t, diags.HasError(), "%s: %v", resp.TypeName, diags)
	}

	assert.Equal(t, []string{"alb_listener_rule"}, typeNames)
	assert.Empty(t, p.DataSources(ctx))
}
