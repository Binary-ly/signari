package provider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestProviderWaitsForExplicitConnectionSettings(t *testing.T) {
	t.Setenv("SIGNARI_ADMIN_ENDPOINT", "https://default.example.test")
	t.Setenv("SIGNARI_ADMIN_TOKEN", "environment")
	for _, key := range []string{"SIGNARI_ADMIN_CA_FILE", "SIGNARI_ADMIN_CLIENT_CERT", "SIGNARI_ADMIN_CLIENT_KEY"} {
		t.Setenv(key, "")
	}
	p := &signariProvider{}
	var schema provider.SchemaResponse
	p.Schema(t.Context(), provider.SchemaRequest{}, &schema)
	configure := func(model providerModel) provider.ConfigureResponse {
		t.Helper()
		plan := tfsdk.Plan{Schema: schema.Schema}
		if diag := plan.Set(t.Context(), model); diag.HasError() {
			t.Fatal(diag)
		}
		var resp provider.ConfigureResponse
		p.Configure(t.Context(), provider.ConfigureRequest{Config: tfsdk.Config(plan)}, &resp)
		return resp
	}
	for _, pending := range []providerModel{
		{Endpoint: types.StringUnknown(), Token: types.StringValue("configured")},
		{Endpoint: types.StringValue("https://specified.example.test"), Token: types.StringUnknown()},
	} {
		if r := configure(pending); !r.Diagnostics.HasError() || r.ResourceData != nil || r.DataSourceData != nil {
			t.Fatal("a pending connection setting selected an environment credential or endpoint")
		}
	}
	r := configure(providerModel{})
	data, ok := r.ResourceData.(*providerData)
	if r.Diagnostics.HasError() || !ok || data.client.Endpoint != "https://default.example.test" ||
		data.client.Token != "environment" || !data.conditional {
		t.Fatal("omitted settings should use environment defaults with conditional writes enabled")
	}
}
