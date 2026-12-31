package provider

import (
	"context"
	"encoding/json"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// setToStrings converts a Terraform set to a Go slice.
//
// A null or unknown set yields nil rather than an error: "not set" and "an
// empty set" are the same thing to the API, and making the caller distinguish
// them would push a Terraform detail into the request body.
func setToStrings(ctx context.Context, l types.Set, diags *diag.Diagnostics) []string {
	if l.IsNull() || l.IsUnknown() {
		return nil
	}
	var out []string
	diags.Append(l.ElementsAs(ctx, &out, false)...)
	return out
}

// mapToStrings is a map attribute's values: nil when the configuration says nothing,
// so nothing is sent, and a map, empty when it says {}, so an empty one is.
func mapToStrings(ctx context.Context, m types.Map, diags *diag.Diagnostics) map[string]string {
	if m.IsNull() || m.IsUnknown() {
		return nil
	}
	out := map[string]string{}
	diags.Append(m.ElementsAs(ctx, &out, false)...)
	return out
}

// decodeInto parses a response body, ignoring a body that does not fit.
//
// Deliberately lossy. The fields being read are optional extras -- a secret shown
// once, a version -- and a response that omits them is not an error. What would
// be an error is a failed WRITE, and that is decided by the status code before
// this is ever called.
func decodeInto(body []byte, v any) {
	_ = json.Unmarshal(body, v)
}

// boolRequiresReplace is RequiresReplace for a bool attribute.
func boolRequiresReplace() planmodifier.Bool {
	return boolplanmodifier.RequiresReplace()
}
