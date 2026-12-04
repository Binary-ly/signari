// Package pages are the console's two screens that are not lists, ported from
// admin/app/Filament/Pages: an organisation's own appearance (OrganisationBrand.php) and
// the journeys its sign-in can take (SignInJourneys.php).
//
// Each is read as the lists are, inside the request's organisation transaction, and the
// brand is written as their actions are, through the Admin API as the operator, held to the
// configuration version the page was shown at.
package pages

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"go.laravel.com/model"
	"go.laravel.com/web"

	"signari.dev/console/internal/engine"
	"signari.dev/console/internal/kit"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/operator"
	"signari.dev/console/models"
)

// The pages' keys in the menu, which are their addresses.
const (
	BrandKey    = "brand"
	JourneysKey = "sign-in-journeys"
)

// The roles the pages need, as the PHP pages ask for them: reading either is reading the
// configuration; changing the brand is writing the organisation.
const (
	ScopeRead  = "config:read"
	ScopeWrite = "organizations:write"
)

// What the pages say, English keys of the language catalogues, as the PHP pages say it.
const (
	MsgNoOrganisation = "You are not assigned to an organisation"
	MsgBrandSaved     = "Brand saved"
	MsgBrandRemoved   = "Brand removed"
	MsgBuiltIn        = "This organisation has no flow of its own, so these are the built-in journeys."
)

// Messages lists what the pages say from Go, for the test that each has a translation.
var Messages = []string{MsgNoOrganisation, MsgBrandSaved, MsgBrandRemoved, MsgBuiltIn}

// BrandFields are the brand's fields in the PHP form's order: the name and two links, then
// the four colours. Every one may be left empty, and is then the instance's. The console
// checks only what Filament's form checks, a name's length and a link's form; the engine
// checks the rest, an https link and a palette that can be read, and says why.
var BrandFields = []kit.Field{
	{Name: "product_name", Label: "Product name", Type: kit.FieldText, Max: 60, Optional: true},
	{Name: "logo_url", Label: "Logo URL", Type: kit.FieldURL, Optional: true},
	{Name: "support_url", Label: "Support URL", Type: kit.FieldURL, Optional: true},
	{Name: "colour_primary", Label: "Buttons and links", Type: kit.FieldText, Optional: true},
	{Name: "colour_on_primary", Label: "Text on buttons", Type: kit.FieldText, Optional: true},
	{Name: "colour_background", Label: "Page background", Type: kit.FieldText, Optional: true},
	{Name: "colour_text", Label: "Page text", Type: kit.FieldText, Optional: true},
}

// BrandPage is what pages/brand.html renders: each field with what it holds, the version
// the form carries, sealed, whether the organisation has a brand of its own to remove, and
// whether the operator may change it.
type BrandPage struct {
	Names, Colours []BrandField
	Version        string
	Stored         bool
	CanWrite       bool
}

// BrandField is one of the brand's fields as the page shows it.
type BrandField struct {
	kit.Field
	Value string
}

// Screen names the page for the menu.
func (BrandPage) Screen() string { return BrandKey }

// ShowBrand is the organisation's appearance, as it has set it.
func ShowBrand(r *web.Request) *web.Response {
	if !operator.May(r.Context(), ScopeRead) {
		return web.Abort(http.StatusForbidden)
	}
	page, err := brandPage(r.Context(), nil, "")
	if err != nil {
		return web.Fail(err)
	}
	return web.View("pages.brand", page)
}

// SaveBrand sets the organisation's appearance to what the form says.
func SaveBrand(r *web.Request) *web.Response {
	ctx := r.Context()
	if !operator.May(ctx, ScopeRead) || !operator.May(ctx, ScopeWrite) {
		return web.Abort(http.StatusForbidden)
	}
	form, err := kit.Bind(r)
	if err != nil {
		return web.Fail(err)
	}
	org, ok := operator.OrganisationOf(ctx)
	if !ok {
		return refuse(r, form, MsgNoOrganisation, "")
	}
	in, err := kit.Check(ctx, BrandFields, form)
	var refused *kit.Refused
	if errors.As(err, &refused) {
		return refuse(r, form, refused.Notice, refused.Detail)
	}
	if err != nil {
		return web.Fail(err)
	}
	api, err := operator.Engine(r)
	if err == nil {
		_, err = api.AsOf(engine.Unseal(ctx, form["version"])).SetBrand(ctx, org, engine.Brand{
			ProductName: in["product_name"], LogoURL: in["logo_url"], SupportURL: in["support_url"],
			ColourPrimary: in["colour_primary"], ColourOnPrimary: in["colour_on_primary"],
			ColourBackground: in["colour_background"], ColourText: in["colour_text"],
		})
	}
	var refusal *engine.Refusal
	switch {
	case errors.As(err, &refusal):
		slog.WarnContext(ctx, "the engine did not set an organisation's brand", "error", err)
		return refuse(r, form, refusal.Title(), refusal.Message(ctx))
	case err != nil:
		return web.Fail(err)
	}
	return web.Redirect("/"+BrandKey).With(kit.KeyNotice, MsgBrandSaved).With(kit.KeyTone, "ok")
}

// RemoveBrand returns the organisation to its instance's appearance.
func RemoveBrand(r *web.Request) *web.Response {
	ctx := r.Context()
	if !operator.May(ctx, ScopeRead) || !operator.May(ctx, ScopeWrite) {
		return web.Abort(http.StatusForbidden)
	}
	form, err := kit.Bind(r)
	if err != nil {
		return web.Fail(err)
	}
	back := web.Redirect("/" + BrandKey)
	org, ok := operator.OrganisationOf(ctx)
	if !ok {
		return back.With(kit.KeyNotice, MsgNoOrganisation).With(kit.KeyTone, "bad")
	}
	api, err := operator.Engine(r)
	if err == nil {
		_, err = api.AsOf(engine.Unseal(ctx, form["version"])).RemoveBrand(ctx, org)
	}
	var refusal *engine.Refusal
	switch {
	case errors.As(err, &refusal):
		slog.WarnContext(ctx, "the engine did not remove an organisation's brand", "error", err)
		return back.With(kit.KeyNotice, refusal.Title()).With(kit.KeyDetail, refusal.Message(ctx)).With(kit.KeyTone, "bad")
	case err != nil:
		return web.Fail(err)
	}
	return back.With(kit.KeyNotice, MsgBrandRemoved).With(kit.KeyTone, "ok")
}

// refuse shows the form again as the operator filled it in, under what stopped it. The
// PHP form keeps what was typed when the engine refuses it, and so does this: four colours
// typed again after a contrast refusal would be four colours too many. The form carries
// the version it was shown at, not one read now, so a form refused as stale stays stale
// until the operator reloads it and sees the change that moved it on.
func refuse(r *web.Request, form map[string]string, heading, detail string) *web.Response {
	r.Session().Now(kit.KeyNotice, heading)
	r.Session().Now(kit.KeyTone, "bad")
	if detail != "" {
		r.Session().Now(kit.KeyDetail, detail)
	}
	page, err := brandPage(r.Context(), form, form["version"])
	if err != nil {
		return web.Fail(err)
	}
	return web.View("pages.brand", page).WithStatus(http.StatusUnprocessableEntity)
}

// brandPage is the brand as the page shows it: what the organisation has set, or, given a
// form, what the operator typed, carrying the version carried, or the version now when
// none is.
func brandPage(ctx context.Context, typed map[string]string, carried string) (BrandPage, error) {
	page := BrandPage{CanWrite: operator.May(ctx, ScopeWrite), Version: carried}
	if carried == "" {
		// Read before the row, so the version is never newer than what the form shows.
		version, err := engine.Version(ctx)
		if err != nil {
			return page, err
		}
		if page.Version, err = engine.Seal(ctx, version); err != nil {
			return page, err
		}
	}
	// The view's policy narrows it to the organisation's own row, as on the PHP page.
	rows, err := model.Query[models.OrgBrand]().Limit(1).Get(ctx)
	if err != nil {
		return page, err
	}
	values := map[string]string{}
	if len(rows) > 0 {
		b := rows[0]
		page.Stored = true
		for name, value := range map[string]*string{
			"product_name": b.ProductName, "logo_url": b.LogoURL, "support_url": b.SupportURL,
			"colour_primary": b.ColourPrimary, "colour_on_primary": b.ColourOnPrimary,
			"colour_background": b.ColourBackground, "colour_text": b.ColourText,
		} {
			if value != nil {
				values[name] = *value
			}
		}
	}
	if typed != nil {
		values = typed
	}
	for i, f := range BrandFields {
		field := BrandField{Field: f, Value: values[f.Name]}
		if i < 3 {
			page.Names = append(page.Names, field)
		} else {
			page.Colours = append(page.Colours, field)
		}
	}
	return page, nil
}

// JourneysPage is what pages/journeys.html renders: the journeys, or, when they cannot be
// read, what the operator is told instead, already in their language.
type JourneysPage struct {
	Journeys engine.Journeys
	Says     string
}

// Screen names the page for the menu.
func (JourneysPage) Screen() string { return JourneysKey }

// ShowJourneys is every journey the organisation's sign-in can take, read-only, as the
// engine's own walker finds them, so what this says is what happens.
func ShowJourneys(r *web.Request) *web.Response {
	ctx := r.Context()
	if !operator.May(ctx, ScopeRead) {
		return web.Abort(http.StatusForbidden)
	}
	var page JourneysPage
	org, ok := operator.OrganisationOf(ctx)
	if !ok {
		page.Says = locale.Message(ctx, MsgNoOrganisation, nil)
		return web.View("pages.journeys", page)
	}
	api, err := operator.Engine(r)
	if err == nil {
		page.Journeys, err = api.Journeys(ctx, org)
	}
	var refusal *engine.Refusal
	switch {
	case errors.As(err, &refusal):
		slog.WarnContext(ctx, "reading an organisation's sign-in journeys", "error", err)
		page.Says = refusal.Message(ctx)
	case err != nil:
		return web.Fail(err)
	}
	return web.View("pages.journeys", page)
}
