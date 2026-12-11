package spiketest

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// The Admin API's routes for the two pages that are not lists: an organisation's brand,
// set and removed, and the journeys its sign-in can take, read.

// brandRequest is the engine's putBrandRequest.
type brandRequest struct {
	ProductName      string `json:"product_name"`
	LogoURL          string `json:"logo_url"`
	SupportURL       string `json:"support_url"`
	ColourPrimary    string `json:"colour_primary"`
	ColourOnPrimary  string `json:"colour_on_primary"`
	ColourBackground string `json:"colour_background"`
	ColourText       string `json:"colour_text"`
}

var hexColour = regexp.MustCompile(`^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$`)

// checkBrand is the engine's brand.Validate, in its words: a name that fits a heading,
// https links, hex colours, all four or none, and text and buttons that can be read.
func checkBrand(b brandRequest) error {
	if len(b.ProductName) > 60 {
		return fmt.Errorf("the product name is %d characters; 60 is the most that "+
			"fits a page heading without wrapping", len(b.ProductName))
	}
	for _, link := range []struct{ field, u string }{{"logo URL", b.LogoURL}, {"support URL", b.SupportURL}} {
		if link.u != "" && !strings.HasPrefix(link.u, "https://") {
			return fmt.Errorf("the %s must be https: %q would make every sign-in "+
				"page a mixed-content warning, and on the one page where users are "+
				"asked to judge whether a site is genuine", link.field, link.u)
		}
	}
	colours := []struct{ name, value string }{
		{"primary", b.ColourPrimary}, {"on-primary", b.ColourOnPrimary},
		{"background", b.ColourBackground}, {"text", b.ColourText},
	}
	set := 0
	for _, c := range colours {
		if c.value == "" {
			continue
		}
		set++
		if !hexColour.MatchString(c.value) {
			return fmt.Errorf("%s is %q; colours must be hex like #1a2b3c or #abc. "+
				"Names and rgb() are not accepted because the value is emitted into "+
				"a stylesheet", c.name, c.value)
		}
	}
	if set != 0 && set != len(colours) {
		return fmt.Errorf("%d of %d colours are set. Set all four or none -- a "+
			"custom background against a default text colour is how a page ends up "+
			"unreadable", set, len(colours))
	}
	if set == 0 {
		return nil
	}
	for _, pair := range []struct{ a, b, what string }{
		{b.ColourText, b.ColourBackground, "text on the background"},
		{b.ColourOnPrimary, b.ColourPrimary, "button text on the button"},
	} {
		la, lb := luminance(pair.a), luminance(pair.b)
		if la < lb {
			la, lb = lb, la
		}
		if r := (la + 0.05) / (lb + 0.05); r < 4.5 {
			return fmt.Errorf("%s has a contrast ratio of %.2f:1, below the %.1f:1 "+
				"needed to be readable (WCAG 2.1 AA). %s against %s. Darken one or "+
				"lighten the other", pair.what, r, 4.5, pair.a, pair.b)
		}
	}
	return nil
}

// luminance is WCAG relative luminance of a colour checked as hex.
func luminance(hex string) float64 {
	h := strings.TrimPrefix(hex, "#")
	if len(h) == 3 {
		h = string([]byte{h[0], h[0], h[1], h[1], h[2], h[2]})
	}
	channel := func(i int) float64 {
		v, _ := strconv.ParseUint(h[i:i+2], 16, 8)
		c := float64(v) / 255
		if c <= 0.03928 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	return 0.2126*channel(0) + 0.7152*channel(2) + 0.0722*channel(4)
}

// putBrand is PUT /admin/organizations/{orgID}/brand: the scope, then the body, then the
// brand checked before the version is taken, then the precondition under the version's
// lock, then the organisation, as the real engine's putOrgBrand takes them, in that order.
// A blank field is stored as none, and falls through to the instance's.
func (e *Engine) putBrand(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	if !e.allowed(w, p, ok, "organizations:write") {
		return
	}
	var req brandRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json", "detail": err.Error()})
		return
	}
	if err := checkBrand(req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_brand", "detail": err.Error()})
		return
	}
	tx := e.begin(w, r, p, ok, "organizations:write")
	if tx == nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	org := r.PathValue("orgID")
	if !namedOrg(w, r, tx, p, org) {
		return
	}
	if _, err := tx.ExecContext(r.Context(), `insert into core.org_brands (org_id, product_name, logo_url, support_url,
			colour_primary, colour_on_primary, colour_background, colour_text)
		values ($1::uuid, nullif($2, ''), nullif($3, ''), nullif($4, ''), nullif($5, ''), nullif($6, ''), nullif($7, ''), nullif($8, ''))
		on conflict (org_id) do update set product_name = excluded.product_name, logo_url = excluded.logo_url,
			support_url = excluded.support_url, colour_primary = excluded.colour_primary,
			colour_on_primary = excluded.colour_on_primary, colour_background = excluded.colour_background,
			colour_text = excluded.colour_text, updated_at = now()`,
		org, req.ProductName, req.LogoURL, req.SupportURL,
		req.ColourPrimary, req.ColourOnPrimary, req.ColourBackground, req.ColourText); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	version, committed := commit(w, r, tx)
	if !committed {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"org_id": org, "branded": true, "product_name": req.ProductName,
		"logo_url": req.LogoURL, "support_url": req.SupportURL, "colour_primary": req.ColourPrimary,
		"colour_on_primary": req.ColourOnPrimary, "colour_background": req.ColourBackground,
		"colour_text": req.ColourText, "config_version": version})
}

// removeBrand is DELETE /admin/organizations/{orgID}/brand: the precondition under the
// version's lock, then the organisation, then the brand (404 not_branded when there is
// none, and the version stays), as the real engine's deleteOrgBrand checks them.
func (e *Engine) removeBrand(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	tx := e.begin(w, r, p, ok, "organizations:write")
	if tx == nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	org := r.PathValue("orgID")
	if !namedOrg(w, r, tx, p, org) {
		return
	}
	res, err := tx.ExecContext(r.Context(), `delete from core.org_brands where org_id = $1::uuid`, org)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	if removed, _ := res.RowsAffected(); removed == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_branded",
			"detail": "the organisation already wears its instance's appearance"})
		return
	}
	version, committed := commit(w, r, tx)
	if !committed {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": true, "config_version": version})
}

// SetJourneys is what the engine answers for an organisation's journeys from now on: the
// engine's JSON, applied and flows, without the org_id, which is put in. nil makes it
// refuse with a 403 and its reason, as it does when the operator's role was taken away
// after their token was issued.
func (e *Engine) SetJourneys(j map[string]any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.paths = j
}

// JourneysRefused is the reason the engine gives when SetJourneys(nil) has it refuse.
const JourneysRefused = "this token no longer holds config:read for the organisation"

// journeys is GET /admin/organizations/{orgID}/sign-in-flow/paths: the scope, then the
// organisation the token reaches, then what SetJourneys said.
func (e *Engine) journeys(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	switch {
	case !ok:
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	case !p.holds("config:read"):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient_scope", "detail": "this token does not hold config:read"})
		return
	}
	org := r.PathValue("orgID")
	if !reaches(p, org) {
		outsideOrg(w, p)
		return
	}
	e.mu.Lock()
	answer := maps.Clone(e.paths)
	e.mu.Unlock()
	if answer == nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden", "detail": JourneysRefused})
		return
	}
	answer["org_id"] = org
	writeJSON(w, http.StatusOK, answer)
}
