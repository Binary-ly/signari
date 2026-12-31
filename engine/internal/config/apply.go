package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/proxyrules"
	"signari.dev/engine/internal/saml"
	"signari.dev/engine/internal/store"
)

// Reading the deployment, diffing it against the file, and applying.
//
// The read and the diff are separate from the write on purpose: `signari plan`
// runs the first two and stops. An operator sees exactly what would happen
// before anything does, which is the whole difference from configuration that
// applies itself at boot.

// current is what the deployment holds right now.
type current struct {
	groups        map[string]Group
	clients       map[string]Client
	samlProviders map[string]SAMLProvider
	radiusClients map[string]RADIUSClient
	proxyHosts    map[string]ProxyHost
}

// read loads the current state for one organisation.
func read(ctx context.Context, tx pgx.Tx, orgID string) (*current, error) {
	c := &current{
		groups:        map[string]Group{},
		clients:       map[string]Client{},
		samlProviders: map[string]SAMLProvider{},
		radiusClients: map[string]RADIUSClient{},
		proxyHosts:    map[string]ProxyHost{},
	}

	rows, err := tx.Query(ctx, `
		SELECT name, COALESCE(display_name,''), COALESCE(description,'')
		  FROM core.groups WHERE org_id = $1::uuid`, orgID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var g Group
		if err := rows.Scan(&g.Name, &g.DisplayName, &g.Description); err != nil {
			rows.Close()
			return nil, err
		}
		c.groups[g.Name] = g
	}
	rows.Close()
	// A query's failure arrives here, after the rows, not from Query: unread,
	// a failed read was taken for an empty one, so a plan diffed against part
	// of the state and an export wrote part of it, and the next statement
	// reported only that the transaction had aborted.
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading the groups: %w", err)
	}
	// What each group is inside, every group given a list, empty for none,
	// so a file's member_of is compared with what is there and not with nothing.
	for name, g := range c.groups {
		none := []string{}
		g.MemberOf = &none
		c.groups[name] = g
	}
	nestings, err := store.GroupNestings(ctx, tx, orgID)
	if err != nil {
		return nil, fmt.Errorf("reading what the groups are inside: %w", err)
	}
	for _, n := range nestings {
		if g, ok := c.groups[n.Group]; ok {
			*g.MemberOf = append(*g.MemberOf, n.Parent)
		}
	}

	rows, err = tx.Query(ctx, `
		SELECT c.client_id, c.display_name, c.client_type, c.scopes, c.enabled,
		       COALESCE(c.initiate_login_uri,''), COALESCE(c.logo_uri,''),
		       c.portal_hidden, c.may_exchange, c.exchange_audiences,
		       COALESCE(array_agg(r.redirect_uri) FILTER (WHERE r.redirect_uri IS NOT NULL),
		                '{}') AS uris
		  FROM core.clients c
		  LEFT JOIN core.client_redirect_uris r ON r.client_id = c.client_id
		 WHERE c.org_id = $1::uuid
		 GROUP BY c.client_id, c.display_name, c.client_type, c.scopes, c.enabled,
		          c.initiate_login_uri, c.logo_uri, c.portal_hidden, c.may_exchange,
		          c.exchange_audiences`, orgID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var cl Client
		var kind string
		var enabled bool
		x := &TokenExchange{}
		if err := rows.Scan(&cl.ClientID, &cl.Name, &kind, &cl.Scopes, &enabled,
			&cl.LaunchURL, &cl.LogoURL, &cl.PortalHidden, &x.Enabled, &x.Audiences,
			&cl.RedirectURIs); err != nil {
			rows.Close()
			return nil, err
		}
		cl.Public = kind == "public"
		cl.Enabled = &enabled
		cl.TokenExchange = x
		c.clients[cl.ClientID] = cl
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading the clients: %w", err)
	}
	for id, cl := range c.clients {
		// A client deleted since the list above is not there to compare, and
		// somebody else deleting one must not fail a plan of everything else.
		uris, fc, sid, err := store.ClientLogoutOf(ctx, tx, id)
		if errors.Is(err, store.ErrClientNotFound) {
			delete(c.clients, id)
			continue
		}
		if err != nil {
			return nil, err
		}
		cl.PostLogoutRedirectURIs, cl.FrontchannelLogoutURI, cl.FrontchannelSessionRequired = &uris, &fc, &sid
		names, err := store.ClientNames(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		cl.LocalizedNames = &names
		st, err := store.ClientSettingsOf(ctx, tx, id)
		if errors.Is(err, store.ErrClientNotFound) {
			delete(c.clients, id)
			continue
		}
		if err != nil {
			return nil, err
		}
		cl.AccessTokenTTL, cl.RefreshTokenTTL, cl.IDTokenAlg = &st.AccessTokenTTL, &st.RefreshTokenTTL, &st.IDTokenAlg
		cl.AccessTokenAlg, cl.RolesClaim, cl.AccessTokenFormat = &st.AccessTokenAlg, &st.RolesClaim, &st.AccessTokenFormat
		cl.LoginUI = &st.LoginUI
		cl.SubjectType, cl.Sector, cl.SecurityProfile = &st.SubjectType, &st.Sector, &st.SecurityProfile
		cl.RequirePAR, cl.FirstParty, cl.IssuerAlias = &st.RequirePAR, &st.FirstParty, &st.IssuerAlias
		cl.RequireState = &st.RequireState
		cl.ScopeClaimsInIDToken = &st.ScopeClaimsInIDToken
		cl.RequireSignedRequest = &st.RequireSignedRequest
		cl.AuthorizationResponseAlg = &st.AuthorizationResponseAlg
		cl.UserinfoSignedAlg = &st.UserinfoSignedAlg
		cl.IDTokenEncryptedAlg, cl.IDTokenEncryptedEnc = &st.IDTokenEncryption.Alg, &st.IDTokenEncryption.Enc
		cl.UserinfoEncryptedAlg, cl.UserinfoEncryptedEnc = &st.UserinfoEncryption.Alg, &st.UserinfoEncryption.Enc
		cl.AuthorizationEncryptedAlg, cl.AuthorizationEncryptedEnc = &st.AuthorizationEncryption.Alg, &st.AuthorizationEncryption.Enc
		cl.IntrospectionSignedAlg = &st.IntrospectionSignedAlg
		cl.IntrospectionEncryptedAlg, cl.IntrospectionEncryptedEnc = &st.IntrospectionEncryption.Alg, &st.IntrospectionEncryption.Enc
		cl.MinimumACR = &st.MinimumACR
		c.clients[id] = cl
	}

	rows, err = tx.Query(ctx, `
		SELECT p.entity_id, p.display_name, p.name_id_format, p.enabled, p.idp_initiated, p.default_relay_state,
		       COALESCE(array_agg(a.url) FILTER (WHERE a.binding = 'HTTP-POST'), '{}'),
		       COALESCE(array_agg(a.url) FILTER (WHERE a.binding = 'HTTP-Artifact'), '{}'),
		       COALESCE(array_agg(a.url) FILTER (WHERE a.binding = 'PAOS'), '{}'),
		       COALESCE((SELECT jsonb_agg(jsonb_build_object('Index', x.endpoint_index, 'URL', x.url)
		                                  ORDER BY x.endpoint_index)
		                   FROM core.saml_artifact_resolution x WHERE x.provider_id = p.id), '[]'::jsonb)
		  FROM core.saml_providers p
		  LEFT JOIN core.saml_acs_urls a ON a.provider_id = p.id
		 WHERE p.org_id = $1::uuid
		 GROUP BY p.id, p.entity_id, p.display_name, p.name_id_format, p.enabled, p.idp_initiated,
		          p.default_relay_state`, orgID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var p SAMLProvider
		var enabled, idpInitiated bool
		var relayState string
		if err := rows.Scan(&p.EntityID, &p.Name, &p.NameID, &enabled, &idpInitiated, &relayState,
			&p.ACSURLs, &p.ArtifactACSURLs, &p.ECPACSURLs, &p.ArtifactResolution); err != nil {
			rows.Close()
			return nil, err
		}
		p.Enabled, p.IdPInitiated, p.DefaultRelayState = &enabled, &idpInitiated, &relayState
		c.samlProviders[p.EntityID] = p
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading the SAML providers: %w", err)
	}

	rows, err = tx.Query(ctx, `
		SELECT name, network::text, enabled FROM core.radius_clients
		 WHERE org_id = $1::uuid`, orgID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r RADIUSClient
		var enabled bool
		if err := rows.Scan(&r.Name, &r.Network, &enabled); err != nil {
			rows.Close()
			return nil, err
		}
		r.Enabled = &enabled
		c.radiusClients[r.Network] = r
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading the RADIUS clients: %w", err)
	}

	rows, err = tx.Query(ctx, `
		SELECT host, enabled, release_groups, signed_identity, rules, cookie_domain, own_cookie
		  FROM core.proxy_hosts WHERE org_id = $1::uuid`, orgID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var h ProxyHost
		var enabled, signed, own bool
		var release []string
		var rules []proxyrules.Rule
		var domain string
		if err := rows.Scan(&h.Host, &enabled, &release, &signed, &rules, &domain, &own); err != nil {
			rows.Close()
			return nil, err
		}
		h.Enabled = &enabled
		if domain != "" {
			h.CookieDomain = &domain
		}
		if own {
			h.OwnCookie = &own
		}
		if len(release) > 0 {
			h.ReleaseGroups = &release
		}
		if signed {
			h.SignedIdentity = &signed
		}
		if len(rules) > 0 {
			h.Rules = &rules
		}
		c.proxyHosts[h.Host] = h
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading the protected hosts: %w", err)
	}

	return c, nil
}

// BuildPlan diffs a file against the deployment.
//
// prune turns absence into deletion. Without it a file that omits a client
// leaves that client alone, which is the safe reading: a missing line in an
// identity provider's configuration takes down an application and every session
// through it, and that should never be the result of an edit somebody did not
// realise was destructive.
func BuildPlan(ctx context.Context, tx pgx.Tx, orgID string, f *File, prune bool) (*Plan, error) {
	return BuildPlanWith(ctx, tx, orgID, f, prune, Options{})
}

// BuildPlanWith is BuildPlan given what a file holding secrets needs; Apply
// carries the plan out with the same options.
func BuildPlanWith(ctx context.Context, tx pgx.Tx, orgID string, f *File, prune bool, opts Options) (*Plan, error) {
	cur, err := read(ctx, tx, orgID)
	if err != nil {
		return nil, err
	}
	p := &Plan{opts: opts}

	// read has already loaded all the organisation's groups and parents.
	// Check the proposed graph against that same snapshot, without a query
	// per group. The database still checks each write against concurrent edits.
	declared := keyBy(f.Groups, func(g Group) string { return g.Name })
	checkNesting := false
	for _, g := range f.Groups {
		have, ok := cur.groups[g.Name]
		// What it is to be inside, when the file says: each the organisation's or
		// the file's own, and different from what it is inside now.
		var nests bool
		var inside []string
		if want := g.memberOf(); g.MemberOf != nil {
			var missing []string
			for _, name := range want {
				_, inFile := declared[name]
				_, exists := cur.groups[name]
				if !inFile && (prune || !exists) {
					missing = append(missing, name)
				}
			}
			if len(missing) > 0 {
				sort.Strings(missing)
				return nil, refuse("group %s: member_of names %s, which the organisation does not have; "+
					"declare it in groups", g.Name, strings.Join(missing, ", "))
			}
			nests = !sameSet(have.memberOf(), want)
			if nests && len(want) > 0 {
				checkNesting = true
				inside = insideThroughFile(declared, g.Name)
			}
		}
		switch {
		case !ok:
			p.Add(Change{Action: "create", Kind: "group", Name: g.Name, Inside: inside})
		case have.DisplayName != g.shownAs() || have.Description != g.Description:
			detail := "display name or description"
			if nests {
				detail += ", and the groups it is inside"
			}
			p.Add(Change{Action: "update", Kind: "group", Name: g.Name, Detail: detail, Inside: inside})
		case nests:
			p.Add(Change{Action: "update", Kind: "group", Name: g.Name,
				Detail: "the groups it is inside: " + strings.Join(sortedCopy(g.memberOf()), ", "), Inside: inside})
		}
	}

	if checkNesting && nestingLoop(f.Groups, declared, cur.groups) != nil {
		// An error may reach a caller before the plan's scope checks. Do
		// not list groups learned from the deployment in this message.
		return nil, refuse("groups: member_of would make a loop with an existing nesting. Check the groups already inside each other")
	}

	for _, c := range f.Clients {
		have, ok := cur.clients[c.ClientID]
		if !ok {
			p.Add(Change{Action: "create", Kind: "client", Name: c.ClientID})
			continue
		}
		if d := clientDiff(have, c); d != "" {
			p.Add(Change{Action: "update", Kind: "client", Name: c.ClientID, Detail: d})
		}
	}

	for _, s := range f.SAMLProviders {
		have, ok := cur.samlProviders[s.EntityID]
		if !ok {
			p.Add(Change{Action: "create", Kind: "saml_provider", Name: s.EntityID})
			continue
		}
		if d := samlDiff(have, s); d != "" {
			p.Add(Change{Action: "update", Kind: "saml_provider", Name: s.EntityID, Detail: d})
		}
	}

	for _, r := range f.RADIUSClients {
		// Keyed on the network, which is what the database makes unique and what
		// actually identifies a device. The name is a label somebody renames.
		have, ok := cur.radiusClients[r.Network]
		if !ok {
			// Created without a secret, which the engine refuses to serve until one
			// is set. Reported here so it is not a surprise later.
			p.Add(Change{Action: "create", Kind: "radius_client", Name: r.Network,
				Detail: r.Name + " — needs `signari radius add-client` to set its secret"})
			continue
		}
		if have.Name != r.Name {
			p.Add(Change{Action: "update", Kind: "radius_client", Name: r.Network,
				Detail: have.Name + " → " + r.Name})
		}
	}

	for _, h := range f.ProxyHosts {
		want := h.Enabled == nil || *h.Enabled
		have, ok := cur.proxyHosts[h.Host]
		if !ok {
			p.Add(Change{Action: "create", Kind: "proxy_host", Name: h.Host})
			continue
		}
		if *have.Enabled != want {
			p.Add(Change{Action: "update", Kind: "proxy_host", Name: h.Host,
				Detail: fmt.Sprintf("enabled %v → %v", *have.Enabled, want)})
			continue
		}
		var haveRelease []string
		if have.ReleaseGroups != nil {
			haveRelease = *have.ReleaseGroups
		}
		if h.ReleaseGroups != nil && !sameSet(haveRelease, *h.ReleaseGroups) {
			p.Add(Change{Action: "update", Kind: "proxy_host", Name: h.Host, Detail: "release_groups"})
			continue
		}
		if h.SignedIdentity != nil && *h.SignedIdentity != (have.SignedIdentity != nil) {
			p.Add(Change{Action: "update", Kind: "proxy_host", Name: h.Host, Detail: "signed_identity"})
			continue
		}
		var haveRules []proxyrules.Rule
		if have.Rules != nil {
			haveRules = *have.Rules
		}
		// In order: their order is what they mean.
		if h.Rules != nil && !reflect.DeepEqual(append([]proxyrules.Rule{}, haveRules...), append([]proxyrules.Rule{}, *h.Rules...)) {
			p.Add(Change{Action: "update", Kind: "proxy_host", Name: h.Host, Detail: "rules"})
			continue
		}
		haveDomain, haveOwn := "", have.OwnCookie != nil
		if have.CookieDomain != nil {
			haveDomain = *have.CookieDomain
		}
		if (h.CookieDomain != nil && *h.CookieDomain != haveDomain) || (h.OwnCookie != nil && *h.OwnCookie != haveOwn) {
			p.Add(Change{Action: "update", Kind: "proxy_host", Name: h.Host, Detail: "cookie"})
		}
	}

	for _, s := range sections {
		if err := s.plan(ctx, tx, orgID, f, prune, p); err != nil {
			return nil, err
		}
	}

	if !prune {
		sortPlan(p)
		return p, nil
	}

	inFile := func(names map[string]bool, n string) bool { return names[n] }
	fileGroups, fileClients := map[string]bool{}, map[string]bool{}
	fileSPs, fileRadius := map[string]bool{}, map[string]bool{}
	for _, g := range f.Groups {
		fileGroups[g.Name] = true
	}
	for _, c := range f.Clients {
		fileClients[c.ClientID] = true
	}
	for _, s := range f.SAMLProviders {
		fileSPs[s.EntityID] = true
	}
	for _, r := range f.RADIUSClients {
		fileRadius[r.Network] = true
	}
	fileHosts := map[string]bool{}
	for _, h := range f.ProxyHosts {
		fileHosts[h.Host] = true
	}

	for name := range cur.groups {
		if !inFile(fileGroups, name) {
			if err := scopedTo(ctx, tx, orgID, f, name); err != nil {
				return nil, err
			}
			p.Add(Change{Action: "delete", Kind: "group", Name: name, Destructive: true,
				Detail: "every policy naming this group stops matching"})
		}
	}
	for name := range cur.clients {
		if !inFile(fileClients, name) {
			p.Add(Change{Action: "delete", Kind: "client", Name: name, Destructive: true,
				Detail: "this application stops working immediately"})
		}
	}
	for name := range cur.samlProviders {
		if !inFile(fileSPs, name) {
			p.Add(Change{Action: "delete", Kind: "saml_provider", Name: name,
				Destructive: true, Detail: "this application stops working immediately"})
		}
	}
	for name := range cur.radiusClients {
		if !inFile(fileRadius, name) {
			p.Add(Change{Action: "delete", Kind: "radius_client", Name: name,
				Destructive: true, Detail: "this network device stops authenticating"})
		}
	}
	for name := range cur.proxyHosts {
		if !inFile(fileHosts, name) {
			p.Add(Change{Action: "delete", Kind: "proxy_host", Name: name, Destructive: true,
				Detail: "sign-in stops returning people to this application"})
		}
	}

	sortPlan(p)
	return p, nil
}

func sortPlan(p *Plan) {
	// Creates, then updates, then deletes; alphabetical within each. A plan in
	// map order is a plan that reads differently every run, and a diff nobody
	// can compare against last time is a diff nobody reads.
	rank := map[string]int{"create": 0, "update": 1, "delete": 2}
	sort.SliceStable(p.Changes, func(i, j int) bool {
		a, b := p.Changes[i], p.Changes[j]
		if rank[a.Action] != rank[b.Action] {
			return rank[a.Action] < rank[b.Action]
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Name < b.Name
	})
}

func clientDiff(have, want Client) string {
	var d []string
	if want.Name != "" && have.Name != want.Name {
		d = append(d, "name")
	}
	if !sameSet(have.RedirectURIs, want.RedirectURIs) {
		d = append(d, "redirect_uris")
	}
	if len(want.Scopes) > 0 && !sameSet(have.Scopes, want.Scopes) {
		d = append(d, "scopes")
	}
	if have.LaunchURL != want.LaunchURL {
		d = append(d, "launch_url")
	}
	if have.LogoURL != want.LogoURL {
		d = append(d, "logo_url")
	}
	if have.PortalHidden != want.PortalHidden {
		d = append(d, "portal_hidden")
	}
	if want.Enabled != nil && have.Enabled != nil && *have.Enabled != *want.Enabled {
		d = append(d, "enabled")
	}
	if w, h := want.TokenExchange, have.TokenExchange; w != nil && h != nil {
		wantAud, _ := store.CleanExchangeAudiences(w.Audiences)
		if !w.Enabled {
			wantAud = nil
		}
		if w.Enabled != h.Enabled || !sameSet(wantAud, h.Audiences) {
			d = append(d, "token_exchange")
		}
	}
	if w, h := want.PostLogoutRedirectURIs, have.PostLogoutRedirectURIs; w != nil && h != nil && !sameSet(*w, *h) {
		d = append(d, "post_logout_redirect_uris")
	}
	if w, h := want.LocalizedNames, have.LocalizedNames; w != nil && h != nil {
		clean, err := store.NormaliseClientNames(*w)
		if err != nil || !maps.Equal(clean, *h) {
			d = append(d, "localized_names")
		}
	}
	if w, h := want.FrontchannelLogoutURI, have.FrontchannelLogoutURI; w != nil && h != nil && *w != *h {
		d = append(d, "frontchannel_logout_uri")
	}
	if w, h := want.FrontchannelSessionRequired, have.FrontchannelSessionRequired; w != nil && h != nil && *w != *h {
		d = append(d, "frontchannel_logout_session_required")
	}
	if w, h := want.AccessTokenTTL, have.AccessTokenTTL; w != nil && h != nil && *w != *h {
		d = append(d, "access_token_ttl")
	}
	if w, h := want.RefreshTokenTTL, have.RefreshTokenTTL; w != nil && h != nil && *w != *h {
		d = append(d, "refresh_token_ttl")
	}
	if w, h := want.IDTokenAlg, have.IDTokenAlg; w != nil && h != nil && *w != *h {
		d = append(d, "id_token_signed_response_alg")
	}
	if w, h := want.AccessTokenAlg, have.AccessTokenAlg; w != nil && h != nil && *w != *h {
		d = append(d, "access_token_signed_response_alg")
	}
	if w, h := want.AuthorizationResponseAlg, have.AuthorizationResponseAlg; w != nil && h != nil && *w != *h {
		d = append(d, "authorization_signed_response_alg")
	}
	for name, values := range map[string][2]*string{
		"userinfo_signed_response_alg":         {want.UserinfoSignedAlg, have.UserinfoSignedAlg},
		"id_token_encrypted_response_alg":      {want.IDTokenEncryptedAlg, have.IDTokenEncryptedAlg},
		"id_token_encrypted_response_enc":      {want.IDTokenEncryptedEnc, have.IDTokenEncryptedEnc},
		"userinfo_encrypted_response_alg":      {want.UserinfoEncryptedAlg, have.UserinfoEncryptedAlg},
		"userinfo_encrypted_response_enc":      {want.UserinfoEncryptedEnc, have.UserinfoEncryptedEnc},
		"authorization_encrypted_response_alg": {want.AuthorizationEncryptedAlg, have.AuthorizationEncryptedAlg},
		"authorization_encrypted_response_enc": {want.AuthorizationEncryptedEnc, have.AuthorizationEncryptedEnc},
		"introspection_signed_response_alg":    {want.IntrospectionSignedAlg, have.IntrospectionSignedAlg},
		"introspection_encrypted_response_alg": {want.IntrospectionEncryptedAlg, have.IntrospectionEncryptedAlg},
		"introspection_encrypted_response_enc": {want.IntrospectionEncryptedEnc, have.IntrospectionEncryptedEnc},
	} {
		if w, h := values[0], values[1]; w != nil && h != nil && *w != *h {
			d = append(d, name)
		}
	}
	if w, h := want.RolesClaim, have.RolesClaim; w != nil && h != nil && *w != *h {
		d = append(d, "roles_claim")
	}
	if w, h := want.LoginUI, have.LoginUI; w != nil && h != nil && *w != *h {
		d = append(d, "login_ui_url")
	}
	if w, h := want.AccessTokenFormat, have.AccessTokenFormat; w != nil && h != nil && *w != *h {
		d = append(d, "access_token_format")
	}
	if w, h := want.SubjectType, have.SubjectType; w != nil && h != nil && *w != *h {
		d = append(d, "subject_type")
	}
	if w, h := want.Sector, have.Sector; w != nil && h != nil && *w != *h {
		d = append(d, "sector")
	}
	if w, h := want.SecurityProfile, have.SecurityProfile; w != nil && h != nil && *w != *h {
		d = append(d, "security_profile")
	}
	if w, h := want.RequirePAR, have.RequirePAR; w != nil && h != nil && *w != *h {
		d = append(d, "require_pushed_authorization_requests")
	}
	if w, h := want.RequireSignedRequest, have.RequireSignedRequest; w != nil && h != nil && *w != *h {
		d = append(d, "require_signed_request_object")
	}
	if w, h := want.RequireState, have.RequireState; w != nil && h != nil && *w != *h {
		d = append(d, "require_state")
	}
	if w, h := want.ScopeClaimsInIDToken, have.ScopeClaimsInIDToken; w != nil && h != nil && *w != *h {
		d = append(d, "scope_claims_in_id_token")
	}
	if w, h := want.FirstParty, have.FirstParty; w != nil && h != nil && *w != *h {
		d = append(d, "first_party")
	}
	if w, h := want.IssuerAlias, have.IssuerAlias; w != nil && h != nil && strings.TrimSpace(*w) != *h {
		d = append(d, "issuer_alias")
	}
	if w, h := want.MinimumACR, have.MinimumACR; w != nil && h != nil && *w != *h {
		d = append(d, "minimum_acr")
	}
	return strings.Join(d, ", ")
}

func samlDiff(have, want SAMLProvider) string {
	var d []string
	if want.Name != "" && have.Name != want.Name {
		d = append(d, "name")
	}
	if !sameSet(have.ACSURLs, want.ACSURLs) {
		d = append(d, "acs_urls")
	}
	if !sameSet(have.ArtifactACSURLs, want.ArtifactACSURLs) {
		d = append(d, "artifact_acs_urls")
	}
	if !sameSet(have.ECPACSURLs, want.ECPACSURLs) {
		d = append(d, "ecp_acs_urls")
	}
	if !sameSet(resolutionText(have.ArtifactResolution), resolutionText(want.ArtifactResolution)) {
		d = append(d, "artifact_resolution")
	}
	if want.NameID != "" && have.NameID != want.NameID {
		d = append(d, "name_id_format")
	}
	if want.Enabled != nil && have.Enabled != nil && *have.Enabled != *want.Enabled {
		d = append(d, "enabled")
	}
	if want.IdPInitiated != nil && have.IdPInitiated != nil && *have.IdPInitiated != *want.IdPInitiated {
		d = append(d, "idp_initiated")
	}
	if want.DefaultRelayState != nil && have.DefaultRelayState != nil &&
		*have.DefaultRelayState != *want.DefaultRelayState {
		d = append(d, "default_relay_state")
	}
	return strings.Join(d, ", ")
}

// sameSet compares two lists as sets.
//
// Order in a YAML list is how a human grouped things and carries no meaning to
// the engine. Comparing order would report a change every time somebody sorted
// their redirect URIs, and a diff that cries wolf is a diff nobody reads.
func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// resolutionText writes artifact resolution services as "index=url", to compare as sets.
func resolutionText(services []ArtifactResolutionService) []string {
	out := make([]string, 0, len(services))
	for _, s := range services {
		out = append(out, fmt.Sprintf("%d=%s", s.Index, s.URL))
	}
	return out
}

// Apply performs a plan.
//
// One transaction. A configuration that is half applied looks like it worked
// and fails somewhere in the middle, which is the hardest state to diagnose and
// the easiest to avoid.
func Apply(ctx context.Context, tx pgx.Tx, orgID string, f *File, plan *Plan) error {
	// The CLI trigger (0255) advances the version on the first write.
	// A standalone caller may have no trigger. Check the locked value so
	// both paths advance it once, without relying on a session setting.
	if err := store.LockConfigVersion(ctx, tx); err != nil {
		return err
	}
	before, err := store.CurrentConfigVersion(ctx, tx)
	if err != nil {
		return fmt.Errorf("reading the locked configuration version: %w", err)
	}
	if err := ApplyInMutation(ctx, tx, orgID, f, plan); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE core.config_version
		SET version = version + 1, bumped_at = now()
		WHERE id = true AND version = $1`, before); err != nil {
		return fmt.Errorf("bumping the configuration version: %w", err)
	}
	return nil
}

// ApplyInMutation writes the changes and their individual audit events.
// Use this only inside a mutation that has already locked core.config_version
// and advances it once for the entire transaction, such as an API batch.
// Standalone callers must use Apply.
func ApplyInMutation(ctx context.Context, tx pgx.Tx, orgID string, f *File, plan *Plan) error {
	planned := plan.planned

	// What the built-in kinds are checked against comes first: a client's
	// scopes must be declared by the time it is written.
	for _, s := range sections {
		if s.first() {
			if err := s.apply(ctx, tx, orgID, f, plan); err != nil {
				return fmt.Errorf("%s: %w", s.kind(), err)
			}
		}
	}

	for _, g := range f.Groups {
		c, ok := planned("group", g.Name)
		if !ok || c.Action == "delete" {
			continue
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO core.groups (org_id, name, display_name, description)
			VALUES ($1::uuid, $2, $3, NULLIF($4,''))
			ON CONFLICT (org_id, name) DO UPDATE SET
				display_name = EXCLUDED.display_name,
				description = EXCLUDED.description,
				updated_at = now()`,
			orgID, g.Name, g.shownAs(), g.Description); err != nil {
			return fmt.Errorf("group %q: %w", g.Name, err)
		}
	}
	if err := applyNestings(ctx, tx, orgID, f, planned); err != nil {
		return err
	}

	for _, cl := range f.Clients {
		c, ok := planned("client", cl.ClientID)
		if !ok || c.Action == "delete" {
			continue
		}
		kind := "confidential"
		if cl.Public {
			kind = "public"
		}
		// What the file leaves out keeps its value on an update, as the plan
		// reported, and takes the default only for a new client. This wrote the
		// defaults every time: an apply that moved one redirect URI re-enabled a
		// client an operator had switched off, renamed it to its identifier and
		// reset its scopes, while the plan said none of that would happen.
		var scopes any // NULL keeps the current scopes
		if len(cl.Scopes) > 0 {
			scopes = cl.Scopes
		}

		// Every non-standard scope must be one the organisation declared.
		//
		// This is where a typo is worth catching, and the only place it can be:
		// `signari plan` runs without a database on purpose, so it cannot know
		// which scopes exist, and by request time it is far too late — a client
		// registered for "hr_recrods" simply never receives the claim that a
		// mapper gated on "hr_records", and the configuration looks correct at
		// both ends.
		//
		// Refused rather than warned. A warning during apply is read by nobody
		// at 2am, and the failure it predicts is silent for months.
		if undeclared, uerr := store.UndeclaredScopes(ctx, tx, orgID, cl.Scopes); uerr != nil {
			return fmt.Errorf("checking the scopes for client %q: %w", cl.ClientID, uerr)
		} else if len(undeclared) > 0 {
			return fmt.Errorf("client %q is registered for scope(s) %s, which this "+
				"organisation has not declared. Declare them first, or correct the "+
				"spelling: a client registered for a scope nobody declared can ask "+
				"for it and receive nothing, and any claim mapper gated on the "+
				"intended spelling silently never fires",
				cl.ClientID, strings.Join(undeclared, ", "))
		}
		// The update is confined to this organisation's row. client_id is unique
		// across the deployment and the plan reads only this organisation's
		// clients, so another tenant's identifier was planned as a create and
		// then rewrote that tenant's client, redirect URIs included.
		var written string
		err := tx.QueryRow(ctx, `
			INSERT INTO core.clients (client_id, org_id, display_name, client_type,
			                          scopes, enabled, initiate_login_uri, logo_uri,
			                          portal_hidden, client_secret_hash, token_endpoint_auth_method)
			VALUES ($1, $2::uuid, COALESCE(NULLIF($3, ''), $1), $4,
			        COALESCE($5::text[], ARRAY['openid','profile','email','offline_access']),
			        COALESCE($6::boolean, true), NULLIF($7,''), NULLIF($8,''), $9,
			        CASE WHEN $4 = 'confidential' THEN 'unset' ELSE NULL END,
			        CASE WHEN $4 = 'public' THEN 'none' ELSE 'client_secret_post' END)
			ON CONFLICT (client_id) DO UPDATE SET
				display_name = COALESCE(NULLIF($3, ''), core.clients.display_name),
				scopes = COALESCE($5::text[], core.clients.scopes),
				enabled = COALESCE($6::boolean, core.clients.enabled),
				initiate_login_uri = EXCLUDED.initiate_login_uri,
				logo_uri = EXCLUDED.logo_uri,
				portal_hidden = EXCLUDED.portal_hidden,
				updated_at = now()
			 WHERE core.clients.org_id = EXCLUDED.org_id
			RETURNING client_id`,
			cl.ClientID, orgID, cl.Name, kind, scopes,
			cl.Enabled, cl.LaunchURL, cl.LogoURL, cl.PortalHidden).Scan(&written)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("client %q is registered by another organisation; a client_id "+
				"is unique across the deployment, so it cannot be declared here", cl.ClientID)
		}
		if err != nil {
			return fmt.Errorf("client %q: %w", cl.ClientID, err)
		}
		// Redirect URIs are replaced wholesale: the file is the list, and merging
		// would leave a removed URI still accepted.
		if _, err := tx.Exec(ctx,
			`DELETE FROM core.client_redirect_uris WHERE client_id = $1`, cl.ClientID); err != nil {
			return err
		}
		for _, u := range cl.RedirectURIs {
			if _, err := tx.Exec(ctx,
				`INSERT INTO core.client_redirect_uris (client_id, redirect_uri)
				 VALUES ($1, $2)`, cl.ClientID, u); err != nil {
				return fmt.Errorf("client %q redirect_uri %q: %w", cl.ClientID, u, err)
			}
		}
		// Through the one writer the CLI and the Admin API use, so a grant means
		// the same thing whichever surface made it.
		if x := cl.TokenExchange; x != nil {
			if _, err := store.SetClientExchange(ctx, tx, cl.ClientID, x.Enabled, x.Audiences); err != nil {
				return fmt.Errorf("client %q token_exchange: %w", cl.ClientID, err)
			}
		}
		if err := store.SetClientLogout(ctx, tx, cl.ClientID, store.ClientLogout{
			PostLogoutRedirectURIs: cl.PostLogoutRedirectURIs, FrontchannelURI: cl.FrontchannelLogoutURI,
			FrontchannelSessionRequired: cl.FrontchannelSessionRequired,
		}); err != nil {
			return fmt.Errorf("client %q logout: %w", cl.ClientID, err)
		}
		if err := store.SetClientSettings(ctx, tx, cl.ClientID, cl.settings()); err != nil {
			return fmt.Errorf("client %q: %w", cl.ClientID, err)
		}
		if cl.LocalizedNames != nil {
			if err := store.SetClientNames(ctx, tx, orgID, cl.ClientID, *cl.LocalizedNames); err != nil {
				return fmt.Errorf("client %q localized_names: %w", cl.ClientID, err)
			}
		}
	}

	for _, sp := range f.SAMLProviders {
		c, ok := planned("saml_provider", sp.EntityID)
		if !ok || c.Action == "delete" {
			continue
		}
		// As for clients: an omitted name, name-ID format or `enabled` keeps its
		// value on an update and takes the default only on create.
		var id string
		if err := tx.QueryRow(ctx, `
			INSERT INTO core.saml_providers (org_id, entity_id, display_name,
			                                 name_id_format, enabled, idp_initiated, default_relay_state, org_endpoint)
			VALUES ($1::uuid, $2, COALESCE(NULLIF($3, ''), $2),
			        COALESCE(NULLIF($4, ''), 'persistent'), COALESCE($5::boolean, true),
			        COALESCE($6::boolean, false), COALESCE($7::text, ''), `+store.EntityHeldElsewhere+`)
			ON CONFLICT (org_id, entity_id) DO UPDATE SET
				display_name = COALESCE(NULLIF($3, ''), core.saml_providers.display_name),
				name_id_format = COALESCE(NULLIF($4, ''), core.saml_providers.name_id_format),
				enabled = COALESCE($5::boolean, core.saml_providers.enabled),
				idp_initiated = COALESCE($6::boolean, core.saml_providers.idp_initiated),
				default_relay_state = COALESCE($7::text, core.saml_providers.default_relay_state),
				updated_at = now()
			RETURNING id::text`,
			orgID, sp.EntityID, sp.Name, sp.NameID, sp.Enabled, sp.IdPInitiated, sp.DefaultRelayState).Scan(&id); err != nil {
			var pg *pgconn.PgError
			if errors.As(err, &pg) && pg.ConstraintName == "saml_providers_entity_id_key" {
				return fmt.Errorf("saml provider %q was registered by another organisation "+
					"as this ran; apply again", sp.EntityID)
			}
			return fmt.Errorf("saml provider %q: %w", sp.EntityID, err)
		}
		if _, err := tx.Exec(ctx,
			`DELETE FROM core.saml_acs_urls WHERE provider_id = $1::uuid`, id); err != nil {
			return err
		}
		for i, u := range sp.ACSURLs {
			if _, err := tx.Exec(ctx, `
				INSERT INTO core.saml_acs_urls (provider_id, url, binding, is_default)
				VALUES ($1::uuid, $2, 'HTTP-POST', $3)`, id, u, i == 0); err != nil {
				return fmt.Errorf("saml provider %q acs %q: %w", sp.EntityID, u, err)
			}
		}
		for binding, list := range map[string][]string{"HTTP-Artifact": sp.ArtifactACSURLs, "PAOS": sp.ECPACSURLs} {
			for _, u := range list {
				if _, err := tx.Exec(ctx, `
					INSERT INTO core.saml_acs_urls (provider_id, url, binding, is_default)
					VALUES ($1::uuid, $2, $3, false)`, id, u, binding); err != nil {
					return fmt.Errorf("saml provider %q %s acs %q: %w", sp.EntityID, binding, u, err)
				}
			}
		}
		resolution := make([]saml.IndexedEndpoint, 0, len(sp.ArtifactResolution))
		for _, a := range sp.ArtifactResolution {
			resolution = append(resolution, saml.IndexedEndpoint{Index: a.Index, URL: a.URL})
		}
		if err := store.ReplaceSAMLArtifactResolution(ctx, tx, id, resolution); err != nil {
			return fmt.Errorf("saml provider %q artifact_resolution: %w", sp.EntityID, err)
		}
	}

	for _, r := range f.RADIUSClients {
		c, ok := planned("radius_client", r.Network)
		if !ok || c.Action == "delete" {
			continue
		}
		// A client with no secret cannot answer, and the engine refuses to serve
		// one rather than answering with a secret nobody chose.
		if _, err := tx.Exec(ctx, `
			INSERT INTO core.radius_clients (org_id, name, network, secret_enc, enabled)
			VALUES ($1::uuid, $2, $3::cidr, ''::bytea, false)
			ON CONFLICT (org_id, network) DO UPDATE SET
				name = EXCLUDED.name, updated_at = now()`,
			orgID, r.Name, r.Network); err != nil {
			return fmt.Errorf("radius client %q: %w", r.Name, err)
		}
	}

	for _, h := range f.ProxyHosts {
		c, ok := planned("proxy_host", h.Host)
		if !ok || c.Action == "delete" {
			continue
		}
		enabled := h.Enabled == nil || *h.Enabled
		var release any
		if h.ReleaseGroups != nil {
			if err := store.CheckReleaseGroups(*h.ReleaseGroups); err != nil {
				return fmt.Errorf("proxy host %q: %w", h.Host, err)
			}
			release = append([]string{}, *h.ReleaseGroups...)
		}
		var rules any
		if h.Rules != nil {
			held, err := json.Marshal(append([]proxyrules.Rule{}, *h.Rules...))
			if err != nil {
				return fmt.Errorf("proxy host %q: %w", h.Host, err)
			}
			rules = string(held)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO core.proxy_hosts (org_id, host, enabled, release_groups, signed_identity, rules, cookie_domain, own_cookie)
			VALUES ($1::uuid, $2, $3, COALESCE($4::text[], '{}'), COALESCE($5::boolean, false), COALESCE($6::jsonb, '[]'),
			        COALESCE($7::text, ''), COALESCE($8::boolean, false))
			ON CONFLICT (org_id, host) DO UPDATE SET enabled = EXCLUDED.enabled,
				release_groups = COALESCE($4::text[], core.proxy_hosts.release_groups),
				signed_identity = COALESCE($5::boolean, core.proxy_hosts.signed_identity),
				rules = COALESCE($6::jsonb, core.proxy_hosts.rules),
				cookie_domain = COALESCE($7::text, CASE WHEN $8::boolean THEN '' ELSE core.proxy_hosts.cookie_domain END),
				own_cookie = COALESCE($8::boolean, CASE WHEN $7::text <> '' THEN false ELSE core.proxy_hosts.own_cookie END)`,
			orgID, h.Host, enabled, release, h.SignedIdentity, rules, h.CookieDomain, h.OwnCookie); err != nil {
			var pg *pgconn.PgError
			if errors.As(err, &pg) && pg.ConstraintName == "proxy_hosts_host_key" {
				return fmt.Errorf("proxy host %q is registered by another organisation; a "+
					"protected host is unique across the deployment, because verify admits "+
					"whoever's organisation registered it", h.Host)
			}
			return fmt.Errorf("proxy host %q: %w", h.Host, err)
		}
	}

	for _, s := range sections {
		if !s.first() {
			if err := s.apply(ctx, tx, orgID, f, plan); err != nil {
				return fmt.Errorf("%s: %w", s.kind(), err)
			}
		}
	}

	// Deletions last, so a plan that both creates and deletes never leaves a gap
	// where neither exists; a section's in the reverse of the order they are
	// applied, so what names a thing goes before the thing.
	for i := len(sections) - 1; i >= 0; i-- {
		s := sections[i]
		for _, c := range plan.Changes {
			if c.Action == "delete" && c.Kind == s.kind() {
				if err := s.remove(ctx, tx, orgID, c.Name); err != nil {
					return fmt.Errorf("deleting %s %q: %w", c.Kind, c.Name, err)
				}
			}
		}
	}
	for _, c := range plan.Changes {
		if c.Action != "delete" || sectionOf(c.Kind) != nil {
			continue
		}
		var err error
		switch c.Kind {
		case "group":
			_, err = tx.Exec(ctx,
				`DELETE FROM core.groups WHERE org_id = $1::uuid AND name = $2`, orgID, c.Name)
		case "client":
			_, err = tx.Exec(ctx,
				`DELETE FROM core.clients WHERE org_id = $1::uuid AND client_id = $2`, orgID, c.Name)
		case "saml_provider":
			_, err = tx.Exec(ctx,
				`DELETE FROM core.saml_providers WHERE org_id = $1::uuid AND entity_id = $2`,
				orgID, c.Name)
		case "radius_client":
			_, err = tx.Exec(ctx,
				`DELETE FROM core.radius_clients WHERE org_id = $1::uuid AND network = $2::cidr`,
				orgID, c.Name)
		case "proxy_host":
			_, err = tx.Exec(ctx,
				`DELETE FROM core.proxy_hosts WHERE org_id = $1::uuid AND host = $2`, orgID, c.Name)
		}
		if err != nil {
			return fmt.Errorf("deleting %s %q: %w", c.Kind, c.Name, err)
		}
	}

	return recordApply(ctx, tx, orgID, plan)
}

// recordApply records each change in the same transaction as its write.
func recordApply(ctx context.Context, tx pgx.Tx, orgID string, plan *Plan) error {
	// One event per change, matching the granularity the admin API produces for
	// the same edits made individually. A single "config applied" row would make
	// the trail for fifty changes indistinguishable from the trail for one.
	for _, c := range plan.Changes {
		detail := map[string]any{
			"kind":   c.Kind,
			"name":   c.Name,
			"action": c.Action,
			"source": "config-as-code",
		}
		// That one was made, never what it is, as the routes that mint one
		// record it.
		for _, m := range plan.Minted {
			if m.Kind == c.Kind && m.Name == c.Name {
				detail["secret_minted"] = true
			}
		}
		if err := audit.Write(ctx, tx, audit.Event{
			Type:   "config.applied",
			OrgID:  orgID,
			Detail: detail,
		}); err != nil {
			return fmt.Errorf("auditing %s %q: %w", c.Kind, c.Name, err)
		}
	}

	return nil
}
