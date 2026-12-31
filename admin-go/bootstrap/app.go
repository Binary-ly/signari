// Package bootstrap builds the console's Laravel Go application.
package bootstrap

import (
	"context"
	"html/template"
	"maps"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"

	"signari.dev/console/commands"
	"signari.dev/console/handlers/lists"
	"signari.dev/console/internal/headers"
	"signari.dev/console/internal/kit"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/operator"
	"signari.dev/console/internal/signin"
	"signari.dev/console/models"
	"signari.dev/console/resources"
	"signari.dev/console/routes"
	"signari.dev/console/services"
)

// SessionTable is where the console keeps its sessions, in schema admin, which
// signari_admin owns. It is not the PHP console's sessions table, so both consoles can
// run against one database until the cutover.
const SessionTable = "console_sessions"

// Options are the console's application options, for main and for the tests alike.
func Options() laravel.Options {
	// The proxies TRUSTED_PROXIES names, as the PHP console reads it: read with the rest of
	// the environment, and given to the middleware, which is built after.
	var proxies []string
	// The origin of the Signari the console signs in through, read with the environment
	// too, for the policy's form-action (headers.PolicyFor).
	var signari string
	return laravel.Options{
		Routes: laravel.Routes{
			Web:    routes.Web,
			Health: "/up",
		},
		Configure: func(cfg *config.Config, env *config.Env) {
			// The session holds the person's Signari tokens. They stay on the server, where
			// signing out deletes them, rather than in an encrypted cookie that a copy of
			// outlives the sign-out.
			if cfg.Session.Driver == "cookie" {
				cfg.Session.Driver = "database"
			}
			cfg.Session.Table = SessionTable
			// Outside development the session cookie goes over HTTPS only, whatever a proxy
			// in front says of the request's scheme. SESSION_SECURE_COOKIE, when set, decides.
			if env.String("SESSION_SECURE_COOKIE", "") == "" && cfg.App.Env != config.Local && cfg.App.Env != config.Testing {
				cfg.Session.Secure = config.SecureAlways
			}
			// Every connection names schema admin first: the console's own tables live there.
			// The engine's views are always named in full, as core_v1.users.
			cfg.Database.Init = append(cfg.Database.Init, "set search_path to admin")
			// The limits on guessing a password or a code count in the database, so every
			// instance of the console counts the same attempts and a restart forgets none.
			// The tables are the console's own (Migrations says why). CACHE_STORE, when set,
			// decides.
			if env.String("CACHE_STORE", "") == "" {
				cfg.Cache.Store = "database"
			}
			if env.String("DB_CACHE_TABLE", "") == "" {
				cfg.Cache.Table = "console_cache"
			}
			if env.String("DB_CACHE_LOCK_TABLE", "") == "" {
				cfg.Cache.LockTable = "console_cache_locks"
			}
			// Addresses and CIDR prefixes, comma-separated, of the proxies in front of the
			// console. Their X-Forwarded-* headers, and only theirs, say whether a request came
			// over HTTPS, so HSTS is sent behind a proxy that ends TLS. An entry that does not
			// parse stops the console from starting.
			proxies = nil
			for _, proxy := range strings.Split(env.String("TRUSTED_PROXIES", ""), ",") {
				if proxy = strings.TrimSpace(proxy); proxy != "" {
					proxies = append(proxies, proxy)
				}
			}
			signari = signin.Origin(env.String("SIGNARI_ISSUER", ""))
		},
		Middleware: func(m *laravel.Middleware, cfg *config.Config) {
			m.TrustedProxies = proxies
			// First of all, so every response carries the headers: a 404, the health check,
			// and the framework's own refusals before routing, an untrusted Host among them.
			m.Global.Prepend(headers.Secure{Signari: signari})
			m.Web.Append(locale.Middleware{})
			// The console's own accounts, signed in with a password and a code: read afresh
			// on every request, and signed out when their password changes.
			m.Web.Append(auth.Session[models.Operator]{})
		},
		Commands:   []laravel.Command{&commands.OperatorCreate{}, &commands.ReadModelSmoke{}, &commands.VerifyBoundary{}},
		Services:   laravel.BuildServices(services.New),
		Migrations: Migrations,
		Views:      resources.Views,
		ViewFuncs: func(ctx context.Context) template.FuncMap {
			funcs := locale.Funcs(ctx)
			maps.Copy(funcs, operator.Funcs(ctx))
			maps.Copy(funcs, kit.Funcs(ctx, lists.Menu))
			maps.Copy(funcs, resources.Funcs(ctx))
			return funcs
		},
		Drivers: []db.Driver{postgres.Driver},
	}
}
