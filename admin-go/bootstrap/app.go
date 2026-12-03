// Package bootstrap builds the console's Laravel Go application.
package bootstrap

import (
	"context"
	"html/template"
	"maps"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/session"

	"signari.dev/console/handlers/lists"
	"signari.dev/console/internal/headers"
	"signari.dev/console/internal/kit"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/operator"
	"signari.dev/console/resources"
	"signari.dev/console/routes"
	"signari.dev/console/services"
)

// SessionTable is where the console keeps its sessions, in schema admin, which
// signari_admin owns. It is not the PHP console's sessions table, so both consoles can
// run against one database until the cutover.
const SessionTable = "console_sessions"

// Migrations are the console's own tables. Laravel records them in admin.migrations, the
// table the PHP console's migrations are recorded in too: the names never collide, and
// neither console's migrate touches the other's rows. Never run migrate:fresh against a
// shared database: it drops every table in schema admin, the PHP console's included.
var Migrations = []db.Migration{
	{Name: "2026_12_03_000000_create_console_sessions_table", Run: session.CreateTable},
}

// Options are the console's application options, for main and for the tests alike.
func Options() laravel.Options {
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
		},
		Middleware: func(m *laravel.Middleware, cfg *config.Config) {
			// First of all, so every response carries the headers: a 404, the health check,
			// and the framework's own refusals before routing, an untrusted Host among them.
			m.Global.Prepend(headers.Secure{})
			m.Web.Append(locale.Middleware{})
		},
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
