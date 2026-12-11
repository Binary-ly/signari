package bootstrap

import (
	"context"

	"go.laravel.com/cache"
	"go.laravel.com/db"
	"go.laravel.com/schema"
	"go.laravel.com/session"
)

// Migrations are the console's own tables. Laravel records them in admin.migrations, the
// table the PHP console's migrations are recorded in too. Never run migrate:fresh against a
// shared database: it drops every table in schema admin, the PHP console's included.
//
// The first four are the PHP console's own migrations of its table of accounts, users,
// under the names it records them by, building what they build. So on a database the PHP
// console has migrated they are already recorded and do not run, and on a new one they
// make the table both consoles read, as PHP's would: password_reset_tokens and the PHP
// sessions table with it, which this console never reads, so the PHP console finds its
// schema whole if it is pointed at the database later. Ordering is by name, and Laravel
// runs a pending migration whose name sorts before one already run, so the four sit
// first.
var Migrations = []db.Migration{
	{Name: "0001_01_01_000000_create_users_table", Run: createUsers},
	{Name: "2026_08_10_194235_add_org_id_to_users_table", Run: addOrgID},
	{Name: "2026_10_18_000000_add_app_authentication_to_users_table", Run: addAppAuthentication},
	{Name: "2026_10_22_000000_add_signari_sign_in_to_users_table", Run: addSignariSignIn},
	{Name: "2026_12_03_000000_create_console_sessions_table", Run: session.CreateTable},
	{Name: "2026_12_04_000000_add_app_authentication_last_step_to_users_table", Run: addLastStep},
	// The PHP console's cache table keeps an expiry as seconds, Laravel Go's as a
	// timestamp, so the two cannot share one: this console's are console_cache and
	// console_cache_locks (Configure names them).
	{Name: "2026_12_04_000001_create_console_cache_table", Run: cache.CreateTables},
}

// createUsers is 0001_01_01_000000_create_users_table.php.
func createUsers(ctx context.Context) error {
	err := schema.Create(ctx, "users", func(table *schema.Blueprint) {
		table.ID()
		table.String("name")
		table.String("email").Unique()
		table.Timestamp("email_verified_at").Nullable()
		table.String("password")
		table.RememberToken()
		table.Timestamps()
	})
	if err != nil {
		return err
	}
	err = schema.Create(ctx, "password_reset_tokens", func(table *schema.Blueprint) {
		table.String("email").Primary()
		table.String("token")
		table.Timestamp("created_at").Nullable()
	})
	if err != nil {
		return err
	}
	return schema.Create(ctx, "sessions", func(table *schema.Blueprint) {
		table.String("id").Primary()
		table.ForeignID("user_id").Nullable().Index()
		table.String("ip_address").Length(45).Nullable()
		table.Text("user_agent").Nullable()
		table.LongText("payload")
		table.Integer("last_activity").Index()
	})
}

// addOrgID is 2026_08_10_194235_add_org_id_to_users_table.php: the organisation an
// operator administers, none until they are assigned one, and then they see nothing.
func addOrgID(ctx context.Context) error {
	return schema.Alter(ctx, "users", func(table *schema.Blueprint) {
		table.UUID("org_id").Nullable()
		table.Index("org_id")
	})
}

// addAppAuthentication is 2026_10_18_000000_add_app_authentication_to_users_table.php:
// the authenticator app's secret and the recovery codes, each encrypted.
func addAppAuthentication(ctx context.Context) error {
	return schema.Alter(ctx, "users", func(table *schema.Blueprint) {
		table.Text("app_authentication_secret").Nullable()
		table.Text("app_authentication_recovery_codes").Nullable()
	})
}

// addSignariSignIn is 2026_10_22_000000_add_signari_sign_in_to_users_table.php: the
// person in Signari an account made at a Signari sign-in stands for, and whether the
// account is the break-glass one.
func addSignariSignIn(ctx context.Context) error {
	return schema.Alter(ctx, "users", func(table *schema.Blueprint) {
		table.UUID("signari_user_id").Nullable().Unique()
		table.Boolean("break_glass").Default(false)
	})
}

// addLastStep is the time step of the last code an account's authenticator app gave
// that was accepted. A code at or before it is refused, so a code read over an operator's
// shoulder, or out of a proxy's log, cannot be used again in the minutes it is still
// good for. The PHP console does not write it; a code it accepted is refused here only
// if a later one has been.
func addLastStep(ctx context.Context) error {
	return schema.Alter(ctx, "users", func(table *schema.Blueprint) {
		table.BigInteger("app_authentication_last_step").Nullable()
	})
}
