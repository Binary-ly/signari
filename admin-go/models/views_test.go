package models_test

// Each read model against the view it reads, in the database the engine's migrations
// made: every column a struct names is a column of its view, of a type the field holds.
// So a renamed column, or a type the ORM cannot scan, fails here and not on the first
// screen with a row in it; the audit trail, which no test may write, is held this way.

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.laravel.com/model"

	"signari.dev/console/internal/spiketest"
	"signari.dev/console/models"
)

type viewModel interface{ TableName() string }

// fits names, for each Go type a field has, the PostgreSQL types it holds.
var fits = map[string][]string{
	"string":            {"text", "uuid"},
	"int64":             {"bigint", "integer", "smallint"},
	"bool":              {"boolean"},
	"time.Time":         {"timestamp with time zone"},
	"db.JSON[[]string]": {"jsonb"},
	"models.Words":      {"ARRAY"},
}

// every is each read model the console has.
var every = []viewModel{
	models.Organization{}, models.User{}, models.AuditEvent{}, models.Session{}, models.DirectorySource{},
	models.ScimSource{}, models.Attribute{}, models.ClaimMapper{}, models.Scope{}, models.Group{}, models.ConfigStatus{},
	models.AccessPolicy{}, models.AdminToken{}, models.AuthorizationModel{}, models.IdentityProvider{},
	models.LogoutDelivery{}, models.RadiusClient{}, models.Relation{}, models.SamlProvider{}, models.ScimTarget{},
	models.OrgMessage{}, models.Client{}, models.OrgBrand{},
}

func TestEachModelIsItsViewsColumns(t *testing.T) {
	m := spiketest.Maintenance(t)
	for _, model := range every {
		schema, view, _ := strings.Cut(model.TableName(), ".")
		columns := map[string]string{}
		rows, err := m.Query(`select column_name, data_type from information_schema.columns
			where table_schema = $1 and table_name = $2`, schema, view)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var name, kind string
			if err := rows.Scan(&name, &kind); err != nil {
				t.Fatal(err)
			}
			columns[name] = kind
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		if len(columns) == 0 {
			t.Errorf("%s: no such view", model.TableName())
			continue
		}
		st := reflect.TypeOf(model)
		for i := range st.NumField() {
			f := st.Field(i)
			column := f.Tag.Get("db")
			kind, ok := columns[column]
			if !ok {
				t.Errorf("%s.%s reads %s, which %s does not have", st.Name(), f.Name, column, model.TableName())
				continue
			}
			goType := f.Type
			if goType.Kind() == reflect.Pointer {
				goType = goType.Elem()
			}
			if !slices.Contains(fits[goType.String()], kind) {
				t.Errorf("%s.%s is a %s, which does not hold %s's %s (%s)", st.Name(), f.Name, goType, model.TableName(), column, kind)
			}
		}
	}
}

// The ORM takes each model: it keys a model by its field named ID, and refuses, with a
// panic on the first query, one that has none.
func TestTheORMTakesEachModel(t *testing.T) {
	queries := map[string]func(){
		"Organization":       func() { model.Query[models.Organization]() },
		"User":               func() { model.Query[models.User]() },
		"AuditEvent":         func() { model.Query[models.AuditEvent]() },
		"Session":            func() { model.Query[models.Session]() },
		"DirectorySource":    func() { model.Query[models.DirectorySource]() },
		"ScimSource":         func() { model.Query[models.ScimSource]() },
		"Attribute":          func() { model.Query[models.Attribute]() },
		"ClaimMapper":        func() { model.Query[models.ClaimMapper]() },
		"Scope":              func() { model.Query[models.Scope]() },
		"Group":              func() { model.Query[models.Group]() },
		"OrgMessage":         func() { model.Query[models.OrgMessage]() },
		"Client":             func() { model.Query[models.Client]() },
		"ConfigStatus":       func() { model.Query[models.ConfigStatus]() },
		"AccessPolicy":       func() { model.Query[models.AccessPolicy]() },
		"AdminToken":         func() { model.Query[models.AdminToken]() },
		"AuthorizationModel": func() { model.Query[models.AuthorizationModel]() },
		"IdentityProvider":   func() { model.Query[models.IdentityProvider]() },
		"LogoutDelivery":     func() { model.Query[models.LogoutDelivery]() },
		"RadiusClient":       func() { model.Query[models.RadiusClient]() },
		"Relation":           func() { model.Query[models.Relation]() },
		"SamlProvider":       func() { model.Query[models.SamlProvider]() },
		"ScimTarget":         func() { model.Query[models.ScimTarget]() },
		"OrgBrand":           func() { model.Query[models.OrgBrand]() },
	}
	if len(queries) != len(every) {
		t.Fatalf("%d models are checked against their views and %d here: name each in both", len(every), len(queries))
	}
	for name, query := range queries {
		func() {
			defer func() {
				if refused := recover(); refused != nil {
					t.Errorf("%s: %v", name, refused)
				}
			}()
			query()
		}()
	}
}

// The twin of admin/tests/Feature/ConsoleScreensTest.php's
// test_no_credential_is_a_column_of_what_the_console_reads, and of
// ConfigurationScreensTest.php's test_the_radius_secret_is_not_exposed and
// test_the_token_secret_is_not_exposed: the secrets the engine keeps beside these rows,
// under any of the names PHP's tests look for, are not in the views the console role can
// read.
func TestNoCredentialIsAColumnOfWhatTheConsoleReads(t *testing.T) {
	m := spiketest.Maintenance(t)
	for view, secrets := range map[string][]string{
		"directory_sources": {"credentials_enc"},
		"scim_sources":      {"token_hash"},
		"admin_tokens":      {"token", "token_hash", "secret"},
		"radius_clients":    {"secret", "secret_enc", "shared_secret"},
		"scim_targets":      {"token"},
		"clients":           {"client_secret_hash"},
	} {
		for _, secret := range secrets {
			var n int
			if err := m.QueryRow(`select count(*) from information_schema.columns
				where table_schema = 'core_v1' and table_name = $1 and column_name = $2`, view, secret).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 0 {
				t.Errorf("core_v1.%s has %s", view, secret)
			}
		}
	}
}
