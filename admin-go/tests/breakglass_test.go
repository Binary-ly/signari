package tests

// Signing in with a password and a code from an authenticator app: the break-glass account,
// for when Signari itself is what is broken, and every account of the console's own on a
// console with no Signari sign-in. The Go twin of what admin/tests/Feature/SignariSignInTest
// and ConsoleHardeningTest ask of the PHP console's Filament login, walked as a person
// walks it: the password, then a code or a recovery code, or the set-up of an app first.
//
// The accounts are planted in admin.users as signari:operator-create and Filament's set-up
// leave them, and one is planted with what PHP itself wrote (testdata/filament-enrolment.php),
// so an account set up on the PHP console is shown to sign in here.

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/str"

	"signari.dev/console/bootstrap"
	"signari.dev/console/handlers/auth"
	"signari.dev/console/handlers/pages"
	"signari.dev/console/internal/engine"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/mfa"
	"signari.dev/console/internal/spiketest"
)

// account is one of the console's own accounts, with what a person signs in to it with.
type account struct {
	ID          int64
	Name, Email string
	Password    string
	// Secret is its authenticator app's secret, base32: empty before it sets one up.
	Secret string
	// Recovery is its recovery codes, as it was shown them.
	Recovery []string
}

// kind is what a planted account is.
type kind struct {
	breakGlass bool
	org        string
	// enrolled sets up an authenticator app, with eight recovery codes.
	enrolled bool
}

// plantAccount plants an account in admin.users, removed when the test ends, as the PHP
// console stores one: the password a $2y$ bcrypt hash, the secret and the recovery codes'
// hashes encrypted under the console's APP_KEY.
func plantAccount(t *testing.T, client *laraveltest.Client, m *sql.DB, k kind) account {
	t.Helper()
	// The console's own tables, admin.users among them, are its migrations': on a database
	// already migrated, by either console, this runs nothing.
	client.Command("migrate").AssertSuccessful()
	ctx := client.Context()
	a := account{
		Name:     "Grace Hopper",
		Email:    "console-go-test-" + spiketest.NewID()[:8] + "@example.test",
		Password: "a passphrase of " + spiketest.NewID(),
	}
	hashed, err := hash.Make(ctx, a.Password)
	if err != nil {
		t.Fatal(err)
	}
	var secret, codes *string
	if k.enrolled {
		if _, a.Secret, err = mfa.GenerateSecret(mfa.SHA1); err != nil {
			t.Fatal(err)
		}
		hashes := make([]string, 8)
		for i := range hashes {
			a.Recovery = append(a.Recovery, str.Random(10)+"-"+str.Random(10))
			if hashes[i], err = hash.Make(ctx, a.Recovery[i]); err != nil {
				t.Fatal(err)
			}
		}
		list, err := json.Marshal(hashes)
		if err != nil {
			t.Fatal(err)
		}
		s, err := crypt.EncryptString(ctx, a.Secret)
		if err != nil {
			t.Fatal(err)
		}
		c, err := crypt.EncryptString(ctx, string(list))
		if err != nil {
			t.Fatal(err)
		}
		secret, codes = &s, &c
	}
	a.ID = insertAccount(t, m, a, k, hashed, secret, codes)
	return a
}

func insertAccount(t *testing.T, m *sql.DB, a account, k kind, hashed string, secret, codes *string) int64 {
	t.Helper()
	var org *string
	if k.org != "" {
		org = &k.org
	}
	var id int64
	err := m.QueryRow(`insert into admin.users (name, email, password, org_id, break_glass,
			app_authentication_secret, app_authentication_recovery_codes, created_at, updated_at)
		values ($1, $2, $3, $4::uuid, $5, $6, $7, now(), now()) returning id`,
		a.Name, a.Email, hashed, org, k.breakGlass, secret, codes).Scan(&id)
	if err != nil {
		t.Fatalf("planting a console account: %v", err)
	}
	t.Cleanup(func() {
		if _, err := m.Exec(`delete from admin.users where id = $1`, id); err != nil {
			t.Errorf("removing a console account: %v", err)
		}
	})
	return id
}

// codeAt is the code an authenticator app with secret shows at at.
func codeAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	raw, err := mfa.DecodeSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	return mfa.Params{}.Code(raw, mfa.Counter(at, mfa.DefaultPeriod))
}

// notACode is six digits that are no code the app with secret shows within the window
// either side of at, so a test that types it is refused for the code and not by chance.
func notACode(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	var near []string
	for step := -8; step <= 8; step++ {
		near = append(near, codeAt(t, secret, at.Add(time.Duration(step)*mfa.DefaultPeriod)))
	}
	for n := 123456; ; n++ {
		if c := fmt.Sprintf("%06d", n%1000000); !slices.Contains(near, c) {
			return c
		}
	}
}

func credentials(a account) url.Values {
	return url.Values{"email": {a.Email}, "password": {a.Password}}
}

func code(c string) url.Values { return url.Values{"code": {c}} }

// factor is what admin.users holds of an account's second factor.
type factor struct {
	secret, codes, remember sql.NullString
	lastStep                sql.NullInt64
}

func storedOf(t *testing.T, m *sql.DB, id int64) factor {
	t.Helper()
	var s factor
	if err := m.QueryRow(`select app_authentication_secret, app_authentication_recovery_codes, remember_token,
		app_authentication_last_step from admin.users where id = $1`, id).Scan(&s.secret, &s.codes, &s.remember, &s.lastStep); err != nil {
		t.Fatal(err)
	}
	return s
}

// hashesOf is the account's unused recovery codes' hashes, decrypted.
func hashesOf(t *testing.T, client *laraveltest.Client, m *sql.DB, id int64) []string {
	t.Helper()
	plain, err := crypt.DecryptString(client.Context(), storedOf(t, m, id).codes.String)
	if err != nil {
		t.Fatal(err)
	}
	var hashes []string
	if err := json.Unmarshal([]byte(plain), &hashes); err != nil {
		t.Fatalf("the recovery codes are %q, not a JSON list: %v", plain, err)
	}
	return hashes
}

// signedIn reports whether the browser is signed in to the console: a screen opens.
func signedIn(client *laraveltest.Client) bool {
	return client.WithoutRedirects().Get("/users").Status == 200
}

// The break-glass account, once Signari is configured: the Signari button above, the
// password form below it, a password that starts a sign-in and signs nobody in, and a code
// from the account's app that completes it, into the organisation its row names.
func TestTheBreakGlassAccountSignsInWithItsPasswordAndACode(t *testing.T) {
	m := spiketest.Maintenance(t)
	org, other := spiketest.PlantOrganisation(t, m), spiketest.PlantOrganisation(t, m)
	mine, theirs := spiketest.PlantUser(t, m, org), spiketest.PlantUser(t, m, other)
	engine := spiketest.NewEngine(t)
	client := console(t, engine, nil).Freeze()
	glass := plantAccount(t, client, m, kind{breakGlass: true, org: org, enrolled: true})

	client.Get("/sign-in").AssertOK().
		AssertSeeInOrder(`<a class="btn btn-lg" href="/signari/redirect">Sign in with Signari</a>`,
			"Or, when Signari itself is down, a break-glass account below.",
			`<form class="ask-form" method="post" action="/sign-in">`, `name="email"`, `name="password"`,
			`<button class="btn btn-quiet" type="submit">Sign in</button>`)
	client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code").AssertOK().
		AssertSee("<h1>Verify your identity</h1>").
		AssertSee("To continue signing in, you need to verify your identity.").
		AssertSeeInOrder(`name="code"`, `name="recovery_code"`, "Confirm sign in")
	if signedIn(client) {
		t.Fatal("a password alone signed the account in")
	}

	client.Post("/sign-in/code", code(codeAt(t, glass.Secret, client.Now()))).AssertRedirect("/").AssertOK().
		AssertSee(glass.Name)
	client.Get("/users").AssertOK().AssertSee(mine).AssertDontSee(theirs)
	client.Get("/brand").AssertOK()
	if len(engine.Grants()) != 0 {
		t.Errorf("the engine was asked for tokens %v by a sign-in that is not Signari's", engine.Grants())
	}
}

// Without Signari sign-in configured, the page is the password form alone, as the PHP
// login page is, and any account of the console's own signs in with its password and a
// code: the local accounts from before Signari sign-in.
func TestWithoutSignariSignInEveryAccountSignsInWithAPasswordAndACode(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	mine := spiketest.PlantUser(t, m, org)
	client := spiketest.App(t, nil, nil).Freeze()
	local := plantAccount(t, client, m, kind{org: org, enrolled: true})

	client.Get("/sign-in").AssertOK().AssertDontSee("/signari/redirect").AssertDontSee("break-glass account below").
		AssertSee(`<form class="ask-form" method="post" action="/sign-in">`).
		AssertSee(`<button class="btn" type="submit">Sign in</button>`)
	client.Get("/signari/redirect").AssertNotFound()
	client.Get("/users").AssertRedirect("/sign-in")

	client.Post("/sign-in", credentials(local)).AssertRedirect("/sign-in/code").AssertOK()
	client.Post("/sign-in/code", code(codeAt(t, local.Secret, client.Now()))).AssertRedirect("/").AssertOK()
	client.Get("/users").AssertOK().AssertSee(mine)

	// It writes with the deployment's token, and there is none here: refused, saying so.
	page := client.Get("/brand").AssertOK()
	form := sheet(t, page)
	form.Set("product_name", "Acme")
	client.Post("/brand", form).AssertStatus(422).
		AssertSee("<strong>Nothing was changed</strong>").AssertSee(engine.MsgNoToken)
}

// The twin of admin/tests/Feature/ConsoleHardeningTest.php's
// test_an_operator_without_a_second_factor_reaches_no_screen, on the dashboard, Clients and
// Users, with Signari sign-in and without it: a password alone is a set-up under way and
// signs nobody in, and an account whose app is taken away after signing in is signed out
// on the next screen it asks for.
func TestAnAccountWithoutItsAppReachesNoScreen(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	engine := spiketest.NewEngine(t)
	screens := []string{"/", "/clients", "/users"}
	for name, setting := range map[string]struct {
		client *laraveltest.Client
		kind   kind
	}{
		"with Signari sign-in":    {console(t, engine, nil).Freeze(), kind{breakGlass: true, org: org}},
		"without Signari sign-in": {spiketest.App(t, nil, nil).Freeze(), kind{org: org}},
	} {
		client := setting.client
		unenrolled := plantAccount(t, client, m, setting.kind)
		client.Post("/sign-in", credentials(unenrolled)).AssertRedirect("/sign-in/enrol")
		for _, screen := range screens {
			res := client.WithoutRedirects().Get(screen)
			if screen == "/" {
				// The front door's guest page, the way in, and nothing of the account's.
				res.AssertOK().AssertSee("<h1>Sign in</h1>").AssertDontSee(unenrolled.Name).AssertDontSee(`action="/sign-out"`)
				continue
			}
			res.AssertRedirect("/sign-in")
		}
		if signedIn(client) {
			t.Fatalf("%s: a password alone signed an account without an app in", name)
		}

		k := setting.kind
		k.enrolled = true
		enrolled := plantAccount(t, client, m, k)
		for _, screen := range screens {
			client.Travel(mfa.DefaultPeriod)
			client.Post("/sign-in", credentials(enrolled)).AssertRedirect("/sign-in/code")
			client.Post("/sign-in/code", code(codeAt(t, enrolled.Secret, client.Now()))).AssertRedirect("/").AssertOK()
			if _, err := m.Exec(`update admin.users set app_authentication_secret = null where id = $1`, enrolled.ID); err != nil {
				t.Fatal(err)
			}
			client.WithoutRedirects().Get(screen).AssertRedirect("/sign-in")
			if signedIn(client) {
				t.Fatalf("%s: %s left an account whose app was taken away signed in", name, screen)
			}
			// Given back, for the next screen's sign-in.
			secret, err := crypt.EncryptString(client.Context(), enrolled.Secret)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := m.Exec(`update admin.users set app_authentication_secret = $1 where id = $2`, secret, enrolled.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Once Signari is configured, a password admits only the break-glass account, and refuses
// everything else in one sentence, so the form does not say which accounts exist or may
// sign in here: the PHP console admits the rest to its login and then refuses them the
// panel. The address typed comes back; the password never does.
func TestAPasswordAdmitsOnlyTheBreakGlassAccount(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	engine := spiketest.NewEngine(t)
	client := console(t, engine, nil)
	glass := plantAccount(t, client, m, kind{breakGlass: true, org: org, enrolled: true})
	local := plantAccount(t, client, m, kind{org: org, enrolled: true})

	wrong := credentials(glass)
	wrong.Set("password", "not "+glass.Password)
	unknown := credentials(glass)
	unknown.Set("email", "nobody-"+spiketest.NewID()[:8]+"@example.test")
	for name, form := range map[string]url.Values{
		"a wrong password":                       wrong,
		"an address with no account":             unknown,
		"an account that is not the break-glass": credentials(local),
		"nothing":                                {"email": {""}, "password": {""}},
	} {
		page := client.Post("/sign-in", form).AssertRedirect("/sign-in").AssertOK().
			AssertSee(`<p class="alert" role="alert">` + esc(auth.MsgFailed) + `</p>`).
			AssertDontSee(glass.Password).AssertDontSee(local.Password)
		if !strings.Contains(page.Body, `value="`+esc(form.Get("email"))+`"`) {
			t.Errorf("%s: the address typed is not in the form again", name)
		}
		if signedIn(client) {
			t.Fatalf("%s signed in", name)
		}
	}
	client.Get("/sign-in/code").AssertRedirect("/sign-in")
}

// An account with no authenticator app sets one up at its first sign-in, before it is
// signed in: the image and the secret, the same each time the page is asked for, a code
// from the app to show it took, and then the recovery codes, on that answer alone. What is
// stored is what Filament stores, and the account's sessions on the PHP console end, so a
// session a password alone opened there is not let through by the factor set up here.
func TestAnAccountSetsUpItsAuthenticatorAppBeforeItIsSignedIn(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	engine := spiketest.NewEngine(t)
	client := console(t, engine, nil).Freeze()
	glass := plantAccount(t, client, m, kind{breakGlass: true, org: org})
	// A remember token minted before the second factor, as PHP's twin plants: whoever held
	// the password then must not keep a way in that the set-up was meant to close.
	// Sixty characters, as a real one is, so only replacing it passes.
	const minted = "minted-before-the-second-factor-minted-before-the-second-fac"
	if _, err := m.Exec(`update admin.users set remember_token = $1 where id = $2`, minted, glass.ID); err != nil {
		t.Fatal(err)
	}
	php := "console-go-test-" + spiketest.NewID()
	if _, err := m.Exec(`insert into admin.sessions (id, user_id, payload, last_activity) values ($1, $2, '', 0)`, php, glass.ID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.Exec(`delete from admin.sessions where id = $1`, php) })

	page := client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/enrol").AssertOK().
		AssertSee("<h1>Set up two-factor authentication</h1>").
		AssertSeeInOrder("Scan this QR code with your authenticator app:", `<div class="qr"><svg`,
			`aria-label="`+esc(auth.MsgQR)+`"`, "Or enter this code manually:", `<code class="secret" dir="ltr">`,
			"Enable authenticator app")
	if got := page.Header.Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Errorf("the set-up is answered with Cache-Control %q, want no-store", got)
	}
	shown := regexp.MustCompile(`<code class="secret" dir="ltr">([A-Z2-7]{32})</code>`).FindStringSubmatch(page.Body)
	if shown == nil {
		t.Fatalf("the page shows no secret of twenty bytes in base32:\n%s", page.Body)
	}
	secret := shown[1]
	client.Get("/sign-in/enrol").AssertOK().AssertSee(secret)
	if signedIn(client) {
		t.Fatal("the account was signed in before it set up an authenticator app")
	}

	client.Post("/sign-in/enrol", code(notACode(t, secret, client.Now()))).AssertRedirect("/sign-in/enrol").AssertOK().
		AssertSee(`<p class="alert" role="alert">` + esc(auth.MsgBadCode) + `</p>`).AssertSee(secret)
	if storedOf(t, m, glass.ID).secret.Valid {
		t.Fatal("a wrong code set the authenticator app up")
	}

	done := client.Post("/sign-in/enrol", code(codeAt(t, secret, client.Now()))).AssertOK().
		AssertSee("<h1>Authenticator app has been enabled</h1>").
		AssertSee(esc("Please save the following recovery codes in a safe place. They will only be shown once, but you'll need them if you lose access to your authenticator app:")).
		AssertSee(`<a class="btn btn-lg" href="/">Continue</a>`)
	if got := done.Header.Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Errorf("the recovery codes are answered with Cache-Control %q, want no-store", got)
	}
	var codes []string
	for _, c := range regexp.MustCompile(`<li><code>([A-Za-z0-9]{10}-[A-Za-z0-9]{10})</code></li>`).FindAllStringSubmatch(done.Body, -1) {
		codes = append(codes, c[1])
	}
	distinct := slices.Clone(codes)
	slices.Sort(distinct)
	if distinct = slices.Compact(distinct); len(codes) != 8 || len(distinct) != 8 {
		t.Fatalf("the page shows %d recovery codes, %d of them different, want 8:\n%s", len(codes), len(distinct), done.Body)
	}

	// Stored as Filament stores them.
	s := storedOf(t, m, glass.ID)
	if plain, err := crypt.DecryptString(client.Context(), s.secret.String); err != nil || plain != secret {
		t.Errorf("the stored secret decrypts to %q (%v), want the secret shown", plain, err)
	}
	hashes := hashesOf(t, client, m, glass.ID)
	for _, c := range codes {
		matched := 0
		for _, h := range hashes {
			if !strings.HasPrefix(h, "$2y$") {
				t.Fatalf("a recovery code is stored as %q, not a $2y$ bcrypt hash", h)
			}
			if hash.Check(c, h) {
				matched++
			}
		}
		if matched != 1 {
			t.Errorf("recovery code %s matches %d stored hashes, want 1", c, matched)
		}
	}
	if want := mfa.Counter(client.Now(), mfa.DefaultPeriod); s.lastStep.Int64 != want {
		t.Errorf("the step recorded is %v, want %d, the code's", s.lastStep, want)
	}
	if len(s.remember.String) != 60 || s.remember.String == minted {
		t.Errorf("the remember token is %q, want a new one of 60 characters in place of the one from before", s.remember.String)
	}
	var left int
	if err := m.QueryRow(`select count(*) from admin.sessions where user_id = $1`, glass.ID).Scan(&left); err != nil || left != 0 {
		t.Errorf("the account has %d sessions on the PHP console (%v), want none", left, err)
	}

	// Signed in, and the codes are on no page after that one.
	client.Get("/").AssertOK().AssertSee(glass.Name).AssertDontSee(codes[0])
	client.Get("/sign-in/enrol").AssertRedirect("/sign-in")

	// The next sign-in asks for a code, and the one the set-up took is not taken again.
	client.Post("/sign-out", nil).AssertRedirect("/sign-in")
	client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code")
	client.Post("/sign-in/code", code(codeAt(t, secret, client.Now()))).AssertRedirect("/sign-in/code").
		AssertSee(esc(auth.MsgBadCode))
	client.Travel(mfa.DefaultPeriod)
	client.Post("/sign-in/code", code(codeAt(t, secret, client.Now()))).AssertRedirect("/").AssertOK()
}

// A code from a phone whose clock is behind is taken, as far as Filament's window reaches:
// eight periods of thirty seconds. The code of eight periods ago signs in; that of nine is
// refused.
func TestACodeFromTheLastFourMinutesIsTaken(t *testing.T) {
	m := spiketest.Maintenance(t)
	engine := spiketest.NewEngine(t)
	client := console(t, engine, nil).Freeze()
	glass := plantAccount(t, client, m, kind{breakGlass: true, org: spiketest.PlantOrganisation(t, m), enrolled: true})

	now := client.Now()
	tooOld := codeAt(t, glass.Secret, now.Add(-9*mfa.DefaultPeriod))
	for step := -8; step <= 8; step++ {
		if codeAt(t, glass.Secret, now.Add(time.Duration(step)*mfa.DefaultPeriod)) == tooOld {
			t.Skip("this secret shows the code of nine periods ago again within the window, so refusing it proves nothing")
		}
	}
	client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code")
	client.Post("/sign-in/code", code(tooOld)).AssertRedirect("/sign-in/code").AssertSee(esc(auth.MsgBadCode))
	client.Post("/sign-in/code", code(codeAt(t, glass.Secret, now.Add(-8*mfa.DefaultPeriod)))).AssertRedirect("/").AssertOK()
}

// Setting up the app ends the account's other sessions on this console too, as Filament's
// does, here in the database: the session that set it up stays, now signed in.
func TestSettingUpTheAppEndsTheAccountsOtherSessions(t *testing.T) {
	m := spiketest.Maintenance(t)
	engine := spiketest.NewEngine(t)
	client := console(t, engine, map[string]string{"SESSION_DRIVER": "database"}).Freeze()
	glass := plantAccount(t, client, m, kind{breakGlass: true, org: spiketest.PlantOrganisation(t, m)})
	elsewhere := "console-go-test-" + spiketest.NewID()
	if _, err := m.Exec(`insert into admin.`+bootstrap.SessionTable+` (id, user_id, payload, last_activity) values ($1, $2, '', now())`,
		elsewhere, glass.ID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.Exec(`delete from admin.`+bootstrap.SessionTable+` where id = $1 or user_id = $2`, elsewhere, glass.ID)
	})

	page := client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/enrol")
	secret := regexp.MustCompile(`<code class="secret" dir="ltr">([A-Z2-7]{32})</code>`).FindStringSubmatch(page.Body)
	if secret == nil {
		t.Fatalf("the set-up shows no secret:\n%s", page.Body)
	}
	here := client.Post("/sign-in/enrol", code(codeAt(t, secret[1], client.Now()))).AssertOK().Request.Session().ID()
	var ids []string
	rows, err := m.Query(`select id from admin.`+bootstrap.SessionTable+` where user_id = $1`, glass.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ids, []string{here}) {
		t.Errorf("the account's sessions are %q after it set up its app, want only %q, the one that did", ids, here)
	}
}

// A code is taken once: the step it was for is recorded, and a code for that step or one
// before it is refused after, though it is still within the window. Filament takes a code
// again for as long as it is in the window; the console does not.
func TestACodeIsTakenOnce(t *testing.T) {
	m := spiketest.Maintenance(t)
	engine := spiketest.NewEngine(t)
	client := console(t, engine, nil).Freeze()
	glass := plantAccount(t, client, m, kind{breakGlass: true, org: spiketest.PlantOrganisation(t, m), enrolled: true})

	now := codeAt(t, glass.Secret, client.Now())
	client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code")
	client.Post("/sign-in/code", code(now)).AssertRedirect("/").AssertOK()
	client.Post("/sign-out", nil).AssertRedirect("/sign-in")

	client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code")
	client.Post("/sign-in/code", code(now)).AssertRedirect("/sign-in/code").AssertSee(esc(auth.MsgBadCode))
	if signedIn(client) {
		t.Fatal("the code taken signed in again")
	}
	// Unless the step before showed the same six digits, which the line above has tried.
	if before := codeAt(t, glass.Secret, client.Now().Add(-mfa.DefaultPeriod)); before != now {
		client.Post("/sign-in/code", code(before)).AssertRedirect("/sign-in/code").AssertSee(esc(auth.MsgBadCode))
		if signedIn(client) {
			t.Fatal("a code for the step before the one taken signed in")
		}
	}
	client.Post("/sign-in/code", code(codeAt(t, glass.Secret, client.Now().Add(mfa.DefaultPeriod)))).AssertRedirect("/").AssertOK()
}

// A recovery code signs in once and is struck off; the others still work. When both
// fields are filled in, the recovery code is the one used.
func TestARecoveryCodeSignsInOnceAndIsStruckOff(t *testing.T) {
	m := spiketest.Maintenance(t)
	engine := spiketest.NewEngine(t)
	client := console(t, engine, nil).Freeze()
	glass := plantAccount(t, client, m, kind{breakGlass: true, org: spiketest.PlantOrganisation(t, m), enrolled: true})
	used := glass.Recovery[3]

	client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code")
	client.Post("/sign-in/code", url.Values{"code": {codeAt(t, glass.Secret, client.Now())}, "recovery_code": {"aaaaaaaaaa-bbbbbbbbbb"}}).
		AssertRedirect("/sign-in/code").AssertSee(`<p class="alert" role="alert">` + esc(auth.MsgBadRecovery) + `</p>`)
	if signedIn(client) {
		t.Fatal("a wrong recovery code beside a right code signed in")
	}
	client.Post("/sign-in/code", url.Values{"recovery_code": {"  " + used + "  "}}).AssertRedirect("/").AssertOK()

	hashes := hashesOf(t, client, m, glass.ID)
	if len(hashes) != 7 {
		t.Fatalf("%d recovery codes are left, want 7", len(hashes))
	}
	for _, h := range hashes {
		if hash.Check(used, h) {
			t.Fatal("the recovery code used is still stored")
		}
	}

	client.Post("/sign-out", nil).AssertRedirect("/sign-in")
	client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code")
	client.Post("/sign-in/code", url.Values{"recovery_code": {used}}).AssertRedirect("/sign-in/code").
		AssertSee(esc(auth.MsgBadRecovery))
	client.Post("/sign-in/code", url.Values{"recovery_code": {glass.Recovery[0]}}).AssertRedirect("/").AssertOK()
	if n := len(hashesOf(t, client, m, glass.ID)); n != 6 {
		t.Fatalf("%d recovery codes are left, want 6", n)
	}
}

// What the PHP console's Filament wrote, with PHP's own encrypter and bcrypt, signs in
// here: the secret TestCase::enrol sets, and a recovery code, struck off in the same form.
func TestAnAccountSetUpOnThePHPConsoleSignsInHere(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "filament-enrolment.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		AppKey        string   `json:"app_key"`
		Secret        string   `json:"secret"`
		StoredSecret  string   `json:"app_authentication_secret"`
		RecoveryCodes []string `json:"recovery_codes"`
		StoredCodes   string   `json:"app_authentication_recovery_codes"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	m := spiketest.Maintenance(t)
	engine := spiketest.NewEngine(t)
	client := console(t, engine, map[string]string{"APP_KEY": fixture.AppKey}).Freeze()
	glass := account{Name: "Glass", Email: "console-go-test-" + spiketest.NewID()[:8] + "@example.test", Password: "a passphrase of " + spiketest.NewID()}
	hashed, err := hash.Make(client.Context(), glass.Password)
	if err != nil {
		t.Fatal(err)
	}
	glass.ID = insertAccount(t, m, glass, kind{breakGlass: true, org: spiketest.PlantOrganisation(t, m)},
		hashed, &fixture.StoredSecret, &fixture.StoredCodes)

	client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code")
	client.Post("/sign-in/code", code(codeAt(t, fixture.Secret, client.Now()))).AssertRedirect("/").AssertOK()
	client.Post("/sign-out", nil).AssertRedirect("/sign-in")

	client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code")
	client.Post("/sign-in/code", url.Values{"recovery_code": {fixture.RecoveryCodes[5]}}).AssertRedirect("/").AssertOK()
	hashes := hashesOf(t, client, m, glass.ID)
	if len(hashes) != 7 {
		t.Fatalf("%d of PHP's recovery codes are left, want 7", len(hashes))
	}
	for i, c := range fixture.RecoveryCodes {
		kept := slices.ContainsFunc(hashes, func(h string) bool { return hash.Check(c, h) })
		switch {
		case i == 5 && kept:
			t.Error("the recovery code used is still stored")
		case i != 5 && !kept:
			t.Errorf("recovery code %d, unused, is no longer stored", i)
		}
	}
}

// Guessing is slowed: five passwords a minute from one address, as Filament's login, and
// five codes a minute for one account, twenty an hour and fifty a day, the right one
// refused with the rest once the limit is reached, saying how long to wait.
func TestGuessingIsLimited(t *testing.T) {
	m := spiketest.Maintenance(t)
	engine := spiketest.NewEngine(t)
	client := console(t, engine, nil).Freeze()
	glass := plantAccount(t, client, m, kind{breakGlass: true, org: spiketest.PlantOrganisation(t, m), enrolled: true})
	wait := regexp.MustCompile(regexp.QuoteMeta(auth.MsgThrottled+". ") + `Please try again in ([0-9]+) seconds\.`)

	wrong := credentials(glass)
	wrong.Set("password", "not "+glass.Password)
	for range 5 {
		client.Post("/sign-in", wrong).AssertRedirect("/sign-in").AssertSee(esc(auth.MsgFailed))
	}
	page := client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in")
	if got := wait.FindStringSubmatch(page.Body); got == nil {
		t.Fatalf("the sixth password in a minute is not refused as too many:\n%s", page.Body)
	} else if s, _ := strconv.Atoi(got[1]); s < 1 || s > 60 {
		t.Errorf("the wait is %d seconds, want within the minute", s)
	}
	client.Travel(time.Minute + time.Second)
	client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code")

	for range 5 {
		client.Post("/sign-in/code", code(notACode(t, glass.Secret, client.Now()))).AssertRedirect("/sign-in/code").
			AssertSee(esc(auth.MsgBadCode))
	}
	page = client.Post("/sign-in/code", code(codeAt(t, glass.Secret, client.Now()))).AssertRedirect("/sign-in/code")
	if wait.FindStringSubmatch(page.Body) == nil {
		t.Fatalf("the sixth code in a minute is not refused as too many:\n%s", page.Body)
	}
	if signedIn(client) {
		t.Fatal("the right code signed in past the limit")
	}
	client.Travel(time.Minute + time.Second)
	client.Post("/sign-in/code", code(codeAt(t, glass.Secret, client.Now()))).AssertRedirect("/").AssertOK()

	// Six codes so far, the refused one not counted. The limits are Laravel Go's token
	// buckets: the hour's twenty may be spent at once and come back one every three
	// minutes, the day's fifty one every 28.8 minutes, and a refusal waits for one to come
	// back, never longer than that. Guessing as fast as the minute allows, five and then a
	// minute's wait, the hour stops it short of twenty more, where the minute takes the
	// code. An hour later the hour's twenty are back, and nineteen are taken; an hour after
	// that, the day stops it short of twenty, where the minute and the hour both take the
	// code. Each refusal says a wait longer than the limit below it could ask. A sign-in
	// waits ten minutes for its code, so each hour starts a new one.
	guessUntilRefused := func(atMost int) (guessed, waits int) {
		t.Helper()
		for i := range atMost {
			if i%5 == 0 {
				client.Travel(time.Minute + time.Second)
			}
			page := client.Post("/sign-in/code", code(notACode(t, glass.Secret, client.Now()))).AssertRedirect("/sign-in/code")
			if got := wait.FindStringSubmatch(page.Body); got != nil {
				// The right code is refused with it, and signs nobody in.
				right := client.Post("/sign-in/code", code(codeAt(t, glass.Secret, client.Now()))).AssertRedirect("/sign-in/code")
				if !wait.MatchString(right.Body) || signedIn(client) {
					t.Fatalf("the right code was taken past the limit:\n%s", right.Body)
				}
				s, _ := strconv.Atoi(got[1])
				return i, s
			}
			page.AssertSee(esc(auth.MsgBadCode))
		}
		return atMost, 0
	}
	client.Post("/sign-out", nil).AssertRedirect("/sign-in")
	client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code")
	if n, s := guessUntilRefused(25); n >= 20 {
		t.Fatalf("%d codes were tried in a few minutes before one was refused: the hour does not limit them", n+6)
	} else if s <= 12 || s > 180 {
		t.Errorf("the hour's refusal waits %d seconds, want more than the minute's twelve and at most three minutes", s)
	}

	client.Travel(time.Hour)
	client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code")
	if n, _ := guessUntilRefused(19); n != 19 {
		t.Fatalf("code %d of a new hour was refused, with the hour's twenty back", n+1)
	}

	client.Travel(time.Hour)
	client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code")
	if n, s := guessUntilRefused(25); n >= 20 {
		t.Fatalf("%d codes of a third hour were tried before one was refused: the day does not limit them", n)
	} else if s <= 180 || s > 1728 {
		t.Errorf("the day's refusal waits %d seconds, want more than the hour's three minutes and at most 28.8 minutes", s)
	}
}

// The code that sets the app up is limited as a sign-in's is, under the same count: five
// a minute for the account, the right one refused with the rest once the limit is reached.
func TestGuessingTheSetUpCodeIsLimited(t *testing.T) {
	m := spiketest.Maintenance(t)
	engine := spiketest.NewEngine(t)
	client := console(t, engine, nil).Freeze()
	glass := plantAccount(t, client, m, kind{breakGlass: true, org: spiketest.PlantOrganisation(t, m)})
	wait := regexp.MustCompile(regexp.QuoteMeta(auth.MsgThrottled+". ") + `Please try again in ([0-9]+) seconds\.`)

	page := client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/enrol")
	shown := regexp.MustCompile(`<code class="secret" dir="ltr">([A-Z2-7]{32})</code>`).FindStringSubmatch(page.Body)
	if shown == nil {
		t.Fatalf("the set-up shows no secret:\n%s", page.Body)
	}
	for range 5 {
		client.Post("/sign-in/enrol", code(notACode(t, shown[1], client.Now()))).AssertRedirect("/sign-in/enrol").
			AssertSee(esc(auth.MsgBadCode))
	}
	page = client.Post("/sign-in/enrol", code(codeAt(t, shown[1], client.Now()))).AssertRedirect("/sign-in/enrol")
	if wait.FindStringSubmatch(page.Body) == nil {
		t.Fatalf("the sixth set-up code in a minute is not refused as too many:\n%s", page.Body)
	}
	if storedOf(t, m, glass.ID).secret.Valid {
		t.Fatal("the right code set the app up past the limit")
	}
	client.Travel(time.Minute + time.Second)
	client.Post("/sign-in/enrol", code(codeAt(t, shown[1], client.Now()))).AssertOK().
		AssertSee("<h1>Authenticator app has been enabled</h1>")
}

// A sign-in a password started waits ten minutes for its code, and ends if the account's
// password changes meanwhile. A signed-in account is signed out when its password changes,
// when it is no longer the break-glass account, or when its authenticator app is taken
// away, at its next request.
func TestASignInEndsWhenWhatItWasStartedWithChanges(t *testing.T) {
	m := spiketest.Maintenance(t)
	engine := spiketest.NewEngine(t)
	client := console(t, engine, nil).Freeze()
	glass := plantAccount(t, client, m, kind{breakGlass: true, org: spiketest.PlantOrganisation(t, m), enrolled: true})
	set := func(column string, value any) {
		t.Helper()
		if _, err := m.Exec(`update admin.users set `+column+` = $1 where id = $2`, value, glass.ID); err != nil {
			t.Fatal(err)
		}
	}

	client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code")
	client.Travel(10 * time.Minute)
	client.Post("/sign-in/code", code(codeAt(t, glass.Secret, client.Now()))).AssertRedirect("/sign-in")
	client.Get("/sign-in/code").AssertRedirect("/sign-in")

	client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code")
	original := storedOf(t, m, glass.ID)
	var password string
	if err := m.QueryRow(`select password from admin.users where id = $1`, glass.ID).Scan(&password); err != nil {
		t.Fatal(err)
	}
	changed, err := hash.Make(client.Context(), "changed "+glass.Password)
	if err != nil {
		t.Fatal(err)
	}
	set("password", changed)
	client.Travel(mfa.DefaultPeriod)
	client.Post("/sign-in/code", code(codeAt(t, glass.Secret, client.Now()))).AssertRedirect("/sign-in")
	if signedIn(client) {
		t.Fatal("a sign-in started with the old password signed in")
	}
	set("password", password)

	for name, change := range map[string]func(){
		"its password changed":  func() { set("password", changed) },
		"no longer break-glass": func() { set("break_glass", false) },
		"its app taken away":    func() { set("app_authentication_secret", nil) },
	} {
		client.Travel(mfa.DefaultPeriod)
		client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code")
		client.Post("/sign-in/code", code(codeAt(t, glass.Secret, client.Now()))).AssertRedirect("/").AssertOK()
		change()
		client.Get("/users").AssertRedirect("/sign-in")
		if signedIn(client) {
			t.Fatalf("%s: still signed in", name)
		}
		set("password", password)
		set("break_glass", true)
		set("app_authentication_secret", original.secret.String)
	}
}

// Signing out ends a sign-in with a password, and one waiting for its code (the code
// page's Cancel), and renews the account's remember token, as Laravel's logout does.
func TestSigningOutEndsAPasswordSignIn(t *testing.T) {
	m := spiketest.Maintenance(t)
	engine := spiketest.NewEngine(t)
	client := console(t, engine, nil).Freeze()
	glass := plantAccount(t, client, m, kind{breakGlass: true, org: spiketest.PlantOrganisation(t, m), enrolled: true})

	client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code").
		AssertSee(`<form method="post" action="/sign-out">`)
	client.Post("/sign-out", nil).AssertRedirect("/sign-in")
	client.Get("/sign-in/code").AssertRedirect("/sign-in")

	before := client.Get("/sign-in").AssertOK().Request.Session().ID()
	atCode := client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code").Request.Session().ID()
	signedInPage := client.WithoutRedirects().Post("/sign-in/code", code(codeAt(t, glass.Secret, client.Now()))).AssertRedirect("/")
	// No "Remember me": the sign-in lasts as long as its session.
	for _, c := range signedInPage.Header.Values("Set-Cookie") {
		if strings.HasPrefix(c, "remember_web") {
			t.Errorf("a password sign-in set a remember cookie: %s", c)
		}
	}
	in := client.Get("/").AssertOK().Request.Session().ID()
	if before == atCode || atCode == in || before == in {
		t.Errorf("the session ID was %q, then %q after the password and %q after the code: want a new one at each step", before, atCode, in)
	}
	remember := storedOf(t, m, glass.ID).remember
	client.Post("/sign-out", nil).AssertRedirect("/sign-in")
	if signedIn(client) {
		t.Fatal("still signed in after signing out")
	}
	if after := storedOf(t, m, glass.ID).remember; !after.Valid || after == remember {
		t.Errorf("the remember token is %v after signing out, %v before: want a new one", after, remember)
	}
}

// The pages of a password sign-in render in Arabic, right to left, a refusal included:
// a string with no translation fails the render.
func TestThePasswordSignInRendersInArabic(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	engine := spiketest.NewEngine(t)
	app := console(t, engine, nil).Freeze()
	enrolled := plantAccount(t, app, m, kind{breakGlass: true, org: org, enrolled: true})
	fresh := plantAccount(t, app, m, kind{breakGlass: true, org: org})
	ar := func(key string) string {
		t.Helper()
		s, err := locale.Translate("ar", key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	client := app.WithHeader("Accept-Language", "ar")
	wrong := credentials(enrolled)
	wrong.Set("password", "not "+enrolled.Password)
	client.Post("/sign-in", wrong).AssertRedirect("/sign-in").AssertSee(`<html lang="ar" dir="rtl">`).AssertSee(esc(ar(auth.MsgFailed)))
	client.Post("/sign-in", credentials(enrolled)).AssertRedirect("/sign-in/code").AssertSee(`<html lang="ar" dir="rtl">`).
		AssertSee("<h1>" + ar("Verify your identity") + "</h1>")
	client.Post("/sign-in/code", code(notACode(t, enrolled.Secret, client.Now()))).AssertRedirect("/sign-in/code").
		AssertSee(`<html lang="ar" dir="rtl">`).AssertSee(esc(ar(auth.MsgBadCode)))
	client.Post("/sign-out", nil).AssertRedirect("/sign-in")

	page := client.Post("/sign-in", credentials(fresh)).AssertRedirect("/sign-in/enrol").
		AssertSee("<h1>" + ar("Set up two-factor authentication") + "</h1>").AssertSee(`aria-label="` + esc(ar(auth.MsgQR)) + `"`)
	secret := regexp.MustCompile(`<code class="secret" dir="ltr">([A-Z2-7]{32})</code>`).FindStringSubmatch(page.Body)
	if secret == nil {
		t.Fatalf("the Arabic set-up shows no secret:\n%s", page.Body)
	}
	client.Post("/sign-in/enrol", code(codeAt(t, secret[1], client.Now()))).AssertOK().
		AssertSee(`<html lang="ar" dir="rtl">`).AssertSee("<h1>" + ar("Authenticator app has been enabled") + "</h1>").
		AssertSee(`<ul class="codes" dir="ltr">`)
}

// The break-glass account writes with the deployment's SIGNARI_ADMIN_TOKEN, as the PHP
// console's does, naming itself console-user:<id>, and the engine records the change as
// break-glass. Without the token it writes nothing, and says why.
func TestTheBreakGlassAccountWritesWithTheDeploymentsToken(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	fake := spiketest.NewEngine(t)
	fake.Writable(m)
	// Both consoles below are one deployment, so they share its APP_KEY, which the
	// account's secret is encrypted under.
	key := "base64:" + base64.StdEncoding.EncodeToString([]byte(str.Random(32)))
	client := console(t, fake, map[string]string{"APP_KEY": key}).Freeze()
	glass := plantAccount(t, client, m, kind{breakGlass: true, org: org, enrolled: true})
	client.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code")
	client.Post("/sign-in/code", code(codeAt(t, glass.Secret, client.Now()))).AssertRedirect("/").AssertOK()
	at := version(t, m)

	form := sheet(t, client.Get("/brand").AssertOK())
	form.Set("product_name", "Acme")
	client.Post("/brand", form).AssertRedirect("/brand").AssertOK().AssertSee("<strong>" + pages.MsgBrandSaved + "</strong>")
	w := fake.Writes()
	want := spiketest.Write{Method: "PUT", Path: "/admin/organizations/" + org + "/brand",
		IfMatch: `"` + strconv.FormatInt(at, 10) + `"`, Operator: "console-user:" + strconv.FormatInt(glass.ID, 10), Status: 200}
	if len(w) != 1 || w[0] != want {
		t.Fatalf("the engine was asked %+v, want %+v", w, want)
	}

	none := console(t, fake, map[string]string{"APP_KEY": key, "SIGNARI_ADMIN_TOKEN": ""}).Freeze()
	none.Post("/sign-in", credentials(glass)).AssertRedirect("/sign-in/code")
	none.Post("/sign-in/code", code(codeAt(t, glass.Secret, none.Now().Add(mfa.DefaultPeriod)))).AssertRedirect("/").AssertOK()
	form = sheet(t, none.Get("/brand").AssertOK())
	form.Set("product_name", "Bravo")
	none.Post("/brand", form).AssertStatus(422).AssertSee("<strong>Nothing was changed</strong>").
		AssertSee(engine.MsgNoToken).AssertSee(`value="Bravo"`)
	if len(fake.Writes()) != 1 {
		t.Fatalf("a console with no token asked the engine %+v", fake.Writes()[1:])
	}
}
