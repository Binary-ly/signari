// Package breakglass is signing in to the console with a password and a code from an
// authenticator app: the break-glass account, for when Signari itself is what is broken,
// and, on a console with no Signari sign-in, any account of the console's own. It is the
// Go twin of the PHP console's Filament login with its required app authentication.
//
// A password alone signs nobody in. It starts a sign-in, held in the session for ten
// minutes, that a code from the account's authenticator app or one of its recovery codes
// completes. An account with no authenticator app yet sets one up then, and only then is
// it signed in: Filament signs it in first and sends every page to the set-up until it is
// done, which leaves a session that a password alone opened.
//
// What is stored is what Filament stores, so an account set up on either console signs in
// to the other: the secret in base32, encrypted under APP_KEY; the recovery codes as the
// encrypted JSON list of their bcrypt hashes, each struck off when used. Codes are checked
// as Filament checks them, six digits for thirty seconds, SHA-1, eight steps either side,
// and a code is not taken twice: the step it was for is recorded, and only a later one is
// taken after it.
package breakglass

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"strings"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/model"
	"go.laravel.com/str"
	"go.laravel.com/web"

	"signari.dev/console/internal/mfa"
	"signari.dev/console/internal/qr"
	"signari.dev/console/models"
	"signari.dev/console/services"
)

const (
	// Issuer names the console in the authenticator app, as Filament's brand name does.
	Issuer = "Signari"
	// Window is how many thirty-second steps either side of now a code is taken for, as
	// Filament's codeWindow: four minutes of a phone's clock running wrong.
	Window = 8
	// RecoveryCodes is how many recovery codes an account is given, as Filament gives.
	RecoveryCodes = 8
	// Lifetime is how long a sign-in a password started waits for its code.
	Lifetime = 10 * time.Minute

	keyPending = "console.break_glass"
)

// params are Filament's codes: SHA-1, six digits, thirty seconds.
var params = mfa.Params{}

// pending is a sign-in a password started, as the session holds it.
type pending struct {
	ID int64 `json:"id"`
	// Fingerprint is a digest of the password hash the sign-in was started against, so a
	// password changed in the meantime ends it.
	Fingerprint string `json:"fingerprint"`
	Until       int64  `json:"until"`
	// Secret is the authenticator app's secret being set up, base32, encrypted: chosen
	// once, so the code the person types is for the secret they scanned.
	Secret string `json:"secret,omitempty"`
}

// ErrTaken is an enrolment refused because the account was set up meanwhile, on this
// console or the other.
var ErrTaken = errors.New("breakglass: the account set up an authenticator app meanwhile")

// Admissible reports whether op may sign in with a password here: the break-glass account
// always, and every account on a console with no Signari sign-in, as the PHP console's
// canAccessPanel admits them.
func Admissible(ctx context.Context, op *models.Operator) bool {
	return op != nil && (op.BreakGlass || !services.From(ctx).SignIn.Configured())
}

func fingerprint(op *models.Operator) string {
	sum := sha256.Sum256([]byte(op.Password))
	return hex.EncodeToString(sum[:])
}

// Start holds op's sign-in, its password checked, for its code, in a new session.
func Start(r *web.Request, op *models.Operator) {
	r.Session().Regenerate()
	r.Session().Put(keyPending, pending{
		ID: op.ID, Fingerprint: fingerprint(op), Until: date.Now(r.Context()).Add(Lifetime).Unix(),
	})
}

// Current is the account whose sign-in this session holds for its code, read afresh: nil
// when there is none, it has run out, the account is gone or no longer signs in here, or
// its password changed since. The sign-in is forgotten then.
func Current(r *web.Request) (*models.Operator, error) {
	p, ok := r.Session().Value[pending](keyPending)
	if !ok {
		return nil, nil
	}
	if date.Now(r.Context()).Unix() >= p.Until {
		Forget(r)
		return nil, nil
	}
	op, err := Find(r.Context(), p.ID)
	if err != nil {
		return nil, err
	}
	if op == nil || !Admissible(r.Context(), op) || fingerprint(op) != p.Fingerprint {
		Forget(r)
		return nil, nil
	}
	return op, nil
}

// Forget gives up the session's sign-in.
func Forget(r *web.Request) { r.Session().Forget(keyPending) }

// Find is the account numbered id, nil when there is none.
func Find(ctx context.Context, id int64) (*models.Operator, error) {
	op, err := model.Query[models.Operator]().Where("id", "=", id).First(ctx)
	var missing *db.NotFoundError
	if errors.As(err, &missing) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &op, nil
}

// Code reports whether code is the account's authenticator app's, for a step later than
// any it has given, and records the step, so the code is not taken again.
func Code(ctx context.Context, op *models.Operator, code string) (bool, error) {
	if !op.Enrolled() {
		return false, nil
	}
	encoded, err := crypt.DecryptString(ctx, *op.AppAuthenticationSecret)
	if err != nil {
		return false, err
	}
	secret, err := mfa.DecodeSecret(encoded)
	if err != nil {
		return false, err
	}
	var last int64
	if op.AppAuthenticationLastStep != nil {
		last = *op.AppAuthenticationLastStep
	}
	step, err := params.Verify(secret, strings.TrimSpace(code), date.Now(ctx), Window, last)
	if errors.Is(err, mfa.ErrInvalidCode) || errors.Is(err, mfa.ErrReplay) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// Only if no later step was recorded since this was read: two requests with one code
	// cannot both get in.
	res, err := db.Exec(ctx, `update users set app_authentication_last_step = ?
		where id = ? and (app_authentication_last_step is null or app_authentication_last_step < ?)`, step, op.ID, step)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RecoveryCode reports whether code is one of the account's unused recovery codes, and
// strikes it off. Every hash is checked, as Filament checks them, so the time taken does
// not say which code matched.
func RecoveryCode(ctx context.Context, id int64, code string) (bool, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return false, nil
	}
	used := false
	err := db.Transaction(ctx, func(ctx context.Context) error {
		op, err := model.Query[models.Operator]().Where("id", "=", id).LockForUpdate().First(ctx)
		if err != nil || op.AppAuthenticationRecoveryCodes == nil || *op.AppAuthenticationRecoveryCodes == "" {
			return err
		}
		plain, err := crypt.DecryptString(ctx, *op.AppAuthenticationRecoveryCodes)
		if err != nil {
			return err
		}
		var hashes []string
		if err := json.Unmarshal([]byte(plain), &hashes); err != nil {
			return fmt.Errorf("breakglass: the recovery codes of account %d are not a list: %w", id, err)
		}
		left := make([]string, 0, len(hashes))
		for _, h := range hashes {
			if hash.Check(code, h) {
				used = true
				continue
			}
			left = append(left, h)
		}
		if !used {
			return nil
		}
		stored, err := encryptJSON(ctx, left)
		if err != nil {
			return err
		}
		_, err = db.Exec(ctx, "update users set app_authentication_recovery_codes = ?, updated_at = ? where id = ?",
			stored, date.Now(ctx).UTC(), id)
		return err
	})
	return used && err == nil, err
}

// Secret is the authenticator app's secret this session is setting up for op, chosen at
// the first ask and kept until the set-up ends: base32, as the app is given it.
func Secret(r *web.Request) (string, error) {
	p, ok := r.Session().Value[pending](keyPending)
	if !ok {
		return "", errors.New("breakglass: no sign-in to set up an authenticator app for")
	}
	if p.Secret != "" {
		return crypt.DecryptString(r.Context(), p.Secret)
	}
	// Twenty bytes, as RFC 4226 recommends and the engine gives its own people: Filament
	// gives ten, and reads either.
	_, encoded, err := mfa.GenerateSecret(mfa.SHA1)
	if err != nil {
		return "", err
	}
	if p.Secret, err = crypt.EncryptString(r.Context(), encoded); err != nil {
		return "", err
	}
	r.Session().Put(keyPending, p)
	return encoded, nil
}

// QR is the image an authenticator app scans to set up encoded for the account at email,
// SVG to inline in the page, labelled label.
func QR(email, encoded, label string) (string, error) {
	code, err := qr.Encode([]byte(mfa.ProvisioningURI(Issuer, email, encoded, params)))
	if err != nil {
		return "", err
	}
	return strings.Replace(code.SVG(4, 4), `aria-label="QR code for authenticator enrolment"`,
		`aria-label="`+html.EscapeString(label)+`"`, 1), nil
}

// Enrol checks code against the secret being set up and, when it is the app's, sets the
// account up with it: the secret stored, a step recorded so the code is not taken again,
// new recovery codes, returned to be shown once, a new remember token, and every other
// session the account holds ended, on this console and on the PHP console, so none that a
// password alone opened outlives the set-up. It reports false, and changes nothing, for a
// code that is not the app's, and ErrTaken for an account set up meanwhile.
func Enrol(r *web.Request, op *models.Operator, encoded, code string) ([]string, bool, error) {
	ctx := r.Context()
	secret, err := mfa.DecodeSecret(encoded)
	if err != nil {
		return nil, false, err
	}
	step, err := params.Verify(secret, strings.TrimSpace(code), date.Now(ctx), Window, 0)
	if errors.Is(err, mfa.ErrInvalidCode) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}

	codes := make([]string, RecoveryCodes)
	hashes := make([]string, RecoveryCodes)
	for i := range codes {
		// Str::random(10).'-'.Str::random(10), as Filament makes them.
		codes[i] = str.Random(10) + "-" + str.Random(10)
		if hashes[i], err = hash.Make(ctx, codes[i]); err != nil {
			return nil, false, err
		}
	}
	storedSecret, err := crypt.EncryptString(ctx, encoded)
	if err != nil {
		return nil, false, err
	}
	storedCodes, err := encryptJSON(ctx, hashes)
	if err != nil {
		return nil, false, err
	}
	err = db.Transaction(ctx, func(ctx context.Context) error {
		res, err := db.Exec(ctx, `update users set app_authentication_secret = ?, app_authentication_recovery_codes = ?,
			app_authentication_last_step = ?, remember_token = ?, updated_at = ?
			where id = ? and (app_authentication_secret is null or app_authentication_secret = '')`,
			storedSecret, storedCodes, step, str.Random(60), date.Now(ctx).UTC(), op.ID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrTaken
		}
		// The PHP console's sessions, while the two share the database: one there that a
		// password alone opened, waiting at its set-up page, would be let through by the
		// factor set up here.
		_, err = db.Exec(ctx, "delete from sessions where user_id = ?", op.ID)
		return err
	})
	if err != nil {
		return nil, false, err
	}
	// And this console's, once the session the person is in is saved.
	r.Session().DestroyOtherSessions(fmt.Sprint(op.ID))
	return codes, true, nil
}

func encryptJSON(ctx context.Context, v []string) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return crypt.EncryptString(ctx, string(b))
}
