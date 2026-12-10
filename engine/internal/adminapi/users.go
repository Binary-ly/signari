package adminapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/passwords"
	"signari.dev/engine/internal/store"
	"signari.dev/engine/internal/tokens"
)

// User administration.
//
// These live in the ENGINE, not the console, for a reason that is easy to get
// backwards: the console has no privilege on schema `core` at all (ADR-004), so
// it could not write a user even if it tried. But the deeper reason is that two
// of these operations have consequences the console cannot be trusted to
// remember:
//
//   - Setting a password requires the engine's Argon2 parameters. A hash written
//     with different settings is a credential the login path may not accept.
//   - DEACTIVATING A USER MUST END THEIR SESSIONS. A "deactivated" account whose
//     browser session keeps working is the most common way this operation is
//     implemented wrongly, and it is invisible until someone tests it.

type createUserRequest struct {
	Email    string `json:"email"`
	Username string `json:"username"`
	OrgID    string `json:"org_id"`
	// Password is optional. A user created without one cannot sign in with a
	// password and must use recovery -- which is the correct shape for inviting
	// somebody rather than choosing a password on their behalf.
	Password string `json:"password"`
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	var req createUserRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	req.Email = strings.TrimSpace(strings.ToLower(req.Email))
	req.Username = strings.TrimSpace(req.Username)

	if req.OrgID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "org_id_required",
			"detail": "a user must belong to an organisation; without one, row-level " +
				"security would make them invisible to every console",
		})
		return
	}
	if err := requireOrg(r.Context(), req.OrgID); err != nil {
		writeCrossOrg(w, err)
		return
	}
	// A person made outside every group is one a delegated role would not
	// reach the moment it had made them.
	if reachFilter(ctx, ScopeUsersWrite) != nil {
		writeCrossOrg(w, errDelegatedCreate)
		return
	}
	if req.Email == "" && req.Username == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "identifier_required", "detail": "email or username is required",
		})
		return
	}
	if req.Email != "" {
		if _, err := mail.ParseAddress(req.Email); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "invalid_email", "detail": err.Error(),
			})
			return
		}
	}
	// Length is checked, complexity is not. Composition rules push people toward
	// predictable patterns; NIST 800-63B dropped them for that reason.
	if req.Password != "" {
		// The same gate the sign-in paths use. A password an administrator sets
		// is a password somebody will sign in with, and holding it to a lower
		// standard makes this endpoint the way round the policy.
		if _, err := s.pwPolicy.Check(ctx, req.Password, req.Email, nil, s.hasher); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}

	pre, preOK := s.readPrecondition(w, r)
	if !preOK {
		return
	}

	// Hashed BEFORE the write, not inside it. mutateIf holds the configuration
	// version for the length of its transaction, and every administrative
	// write queues behind it. Argon2 waits for a slot in the hasher the
	// sign-in paths share, so under a sign-in flood one user created with a
	// password held every write in the deployment until a slot came free.
	var hash string
	if req.Password != "" {
		var herr error
		if hash, herr = s.hasher.Hash(ctx, req.Password); herr != nil {
			s.log.Error("hashing the password", "err", herr)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable"})
			return
		}
	}

	var userID string
	version, err := s.mutateIf(ctx, pre, func(tx pgx.Tx) error {
		if err := requireNamedOrg(ctx, tx, req.OrgID); err != nil {
			return err
		}
		// The 64-byte user_handle is generated HERE and never derived from the
		// email. WebAuthn requires it to be opaque: a handle derived from an
		// address would leak that address to any authenticator holding a
		// credential, and could never change if the address did.
		err := tx.QueryRow(ctx, `
			INSERT INTO core.users (org_id, email, username, user_handle, status)
			VALUES ($1::uuid, NULLIF($2,''), NULLIF($3,''),
			        decode(md5(gen_random_uuid()::text)||md5(gen_random_uuid()::text)||
			               md5(gen_random_uuid()::text)||md5(gen_random_uuid()::text),'hex'),
			        'active')
			RETURNING id::text`, req.OrgID, req.Email, req.Username).Scan(&userID)
		if err != nil {
			return err
		}

		if req.Password != "" {
			if _, err := tx.Exec(ctx, `
				INSERT INTO core.password_credentials (user_id, org_id, hash, algorithm, is_current)
				VALUES ($1::uuid, $2::uuid, $3, $4, true)`,
				userID, req.OrgID, hash, passwords.AlgorithmOf(hash)); err != nil {
				return err
			}
		}

		return audit.Write(ctx, tx, audit.Event{
			Type: "admin.user_created", AdminTokenID: TokenIDFrom(ctx), OrgID: req.OrgID, SubjectID: userID,
			Detail: map[string]any{"has_password": req.Password != ""},
		})
	})

	switch {
	case err != nil && writePreconditionFailure(w, err):
		return
	case writeOrgRefusal(w, err):
		return
	case err != nil && strings.Contains(err.Error(), "users_org_email_key"),
		err != nil && strings.Contains(err.Error(), "users_org_username_key"):
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": "already_exists", "detail": "that email or username is taken in this organisation",
		})
		return
	case err != nil:
		s.log.Error("creating user", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	setETag(w, version)

	s.log.Info("user created", "user_id", userID, "org_id", req.OrgID, "config_version", version)
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": userID, "config_version": version,
	})
}

type patchUserRequest struct {
	// Pointers so absent and false stay distinguishable -- a PATCH that does not
	// mention `active` must not deactivate the account.
	Active   *bool   `json:"active"`
	Password *string `json:"password"`
	// RequirePasswordChange makes the next sign-in ask for a new password
	// before a session exists. This is what makes "set a temporary password"
	// mean anything.
	RequirePasswordChange *bool `json:"require_password_change"`

	// Identity fields. Without these a support desk cannot act on a change of
	// name or a mistyped address without SQL, which means either the boundary
	// ADR-004 draws gets bypassed or the correction does not happen.
	//
	// An empty string CLEARS the field rather than storing "". The uniqueness
	// indexes are partial -- `UNIQUE (org_id, lower(email)) WHERE email IS NOT
	// NULL` -- so NULL is the value that means "absent" and two users with an
	// empty-string email would collide on an index designed to let them both
	// have none.
	Email       *string `json:"email"`
	Username    *string `json:"username"`
	DisplayName *string `json:"display_name"`
	GivenName   *string `json:"given_name"`
	Surname     *string `json:"surname"`
	// Locale is the BCP 47 tag the person's notices are written in, and their
	// pages once they next sign in, as `signari user locale` sets it; empty
	// clears it to the deployment's default.
	Locale *string `json:"locale"`

	// The rest of OpenID Connect's standard claims (Core §5.1), released under the
	// profile, address and phone scopes. An empty string clears each. Profile,
	// Picture and Website are http or https URLs; Birthdate is YYYY-MM-DD, or YYYY
	// alone, or 0000-MM-DD for a year left out; Zoneinfo is a time zone database
	// name such as Europe/Paris; PhoneNumber is E.164, such as +15555550100,
	// optionally with ;ext=.
	MiddleName  *string `json:"middle_name"`
	Nickname    *string `json:"nickname"`
	Profile     *string `json:"profile"`
	Picture     *string `json:"picture"`
	Website     *string `json:"website"`
	Gender      *string `json:"gender"`
	Birthdate   *string `json:"birthdate"`
	Zoneinfo    *string `json:"zoneinfo"`
	PhoneNumber *string `json:"phone_number"`
	// PhoneNumberVerified is the administrator's word that the number is the
	// person's. A number that moves loses it unless the same request gives it.
	PhoneNumberVerified *bool `json:"phone_number_verified"`
	// Address is §5.1.1's object, with any of formatted, street_address, locality,
	// region, postal_code and country; null or {} clears it.
	Address json.RawMessage `json:"address"`

	// PosixUID is a number kept from a directory this one replaces, so that a
	// person's files stay theirs.
	PosixUID *int `json:"posix_uid"`
}

var (
	birthdateForm = regexp.MustCompile(`^[0-9]{4}(-[0-9]{2}-[0-9]{2})?$`)
	zoneinfoForm  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+){0,2}$`)
	phoneForm     = regexp.MustCompile(`^\+[1-9][0-9]{1,14}(;ext=[0-9]{1,10})?$`)
)

// standardClaimsProblem is why the request's standard claims cannot be stored, as an
// error code and a detail, or "" when they can. It also returns the address to store:
// nil to leave it, "" to clear it, or the object with only its members that are set.
func (req patchUserRequest) standardClaimsProblem() (code, detail string, address *string) {
	for _, u := range []struct {
		name  string
		value *string
	}{{"profile", req.Profile}, {"picture", req.Picture}, {"website", req.Website}} {
		if u.value == nil || strings.TrimSpace(*u.value) == "" {
			continue
		}
		parsed, err := url.Parse(strings.TrimSpace(*u.value))
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
			return "invalid_" + u.name, u.name + " is an http or https URL", nil
		}
	}
	if req.Birthdate != nil {
		if b := strings.TrimSpace(*req.Birthdate); b != "" {
			if !birthdateForm.MatchString(b) {
				return "invalid_birthdate", "a birthdate is YYYY-MM-DD, YYYY, or 0000-MM-DD for a year left out", nil
			}
			if len(b) == 10 {
				// Year 0000 stands for one left out, so a leap year judges 29 February.
				if _, err := time.Parse("2006-01-02", strings.Replace(b, "0000-", "2000-", 1)); err != nil {
					return "invalid_birthdate", "not a date in the calendar", nil
				}
			}
		}
	}
	if req.Zoneinfo != nil {
		if z := strings.TrimSpace(*req.Zoneinfo); z != "" && (len(z) > 64 || !zoneinfoForm.MatchString(z)) {
			return "invalid_zoneinfo", "a time zone database name, such as Europe/Paris", nil
		}
	}
	if req.PhoneNumber != nil {
		if p := strings.TrimSpace(*req.PhoneNumber); p != "" && !phoneForm.MatchString(p) {
			return "invalid_phone_number", "an E.164 number, such as +15555550100, optionally with ;ext=", nil
		}
	}
	if req.Address != nil {
		var a tokens.Address
		dec := json.NewDecoder(bytes.NewReader(req.Address))
		dec.DisallowUnknownFields()
		if string(bytes.TrimSpace(req.Address)) != "null" {
			if err := dec.Decode(&a); err != nil {
				return "invalid_address", "an object with any of formatted, street_address, locality, " +
					"region, postal_code and country, each a string", nil
			}
		}
		a = tokens.Address{Formatted: strings.TrimSpace(a.Formatted), StreetAddress: strings.TrimSpace(a.StreetAddress),
			Locality: strings.TrimSpace(a.Locality), Region: strings.TrimSpace(a.Region),
			PostalCode: strings.TrimSpace(a.PostalCode), Country: strings.TrimSpace(a.Country)}
		stored := ""
		if a != (tokens.Address{}) {
			b, err := json.Marshal(a)
			if err != nil {
				return "invalid_address", err.Error(), nil
			}
			stored = string(b)
		}
		address = &stored
	}
	return "", "", address
}

// setsStandardClaims reports whether the request sets any of them.
func (req patchUserRequest) setsStandardClaims() bool {
	return req.MiddleName != nil || req.Nickname != nil || req.Profile != nil || req.Picture != nil ||
		req.Website != nil || req.Gender != nil || req.Birthdate != nil || req.Zoneinfo != nil ||
		req.PhoneNumber != nil || req.PhoneNumberVerified != nil || req.Address != nil
}

// nullableTrimmed maps an absent or blank field to SQL NULL.
//
// The empty string is not a usable value for either identifier: the uniqueness
// indexes are partial (`WHERE email IS NOT NULL`), so two accounts each holding
// "" would collide on an index whose entire purpose is to let them both hold
// nothing.
func nullableTrimmed(v *string) any {
	if v == nil {
		return nil
	}
	if trimmed := strings.TrimSpace(*v); trimmed != "" {
		return trimmed
	}
	return nil
}

func (s *Server) patchUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	userID := r.PathValue("userID")

	var req patchUserRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	if req.Active == nil && req.Password == nil && req.RequirePasswordChange == nil &&
		req.Email == nil && req.Username == nil && req.DisplayName == nil &&
		req.GivenName == nil && req.Surname == nil && req.Locale == nil && req.PosixUID == nil &&
		!req.setsStandardClaims() {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "nothing_to_change", "detail": "no supported field present",
		})
		return
	}
	claimProblem, claimDetail, address := req.standardClaimsProblem()
	if claimProblem != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": claimProblem, "detail": claimDetail})
		return
	}
	if req.PosixUID != nil && !store.PosixIDAssignable(*req.PosixUID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_posix_id", "detail": store.PosixIDRule})
		return
	}
	// Validated before the transaction opens, so a malformed address is a 400
	// that never took a row lock.
	if req.Email != nil && strings.TrimSpace(*req.Email) != "" {
		if _, err := mail.ParseAddress(strings.TrimSpace(*req.Email)); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "invalid_email", "detail": "not a usable address",
			})
			return
		}
	}
	if req.Password != nil {
		// The policy reads the person's address and their past passwords, and says when
		// the new one is built on either: so only for a token that may act on them. Checked
		// again inside the write, which answers a person who does not exist.
		var owner string
		switch err := s.db.QueryRow(ctx, `SELECT org_id::text FROM core.users WHERE id = $1::uuid`, userID).Scan(&owner); {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			s.log.Error("finding the person's organisation", "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
			return
		default:
			if err := requireOrg(ctx, owner); err != nil {
				writeCrossOrg(w, err)
				return
			}
		}
		previous, perr := store.RecentPasswordHashes(ctx, s.db, userID, s.pwPolicy.HistoryDepth)
		if perr != nil {
			s.log.Error("reading password history", "err", perr)
		}
		identity, _ := store.EmailForUser(ctx, s.db, userID)
		if _, err := s.pwPolicy.Check(ctx, *req.Password, identity, previous, s.hasher); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}

	pre, preOK := s.readPrecondition(w, r)
	if !preOK {
		return
	}

	// Hashed before the write takes the configuration version, as at create.
	var newHash string
	if req.Password != nil {
		var herr error
		if newHash, herr = s.hasher.Hash(ctx, *req.Password); herr != nil {
			s.log.Error("hashing the password", "err", herr)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable"})
			return
		}
	}

	var orgID string
	var sessionsEnded int
	var approved, moved bool
	version, err := s.mutateIf(ctx, pre, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx,
			`SELECT org_id::text FROM core.users WHERE id = $1::uuid`, userID).Scan(&orgID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errNotFound
			}
			return err
		}
		if err := requireOrg(ctx, orgID); err != nil {
			return err
		}

		if req.Active != nil {
			// Activating a self-sign-up that waits for approval approves it,
			// and tells the person, as the sign-up page said it would.
			if *req.Active {
				var err error
				if approved, err = store.ApproveUser(ctx, tx, userID); err != nil {
					return err
				}
			}
			status := "active"
			if !*req.Active {
				status = "deactivated"
			}
			if _, err := tx.Exec(ctx,
				`UPDATE core.users SET status = $2, updated_at = now() WHERE id = $1::uuid`,
				userID, status); err != nil {
				return err
			}

			// THE part that is usually missed. Setting a status flag does not sign
			// anyone out: their cookie keeps working until it expires, so a
			// "deactivated" account can keep using every application it was signed
			// in to. Termination goes through the single path so relying parties
			// are told as well.
			if !*req.Active {
				term, err := store.TerminateSessions(ctx, tx, "", userID, store.ReasonUserDeactivated)
				if err != nil {
					return fmt.Errorf("ending sessions for the deactivated user: %w", err)
				}
				if term != nil {
					sessionsEnded = term.Sessions
				}
			}
		}

		// CHANGING THE ADDRESS CLEARS ITS VERIFIED MARK. Always, and there is no
		// request field to opt out.
		//
		// `email_verified_at` is what makes this server emit `email_verified:
		// true` in an ID token and from /userinfo (see httpapi/userinfo.go).
		// Relying parties key accounts on a verified address precisely because
		// an unverified one is worthless for that -- so leaving the mark in
		// place while the address underneath it changes means this server
		// asserts, with a signature, that somebody owns an address nobody
		// checked.
		//
		// That turns `users:write` into account takeover at every relying party
		// downstream: set the address to one the attacker controls, keep the
		// verified mark, and the next sign-in merges onto their account. The
		// scope is meant to administer users, not to mint verified ownership of
		// arbitrary addresses.
		//
		// Re-verification is a separate flow with its own proof. This only
		// declines to lie in the meantime.
		// ONE STATEMENT for both identifiers, and that is a correctness
		// requirement rather than a tidiness one.
		//
		// `CHECK (username IS NOT NULL OR email IS NOT NULL)` is evaluated per
		// statement. Two UPDATEs mean the row passes through an intermediate
		// state, so a caller swapping identifiers -- setting a username and
		// clearing the address in the same request, which is exactly what
		// "switch this account from email to username" looks like -- is refused
		// on the first statement for a state the finished request would never
		// have left behind. Setting both together lets the constraint judge the
		// end state, which is the only state that exists once the transaction
		// commits.
		//
		// Found by a test, not by reading: the version with two UPDATEs passed
		// every single-field case and failed the first combined one.
		// The address before the change, so the holder is told there too: if the
		// change was not theirs, the old address is the one they still read.
		var oldEmail string
		if req.Email != nil {
			if err := tx.QueryRow(ctx, `SELECT COALESCE(email, '') FROM core.users WHERE id = $1::uuid`,
				userID).Scan(&oldEmail); err != nil {
				return err
			}
			// Moved, compared as the unique index compares addresses. The
			// address sent back as it is moves nothing, and once cleared the
			// mark here, so whatever wrote a whole user back -- a form, an
			// apply -- unverified a confirmed address.
			moved = !strings.EqualFold(oldEmail, strings.TrimSpace(*req.Email))
		}
		if req.Email != nil || req.Username != nil {
			if _, err := tx.Exec(ctx, `
				UPDATE core.users SET
					email             = CASE WHEN $2 THEN $3 ELSE email END,
					-- Cleared only when the address itself moves, so an
					-- unrelated username change does not silently unverify a
					-- confirmed address.
					email_verified_at = CASE WHEN $6 THEN NULL ELSE email_verified_at END,
					username          = CASE WHEN $4 THEN $5 ELSE username END,
					updated_at        = now()
				WHERE id = $1::uuid`,
				userID,
				req.Email != nil, nullableTrimmed(req.Email),
				req.Username != nil, nullableTrimmed(req.Username), moved,
			); err != nil {
				return err
			}
		}

		if req.PosixUID != nil {
			if _, err := tx.Exec(ctx, `UPDATE core.users SET posix_uid = $2, updated_at = now() WHERE id = $1::uuid`,
				userID, *req.PosixUID); err != nil {
				return err
			}
		}

		// Display fields. No uniqueness, no authentication meaning: two people
		// may share a name, and none of these is ever a login identifier. Each
		// statement is written out whole, so no column name is ever built at run
		// time and every write is where a reader, or the write-path test, finds it.
		for _, f := range []struct {
			statement string
			value     *string
		}{
			{`UPDATE core.users SET display_name = $2, updated_at = now() WHERE id = $1::uuid`, req.DisplayName},
			{`UPDATE core.users SET given_name = $2, updated_at = now() WHERE id = $1::uuid`, req.GivenName},
			{`UPDATE core.users SET surname = $2, updated_at = now() WHERE id = $1::uuid`, req.Surname},
			{`UPDATE core.users SET locale = $2, updated_at = now() WHERE id = $1::uuid`, req.Locale},
			{`UPDATE core.users SET middle_name = $2, updated_at = now() WHERE id = $1::uuid`, req.MiddleName},
			{`UPDATE core.users SET nickname = $2, updated_at = now() WHERE id = $1::uuid`, req.Nickname},
			{`UPDATE core.users SET profile_url = $2, updated_at = now() WHERE id = $1::uuid`, req.Profile},
			{`UPDATE core.users SET picture_url = $2, updated_at = now() WHERE id = $1::uuid`, req.Picture},
			{`UPDATE core.users SET website_url = $2, updated_at = now() WHERE id = $1::uuid`, req.Website},
			{`UPDATE core.users SET gender = $2, updated_at = now() WHERE id = $1::uuid`, req.Gender},
			{`UPDATE core.users SET birthdate = $2, updated_at = now() WHERE id = $1::uuid`, req.Birthdate},
			{`UPDATE core.users SET zoneinfo = $2, updated_at = now() WHERE id = $1::uuid`, req.Zoneinfo},
		} {
			if f.value == nil {
				continue
			}
			trimmed := strings.TrimSpace(*f.value)
			var value any
			if trimmed != "" {
				value = trimmed
			}
			if _, err := tx.Exec(ctx, f.statement, userID, value); err != nil {
				return err
			}
		}

		// A number that moves loses its verified mark, as an address does, unless
		// the same request gives the administrator's word for the new one.
		if req.PhoneNumber != nil || req.PhoneNumberVerified != nil {
			if _, err := tx.Exec(ctx, `
				UPDATE core.users SET
					phone_number = CASE WHEN $2 THEN $3 ELSE phone_number END,
					-- Every right-hand side reads the row as it was, so this compares
					-- the old number with the new one whatever the order.
					phone_number_verified_at = CASE
						WHEN $4 THEN CASE WHEN $5 THEN now() END
						WHEN $2 AND $3::text IS DISTINCT FROM phone_number THEN NULL
						ELSE phone_number_verified_at END,
					updated_at = now()
				WHERE id = $1::uuid`,
				userID, req.PhoneNumber != nil, nullableTrimmed(req.PhoneNumber),
				req.PhoneNumberVerified != nil, req.PhoneNumberVerified != nil && *req.PhoneNumberVerified,
			); err != nil {
				return err
			}
		}
		if address != nil {
			var value any
			if *address != "" {
				value = *address
			}
			if _, err := tx.Exec(ctx, `UPDATE core.users SET address = $2::jsonb, updated_at = now()
				WHERE id = $1::uuid`, userID, value); err != nil {
				return err
			}
		}

		if req.Password != nil {
			// Recorded BEFORE it is replaced -- afterwards would file the new
			// password as a previous one and refuse it at the next change.
			if s.pwPolicy.HistoryDepth > 0 {
				if rerr := store.RetirePassword(ctx, tx, userID, orgID); rerr != nil {
					s.log.Error("recording the retired password", "err", rerr)
				}
			}
			var replaced bool
			if err := tx.QueryRow(ctx, `
				INSERT INTO core.password_credentials (user_id, org_id, hash, algorithm, is_current)
				VALUES ($1::uuid, $2::uuid, $3, $4, true)
				ON CONFLICT (user_id) DO UPDATE SET
					hash = EXCLUDED.hash, algorithm = EXCLUDED.algorithm, is_current = true,
					failed_attempts = 0, throttled_until = NULL, updated_at = now(),
					-- Cleared with the password they belonged to. A stale
					-- must_change would ask the user to replace a password an
					-- administrator has just deliberately set for them.
					must_change = false, must_change_reason = NULL,
					last_breach_check = NULL
				RETURNING xmax <> 0`,
				userID, orgID, newHash, passwords.AlgorithmOf(newHash)).Scan(&replaced); err != nil {
				return err
			}
			if err := store.QueueCredentialChange(ctx, tx, userID, store.CredentialPassword,
				store.ChangeOf(replaced), "admin"); err != nil {
				return err
			}
			// An administrator setting a password is a credential change, and every
			// existing session predates it. Ending them is the difference between
			// "the password changed" and "the account is under control again".
			term, err := store.TerminateSessions(ctx, tx, "", userID, store.ReasonPasswordChange)
			if err != nil {
				return fmt.Errorf("ending sessions after a password change: %w", err)
			}
			if term != nil {
				sessionsEnded += term.Sessions
			}
		}
		// AFTER the password write, which clears the flag: an administrator
		// setting a temporary password and requiring it be changed must end up
		// with the flag set, and the two orders give opposite answers.
		if req.RequirePasswordChange != nil && *req.RequirePasswordChange {
			// A message KEY, not a sentence: this is written now and rendered on
			// a page that may be in another language later. See
			// httpapi.renderChangeReason.
			if err := store.RequirePasswordChange(ctx, tx, userID,
				"reason.administrator"); err != nil {
				return fmt.Errorf("requiring a password change: %w", err)
			}
		}

		// The holder hears of a password or address an administrator changed,
		// queued with the change so it goes out exactly when the change commits.
		if req.Password != nil {
			if err := store.EnqueueAccountNotice(ctx, tx, store.AccountNotice{UserID: userID,
				Notice: store.NoticePasswordSet}); err != nil {
				return err
			}
		}
		if req.Email != nil && oldEmail != "" && !strings.EqualFold(oldEmail, strings.TrimSpace(*req.Email)) {
			if err := store.EnqueueAccountNotice(ctx, tx, store.AccountNotice{UserID: userID,
				Notice: store.NoticeEmailChanged, OldAddress: oldEmail}); err != nil {
				return err
			}
		}

		return audit.Write(ctx, tx, audit.Event{
			Type: "admin.user_updated", AdminTokenID: TokenIDFrom(ctx), OrgID: orgID, SubjectID: userID,
			// WHICH fields moved, never their values. An audit trail that
			// recorded the new address would put the personal data straight
			// back into the append-only table the package rule keeps it out of
			// -- and `email_verified_cleared` is the one an investigation
			// actually needs, because it says the account stopped asserting a
			// verified address and when.
			Detail: map[string]any{
				"active_set":             req.Active != nil,
				"approved":               approved,
				"password_set":           req.Password != nil,
				"must_change":            req.RequirePasswordChange != nil && *req.RequirePasswordChange,
				"sessions_ended":         sessionsEnded,
				"email_set":              req.Email != nil,
				"email_verified_cleared": moved,
				"username_set":           req.Username != nil,
				"display_name_set":       req.DisplayName != nil,
				"given_name_set":         req.GivenName != nil,
				"surname_set":            req.Surname != nil,
				"locale_set":             req.Locale != nil,
				"posix_uid_set":          req.PosixUID != nil,
				"middle_name_set":        req.MiddleName != nil,
				"nickname_set":           req.Nickname != nil,
				"profile_set":            req.Profile != nil,
				"picture_set":            req.Picture != nil,
				"website_set":            req.Website != nil,
				"gender_set":             req.Gender != nil,
				"birthdate_set":          req.Birthdate != nil,
				"zoneinfo_set":           req.Zoneinfo != nil,
				"phone_number_set":       req.PhoneNumber != nil,
				"phone_verified_set":     req.PhoneNumberVerified != nil,
				"address_set":            req.Address != nil,
			},
		})
	})

	switch {
	case err != nil && writePreconditionFailure(w, err):
		return
	case errors.Is(err, errCrossOrg):
		writeCrossOrg(w, err)
		return
	case errors.Is(err, errNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user_not_found"})
		return
	// A taken address is the caller's mistake, not this server's fault. Without
	// this it is a 500, which tells an operator to open an incident about a
	// working uniqueness constraint.
	case err != nil && strings.Contains(err.Error(), "users_org_email_key"),
		err != nil && strings.Contains(err.Error(), "users_org_username_key"):
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": "already_exists", "detail": "that email or username is taken in this organisation",
		})
		return
	case err != nil && strings.Contains(err.Error(), "users_posix_uid"):
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": "already_exists", "detail": "another person in this organisation has that POSIX number",
		})
		return
	// `CHECK (username IS NOT NULL OR email IS NOT NULL)`. Clearing the last
	// identifier would leave an account nobody can sign in to and no
	// administrator can search for -- reachable only by its uuid. The database
	// refuses it; without this case the caller is told "server_error" and left
	// to guess, when the truthful answer is that the request was impossible.
	// The locale column's shape constraint: a typo, and saying so costs
	// nothing.
	case err != nil && strings.Contains(err.Error(), "users_locale_is_a_tag"):
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "invalid_locale", "detail": "not a BCP 47 language tag, such as en, de or pt-BR",
		})
		return
	case err != nil && strings.Contains(err.Error(), "users_has_an_identifier"):
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "no_identifier_left",
			"detail": "a user must keep an email or a username; clearing both " +
				"would leave an account that cannot sign in and cannot be found",
		})
		return
	case err != nil:
		s.log.Error("patching user", "user_id", userID, "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	setETag(w, version)

	s.log.Info("user updated", "user_id", userID, "sessions_ended", sessionsEnded,
		"config_version", version)
	writeJSON(w, http.StatusOK, map[string]any{
		"id": userID, "sessions_ended": sessionsEnded, "config_version": version,
	})
}

// deleteUser removes a person and everything they hold.
//
// # Sessions are TERMINATED before the row goes, not cascaded away
//
// This is the whole difficulty of the operation and it is invisible if you only
// read the schema. Forty foreign keys point at core.users and every one is
// CASCADE or SET NULL, so `DELETE FROM core.users` succeeds on its own and
// takes the sessions with it. It also tells nobody.
//
// A session row disappearing is not a logout. The applications the person
// reached hold their own sessions, and they find out only because this server
// sends a back-channel logout notice to each. Cascading the rows away destroys
// the list of who to notify before anything is notified, so the person stays
// signed in to every relying party they had reached -- with the account they
// were signed in as no longer existing -- until each application's own session
// expires on its own schedule.
//
// So store.TerminateSessions runs FIRST, inside the same transaction: it
// snapshots the relying parties, queues a notice for each, and only then does
// the DELETE remove what it snapshotted. Both commit together, so there is no
// state where the notices are queued and the user survives, or the user is gone
// and the notices were never raised.
//
// store.ReasonUserDeleted rather than ReasonAdminRevoke, because the reason
// reaches the notice and "your account was deleted" and "an administrator ended
// your session" are different events to the receiving application.
//
// # Real deletion (ADR-005)
//
// No `deleted_at`. A soft delete means every hot-path query must remember `AND
// deleted_at IS NULL`, and forgetting once authenticates somebody who was
// deleted. Deactivation already exists for the reversible case and is a
// different operation with a different verb.
//
// core.audit_events has NO foreign key to core.users, so the trail describing
// what this person did outlives them. That is deliberate and it is the reason
// deletion can be real: erasing the account does not erase the record.
//
// Erasure of personal data is a separate operation, POST
// /admin/subjects/{id}/erase, because "remove this account" and "make this
// person unidentifiable in the record" are different requests and conflating
// them means one of the two is always wrong.
func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	userID := r.PathValue("userID")
	pre, ok := s.readPrecondition(w, r)
	if !ok {
		return
	}

	var ended, notified, families int
	version, err := s.mutateIf(ctx, pre, func(tx pgx.Tx) error {
		var orgID string
		if err := tx.QueryRow(ctx,
			`SELECT org_id::text FROM core.users WHERE id = $1::uuid`, userID).Scan(&orgID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errNotFound
			}
			return err
		}
		if err := requireOrg(ctx, orgID); err != nil {
			return err
		}

		// Counted before the sessions end, since ending them revokes the
		// families minted under them, and before the cascade. "How much did
		// this revoke" is asked afterwards, by which time the rows are gone.
		if err := tx.QueryRow(ctx, liveFamilies+` AND f.user_id = $1::uuid`,
			userID).Scan(&families); err != nil {
			return err
		}

		term, err := store.TerminateSessions(ctx, tx, "", userID, store.ReasonUserDeleted)
		if err != nil {
			return err
		}
		if term != nil {
			ended, notified = term.Sessions, term.Notices
		}

		if _, err := tx.Exec(ctx,
			`DELETE FROM core.users WHERE id = $1::uuid`, userID); err != nil {
			return err
		}
		return audit.Write(ctx, tx, audit.Event{
			Type: "admin.user_deleted", AdminTokenID: TokenIDFrom(ctx),
			OrgID: orgID, SubjectID: userID,
			Detail: map[string]any{
				"sessions_ended":           ended,
				"notices_queued":           notified,
				"refresh_families_revoked": families,
			},
		})
	})

	switch {
	case err != nil && writePreconditionFailure(w, err):
		return
	case errors.Is(err, errCrossOrg):
		writeCrossOrg(w, err)
		return
	case errors.Is(err, errNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user_not_found"})
		return
	case err != nil:
		s.log.Error("deleting a user", "user_id", userID, "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	setETag(w, version)
	s.log.Warn("user deleted", "user_id", userID, "sessions_ended", ended,
		"refresh_families_revoked", families, "config_version", version)
	writeJSON(w, http.StatusOK, map[string]any{
		"id": userID, "sessions_ended": ended, "notices_queued": notified,
		"refresh_families_revoked": families, "config_version": version,
	})
}
