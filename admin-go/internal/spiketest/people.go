package spiketest

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// The Admin API's routes about people, as the Users screen calls them, each checking what
// engine/internal/adminapi checks, in its order and in its words: users.go (create, patch),
// factors.go, passkeylink.go, erasure.go and export.go.
//
// Left out, as no console test reaches them: the privileged-target check (a person who may
// impersonate others or holds an administrative role), the reach of a role delegated over
// groups (the console finds a person through the same narrowing first), the approval an
// organisation may require before an erasure, the password policy's strength score and
// history, and the notices the engine queues. A person's sessions are ended as the
// engine's TerminateSessions marks them, with its reasons.

// Reads lists the reads the console asked of the Admin API, in order.
func (e *Engine) Reads() []Write {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]Write(nil), e.reads...)
}

// reading is recorded for a read: kept in Reads, not Writes.
func (e *Engine) reading(h func(http.ResponseWriter, *http.Request, Person, bool)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := e.bearer(r)
		s := &answered{ResponseWriter: w, code: http.StatusOK}
		e.serve(h, s, r, p, ok)
		e.mu.Lock()
		e.reads = append(e.reads, Write{
			Method: r.Method, Path: r.URL.EscapedPath(), IfMatch: r.Header.Get("If-Match"),
			Operator: r.Header.Get("Signari-Operator"), Person: p.ID, Status: s.code,
		})
		e.mu.Unlock()
	}
}

// bearer is the person whose token the request carries, and whether the engine still
// takes it.
func (e *Engine) bearer(r *http.Request) (Person, bool) {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if e.AdminToken != "" && token == e.AdminToken {
		// The deployment's token: no person, every scope, every organisation.
		return Person{Kind: "break_glass", All: true}, true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	person, known := e.access[token]
	p, admitted := e.people[person]
	return p, known && admitted && !e.ended[person]
}

// outsideOrg is the engine's refusal of a record in another organisation than the token's.
func outsideOrg(w http.ResponseWriter, p Person) {
	writeJSON(w, http.StatusForbidden, map[string]string{"error": "outside_token_organisation",
		"detail": "outside this token's organisation: this token may only act on organisation " + p.OrgID})
}

// reaches is the engine's requireOrg: a token of no organisation reaches every one.
func reaches(p Person, org string) bool { return p.OrgID == "" || strings.EqualFold(p.OrgID, org) }

// canonical is the engine's canonicalIDs, for the path value name. It answers the request
// itself when it refuses.
func canonical(w http.ResponseWriter, r *http.Request, name string) bool {
	if canonicalUUID.MatchString(r.PathValue(name)) {
		return true
	}
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request",
		"detail": name + " must be a uuid in its canonical form, lower case 8-4-4-4-12"})
	return false
}

// PasswordTooShort is the engine's refusal of a password under its default fifteen
// characters.
const PasswordTooShort = "passwords must be at least 15 characters. A passphrase of a few unrelated words is easier to remember and far harder to guess than a short one with symbols in it"

// passwordRefusal is what the engine's password policy says of password for the person
// whose address is identity, or nothing: its default length, and an address built into it.
func passwordRefusal(password, identity string) string {
	if utf8.RuneCountInString(password) < 15 {
		return PasswordTooShort
	}
	local, _, _ := strings.Cut(identity, "@")
	if utf8.RuneCountInString(local) >= 4 && strings.Contains(strings.ToLower(password), strings.ToLower(local)) {
		return "that password contains your username, which makes it guessable by anyone who knows who you are"
	}
	return ""
}

// terminate ends the person's live sessions for reason, as TerminateSessions does, and
// says how many.
func terminate(r *http.Request, tx *sql.Tx, user, reason string) (int64, error) {
	res, err := tx.ExecContext(r.Context(), `update core.sessions set revoked_at = now(), revocation_reason = $2
		where user_id = $1::uuid and revoked_at is null`, user, reason)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// person is the person the path names, found under the version's lock: their organisation,
// which must be the token's (403), their status and address; missing, the engine's code for
// none (404). It answers the request itself when it refuses.
func person(w http.ResponseWriter, r *http.Request, tx *sql.Tx, p Person, id, missing string) (status, email string, ok bool) {
	var org string
	var address sql.NullString
	err := tx.QueryRowContext(r.Context(), `select org_id::text, status, email from core.users where id = $1::uuid`, id).
		Scan(&org, &status, &address)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": missing})
		return "", "", false
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return "", "", false
	case !reaches(p, org):
		outsideOrg(w, p)
		return "", "", false
	}
	return status, address.String, true
}

func serverError(w http.ResponseWriter) {
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
}

// createUser is POST /admin/users: the scope, then the body, the organisation (named, and
// the token's), a role delegated over groups refused, an address or a username, the address,
// the password's policy, then the precondition under the version's lock, then the
// organisation's existence, as the real engine's createUser takes them, in that order. A
// taken address or username is a conflict.
func (e *Engine) createUser(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	if !e.allowed(w, p, ok, "users:write") {
		return
	}
	var req struct {
		OrgID    string `json:"org_id"`
		Email    string `json:"email"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	req.Email, req.Username = strings.ToLower(strings.TrimSpace(req.Email)), strings.TrimSpace(req.Username)
	refuse := func(status int, code, detail string) {
		writeJSON(w, status, map[string]string{"error": code, "detail": detail})
	}
	switch {
	case req.OrgID == "":
		refuse(http.StatusBadRequest, "org_id_required",
			"a user must belong to an organisation; without one, row-level security would make them invisible to every console")
		return
	case !reaches(p, req.OrgID):
		outsideOrg(w, p)
		return
	case len(p.Delegated["users:write"]) > 0:
		refuse(http.StatusForbidden, "outside_token_organisation", "outside this token's organisation: a role delegated "+
			"over groups adds people by invitation into its own groups, so that it reaches who it adds")
		return
	case req.Email == "" && req.Username == "":
		refuse(http.StatusBadRequest, "identifier_required", "email or username is required")
		return
	}
	if req.Email != "" {
		if _, err := mail.ParseAddress(req.Email); err != nil {
			refuse(http.StatusBadRequest, "invalid_email", err.Error())
			return
		}
	}
	if req.Password != "" {
		if says := passwordRefusal(req.Password, req.Email); says != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": says})
			return
		}
	}
	tx := e.begin(w, r, p, ok, "users:write")
	if tx == nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	if !namedOrg(w, r, tx, p, req.OrgID) {
		return
	}
	handle := make([]byte, 64)
	if _, err := rand.Read(handle); err != nil {
		serverError(w)
		return
	}
	var id string
	err := tx.QueryRowContext(r.Context(), `insert into core.users (org_id, email, username, user_handle, status)
		values ($1::uuid, nullif($2, ''), nullif($3, ''), $4, 'active') returning id::text`,
		req.OrgID, req.Email, req.Username, handle).Scan(&id)
	switch {
	case err != nil && (strings.Contains(err.Error(), "users_org_email_key") || strings.Contains(err.Error(), "users_org_username_key")):
		refuse(http.StatusConflict, "already_exists", "that email or username is taken in this organisation")
		return
	case err != nil:
		serverError(w)
		return
	}
	if req.Password != "" {
		if _, err := tx.ExecContext(r.Context(), `insert into core.password_credentials (user_id, org_id, hash, algorithm, is_current)
			values ($1::uuid, $2::uuid, $3, 'argon2id', true)`, id, req.OrgID, SecretHash(req.Password)); err != nil {
			serverError(w)
			return
		}
	}
	version, committed := commit(w, r, tx)
	if !committed {
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "config_version": version})
}

// patchUser is PATCH /admin/users/{userID}, for active and password: the scope, the id,
// then the body, then for a password the person's organisation and the policy against
// their address, then the precondition under the version's lock, then the person (404,
// 403), as the real engine's patchUser takes them, in that order. Making a person active
// approves a pending one; stopping one ends their sessions, and so does a new password.
func (e *Engine) patchUser(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	if !e.allowed(w, p, ok, "users:write") || !canonical(w, r, "userID") {
		return
	}
	id := r.PathValue("userID")
	var req struct {
		Active   *bool   `json:"active"`
		Password *string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	if req.Active == nil && req.Password == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "nothing_to_change", "detail": "no supported field present"})
		return
	}
	if req.Password != nil {
		var org string
		var identity sql.NullString
		err := e.db.QueryRowContext(r.Context(), `select org_id::text, email from core.users where id = $1::uuid`, id).Scan(&org, &identity)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			serverError(w)
			return
		case !reaches(p, org):
			outsideOrg(w, p)
			return
		}
		if says := passwordRefusal(*req.Password, identity.String); says != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": says})
			return
		}
	}
	tx := e.begin(w, r, p, ok, "users:write")
	if tx == nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	if _, _, found := person(w, r, tx, p, id, "user_not_found"); !found {
		return
	}
	var ended int64
	if req.Active != nil {
		status, reason := "active", ""
		if !*req.Active {
			status, reason = "deactivated", "user_deactivated"
		}
		if _, err := tx.ExecContext(r.Context(), `update core.users set status = $2, updated_at = now() where id = $1::uuid`, id, status); err != nil {
			serverError(w)
			return
		}
		if reason != "" {
			n, err := terminate(r, tx, id, reason)
			if err != nil {
				serverError(w)
				return
			}
			ended += n
		}
	}
	if req.Password != nil {
		if _, err := tx.ExecContext(r.Context(), `insert into core.password_credentials (user_id, org_id, hash, algorithm, is_current)
			select id, org_id, $2, 'argon2id', true from core.users where id = $1::uuid
			on conflict (user_id) do update set hash = excluded.hash, algorithm = excluded.algorithm, is_current = true, updated_at = now()`,
			id, SecretHash(*req.Password)); err != nil {
			serverError(w)
			return
		}
		n, err := terminate(r, tx, id, "password_change")
		if err != nil {
			serverError(w)
			return
		}
		ended += n
	}
	version, committed := commit(w, r, tx)
	if !committed {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "sessions_ended": ended, "config_version": version})
}

// userFactors is GET /admin/users/{userID}/factors: the scope (users:write holds users:read),
// the id, then the person (404, 403), as the real engine's listFactors takes them; then
// what each sign-in method is, never what it holds, in the engine's order, and the recovery
// codes counted. A kind whose table cannot be read is left out, as the engine leaves it.
func (e *Engine) userFactors(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	scope := "users:read"
	if p.holds("users:write") {
		scope = "users:write"
	}
	if !e.allowed(w, p, ok, scope) || !canonical(w, r, "userID") {
		return
	}
	id := r.PathValue("userID")
	tx, err := e.db.BeginTx(r.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		serverError(w)
		return
	}
	defer func() { _ = tx.Rollback() }()
	if _, _, found := person(w, r, tx, p, id, "user_not_found"); !found {
		return
	}
	factors := []map[string]any{}
	add := func(query, kind string, withID bool) {
		rows, err := tx.QueryContext(r.Context(), query, id)
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var fid, label string
			var confirmed, disabled bool
			if err := rows.Scan(&fid, &label, &confirmed, &disabled); err != nil {
				return
			}
			f := map[string]any{"type": kind, "confirmed": confirmed}
			if withID {
				f["id"] = fid
			}
			if label != "" {
				f["label"] = label
			}
			if disabled {
				f["disabled"] = true
			}
			factors = append(factors, f)
		}
	}
	add(`select '', '', confirmed_at is not null, disabled_at is not null from core.totp_credentials where user_id = $1::uuid`, "totp", false)
	add(`select id::text, coalesce(friendly_name, ''), true, false from core.webauthn_credentials where user_id = $1::uuid order by created_at`, "webauthn", true)
	add(`select '', '', verified_at is not null, false from core.email_otp_credentials where user_id = $1::uuid`, "email_otp", false)
	add(`select '', '', verified_at is not null, false from core.sms_otp_credentials where user_id = $1::uuid`, "sms_otp", false)
	add(`select '', '', true, false from core.duo_enrollments where user_id = $1::uuid`, "duo", false)
	var unused int64
	var off bool
	_ = tx.QueryRowContext(r.Context(), `select count(*) from core.recovery_codes where user_id = $1::uuid and used_at is null`, id).Scan(&unused)
	_ = tx.QueryRowContext(r.Context(), `select exists (select 1 from core.recovery_code_failures where user_id = $1::uuid and disabled_at is not null)`, id).Scan(&off)
	writeJSON(w, http.StatusOK, map[string]any{"user_id": id, "factors": factors, "recovery_codes_unused": unused,
		"recovery_codes_disabled": off, "has_second_factor": len(factors) > 0})
}

// factorTables are where each kind of sign-in method is kept, by the person's id.
var factorTables = map[string]string{
	"totp": "core.totp_credentials", "email_otp": "core.email_otp_credentials", "sms_otp": "core.sms_otp_credentials",
	"duo": "core.duo_enrollments", "webauthn": "core.webauthn_credentials", "recovery": "core.recovery_codes",
}

// removeFactor is DELETE /admin/users/{userID}/factors/{kind}[/{factorID}]: the scope, the
// id, then the kind (one the engine knows, and a passkey named), then the precondition
// under the version's lock, then the person (404 factor_not_found, 403), then the method
// (404 when nothing was removed), as the real engine's removeFactor takes them, in that
// order. An id names one passkey or one recovery code; the other kinds are one per person,
// and an id given to them is not read. Every session the person holds is ended.
func (e *Engine) removeFactor(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	if !e.allowed(w, p, ok, "users:write") || !canonical(w, r, "userID") {
		return
	}
	id, kind, factor := r.PathValue("userID"), r.PathValue("kind"), r.PathValue("factorID")
	table, known := factorTables[kind]
	switch {
	case !known:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown_factor", "detail": "no factor of that kind exists"})
		return
	case kind == "webauthn" && factor == "":
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "factor_id_required",
			"detail": "a user may hold several of these, so the one to remove must be named"})
		return
	}
	tx := e.begin(w, r, p, ok, "users:write")
	if tx == nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	if _, _, found := person(w, r, tx, p, id, "factor_not_found"); !found {
		return
	}
	query, args := `delete from `+table+` where user_id = $1::uuid`, []any{id}
	if factor != "" && (kind == "webauthn" || kind == "recovery") {
		query, args = query+` and id = $2::uuid`, append(args, factor)
	}
	res, err := tx.ExecContext(r.Context(), query, args...)
	if err != nil {
		serverError(w)
		return
	}
	removed, _ := res.RowsAffected()
	if kind == "recovery" && factor == "" {
		if _, err := tx.ExecContext(r.Context(), `delete from core.recovery_code_failures where user_id = $1::uuid`, id); err != nil {
			serverError(w)
			return
		}
	}
	if removed == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "factor_not_found"})
		return
	}
	ended, err := terminate(r, tx, id, "mfa_reset")
	if err != nil {
		serverError(w)
		return
	}
	version, committed := commit(w, r, tx)
	if !committed {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user_id": id, "factor": kind, "removed": removed, "sessions_ended": ended,
		"notices_queued": 0, "config_version": version})
}

// passkeyLink is POST /admin/users/{userID}/passkey-link: the scope, the id, then the body
// (a lifetime from a minute to a week, or 0 for a day), then the precondition under the
// version's lock, then the person (404, 403), who must be active and have an address, as
// the real engine's sendPasskeyLink takes them, in that order. A new link ends the one
// before; its token is minted when the email is sent, so the answer never holds it.
func (e *Engine) passkeyLink(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	if !e.allowed(w, p, ok, "users:write") || !canonical(w, r, "userID") {
		return
	}
	id := r.PathValue("userID")
	var req struct {
		TTLSeconds int64 `json:"ttl_seconds"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
	if err == nil && len(body) > 0 {
		err = json.Unmarshal(body, &req)
	}
	switch {
	case err != nil:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_body", "detail": err.Error()})
		return
	case req.TTLSeconds != 0 && (req.TTLSeconds < 60 || req.TTLSeconds > 604800):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_ttl", "detail": "ttl_seconds is from 60 to 604800, or 0 for a day"})
		return
	}
	ttl := req.TTLSeconds
	if ttl == 0 {
		ttl = 86400
	}
	tx := e.begin(w, r, p, ok, "users:write")
	if tx == nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	status, email, found := person(w, r, tx, p, id, "user_not_found")
	switch {
	case !found:
		return
	case status != "active":
		writeJSON(w, http.StatusConflict, map[string]string{"error": "cannot_send_link", "detail": "the account is not active"})
		return
	case email == "":
		writeJSON(w, http.StatusConflict, map[string]string{"error": "cannot_send_link", "detail": "the account has no email address to send the link to"})
		return
	}
	if _, err := tx.ExecContext(r.Context(), `delete from core.passkey_links where user_id = $1::uuid and used_at is null`, id); err != nil {
		serverError(w)
		return
	}
	var link string
	var expires time.Time
	if err := tx.QueryRowContext(r.Context(), `insert into core.passkey_links (org_id, user_id, expires_at)
		select org_id, id, now() + $2::bigint * interval '1 second' from core.users where id = $1::uuid
		returning id::text, expires_at`, id, ttl).Scan(&link, &expires); err != nil {
		serverError(w)
		return
	}
	version, committed := commit(w, r, tx)
	if !committed {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user_id": id, "link_id": link, "expires_at": expires.UTC().Format(time.RFC3339),
		"config_version": version})
}

// erase is POST /admin/subjects/{subjectID}/erase: the scope, the id, then the body, which
// must repeat the id, then the person's organisation (the token's, 403), then the
// precondition under the version's lock, then the subject (already erased 409, unknown
// 404, active and not to be deactivated 409), as the real engine's eraseSubject takes them,
// in that order. Their key is shredded, or its absence recorded; their sessions end and
// their account goes. The subject_keys row stays, as the evidence the engine keeps.
func (e *Engine) erase(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	if !e.allowed(w, p, ok, "subjects:erase") || !canonical(w, r, "subjectID") {
		return
	}
	id := r.PathValue("subjectID")
	var req struct {
		Confirm    string `json:"confirm_subject_id"`
		Deactivate bool   `json:"deactivate"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
	switch {
	case err != nil || json.Unmarshal(body, &req) != nil:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	case req.Confirm == "":
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "confirmation_required",
			"detail": "erasure is permanent. Repeat the subject identifier in confirm_subject_id to proceed"})
		return
	case req.Confirm != id:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "confirmation_mismatch",
			"detail": "confirm_subject_id does not match the subject in the path, so this would have erased a different subject than the one confirmed"})
		return
	}
	var org string
	if err := e.db.QueryRowContext(r.Context(), `select org_id::text from core.users where id = $1::uuid`, id).Scan(&org); err != nil &&
		!errors.Is(err, sql.ErrNoRows) {
		serverError(w)
		return
	}
	if !reaches(p, org) {
		if org == "" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "outside_token_organisation",
				"detail": "outside this token's organisation: this token is scoped to one organisation, and the request does not name one"})
			return
		}
		outsideOrg(w, p)
		return
	}
	tx := e.begin(w, r, p, ok, "subjects:erase")
	if tx == nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	ctx := r.Context()
	var keyHeld, keyErased, account bool
	var status string
	if err := tx.QueryRowContext(ctx, `select exists (select 1 from core.subject_keys where subject_id = $1::uuid and erased_at is null),
		exists (select 1 from core.subject_keys where subject_id = $1::uuid and erased_at is not null)`, id).Scan(&keyHeld, &keyErased); err != nil {
		serverError(w)
		return
	}
	switch err := tx.QueryRowContext(ctx, `select status from core.users where id = $1::uuid`, id).Scan(&status); {
	case err == nil:
		account = true
	case !errors.Is(err, sql.ErrNoRows):
		serverError(w)
		return
	}
	switch {
	case keyErased:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "already_erased", "detail": "that subject was already erased; the earlier erasure stands"})
		return
	case !keyHeld && !account:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown_subject", "detail": "that identifier has neither a subject key nor an account"})
		return
	case status == "active" && !req.Deactivate:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "account_still_active",
			"detail": "erasing a person removes their account and signs them out everywhere; an active one is not ended by omission. Deactivate it first, or send deactivate: true"})
		return
	}
	query := `insert into core.subject_keys (subject_id, wrapped_dek, wrap_key_ref, erased_at) values ($1::uuid, null, 'none', now())`
	if keyHeld {
		query = `update core.subject_keys set wrapped_dek = null, erased_at = now() where subject_id = $1::uuid`
	}
	if _, err := tx.ExecContext(ctx, query, id); err != nil {
		serverError(w)
		return
	}
	var ended int64
	if account {
		if ended, err = terminate(r, tx, id, "user_deleted"); err != nil {
			serverError(w)
			return
		}
		if _, err := tx.ExecContext(ctx, `delete from core.users where id = $1::uuid`, id); err != nil {
			serverError(w)
			return
		}
	}
	version, committed := commit(w, r, tx)
	if !committed {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"subject_id": id, "erased": true, "deactivated": status == "active",
		"key_shredded": keyHeld, "account_deleted": account, "sessions_ended": ended, "notices_queued": 0,
		"totp_credentials": 0, "config_version": version})
}

// SubjectExport is the export document the stand-in answers for the person: its fields not
// in the order a decoder would write them back, and a number past what a float holds, so a
// console that decoded and encoded it again would not hand on the same bytes.
func SubjectExport(id, email string) string {
	address, _ := json.Marshal(email)
	return fmt.Sprintf(`{"subject_id":%q,"format":"signari-subject-export/1","exported_at":"2026-12-04T00:00:00Z",`+
		`"tables":{"users":[{"id":%q,"email":%s}],"sessions":[],`+
		`"audit_events":[{"id":9007199254740993,"detail":{}}]},"attributes":[],"withheld":{}}`+"\n",
		id, id, address)
}

// export is GET /admin/subjects/{subjectID}/export: the scope, the id, then the person's
// organisation (the token's, 403, a person not found included for a scoped token), then
// the subject (404), as the real engine's exportSubject takes them, in that order. The
// document is SubjectExport's, kept by nothing between.
func (e *Engine) export(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	if !e.allowed(w, p, ok, "subjects:export") || !canonical(w, r, "subjectID") {
		return
	}
	id := r.PathValue("subjectID")
	var org string
	var email sql.NullString
	err := e.db.QueryRowContext(r.Context(), `select org_id::text, email from core.users where id = $1::uuid`, id).Scan(&org, &email)
	switch {
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		serverError(w)
		return
	case !reaches(p, org) && org == "":
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "outside_token_organisation",
			"detail": "outside this token's organisation: this token is scoped to one organisation, and the request does not name one"})
		return
	case !reaches(p, org):
		outsideOrg(w, p)
		return
	case org == "":
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown_subject", "detail": "that identifier has neither a subject key nor an account"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, SubjectExport(id, email.String))
}

// random is n random bytes, for what the engine keeps of a secret it never shows.
func random(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// PlantAuthenticator gives the person a confirmed authenticator app, switched off after too
// many wrong codes when off.
func PlantAuthenticator(t testing.TB, m *sql.DB, org, person string, off bool) {
	t.Helper()
	if _, err := m.Exec(`insert into core.totp_credentials (user_id, org_id, secret_enc, confirmed_at, disabled_at)
		values ($1::uuid, $2::uuid, $3, now(), case when $4 then now() end)`, person, org, random(t, 32), off); err != nil {
		t.Fatalf("planting an authenticator app: %v", err)
	}
}

// PlantPasskey gives the person a passkey named name ("" for none), and returns its id.
func PlantPasskey(t testing.TB, m *sql.DB, org, person, name string) string {
	t.Helper()
	var id string
	if err := m.QueryRow(`insert into core.webauthn_credentials (user_id, org_id, credential_id, public_key, rp_id, friendly_name)
		values ($1::uuid, $2::uuid, $3, $4, 'localhost', nullif($5, '')) returning id::text`,
		person, org, random(t, 32), random(t, 77), name).Scan(&id); err != nil {
		t.Fatalf("planting a passkey: %v", err)
	}
	return id
}

// PlantRecoveryCodes gives the person n unused recovery codes.
func PlantRecoveryCodes(t testing.TB, m *sql.DB, org, person string, n int) {
	t.Helper()
	for range n {
		if _, err := m.Exec(`insert into core.recovery_codes (user_id, org_id, code_hash) values ($1::uuid, $2::uuid, $3)`,
			person, org, random(t, 32)); err != nil {
			t.Fatalf("planting a recovery code: %v", err)
		}
	}
}
