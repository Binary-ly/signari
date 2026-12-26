// Package audit writes the tamper-evident record of security decisions.
//
// The table has existed since the first migration and nothing has ever written
// to it. That is the worst of both worlds: the schema implies an audit trail
// exists, and during an incident there is nothing to read.
//
// Four design rules, each of which is a decision rather than a detail:
//
//  1. SUBJECT IDs ONLY, never an email address or an IP treated as identity.
//     An audit log outlives the account it describes, so putting the identifier
//     a person can ask you to erase into an append-only table means either
//     breaking the append-only property or refusing a lawful erasure request.
//     This rule is what actually protects erasure today, and it is load-bearing:
//     it is the ONLY thing keeping personal data out of this append-only table.
//
//  2. THE HASH CHAIN COVERS `detail`, WHICH IS PLAINTEXT.
//
//     This said the chain covered CIPHERTEXT, with personal detail in a
//     `detail_enc` column encrypted under the subject's key. Nothing ever wrote
//     or read that column, and migration 0165 dropped it. Nothing in this
//     table is encrypted, so anything personal written into `detail` would
//     survive a shred, and the safety of shredding rests on rule 1: enforced by
//     TestNoAuditRowNamesAPerson over the code that writes, and by
//     TestAnErasedPersonLeavesNoIdentifierInTheAuditTrail over the rows a
//     person's whole life through the admin API leaves.
//
//     Chaining over plaintext is correct given rule 1 -- the rows a shred
//     touches carry no personal content, so no link is invalidated.
//
//  3. WRITES JOIN THE CALLER'S TRANSACTION. An audit row that commits when the
//     decision it describes rolled back is a false record, and one that rolls
//     back when the decision committed is a missing one. Both are worse than no
//     log, so there is no fire-and-forget path here.
//
//  4. A FAILED AUDIT WRITE FAILS THE OPERATION. If we cannot record that a
//     session was created, we do not create it. This is the trade auditability
//     demands, and stating it plainly is better than discovering it during a
//     forensic review.
package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Event types. Constants rather than free strings so a typo is a compile error
// and the set is greppable -- an audit trail nobody can query is decoration.
//
// Not here, deliberately: an event per code issued or redeemed, per refresh,
// per client-credentials token. Constants for those were declared and written
// by nothing, and writing them would put the chain's advisory lock on
// the issuance of every token. What a token's life records is the decisions:
// sign-in, consent, a reused code or refresh token, a revocation.
const (
	EventLoginSucceeded = "login.succeeded"
	EventLoginFailed    = "login.failed"
	EventLogout         = "session.logout"
	EventCodeReused     = "oauth.code_reused"
	EventRefreshReused  = "oauth.refresh_reused"
	EventRefreshRetried = "oauth.refresh_retried"
	EventTokenRevoked   = "oauth.token_revoked"
	EventClientUpdated  = "admin.client_updated"
	EventKeyRotated     = "keys.rotated"
)

// Retention classes decide what survives an erasure request.
const (
	// Security events are kept on legitimate-interest grounds: sign-ins,
	// failures, revocations, anything an investigation needs.
	RetentionSecurity = "security"
	// Operational events are kept for running the system, not for investigating
	// people.
	RetentionOperational = "operational"
	// Profile events describe preferences and are erased on request.
	RetentionProfile = "profile"
)

// Event is one record. Every field is optional except Type, because the
// endpoints that most need auditing are exactly the ones where identity is not
// yet established -- a failed login has no subject by definition.
type Event struct {
	Type string
	// OrgID, SubjectID and ActorID are uuids as strings; empty means unknown.
	// ActorID differs from SubjectID when an administrator acts ON a user.
	OrgID     string
	SubjectID string
	ActorID   string
	ClientID  string
	// CorrelationID ties every record from one request together and is the short
	// code shown to the user on an error page.
	CorrelationID string
	Retention     string
	// AdminTokenID names the admin API credential that caused this change, when
	// one did. Empty for actions taken by a user, by the engine itself, or
	// through the break-glass environment token, which has no row to point at.
	AdminTokenID string
	// Detail is NON-personal context: reason codes, counts, scope names. Nothing
	// identifying a person belongs here or anywhere in this table, which has no
	// encrypted column since migration 0165 (rule 2 above); a personal field is
	// named, never recorded.
	Detail map[string]any
	// OccurredAt is when it happened; the zero value is now. Set here and
	// hashed (hash version 2, 3.19): the column defaulted to the database's
	// clock and sat outside the hash, so a row's time could be rewritten and
	// the chain still verified.
	OccurredAt time.Time
}

// Actor is what the Admin API knows of who made a change beyond its token.
//
// BreakGlass marks a change made with the environment token, which has no row
// for admin_token_id to name; without it such a write read as unattributed.
// Operator is the person a caller such as the console says it acts for: an
// opaque reference of its own (the console sends console-user:<id>), asserted
// by the token's holder, never an address, and never authenticated here -- the
// token is the authenticated party, and its id is recorded beside this.
//
// Principal and UserID are a caller acting through an administrative role,
// which has no token row: Principal names it (user:<id>, client:<id>)
// in detail.admin_principal, and UserID, a person's, is the record's actor_id.
// Both come from a verified token and the holder's live session, not from the
// caller's say.
type Actor struct {
	BreakGlass bool
	Operator   string
	Principal  string
	UserID     string
}

type actorKey struct{}

// WithActor carries an Actor to every Write the request makes.
func WithActor(ctx context.Context, a Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, a)
}

// hashVersion is what Write hashes. Version 1 left occurred_at out; rows
// written before it, and by a release before this one, keep verifying as 1.
const hashVersion = 2

// Write appends one event inside the caller's transaction.
//
// auditChainLock is the advisory lock key serialising appends.
//
// An arbitrary constant, chosen once. It only has to be distinct from every
// other advisory lock this engine takes -- the janitor's is the other one --
// because two subsystems sharing a key would block each other for no reason
// and neither would be wrong about anything.
const auditChainLock int64 = 0x51474e415249_01

// The chain: entry_hash = SHA-256(prev_hash || canonical(record)). Reading the
// previous hash and inserting happen in the same transaction, so two concurrent
// writers cannot both chain off the same predecessor and silently fork the chain
// -- the second serialises behind the first.
func Write(ctx context.Context, tx pgx.Tx, e Event) error {
	return write(ctx, tx, e, hashVersion)
}

// write is Write at a given hash version; a test writes a version-1 row with it
// to prove such rows keep verifying.
func write(ctx context.Context, tx pgx.Tx, e Event, version int) error {
	e, err := prepare(ctx, e)
	if err != nil {
		return err
	}
	r, err := canonical(ctx, tx, e)
	if err != nil {
		return err
	}
	fanOut(ctx, tx, r)
	if err := appendRecords(ctx, tx, []record{r}, version); err != nil {
		return err
	}
	if observe != nil {
		observe(r.e)
	}
	return nil
}

// record is an event made ready to append: prepared, with its ids and detail in the
// form PostgreSQL stores them, which is the form hashed.
type record struct {
	e      Event
	detail string
}

// prepare is what an event takes from its request, and its defaults: who acted, when,
// and a subject the column can hold. From the request's context, so the request does it
// even when its record is appended by another request's statement (Detached).
func prepare(ctx context.Context, e Event) (Event, error) {
	if e.Type == "" {
		return e, fmt.Errorf("audit: event type is required")
	}
	if e.Retention == "" {
		// Default to the strictest retention. An event nobody classified is far
		// more likely to be security-relevant than to be a preference change,
		// and over-retaining is recoverable where under-retaining is not.
		e.Retention = RetentionSecurity
	}
	if e.Detail == nil {
		e.Detail = map[string]any{}
	}
	// Who an administrative change was made by, beyond the token, from
	// the request: written onto every record the request makes, so no write
	// can forget it. On a copy, since the caller owns its map.
	if a, ok := ctx.Value(actorKey{}).(Actor); ok && (a.BreakGlass || a.Operator != "" || a.Principal != "") {
		detail := make(map[string]any, len(e.Detail)+3)
		for k, v := range e.Detail {
			detail[k] = v
		}
		if a.BreakGlass {
			detail["break_glass"] = true
		}
		if a.Operator != "" {
			detail["operator"] = a.Operator
		}
		if a.Principal != "" {
			detail["admin_principal"] = a.Principal
		}
		e.Detail = detail
	}
	// A person acting through their role is the record's actor, unless the
	// write named one itself.
	if a, ok := ctx.Value(actorKey{}).(Actor); ok && a.UserID != "" && e.ActorID == "" {
		e.ActorID = a.UserID
	}
	// The subject column holds a person's id. A token's subject can be a
	// client, acting for itself, and an exchanged or transaction token passed
	// that here: the insert failed on the uuid cast and the record was lost.
	// Kept in the detail instead, on a copy, since the caller owns its map.
	if e.SubjectID != "" {
		if _, perr := uuid.Parse(e.SubjectID); perr != nil {
			detail := make(map[string]any, len(e.Detail)+1)
			for k, v := range e.Detail {
				detail[k] = v
			}
			detail["subject"] = e.SubjectID
			e.Detail, e.SubjectID = detail, ""
		}
	}

	// Microseconds, which is what timestamptz keeps, so the time hashed is the
	// time stored.
	if e.OccurredAt.IsZero() {
		e.OccurredAt = time.Now()
	}
	e.OccurredAt = e.OccurredAt.UTC().Truncate(time.Microsecond)
	return e, nil
}

// isCanonicalUUID reports whether s is empty or already in PostgreSQL's exact
// canonical uuid::text format (36 lowercase hex chars with hyphens at 8,13,18,23).
func isCanonicalUUID(s string) bool {
	if s == "" {
		return true
	}
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isSimpleJSONString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x80 || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

func appendPGJSONBValue(dst []byte, v any) ([]byte, bool) {
	switch x := v.(type) {
	case nil:
		return append(dst, "null"...), true
	case bool:
		if x {
			return append(dst, "true"...), true
		}
		return append(dst, "false"...), true
	case string:
		if !isSimpleJSONString(x) {
			return nil, false
		}
		dst = append(dst, '"')
		dst = append(dst, x...)
		return append(dst, '"'), true
	case int:
		return strconv.AppendInt(dst, int64(x), 10), true
	case int64:
		return strconv.AppendInt(dst, x, 10), true
	case int32:
		return strconv.AppendInt(dst, int64(x), 10), true
	case []string:
		if x == nil {
			return append(dst, "null"...), true
		}
		dst = append(dst, '[')
		for i, s := range x {
			if i > 0 {
				dst = append(dst, ", "...)
			}
			if !isSimpleJSONString(s) {
				return nil, false
			}
			dst = append(dst, '"')
			dst = append(dst, s...)
			dst = append(dst, '"')
		}
		return append(dst, ']'), true
	case map[string]any:
		return appendPGJSONBObject(dst, x)
	default:
		return nil, false
	}
}

// appendPGJSONBObject encodes m in PostgreSQL jsonb::text canonical form:
// keys ordered by (byte length ascending, lexicographical byte order ascending),
// `": "` between key and value, `", "` between entries. Returns false for any
// non-simple type or non-ASCII/escaped string so PostgreSQL handles edge cases.
func appendPGJSONBObject(dst []byte, m map[string]any) ([]byte, bool) {
	if len(m) == 0 {
		return append(dst, "{}"...), true
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		if !isSimpleJSONString(k) {
			return nil, false
		}
		keys = append(keys, k)
	}
	if len(keys) > 1 {
		sort.Slice(keys, func(i, j int) bool {
			if len(keys[i]) != len(keys[j]) {
				return len(keys[i]) < len(keys[j])
			}
			return keys[i] < keys[j]
		})
	}
	dst = append(dst, '{')
	for i, k := range keys {
		if i > 0 {
			dst = append(dst, ", "...)
		}
		dst = append(dst, '"')
		dst = append(dst, k...)
		dst = append(dst, `": `...)
		var ok bool
		dst, ok = appendPGJSONBValue(dst, m[k])
		if !ok {
			return nil, false
		}
	}
	return append(dst, '}'), true
}

// tryCanonicalLocal produces the exact PostgreSQL jsonb::text and uuid::text
// representation locally when all UUID fields are already canonical and all
// detail entries are simple JSON values, saving a round trip inside audited
// transactions. Any non-canonical UUID or complex detail value falls back to SQL.
func tryCanonicalLocal(e Event) (record, bool) {
	if !isCanonicalUUID(e.OrgID) || !isCanonicalUUID(e.SubjectID) ||
		!isCanonicalUUID(e.ActorID) || !isCanonicalUUID(e.CorrelationID) ||
		!isCanonicalUUID(e.AdminTokenID) {
		return record{}, false
	}
	var buf [256]byte
	out, ok := appendPGJSONBObject(buf[:0], e.Detail)
	if !ok {
		return record{}, false
	}
	return record{e: e, detail: string(out)}, true
}

// canonical is e made a record: its detail and ids in the form PostgreSQL stores, asked
// of q. A pure expression, so any connection answers it the same, inside a transaction or
// not.
func canonical(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, e Event) (record, error) {
	if r, ok := tryCanonicalLocal(e); ok {
		return r, nil
	}
	raw, err := json.Marshal(e.Detail)
	if err != nil {
		return record{}, fmt.Errorf("audit: encoding detail: %w", err)
	}

	// Hash the form PostgreSQL will actually STORE, not the bytes Go produced.
	//
	// jsonb is a normalising type: it reorders object keys (by length, then
	// bytewise -- not the lexicographic order Go's encoder emits), drops
	// insignificant whitespace, and canonicalises numbers. So the bytes written
	// and the bytes read back differ, and a chain hashed over the former can
	// never be verified against the latter. Every entry would report as
	// tampered, which is the most useless possible failure mode for an integrity
	// mechanism -- it would be indistinguishable from a real attack.
	//
	// So the database canonicalises it, and both sides then hash exactly the same
	// string.
	//
	// The ids go through the same statement, for the same reason. PostgreSQL
	// accepts a uuid in upper case, in braces, without hyphens or with one after
	// every four digits, and stores the canonical form. A respelled id therefore
	// hashed as one string and was stored as another, and the chain read as
	// tampered from that row on, permanently: an Admin API PATCH to
	// /admin/users/d578-90c1-... did exactly this to the shared test database.
	var detail string
	var org, subject, actor, correlation, token *string
	if err := q.QueryRow(ctx,
		`SELECT $1::jsonb::text, $2::uuid::text, $3::uuid::text, $4::uuid::text, $5::uuid::text, $6::uuid::text`,
		raw, nullIfEmpty(e.OrgID), nullIfEmpty(e.SubjectID), nullIfEmpty(e.ActorID),
		nullIfEmpty(e.CorrelationID), nullIfEmpty(e.AdminTokenID)).
		Scan(&detail, &org, &subject, &actor, &correlation, &token); err != nil {
		return record{}, fmt.Errorf("audit: canonicalising the entry: %w", err)
	}
	e.OrgID, e.SubjectID, e.ActorID = deref(org), deref(subject), deref(actor)
	e.CorrelationID, e.AdminTokenID = deref(correlation), deref(token)
	return record{e: e, detail: detail}, nil
}

// fanOut queues r for the subscriptions that want it, in tx.
func fanOut(ctx context.Context, tx pgx.Tx, r record) {
	// Fan the event out to subscribers, in THIS transaction.
	//
	// Here rather than at each call site for the same reason the audit entry
	// itself is written here: there are dozens of places that record an event,
	// and a fan-out written at each of them is one missing from some of them --
	// discovered by an operator whose alerting never fired for the one event
	// type that mattered.
	//
	// Same transaction, which is the entire point of an outbox: the event and
	// the intent to deliver it commit together, so there is no window where the
	// log says something happened and nothing was ever sent.
	//
	// Before the chain's lock, because everything after the lock is a round trip
	// every other audited transaction in the deployment waits out, and nothing
	// here needs it.
	//
	// NOT fatal to the audit write. A subscription that cannot be enqueued must
	// not stop the thing being audited from happening -- that would make an event
	// subscription a way to break sign-in.
	if publish != nil && r.e.OrgID != "" {
		_ = publish(ctx, tx, r.e, r.detail)
	}
}

// appendRecords appends rs to the chain in tx, in order, at a hash version.
func appendRecords(ctx context.Context, tx pgx.Tx, rs []record, version int) error {
	// An advisory lock on the CHAIN, not a row lock on its current tail.
	//
	// The first version took FOR UPDATE on the tail row, reasoning that
	// appenders would then serialise. They do not, and the difference is a
	// property of READ COMMITTED that is easy to miss:
	//
	//	T1 and T2 both find row 134 as the tail. T1 locks it.
	//	T2 blocks.
	//	T1 inserts 135 (prev = 134) and commits, releasing the lock.
	//	T2 wakes, RE-READS ROW 134 -- unchanged, so it proceeds -- and inserts
	//	136, also claiming 134 as its predecessor.
	//
	// The lock was held on the row the query had already chosen, and the
	// ORDER BY was never re-evaluated. Two entries then share a predecessor,
	// which is exactly what a deleted entry looks like when the chain is
	// verified: the log reports tampering where there was none, and a log that
	// cries wolf is a log nobody checks.
	//
	// Found by running two instances against one database and watching the
	// audit tests fail on data nobody had touched. It was never specific to
	// more than one instance -- two concurrent sign-ins do it on a single one --
	// but two made it frequent enough to notice.
	//
	// The lock is transaction-scoped, so it is released by the commit or
	// rollback and a process that dies mid-append cannot wedge the log. The key
	// is a constant because the chain is global: it is verified in id order
	// across every organisation, so a per-organisation lock would permit
	// exactly the interleaving this prevents.
	//
	// Lock, tail and insert are one statement (migration 0239), since each round
	// trip inside the lock is one every other audited transaction waits out. The
	// bytes hashed are built here, and the function puts the tail in front of them.
	//
	// The column is a smallint, and a version is 1 or 2, so the one conversion holds it
	// for both paths.
	stored := int16(version)
	if len(rs) == 1 {
		e, detail := rs[0].e, rs[0].detail
		body, tail := hashParts(version, e, detail)
		if _, err := tx.Exec(ctx, `
			SELECT core.audit_append($1, $2::uuid, $3, $4::uuid, $5::uuid, $6, $7::uuid, $8, $9::jsonb,
			                         $10::uuid, $11, $12, $13, $14)`,
			auditChainLock, nullIfEmpty(e.OrgID), e.Type, nullIfEmpty(e.SubjectID), nullIfEmpty(e.ActorID),
			nullIfEmpty(e.ClientID), nullIfEmpty(e.CorrelationID), e.Retention, detail,
			nullIfEmpty(e.AdminTokenID), e.OccurredAt, stored, body, tail); err != nil {
			return fmt.Errorf("audit: appending %s: %w", e.Type, err)
		}
		return nil
	}
	// Several, in one statement (migration 0305): the lock and the tail once, and each
	// record hashed after the one before it, as the same records appended one by one
	// would be. One field an array, each record at the same place in every array.
	n := len(rs)
	org, subject, actor, client := make([]*string, n), make([]*string, n), make([]*string, n), make([]*string, n)
	correlation, token := make([]*string, n), make([]*string, n)
	types, retention, details := make([]string, n), make([]string, n), make([]string, n)
	at, versions := make([]time.Time, n), make([]int16, n)
	bodies, tails := make([][]byte, n), make([][]byte, n)
	for i, r := range rs {
		e := r.e
		org[i], subject[i], actor[i] = nilIfEmpty(e.OrgID), nilIfEmpty(e.SubjectID), nilIfEmpty(e.ActorID)
		client[i], correlation[i], token[i] = nilIfEmpty(e.ClientID), nilIfEmpty(e.CorrelationID), nilIfEmpty(e.AdminTokenID)
		types[i], retention[i], details[i] = e.Type, e.Retention, r.detail
		at[i], versions[i] = e.OccurredAt, stored
		bodies[i], tails[i] = hashParts(version, e, r.detail)
	}
	if _, err := tx.Exec(ctx, `
		SELECT core.audit_append_many($1, $2::text[]::uuid[], $3::text[], $4::text[]::uuid[], $5::text[]::uuid[],
		                              $6::text[], $7::text[]::uuid[], $8::text[], $9::text[]::jsonb[],
		                              $10::text[]::uuid[], $11::timestamptz[], $12::smallint[], $13::bytea[], $14::bytea[])`,
		auditChainLock, org, types, subject, actor, client, correlation, retention, details,
		token, at, versions, bodies, tails); err != nil {
		return fmt.Errorf("audit: appending %d records: %w", n, err)
	}
	return nil
}

// nilIfEmpty is nullIfEmpty for an array's element.
func nilIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Publisher fans an audited event out to event subscriptions.
//
// A function variable rather than a direct call, because the fan-out lives in
// the store package and the store package is where the audit tables are read
// from -- importing it here would be a cycle. Set once at startup by whoever
// wires the server together.
type Publisher func(ctx context.Context, tx pgx.Tx, e Event, detail string) error

var publish Publisher

// SetPublisher installs the fan-out. Called once, at startup.
func SetPublisher(p Publisher) { publish = p }

// Observer sees every event Write appends, once it is written, for counting:
// the metrics engine counts sign-ins and failures here, so every path that
// audits one is counted by it. It runs before the caller commits, so a
// transaction that then rolls back has still been counted; a counter is an
// approximation, and the audit trail is the record.
type Observer func(e Event)

var observe Observer

// QueueAppendNoFanOut prepares e locally and queues core.audit_append onto b
// so a transaction that has already verified within the same transaction that
// the organisation has no active event subscriptions can batch its session
// write and audit append in one round trip. Returns ok=false when local
// canonicalisation declines (non-canonical UUID or complex JSON detail) so the
// caller falls back to audit.Write. The caller must call NotifyObserver(ev)
// after the batch succeeds and rollback tx on any error.
func QueueAppendNoFanOut(ctx context.Context, b *pgx.Batch, e Event) (func() error, Event, bool) {
	prep, err := prepare(ctx, e)
	if err != nil {
		return nil, Event{}, false
	}
	r, ok := tryCanonicalLocal(prep)
	if !ok {
		return nil, Event{}, false
	}
	body, tail := hashParts(hashVersion, r.e, r.detail)
	qerr := errors.New("the batch appending the audit record was not sent")
	b.Queue(`
		SELECT core.audit_append($1, $2::uuid, $3, $4::uuid, $5::uuid, $6, $7::uuid, $8, $9::jsonb,
		                         $10::uuid, $11, $12, $13, $14)`,
		auditChainLock, nullIfEmpty(r.e.OrgID), r.e.Type, nullIfEmpty(r.e.SubjectID), nullIfEmpty(r.e.ActorID),
		nullIfEmpty(r.e.ClientID), nullIfEmpty(r.e.CorrelationID), r.e.Retention, r.detail,
		nullIfEmpty(r.e.AdminTokenID), r.e.OccurredAt, int16(hashVersion), body, tail).Exec(
		func(_ pgconn.CommandTag) error {
			qerr = nil
			return nil
		})
	return func() error { return qerr }, r.e, true
}

// NotifyObserver delivers an already-appended event to the registered observer
// (if any), matching Write's observer notification.
func NotifyObserver(e Event) {
	if observe != nil {
		observe(e)
	}
}

// SetObserver installs the observer. Called once, at startup.
func SetObserver(o Observer) { observe = o }

// chainHash binds each entry to its predecessor.
//
// The fields are written in a fixed order with explicit separators rather than
// concatenated: without separators, ("ab","c") and ("a","bc") hash identically,
// which would let two different events share an entry_hash and make the chain
// unable to distinguish them.
func chainHash(prev []byte, e Event, detail string) []byte {
	h := sha256.New()
	h.Write(prev)
	h.Write(chainBody(e, detail))
	return h.Sum(nil)
}

// chainBody is what chainHash hashes after the previous entry's hash.
func chainBody(e Event, detail string) []byte {
	var h bytes.Buffer
	for _, f := range []string{
		e.Type, e.OrgID, e.SubjectID, e.ActorID, e.ClientID, e.CorrelationID, e.Retention,
	} {
		h.Write([]byte(f))
		h.Write([]byte{0})
	}

	// # Why the attribution is appended conditionally
	//
	// AdminTokenID must be INSIDE the hash: attribution the chain does not cover
	// can be rewritten without breaking it, leaving a record that looks intact
	// while naming the wrong credential -- the single thing an attacker most
	// wants to change about an audit trail.
	//
	// But it is written ONLY when set. Appending an empty string plus its
	// separator still changes the digest, so hashing it unconditionally
	// invalidates every row written before this field existed. The chain is
	// append-only and those rows cannot be rehashed, so the entire history would
	// read as tampered -- indistinguishable from a real attack, which is the most
	// useless possible failure for an integrity mechanism.
	//
	// Skipping it when empty means a pre-existing row hashes exactly as it did,
	// and an attributed row commits to its token. Verified by
	// TestExistingChainSurvivesTheAttributionField.
	if e.AdminTokenID != "" {
		h.Write([]byte(e.AdminTokenID))
		h.Write([]byte{0})
	}

	h.Write([]byte(detail))
	return h.Bytes()
}

// hashFor is the entry hash at a version, or nil for one this binary does
// not know, which no stored hash equals: a row claiming an unknown version is
// read as broken, not skipped.
//
// Version 2 is version 1 followed by the version and occurred_at, in UTC to
// the microsecond. Appended rather than mixed in, so version 1 stays exactly
// what every existing row was hashed as.
func hashFor(version int, prev []byte, e Event, detail string) []byte {
	switch version {
	case 1:
		return chainHash(prev, e, detail)
	case 2:
		_, tail := hashParts(version, e, detail)
		h := sha256.New()
		h.Write(chainHash(prev, e, detail))
		h.Write(tail)
		return h.Sum(nil)
	}
	return nil
}

// hashParts is hashFor without the previous hash, which core.audit_append
// supplies: sha256(prev || body), and then, when there is a tail, sha256 of that
// and the tail.
func hashParts(version int, e Event, detail string) (body, tail []byte) {
	body = chainBody(e, detail)
	if version == 2 {
		tail = []byte("v2\x00" + e.OccurredAt.UTC().Format("2006-01-02T15:04:05.000000Z"))
	}
	return body, tail
}

// Verify walks the chain and reports the first entry whose hash does not follow
// from its predecessor.
//
// This is what makes the chain worth having: a log nobody can check is a log
// that only deters attackers who have not thought about it. Returns the id of
// the first broken entry, or 0 when the chain is intact.
//
// After an archive the trail starts where the latest one ended: the
// first entry left must link to the last one archived, and no entry the
// archive removed may still be here.
func Verify(ctx context.Context, tx pgx.Tx) (brokenAt int64, checked int, err error) {
	anchor, archivedThrough, err := archiveAnchor(ctx, tx)
	if err != nil {
		return 0, 0, fmt.Errorf("reading the latest archive: %w", err)
	}
	rows, err := tx.Query(ctx, `
		SELECT id, event_type, COALESCE(org_id::text,''), COALESCE(subject_id::text,''),
		       COALESCE(actor_id::text,''), COALESCE(client_id,''),
		       COALESCE(correlation_id::text,''), retention_class,
		       detail::text, prev_hash, entry_hash,
		       COALESCE(admin_token_id::text,''), occurred_at, hash_version
		FROM core.audit_events ORDER BY id`)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()

	expectedPrev := anchor
	for rows.Next() {
		var id int64
		var e Event
		var detail string
		var prev, entry []byte
		var version int
		if err := rows.Scan(&id, &e.Type, &e.OrgID, &e.SubjectID, &e.ActorID,
			&e.ClientID, &e.CorrelationID, &e.Retention, &detail, &prev, &entry,
			&e.AdminTokenID, &e.OccurredAt, &version); err != nil {
			return 0, checked, err
		}
		checked++
		if id <= archivedThrough {
			return id, checked, nil
		}

		// A rewritten or deleted predecessor shows up here, not at the entry
		// that was tampered with -- which is the property that makes deletion
		// detectable rather than merely discouraged.
		if !equalBytes(prev, expectedPrev) {
			return id, checked, nil
		}
		want := hashFor(version, prev, e, detail)
		if !equalBytes(want, entry) {
			return id, checked, nil
		}
		expectedPrev = entry
	}
	return 0, checked, rows.Err()
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func nullIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
