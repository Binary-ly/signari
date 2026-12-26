package keys

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
)

// RootKey wraps the private material stored in core.signing_keys.
//
// It must NOT live in the database it protects. A database backup that also
// contains the key that decrypts it is not encryption, it is filing. Supply it
// from the environment, a file, or a KMS -- and note the corollary from ADR-007's
// backup section: a restored database with an unavailable root key invalidates
// every token you have ever issued, so root key and database must be backed up
// and *restore-tested* together.
type RootKey struct {
	aead cipher.AEAD
	ref  string
	// addressKey keys AddressHash. Derived, so it says nothing about the key
	// that seals, and held beside it, so it is as absent from the database.
	addressKey []byte
	// tag names this key's material, one-way, so running nodes can say which
	// key they seal with (see PoolTag).
	tag string
	// accepted are root keys this one opens with and never seals with, held
	// through an online rotation (3.13; keyring.go).
	accepted []*RootKey
	// backend holds the signing keys that never leave a module, and makes
	// every new one when it is set (3.14; backend.go).
	backend Backend
}

// NewRootKey takes 32 raw bytes. `ref` names which root key this is, so a future
// root-key rotation can tell wrapped blobs apart without trial decryption.
func NewRootKey(ref string, secret []byte) (*RootKey, error) {
	if len(secret) != 32 {
		return nil, fmt.Errorf("root key must be 32 bytes, got %d", len(secret))
	}
	block, err := aes.NewCipher(secret)
	if err != nil {
		return nil, err
	}
	// The module owns the nonce: GCM given one by its caller is refused under
	// GODEBUG=fips140=only, and was, so serve could not start in that mode at
	// all. It writes what was written before, a 96-bit nonce ahead of
	// the ciphertext and tag (crypto/cipher gcm.go), so every stored blob opens.
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	addressKey, err := hkdf.Key(sha256.New, secret, nil, "signari session address hash v1", 32)
	if err != nil {
		return nil, err
	}
	tag, err := hkdf.Key(sha256.New, secret, nil, "signari root key tag v1", 4)
	if err != nil {
		return nil, err
	}
	return &RootKey{aead: aead, ref: ref, addressKey: addressKey, tag: hex.EncodeToString(tag)}, nil
}

// AddressHash is the keyed hash core.sessions.ip_hash stores: enough to tell
// whether two sessions came from one address, nothing that gives the address
// back. Keyed, because an IPv4 address is one of four billion, and an unkeyed
// hash of one is reversed by trying them all from a copy of the database.
func (r *RootKey) AddressHash(addr string) []byte {
	m := hmac.New(sha256.New, r.addressKey)
	m.Write([]byte(addr))
	return m.Sum(nil)
}

// NewRootKeyFromBase64 parses the usual env-var form.
func NewRootKeyFromBase64(ref, b64 string) (*RootKey, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("root key is not valid base64: %w", err)
	}
	return NewRootKey(ref, raw)
}

// Ref identifies this root key in stored rows.
func (r *RootKey) Ref() string { return r.ref }

func (r *RootKey) seal(plaintext []byte) ([]byte, error) {
	// The AEAD makes the nonce and prefixes it to the ciphertext; GCM nonces
	// are not secret.
	// #nosec G407 -- the nil nonce is what NewGCMWithRandomNonce requires.
	return r.aead.Seal(nil, nil, plaintext, nil), nil
}

// open unseals with this key, then with each accepted one. GCM authenticates,
// so a key that did not seal a blob fails on it rather than returning noise,
// and the order only decides which key is tried first.
func (r *RootKey) open(sealed []byte) ([]byte, error) {
	plain, err := r.openOwn(sealed)
	if err == nil {
		return plain, nil
	}
	for _, a := range r.accepted {
		if p, aerr := a.openOwn(sealed); aerr == nil {
			return p, nil
		}
	}
	return nil, err
}

func (r *RootKey) openOwn(sealed []byte) ([]byte, error) {
	if len(sealed) < r.aead.Overhead() {
		return nil, fmt.Errorf("wrapped key is truncated")
	}
	return r.aead.Open(nil, nil, sealed, nil)
}

// Save persists a key. Private material is marshalled as PKCS#8 and sealed with
// the root key. A key whose private half lives in an HSM or KMS is stored with
// key_ref set and wrapped_private NULL -- the schema's CHECK constraint requires
// exactly one of the two.
// PurposeOIDC and PurposeFederation separate protocol signing keys from
// OpenID Federation Entity Statement keys.
//
// §3.1.1 of OpenID Federation 1.0: "These Federation Entity Keys SHOULD NOT be
// used in other protocols." The two answer different questions -- one asserts
// who a user is, the other asserts what this entity is and who vouches for it --
// so rotating or compromising one must not affect the other.
const (
	PurposeOIDC       = "oidc"
	PurposeFederation = "federation"
	// PurposeEncryption decrypts and signs nothing (decrypt.go).
	PurposeEncryption = "encryption"
)

// Save persists an OIDC protocol key.
func Save(ctx context.Context, tx pgx.Tx, instanceID string, k Key, root *RootKey) error {
	return SaveFor(ctx, tx, instanceID, PurposeOIDC, k, root)
}

// SaveFor persists a key for a named purpose.
func SaveFor(ctx context.Context, tx pgx.Tx, instanceID, purpose string, k Key, root *RootKey) error {
	jwkBytes, err := json.Marshal(k.PublicJWK())
	if err != nil {
		return fmt.Errorf("marshalling public jwk: %w", err)
	}

	sk, ok := k.(*signingKey)
	if !ok {
		return fmt.Errorf("Save stores this package's keys only, not %T", k)
	}
	// A key a module holds is stored as its reference alone: there is no
	// material here to seal.
	var wrapped []byte
	ref := sk.held
	if ref == "" {
		der, err := x509.MarshalPKCS8PrivateKey(sk.signer)
		if err != nil {
			return fmt.Errorf("marshalling private key: %w", err)
		}
		if wrapped, err = root.seal(der); err != nil {
			return fmt.Errorf("wrapping private key: %w", err)
		}
		ref = root.Ref()
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO core.signing_keys
			(kid, instance_id, algorithm, state, public_jwk, wrapped_private, key_ref,
			 published_at, purpose)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (kid) DO UPDATE SET
			state = EXCLUDED.state,
			activated_at = CASE WHEN EXCLUDED.state = 'active'
			                    AND core.signing_keys.state <> 'active'
			                   THEN now() ELSE core.signing_keys.activated_at END,
			demoted_at   = CASE WHEN EXCLUDED.state = 'passive'
			                    AND core.signing_keys.state <> 'passive'
			                   THEN now() ELSE core.signing_keys.demoted_at END`,
		k.KID(), instanceID, string(k.Algorithm()), string(k.State()),
		jwkBytes, wrapped, ref, k.PublishedAt(), purpose,
	)
	if err != nil {
		return fmt.Errorf("saving key %s: %w", k.KID(), err)
	}
	return nil
}

// LoadSet reads every published key for an instance and builds a Set.
//
// It loads all three states deliberately: `next` so the JWKS can publish a key
// before it signs, and `passive` so tokens issued before the last rotation still
// verify. Loading only the active key is how rotation breaks verification.
func LoadSet(ctx context.Context, conn Querier, instanceID string, root *RootKey) (*Set, error) {
	return LoadSetFor(ctx, conn, instanceID, PurposeOIDC, root)
}

// Querier is what loading keys needs: a connection or the pool alike.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// LoadSetFor reads the keys for one purpose.
func LoadSetFor(ctx context.Context, conn Querier, instanceID, purpose string, root *RootKey) (*Set, error) {
	// OIDC keys only.
	//
	// `purpose` was added for OpenID Federation, whose §3.1.1 says "These
	// Federation Entity Keys SHOULD NOT be used in other protocols". Without
	// this filter a federation key would be loaded into the protocol key set and
	// published at /oauth2/jwks the moment one was generated -- the exact
	// conflation the separation exists to prevent, arriving silently rather than
	// as a decision anybody made.
	//
	// The state list is an allow-list, not `state <> 'retired'`. A retired key
	// must never reach a Set -- it is not published and must not verify -- and
	// naming the three published states means a state added later is excluded
	// until somebody decides otherwise, rather than published by default.
	rows, err := conn.Query(ctx, `
		SELECT kid, algorithm, state, public_jwk, wrapped_private, key_ref,
		       published_at, demoted_at
		FROM core.signing_keys
		WHERE instance_id = $1 AND purpose = $2
		  AND state IN ('next', 'active', 'passive')
		ORDER BY published_at`, instanceID, purpose)
	if err != nil {
		return nil, fmt.Errorf("querying signing keys: %w", err)
	}
	defer rows.Close()

	var loaded []Key
	for rows.Next() {
		var (
			kid, alg, state, keyRef string
			jwkRaw                  []byte
			wrapped                 []byte
			publishedAt             time.Time
			demotedAt               *time.Time
		)
		if err := rows.Scan(&kid, &alg, &state, &jwkRaw, &wrapped, &keyRef,
			&publishedAt, &demotedAt); err != nil {
			return nil, err
		}
		if wrapped == nil {
			// A key a module holds. One this node cannot reach fails the load
			// rather than being skipped: skipped, the JWKS would go without a
			// key this deployment published and signs with.
			k, err := root.openHeld(kid, Algorithm(alg), State(state), keyRef, jwkRaw, publishedAt)
			if err != nil {
				return nil, err
			}
			if demotedAt != nil {
				k = withDemotedAt(k, *demotedAt)
			}
			loaded = append(loaded, k)
			continue
		}
		wrapper := root.forRef(keyRef)
		if wrapper == nil {
			return nil, fmt.Errorf(
				"key %s was wrapped with root key %q but %s configured", kid, keyRef, root.refsHeld())
		}
		der, err := wrapper.openOwn(wrapped)
		if err != nil {
			return nil, fmt.Errorf("unwrapping signing key %s (is the root key correct?): %w", kid, err)
		}
		priv, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, fmt.Errorf("parsing key %s: %w", kid, err)
		}
		signer, ok := priv.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("key %s is not a signer (%T)", kid, priv)
		}
		k, err := NewSoftwareKey(kid, Algorithm(alg), State(state), signer, publishedAt)
		if err != nil {
			return nil, fmt.Errorf("key %s: %w", kid, err)
		}
		if demotedAt != nil {
			k = withDemotedAt(k, *demotedAt)
		}
		loaded = append(loaded, k)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return NewSet(loaded...)
}

// Ensure guarantees an instance has a usable signing key for each requested
// algorithm, generating and immediately activating one where none exists.
//
// Immediate activation is safe ONLY on first run: with no relying parties yet,
// there is no cached JWKS to invalidate. Every subsequent key must serve its
// publication dwell as `next` first -- see CanPromote.
func Ensure(ctx context.Context, conn *pgx.Conn, instanceID string, root *RootKey, algs ...Algorithm) ([]Key, error) {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var created []Key
	for _, alg := range algs {
		var n int
		if err := tx.QueryRow(ctx, `
			SELECT count(*) FROM core.signing_keys
			WHERE instance_id = $1 AND algorithm = $2 AND state = 'active'
			  AND purpose = 'oidc'`,
			instanceID, string(alg)).Scan(&n); err != nil {
			return nil, err
		}
		if n > 0 {
			continue
		}
		k, err := root.Generate(newKID(), alg)
		if err != nil {
			return nil, err
		}
		sk := k.(*signingKey)
		sk.state = StateActive
		if err := Save(ctx, tx, instanceID, sk, root); err != nil {
			return nil, err
		}
		created = append(created, sk)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return created, nil
}

// NewKID is the exported form of newKID, for callers that mint a key outside this
// package (the rotate command). It exists so a caller cannot be tempted to invent
// its own scheme -- the properties newKID describes are the whole point.
func NewKID() string { return newKID() }

// newKID returns a random key id. Deliberately opaque: a kid that encodes a
// timestamp or a counter tells an attacker about your rotation schedule, and a
// kid derived from the public key means rotating to the same key material
// silently reuses an id.
func newKID() string {
	b := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		panic("keys: no entropy available for key id: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// MarshalJWKS renders the public key set as the bytes served at the jwks_uri.
// The encoded bytes are memoised on the immutable setState and replaced atomically
// whenever Replace swaps the key set.
func (s *Set) MarshalJWKS() ([]byte, error) {
	st := s.state.Load()
	if st == nil {
		return json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}})
	}
	st.jwksMu.Lock()
	defer st.jwksMu.Unlock()
	if st.jwksRaw != nil {
		return st.jwksRaw, nil
	}
	out := jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0, len(st.keys))}
	for _, k := range st.keys {
		out.Keys = append(out.Keys, k.PublicJWK())
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	st.jwksRaw = b
	return b, nil
}

var _ = jose.JSONWebKeySet{}

// KeyRefreshInterval is how often a running instance re-reads its keys.
//
// A minute. Rotation is not urgent -- the design publishes a `next` key a full
// day before promoting it -- but a reload interval measured in hours would make
// an operator wonder whether the rotation worked, and wondering leads to
// rotating again.
const KeyRefreshInterval = time.Minute

// Refresh re-reads the signing keys and replaces the live set.
//
// # Why this exists
//
// The set was loaded once at startup and never again, which defeated the
// rotation design completely. Rotation publishes a key as `next` so relying
// parties cache it BEFORE anything is signed with it, then promotes it a day
// later. With no reload:
//
//	the new key never reached any relying party
//	the day-long wait protected nothing
//	after a restart, instances signed with a key nobody had seen
//
// Found by rotating against two running instances and reading their JWKS: the
// new kid was in the database and in neither response.
//
// A failure here is logged and the previous set kept. The keys currently loaded
// are the ones known to work, and replacing them with nothing because the
// database was briefly unreachable would take an instance out of service for a
// transient fault.
func Refresh(ctx context.Context, conn Querier, instanceID string, root *RootKey,
	live *Set) error {

	next, err := LoadSet(ctx, conn, instanceID, root)
	if err != nil {
		return fmt.Errorf("reloading signing keys: %w", err)
	}
	return live.Replace(next.Keys()...)
}

// RequiredPassiveDwell is how long a demoted key must stay published for this
// instance, and why.
//
// MinPassiveBeforeRetire is a floor derived from token lifetimes: access and ID
// tokens live minutes, logout and security event tokens less, refresh tokens are
// opaque and never signed. OID4VCI broke that reasoning. A verifiable credential
// is signed with the same `oidc`-purpose key and its lifetime is an
// operator-configured interval on core.credential_configurations with no ceiling.
// Retiring on the floor alone would stop a ninety-day credential verifying with
// eighty-nine days left to run -- and it would fail at a verifier the operator
// does not run, so nobody here would ever hear about it.
//
// Taking the maximum resolves that without anyone having to choose a policy: the
// key stays published exactly as long as something it signed can still be valid.
// The cost is a JWKS that keeps a passive key for months in deployments issuing
// long-lived credentials, which is the correct outcome and is worth stating out
// loud -- hence the returned reason, which the command prints.
//
// The lifetime is read across the whole instance, not per organisation, because
// one key signs for every organisation on it. Scoping this per tenant would
// retire a key on the shortest tenant's schedule and break the longest one's.
func RequiredPassiveDwell(ctx context.Context, conn interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, instanceID string) (time.Duration, string, error) {
	var present *string
	if err := conn.QueryRow(ctx,
		`SELECT to_regclass('core.credential_configurations')::text`).Scan(&present); err != nil {
		return 0, "", err
	}
	if present == nil {
		return MinPassiveBeforeRetire, "no credential issuance on this schema", nil
	}

	var longest *time.Duration
	var configID *string
	err := conn.QueryRow(ctx, `
		SELECT cc.lifetime, cc.config_id
		FROM core.credential_configurations cc
		JOIN core.organizations o ON o.id = cc.org_id
		WHERE o.instance_id = $1 AND cc.lifetime IS NOT NULL
		ORDER BY cc.lifetime DESC, cc.config_id
		LIMIT 1`, instanceID).Scan(&longest, &configID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, "", fmt.Errorf("reading credential lifetimes: %w", err)
	}
	if longest == nil || *longest <= MinPassiveBeforeRetire {
		return MinPassiveBeforeRetire, fmt.Sprintf(
			"the %s floor for token lifetimes", MinPassiveBeforeRetire), nil
	}
	return *longest, fmt.Sprintf(
		"credential configuration %q issues credentials valid for %s",
		*configID, *longest), nil
}

// Retire takes a key out of the published set.
//
// The row is kept. Deleting it would destroy the only record that the `kid`
// ever existed, and that record is exactly what is wanted when a relying party
// appears months later reporting an unknown key -- a retirement date is an
// answer, a missing row is a mystery. The wrapped private half stays with it and
// stops being loaded, so nothing can sign or verify with the key again.
//
// The guard is in SQL rather than in Go so that it holds against a concurrent
// rotation: two processes both reading `passive` and both writing would
// otherwise be a lost update, and here the second one matches no rows.
func Retire(ctx context.Context, tx pgx.Tx, instanceID, kid string, dwell time.Duration) error {
	tag, err := tx.Exec(ctx, `
		UPDATE core.signing_keys
		SET state = 'retired', retire_after = demoted_at + $3::interval
		WHERE instance_id = $1 AND kid = $2
		  AND state = 'passive'
		  AND demoted_at IS NOT NULL
		  AND demoted_at + $3::interval <= now()`,
		instanceID, kid, dwell.String())
	if err != nil {
		return fmt.Errorf("retiring key %s: %w", kid, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf(
			"key %s was not retired: it is no longer passive, has no demotion time, "+
				"or has not been demoted for %s", kid, dwell)
	}
	return nil
}
