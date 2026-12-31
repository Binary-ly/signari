package ldapd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// Authenticator resolves and verifies a person.
//
// An interface so the protocol layer can be tested without a database, and so
// the credential path stays in one place -- the same Argon2 parameters, the same
// throttling, the same audit trail as every other way of signing in.
type Authenticator interface {
	// Authenticate verifies a username and password. It must return the same
	// error for "no such user" and "wrong password".
	Authenticate(ctx context.Context, username, password string) (*Identity, error)
	// Lookup finds a user without verifying a credential, for search.
	Lookup(ctx context.Context, username string) (*Identity, error)
	// List answers a page of the people a subtree search could reach, each
	// with its Position, in an order that does not change between pages. See
	// Query. A position it did not issue is ErrBadPosition.
	List(ctx context.Context, q Query) ([]*Identity, error)
}

// Identity is what the directory exposes about a person.
//
// Deliberately thin. This is a bind shim, and every additional attribute is
// something readable by any application that can bind.
type Identity struct {
	Username    string
	Email       string
	DisplayName string
	Active      bool
	// Groups is published as memberOf. Applications that bind to a directory
	// almost always gate on it, and one that cannot read groups falls back to
	// giving everybody the same access.
	Groups []string

	// Surname and GivenName exist because RFC 4519 makes `sn` a MUST attribute
	// of `person`, and every entry this directory returns claims that class.
	//
	// They were not stored before writes existed, so the read side was
	// publishing entries that violated a class it declared -- a real defect
	// found by working out what an Add would have to accept. See entryFor for
	// what happens to rows that predate the column.
	Surname   string
	GivenName string

	// UIDNumber is the person's POSIX number, 0 from a core that predates them.
	UIDNumber int

	// BindProof is what an Authenticator that sits across a trust boundary
	// returns from a successful bind, for the connection to hand back on every
	// later Lookup and List (see WithBindProof). Never published as an
	// attribute. An outpost receives one from the core, which then answers a
	// directory request with what the person who bound may see rather than
	// what the outpost's token may; the in-process authenticator leaves it
	// empty, having no boundary to prove anything across.
	BindProof string

	// UserID is the stable account identifier for a local bind and lookup.
	// AMR describes a successful authentication (also used by SAML ECP).
	// Neither is published as an LDAP attribute.
	UserID string
	AMR    []string

	// Position is where List found this person, for the next page to carry on
	// from. Never published as an attribute.
	Position string
}

// Config is one LDAP listener.
type Config struct {
	// BaseDN is the suffix every DN sits under, e.g. dc=example,dc=com.
	BaseDN string
	// UserAttr is the naming attribute in a user DN: uid=alice,ou=users,...
	UserAttr string
	// AllowAnonymousSearch permits searching without binding. OFF by default:
	// an anonymous search endpoint is a user directory published to anyone who
	// can reach the port, which is how internal address books end up in breach
	// dumps.
	AllowAnonymousSearch bool
	// MaxResults caps a single search.
	MaxResults  int
	ReadTimeout time.Duration

	// POSIX publishes people as posixAccount and groups as posixGroup, for
	// hosts that take their accounts from here. Off by default: an application
	// reading names and addresses has no use for it, and nothing is lost by a
	// directory that does not claim classes it was not asked to.
	POSIX bool
	// HomeTemplate is a person's home directory, {username} replaced. LoginShell
	// is everybody's shell.
	HomeTemplate string
	LoginShell   string

	// WriteGroup names the group whose members may perform Add, Modify, Delete
	// and Modify DN.
	//
	// EMPTY MEANS NOBODY. That is the fail-closed reading, and it is the right
	// one here for the same reason the SSF stream `Allows` field takes it:
	// reading an unset list as "everybody" is how a half-made configuration
	// becomes a live grant, and this particular grant is the ability to rewrite
	// the directory and then bind as anybody in it.
	//
	// A group rather than a list of DNs, so the people who hold it are visible in
	// their own `memberOf` and are managed with `signari group member` like every
	// other privilege.
	WriteGroup string

	// SearchGroup names the group whose members may search the whole
	// directory: the service accounts applications bind as to look people up.
	//
	// EMPTY MEANS NOBODY, as for WriteGroup. Everyone else who binds sees their
	// own entry and no other. A bind is a password check, and a password is all
	// it takes to have one; reading every name, address and group in the
	// organisation is a different grant, and was being given to anybody who
	// passed the first. Members of WriteGroup may search too, since they can
	// already rename and delete anyone, and AllowAnonymousSearch, when an
	// operator has turned it on, publishes the directory to everyone anyway.
	SearchGroup string
}

func (c *Config) withDefaults() {
	if c.UserAttr == "" {
		c.UserAttr = "uid"
	}
	if c.MaxResults == 0 {
		c.MaxResults = 500
	}
	if c.ReadTimeout == 0 {
		c.ReadTimeout = 30 * time.Second
	}
}

// Server answers LDAP on a listener.
type Server struct {
	cfg  Config
	auth Authenticator
	// writer is nil for a read-only directory, which is the default and what
	// every deployment got before writes existed. See write.go.
	writer Writer
	log    *slog.Logger

	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

func New(cfg Config, auth Authenticator, log *slog.Logger) *Server {
	cfg.withDefaults()
	return &Server{cfg: cfg, auth: auth, log: log, conns: map[net.Conn]struct{}{}}
}

// WithWriter returns a server that can be written to.
//
// A separate constructor rather than a field on Config, so that turning writes
// on is a call somebody made rather than a struct literal somebody copied. The
// write group still has to name people; a Writer with no group permits nobody.
func (s *Server) WithWriter(w Writer) *Server {
	s.writer = w
	return s
}

// Serve accepts connections until the listener closes.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		go s.handle(ctx, c)
	}
}

// session is the per-connection state.
//
// The bound identity lives HERE and nowhere else: it is established by a bind
// on this connection and is not derivable from anything the client sends later.
type session struct {
	bound    bool
	identity *Identity
	dn       string
	pages    map[string]searchPage
}

// RFC 2696 §3 allows concurrent searches and a limit on unfinished ones.
// The connection loop handles requests serially. Keep only the position,
// the count and a digest of the SearchRequest, never entries or access rights.
const maxPagedSearches = 16

type searchPage struct {
	request  [sha256.Size]byte
	after    string
	returned int
}

// ErrBusy is returned by an Authenticator that refused a bind without judging
// the credential, because the caller has spent a failure budget.
//
// Distinct from an invalid credential on purpose: the two need different
// answers on the wire, and only the Authenticator knows which happened.
var ErrBusy = errors.New("too many recent authentication failures")

// ErrUnavailable is returned by an Authenticator that could not ask: what it
// depends on is down, as an outpost's core can be. RFC 4511 A.2 has a code for
// exactly this, unavailable (52), "a subsystem necessary to complete the
// operation is offline". Read as an invalid credential, an outage tells
// everybody behind an outpost that a correct password is wrong.
var ErrUnavailable = errors.New("the service behind this directory cannot be reached")

// peerKey carries the connection's remote address down to the Authenticator.
//
// A context value rather than a parameter on Authenticate, for the same reason
// net/http puts the local address in the connection context: every LDAP
// operation would otherwise have to grow an address argument to serve the one
// that needs it, and each implementation of the interface would have to be
// changed to ignore it.
type peerKey struct{}

type bindProofKey struct{}

// WithBindProof carries the bound identity's BindProof down to the
// Authenticator, for the same reason the peer address travels in the context:
// only the authenticator that issued it reads it.
func WithBindProof(ctx context.Context, proof string) context.Context {
	return context.WithValue(ctx, bindProofKey{}, proof)
}

// BindProof returns the proof of the connection's current bind, or "" when it
// has none.
func BindProof(ctx context.Context) string {
	proof, _ := ctx.Value(bindProofKey{}).(string)
	return proof
}

// WithPeerAddr records the address a bind arrived from.
//
// Exported so the value has one constructor. An Authenticator keys a guessing
// budget on what comes back from PeerAddr, and a test or an embedder that had to
// build the context value itself would be free to build a different one -- at
// which point the budget silently stops applying and every test of it passes.
func WithPeerAddr(ctx context.Context, addr string) context.Context {
	return context.WithValue(ctx, peerKey{}, addr)
}

// PeerAddr returns the address the current LDAP connection came from, or "" when
// called outside one.
//
// It exists so an Authenticator can rate-limit a bind by origin. It is the
// address of the socket and never a value the client supplied, because a limit
// an attacker can re-key by setting a field is not a limit. An outpost passes
// on the address of its own socket, which is the same thing one step away.
func PeerAddr(ctx context.Context) string {
	addr, _ := ctx.Value(peerKey{}).(string)
	return addr
}

func (s *Server) handle(ctx context.Context, c net.Conn) {
	defer func() { _ = c.Close() }()

	if a := c.RemoteAddr(); a != nil {
		// Host only. Keeping the ephemeral port would give every reconnection a
		// fresh budget, which is the same as having no budget at all.
		host := a.String()
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		ctx = WithPeerAddr(ctx, host)
	}

	s.mu.Lock()
	s.conns[c] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}()

	sess := &session{}
	for {
		if err := c.SetReadDeadline(time.Now().Add(s.cfg.ReadTimeout)); err != nil {
			return
		}
		packet, err := ber.ReadPacket(c)
		if err != nil {
			if !errors.Is(err, io.EOF) && ctx.Err() == nil {
				s.log.Debug("ldap read", "err", err, "remote", c.RemoteAddr().String())
			}
			return
		}
		// Bound AFTER read because the length is inside the packet: a client can
		// announce a huge message, and a decoder that allocates first is a
		// one-packet denial of service. ber.ReadPacket streams, so this catches
		// the oversized case without having pre-allocated for it.
		if len(packet.Bytes()) > maxMessageSize {
			s.log.Info("ldap message over the size limit", "bytes", len(packet.Bytes()),
				"remote", c.RemoteAddr().String())
			return
		}
		if len(packet.Children) < 2 {
			return
		}

		messageID, ok := packet.Children[0].Value.(int64)
		if !ok {
			return
		}
		op := packet.Children[1]
		// RFC 4513 §4. A bind immediately resets the session, even when a
		// critical control or a malformed request prevents authentication.
		if op.Tag == appBindRequest {
			*sess = session{}
		}

		// RFC 4511 §4.1.11 (specs/rfc4511.txt:766-771): a critical control the
		// server does not apply means it "MUST NOT perform the operation" and
		// answers unavailableCriticalExtension. Only paged results on a search
		// is applied, so every other critical one is refused. They were ignored:
		// a client asking for, say, a server-side sort it relies on got the
		// operation done without it. Unbind's criticality MUST be ignored, and
		// abandon has no response.
		var controls *ber.Packet
		if len(packet.Children) > 2 {
			controls = packet.Children[2]
		}
		if controls != nil && op.Tag != appUnbindRequest {
			if oid, critical := criticalControl(controls, op.Tag); critical {
				if op.Tag == appAbandonRequest {
					continue
				}
				if !s.write(c, newMessage(messageID, newResult(responseTag(op.Tag),
					resultUnavailableCriticalExtension, "",
					"the critical control "+oid+" is not supported by this server"))) {
					return
				}
				continue
			}
		}

		opCtx := ctx
		if sess.bound && sess.identity != nil && sess.identity.BindProof != "" {
			opCtx = WithBindProof(ctx, sess.identity.BindProof)
		}
		if !s.dispatch(opCtx, c, sess, messageID, op, controls) {
			return
		}
	}
}

// criticalControl reports the first control marked critical that the operation
// tagged op does not apply, among an LDAPMessage's controls ([0] SEQUENCE OF
// Control, RFC 4511 §4.1.11), and its type. A malformed controls element is
// treated as critical: refusing is the reading that cannot perform an
// operation the client meant to constrain.
func criticalControl(p *ber.Packet, op ber.Tag) (string, bool) {
	if p.ClassType != ber.ClassContext || p.Tag != 0 {
		return "", false
	}
	for _, ctl := range p.Children {
		if len(ctl.Children) == 0 {
			return "(malformed)", true
		}
		oid := ber.DecodeString(ctl.Children[0].Data.Bytes())
		if oid == oidPagedResults && op == appSearchRequest {
			continue
		}
		if len(ctl.Children) > 1 && ctl.Children[1].Tag == ber.TagBoolean {
			if v, ok := ctl.Children[1].Value.(bool); ok && v {
				return oid, true
			}
		}
	}
	return "", false
}

// responseTag is the response a request is answered in.
func responseTag(request ber.Tag) ber.Tag {
	switch request {
	case appSearchRequest:
		return appSearchResultDone
	case appExtendedRequest:
		return appExtendedResponse
	default:
		// Bind, Modify, Add, Del, ModifyDN and Compare: each response is the
		// request's tag plus one (RFC 4511 §4.2 to §4.10).
		return request + 1
	}
}

// dispatch handles one operation. It returns false to close the connection.
func (s *Server) dispatch(ctx context.Context, c net.Conn, sess *session, messageID int64, op, controls *ber.Packet) bool {
	switch op.Tag {
	case appBindRequest:
		return s.handleBind(ctx, c, sess, messageID, op)

	case appSearchRequest:
		return s.handleSearch(ctx, c, sess, messageID, op, controls)

	case appUnbindRequest:
		// No response is defined for unbind; the client expects the connection
		// to close.
		return false

	case appAbandonRequest:
		// No response is defined. Nothing here is long-running enough to abandon.
		return true

	case appExtendedRequest:
		return s.handleExtended(c, sess, messageID, op)

	// The four write operations, RFC 4511 §4.6 to §4.9.
	//
	// Each handler refuses first -- no Writer, or a bound identity outside the
	// write group -- so a read-only deployment behaves exactly as it did before
	// writes existed, down to the result code. See write.go.
	case appAddRequest:
		return s.handleAdd(ctx, c, sess, messageID, op)
	case appModifyRequest:
		return s.handleModify(ctx, c, sess, messageID, op)
	case appDelRequest:
		return s.handleDelete(ctx, c, sess, messageID, op)
	case appModifyDNRequest:
		return s.handleModifyDN(ctx, c, sess, messageID, op)

	case appCompareRequest:
		// Compare can be used as an oracle: ask whether userPassword equals X and
		// learn a credential one guess at a time, with no failed-login counter
		// anywhere. Refused.
		return s.write(c, newMessage(messageID, newResult(15,
			resultUnwillingToPerform, "", "compare is not supported")))

	default:
		return s.write(c, newMessage(messageID, newResult(appBindResponse,
			resultProtocolError, "", "unsupported operation")))
	}
}

// BindTimeout is the longest a bind may take, waiting for the hasher included.
// A refusal past it is answered busy, and the client retries.
const BindTimeout = 10 * time.Second

// Extended operation OIDs.
const (
	oidWhoAmI   = "1.3.6.1.4.1.4203.1.11.3"
	oidStartTLS = "1.3.6.1.4.1.1466.20037"
)

// handleExtended answers the two extended operations that matter, and refuses
// the rest.
//
// Dispatching on the OID rather than refusing the whole class, because "Who am
// I?" is how every operator checks that a bind worked -- `ldapwhoami` sends
// nothing else -- and a directory that cannot answer it looks broken during the
// first five minutes of every integration.
//
// StartTLS stays refused, and that is the important half. A server that answers
// success to StartTLS without actually upgrading the connection has told the
// client the channel is protected, and the client then sends a password over
// it in the clear. Refusing is the honest answer: run a TLS listener instead.
func (s *Server) handleExtended(c net.Conn, sess *session, messageID int64, op *ber.Packet) bool {
	var oid string
	if len(op.Children) > 0 {
		oid = op.Children[0].Data.String()
	}

	switch oid {
	case oidWhoAmI:
		resp := ber.Encode(ber.ClassApplication, ber.TypeConstructed, appExtendedResponse, nil, "ExtendedResponse")
		resp.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated,
			int64(resultSuccess), "resultCode"))
		resp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
		resp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnosticMessage"))

		// The authzId. Empty for an unbound connection, which is what RFC 4532
		// specifies for anonymous -- and is the honest answer rather than
		// inventing an identity for somebody who never proved one.
		authz := ""
		if sess.bound {
			authz = "dn:" + sess.dn
		}
		// Context tag 11 is responseValue in an ExtendedResponse.
		resp.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 11, authz, "responseValue"))
		return s.write(c, newMessage(messageID, resp))

	case oidStartTLS:
		s.log.Info("ldap StartTLS refused", "remote", c.RemoteAddr().String())
		return s.write(c, newMessage(messageID, newResult(appExtendedResponse,
			resultProtocolError, "", "StartTLS is not supported; connect to the LDAPS "+
				"listener instead. Answering success here without upgrading the "+
				"connection would have you send credentials in the clear.")))

	default:
		return s.write(c, newMessage(messageID, newResult(appExtendedResponse,
			resultProtocolError, "", "unsupported extended operation")))
	}
}

// handleBind authenticates a connection.
func (s *Server) handleBind(ctx context.Context, c net.Conn, sess *session, messageID int64, op *ber.Packet) bool {
	req, err := decodeBind(op)
	if err != nil {
		return s.write(c, newMessage(messageID, newResult(appBindResponse,
			resultProtocolError, "", "malformed bind request")))
	}

	if req.Version != 3 {
		return s.write(c, newMessage(messageID, newResult(appBindResponse,
			resultProtocolError, "", "only LDAPv3 is supported")))
	}
	if !req.Simple {
		return s.write(c, newMessage(messageID, newResult(appBindResponse,
			resultAuthMethodNotSupported, "", "only simple authentication is supported")))
	}

	// Anonymous bind: no DN and no password. Permitted, and it authenticates
	// nobody -- the session stays unbound, so anything requiring an identity
	// still refuses.
	if req.DN == "" && req.Password == "" {
		s.log.Debug("ldap anonymous bind", "remote", c.RemoteAddr().String())
		return s.write(c, newMessage(messageID, newResult(appBindResponse,
			resultSuccess, "", "")))
	}

	// # The unauthenticated bind, and why it is refused
	//
	// A DN with an EMPTY password. RFC 4513 §5.1.2 calls this an unauthenticated
	// bind, and it is what CVE-2017-14623 was about: applications ask "did the
	// bind return an error" and read a nil answer as "this person proved who
	// they are". They did not. They supplied a name.
	//
	// There is no option to permit it.
	//
	// The result code is the one §5.1.2 names: "Servers SHOULD by default fail
	// Unauthenticated Bind requests with a resultCode of unwillingToPerform."
	//
	// This returned invalidCredentials(49), which is a worse answer for the
	// person who actually hits it. An administrator whose client sends an empty
	// password reads "invalid credentials" and goes looking for a password
	// problem; the real fault is that the client is requesting a mode this
	// server refuses. unwillingToPerform(53) says so.
	//
	// It costs nothing to be specific here. The code is returned for every empty
	// password whether or not the DN exists, so it distinguishes nothing an
	// attacker could use -- and "this server refuses unauthenticated binds" is
	// something worth advertising anyway.
	if req.Password == "" {
		s.log.Warn("ldap unauthenticated bind refused (empty password)",
			"remote", c.RemoteAddr().String())
		return s.write(c, newMessage(messageID, newResult(appBindResponse,
			resultUnwillingToPerform, "",
			"a bind with an empty password authenticates nobody (RFC 4513 section 5.1.2)")))
	}

	username, err := s.usernameFromDN(req.DN)
	if err != nil {
		// Reported as invalid credentials, not as a bad DN. A distinguishable
		// error here tells an attacker which DNs exist in what shape, and the
		// application cannot do anything different with the answer anyway.
		// The error says what is wrong with the DN without repeating it.
		s.log.Info("ldap bind with an unusable DN", "err", err,
			"remote", c.RemoteAddr().String())
		return s.write(c, newMessage(messageID, newResult(appBindResponse,
			resultInvalidCredentials, "", "invalid credentials")))
	}

	// A deadline of its own. The verification waits for a slot in the hasher
	// the sign-in form shares, and this context otherwise lives as long as the
	// connection: a bind flood queued there without end, ahead of people
	// signing in at the browser, and kept waiting after the client had given up.
	bctx, cancel := context.WithTimeout(ctx, BindTimeout)
	defer cancel()
	id, err := s.auth.Authenticate(bctx, username, req.Password)
	if errors.Is(err, ErrBusy) {
		// Reported distinctly, and this is the one place a bind failure is
		// allowed to be distinguishable.
		//
		// The collapse below exists to deny an ENUMERATION oracle: the answer
		// must not differ between a user who exists and one who does not. A
		// throttle answer differs on neither -- the budget is charged for an
		// unknown username exactly as for a known one -- so it discloses
		// nothing about the directory, only that this caller has spent its
		// allowance, which that caller already knows.
		//
		// Saying "invalid credentials" here would be a lie with a cost. An
		// operator whose service account is being throttled by somebody else's
		// guessing run would read it as a wrong password and rotate a correct
		// credential, and the attack would stay invisible behind a symptom that
		// looks like their own misconfiguration.
		// Without the username: the audit trail records each bind by
		// subject, and this log is kept wherever its collector keeps it.
		s.log.Warn("ldap bind throttled", "remote", c.RemoteAddr().String())
		return s.write(c, newMessage(messageID, newResult(appBindResponse,
			resultBusy, "", "too many recent authentication failures")))
	}
	if errors.Is(err, ErrUnavailable) {
		// Before the collapse below, which is about what is said of a person:
		// this says nothing of anybody, and it is the same for every bind.
		s.log.Error("ldap bind could not be judged", "err", err, "remote", c.RemoteAddr().String())
		return s.write(c, newMessage(messageID, newResult(appBindResponse,
			resultUnavailable, "", "authentication is unavailable")))
	}
	if err != nil || id == nil {
		s.log.Info("ldap bind failed", "remote", c.RemoteAddr().String())
		// One message for every failure: no such user, wrong password,
		// deactivated account. Anything else is a user-enumeration oracle
		// reachable by anyone who can open the port.
		return s.write(c, newMessage(messageID, newResult(appBindResponse,
			resultInvalidCredentials, "", "invalid credentials")))
	}

	sess.bound, sess.identity, sess.dn = true, id, req.DN
	s.log.Info("ldap bind succeeded", "remote", c.RemoteAddr().String())
	return s.write(c, newMessage(messageID, newResult(appBindResponse, resultSuccess, "", "")))
}

// handleSearch answers a search.
func (s *Server) handleSearch(ctx context.Context, c net.Conn, sess *session, messageID int64, op, controls *ber.Packet) bool {
	req, err := decodeSearch(op)
	if err != nil {
		return s.write(c, newMessage(messageID, newResult(appSearchResultDone,
			resultProtocolError, "", "malformed search request")))
	}
	paged, err := pagedResultsOf(controls)
	if err != nil {
		return s.write(c, newMessage(messageID, newResult(appSearchResultDone,
			resultProtocolError, "", "malformed paged results control")))
	}
	var page searchPage
	if paged != nil {
		// The message ID and the page size are outside the SearchRequest.
		// A client can vary either while keeping the same search.
		page.request = sha256.Sum256(op.Data.Bytes())
		if paged.cookie != "" {
			saved, ok := sess.pages[paged.cookie]
			if !ok || saved.request != page.request {
				return s.write(c, newMessage(messageID, newResult(appSearchResultDone,
					resultProtocolError, "", "invalid cookie for this search")))
			}
			delete(sess.pages, paged.cookie)
			page = saved
		}
		if paged.size == 0 {
			return s.write(c, pagedDone(messageID, resultSuccess, ""))
		}
	}

	// The root DSE probe: base "", scope base. Clients send it before binding to
	// discover what the server supports, and answering it discloses nothing.
	if req.BaseDN == "" && req.Scope == scopeBaseObject {
		return s.writeRootDSE(c, messageID, req)
	}
	if normalDN(req.BaseDN) == normalDN(subschemaDN) && req.Scope == scopeBaseObject {
		return s.writeSubschema(c, messageID, req)
	}

	if !sess.bound && !s.cfg.AllowAnonymousSearch {
		s.log.Info("ldap anonymous search refused", "base", req.BaseDN,
			"remote", c.RemoteAddr().String())
		return s.write(c, newMessage(messageID, newResult(appSearchResultDone,
			resultInsufficientAccess, "",
			"bind before searching; anonymous search is disabled")))
	}

	if !s.underBase(req.BaseDN) {
		return s.write(c, newMessage(messageID, newResult(appSearchResultDone,
			resultNoSuchObject, s.cfg.BaseDN, "no such object")))
	}

	// The client's limit covers the entire result set. MaxResults and
	// the requested page size limit only this response.
	limit := s.cfg.MaxResults
	if req.SizeLimit > 0 {
		limit = min(limit, req.SizeLimit-page.returned)
	}
	if paged != nil {
		limit = min(limit, paged.size)
	}

	// §4.5.1.5's client-requested time limit. Zero means none, and the server's
	// own read deadline still applies on top -- "Servers may also enforce a
	// maximum time limit for the Search." Honoured because a client that asks
	// for two seconds has usually told its own caller the same thing, and a
	// directory that overruns it turns one slow query into a stalled request
	// somewhere the operator cannot see.
	if req.TimeLimit > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(req.TimeLimit)*time.Second)
		defer cancel()
	}

	var entries []*entry
	var position string
	var more bool
	directory, err := s.maySearchDirectory(ctx, sess)
	switch {
	case err != nil:
		// Return the lookup failure below. Never report an incomplete list as complete.
	case directory:
		entries, position, more, err = s.entriesFor(ctx, req, page.after, limit)
	case paged != nil && paged.cookie != "":
		return s.write(c, newMessage(messageID, newResult(appSearchResultDone,
			resultInsufficientAccess, "", "directory access changed during this search")))
	default:
		entries, err = s.ownEntry(ctx, sess, req)
	}
	if errors.Is(err, ErrBadPosition) {
		return s.write(c, newMessage(messageID, newResult(appSearchResultDone,
			resultProtocolError, "", "the paged results cookie is not one this directory issued")))
	}
	// `ctx.Err()` rather than `errors.Is(err, context.DeadlineExceeded)` alone:
	// a backing store is free to report cancellation as its own error type, and
	// several do -- pgx wraps, some drivers substitute. Asking the context
	// whether the deadline passed is a question about our own state, and does not
	// depend on a stranger's error-wrapping discipline.
	if err != nil && ctx.Err() != nil && req.TimeLimit > 0 {
		// §4.5.1.5's own result code, rather than `other`: a client that asked
		// for a time limit and hit it should be told which limit it hit.
		s.log.Info("ldap search exceeded the client's time limit",
			"seconds", req.TimeLimit, "remote", c.RemoteAddr().String())
		return s.write(c, newMessage(messageID, newResult(appSearchResultDone,
			resultTimeLimitExceeded, "", "the search exceeded the requested timeLimit")))
	}
	if errors.Is(err, ErrUnavailable) {
		s.log.Error("ldap search could not be answered", "err", err)
		return s.write(c, newMessage(messageID, newResult(appSearchResultDone,
			resultUnavailable, "", "the directory is unavailable")))
	}
	if err != nil {
		s.log.Error("ldap search", "err", err)
		return s.write(c, newMessage(messageID, newResult(appSearchResultDone,
			resultOther, "", "search failed")))
	}

	atLimit := req.SizeLimit > 0 && page.returned+len(entries) == req.SizeLimit
	if paged != nil && more && !atLimit && len(sess.pages) >= maxPagedSearches {
		return s.write(c, newMessage(messageID, newResult(appSearchResultDone,
			resultUnwillingToPerform, "", "finish or abandon an open paged search first")))
	}
	for _, e := range entries {
		if !s.write(c, newMessage(messageID, newSearchEntry(e, req.Attrs, req.TypesOnly))) {
			return false
		}
	}

	// A list cut short says so. Success said a directory of 501 had 500 people
	// in it, which an application reads as the person after them not existing.
	switch {
	case paged != nil && more && atLimit:
		return s.write(c, pagedDone(messageID, resultSizeLimitExceeded, ""))
	case paged != nil && more:
		if sess.pages == nil {
			sess.pages = make(map[string]searchPage)
		}
		cookie := rand.Text()
		page.after = position
		page.returned += len(entries)
		sess.pages[cookie] = page
		return s.write(c, pagedDone(messageID, resultSuccess, cookie))
	case paged != nil:
		return s.write(c, pagedDone(messageID, resultSuccess, ""))
	case more && req.SizeLimit > 0 && req.SizeLimit <= s.cfg.MaxResults:
		// specs/rfc4511.txt:2780: "the size limit specified by the client".
		return s.write(c, newMessage(messageID, newResult(appSearchResultDone,
			resultSizeLimitExceeded, "", "more entries match than the size limit asked for")))
	case more:
		return s.write(c, newMessage(messageID, newResult(appSearchResultDone,
			resultAdminLimitExceeded, "", "more entries match than one search returns; "+
				"ask for them a page at a time with the paged results control")))
	}
	return s.write(c, newMessage(messageID, newResult(appSearchResultDone, resultSuccess, "", "")))
}

// maySearchDirectory reports whether this connection may see entries other
// than its own, as the bound identity's groups stand now. See
// Config.SearchGroup and currentIdentity.
func (s *Server) maySearchDirectory(ctx context.Context, sess *session) (bool, error) {
	if s.cfg.AllowAnonymousSearch {
		return true, nil
	}
	if s.cfg.SearchGroup == "" && !s.writesConfigured() {
		return false, nil
	}
	id, err := s.currentIdentity(ctx, sess)
	return inGroup(id, s.cfg.SearchGroup) || (s.writesConfigured() && inGroup(id, s.cfg.WriteGroup)), err
}

// ownEntry answers a search for a connection that may see only itself: the
// bound identity, read again now, if the request's base and filter would
// include it. Anyone else's DN returns nothing, the same nothing whether or
// not that person exists, so the base-object form cannot be used to ask who
// has an account.
func (s *Server) ownEntry(ctx context.Context, sess *session, req *searchRequest) ([]*entry, error) {
	self, err := s.currentIdentity(ctx, sess)
	if err != nil || self == nil {
		return nil, err
	}
	if req.Scope == scopeBaseObject {
		username, uerr := s.usernameFromDN(req.BaseDN)
		if uerr != nil {
			return nil, nil
		}
		asked, lerr := s.auth.Lookup(ctx, username)
		if errors.Is(lerr, ErrUnavailable) {
			return nil, lerr
		}
		if lerr != nil || asked == nil || !equalFold(asked.Username, self.Username) {
			return nil, nil
		}
	}
	e := s.entryFor(self)
	if !s.scopeReaches(req, s.dnFor(self.Username)) || !req.Filter.Matches(e) {
		return nil, nil
	}
	return []*entry{e}, nil
}

// scopeReaches reports whether a search's base and scope include the person
// entry at dn, which is always a child of the configured base DN.
//
// The base was checked only for lying under the configured one, so a one-level
// or subtree search based at `ou=groups,…`, or at a person, returned every
// person in the directory. RFC 4511 §4.5.1.2 scopes are about where entries
// are, and a person's entry is in exactly one place. (A base-object search was
// already exact: usernameFromDN requires the rest of the DN to be the base.)
func (s *Server) scopeReaches(req *searchRequest, dn string) bool {
	base := normalDN(req.BaseDN)
	switch req.Scope {
	case scopeBaseObject:
		return base == normalDN(dn)
	case scopeSingleLevel:
		return base == normalDN(s.cfg.BaseDN)
	default:
		return base == normalDN(s.cfg.BaseDN) || base == normalDN(dn)
	}
}

// normalDN lowercases a DN and drops the spaces clients put around its commas
// and equals signs, so `uid=a, dc=x` and `UID=a,DC=x` compare equal.
func normalDN(dn string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(dn)), ",")
	for i, p := range parts {
		attr, value, ok := strings.Cut(p, "=")
		if ok {
			parts[i] = strings.TrimSpace(attr) + "=" + strings.TrimSpace(value)
		} else {
			parts[i] = strings.TrimSpace(p)
		}
	}
	return strings.Join(parts, ",")
}

// entriesFor resolves a search to entries, from after, at most limit of them.
// more says others match past the position it answers.
func (s *Server) entriesFor(ctx context.Context, req *searchRequest, after string, limit int) (
	[]*entry, string, bool, error) {
	if found, position, more, handled, err := s.groupSearch(ctx, req, after, limit); handled {
		return found, position, more, err
	}
	// A base-object search on a specific user DN is the common shape: an
	// application binds as a service account and reads one person. So is a
	// subtree search based on that DN, which reaches the same one entry.
	if req.Scope == scopeBaseObject ||
		(req.Scope == scopeWholeSubtree && normalDN(req.BaseDN) != normalDN(s.cfg.BaseDN)) {
		username, err := s.usernameFromDN(req.BaseDN)
		if err != nil {
			return nil, "", false, nil
		}
		if !s.scopeReaches(req, s.dnFor(username)) {
			return nil, "", false, nil
		}
		id, err := s.auth.Lookup(ctx, username)
		if errors.Is(err, ErrUnavailable) {
			// An empty answer is a statement that nobody is there, which a
			// service reading this directory is entitled to act on.
			return nil, "", false, err
		}
		if err != nil || id == nil {
			return nil, "", false, nil
		}
		e := s.entryFor(id)
		if req.Filter.Matches(e) {
			return []*entry{e}, "", false, nil
		}
		return nil, "", false, nil
	}
	// The people are the base DN's children and nobody else's: a one-level
	// search anywhere else reaches none of them.
	if normalDN(req.BaseDN) != normalDN(s.cfg.BaseDN) {
		return nil, "", false, nil
	}
	if req.Scope == scopeWholeSubtree {
		return s.walkAll(ctx, req, after, limit)
	}
	return s.walkPeople(ctx, req, after, limit)
}

// entryFor renders one identity.
//
// There is no userPassword attribute, at any value. Some directories return a
// hash; some return a placeholder. Both teach applications to compare passwords
// themselves, which is how a credential ends up compared with == in somebody
// else's code.
func (s *Server) entryFor(id *Identity) *entry {
	attrs := map[string][]string{
		"objectClass":  s.personClasses(),
		s.cfg.UserAttr: {id.Username},
		"cn":           {firstNonEmpty(id.DisplayName, id.Username)},
		// `sn` is a MUST attribute of `person` (RFC 4519), and this entry claims
		// that class four lines up. It was simply absent before writes existed,
		// which made every entry here schema-invalid against a class it declared
		// -- found by working out what an Add would have to require.
		//
		// The fallback matters as much as the column. Rows that predate the
		// column have no surname, and returning no `sn` for them would leave the
		// original defect in place for every existing account. A directory whose
		// `cn` is a whole name and whose `sn` is derived from it is ordinary; an
		// entry missing a MUST attribute is not.
		"sn": {firstNonEmpty(id.Surname, surnameFrom(id.DisplayName), id.Username)},
	}
	if id.Email != "" {
		attrs["mail"] = []string{id.Email}
	}
	if id.DisplayName != "" {
		attrs["displayName"] = []string{id.DisplayName}
	}
	if id.GivenName != "" {
		attrs["givenName"] = []string{id.GivenName}
	}
	if len(id.Groups) > 0 {
		// Full DNs, which is what directory-aware software expects to match on --
		// a bare name here works with some clients and silently matches nothing
		// in others.
		dns := make([]string, 0, len(id.Groups))
		for _, g := range id.Groups {
			dns = append(dns, fmt.Sprintf("cn=%s,ou=groups,%s", g, s.cfg.BaseDN))
		}
		attrs["memberOf"] = dns
	}
	s.addPosixAccount(attrs, id)
	return &entry{DN: s.dnFor(id.Username), Attrs: attrs}
}

func (s *Server) dnFor(username string) string {
	return fmt.Sprintf("%s=%s,%s", s.cfg.UserAttr, username, s.cfg.BaseDN)
}

// usernameFromDN extracts the login name from a bind DN.
//
// Only the leading RDN is read, and only when it uses the configured naming
// attribute. Searching the whole DN for something that looks like a username is
// how `uid=admin,ou=uid=alice,...` becomes a way to bind as somebody else.
func (s *Server) usernameFromDN(dn string) (string, error) {
	dn = strings.TrimSpace(dn)
	if dn == "" {
		return "", fmt.Errorf("empty DN")
	}
	first := dn
	if i := strings.IndexByte(dn, ','); i >= 0 {
		first = dn[:i]
	}
	attr, value, ok := strings.Cut(first, "=")
	if !ok {
		return "", fmt.Errorf("DN does not begin with attribute=value")
	}
	if !equalFold(strings.TrimSpace(attr), s.cfg.UserAttr) {
		return "", fmt.Errorf("DN begins with %q, expected %q", attr, s.cfg.UserAttr)
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("DN has an empty %s", s.cfg.UserAttr)
	}
	// The suffix must match, ALWAYS.
	//
	// The first version only checked when there was something after the leading
	// RDN, so a bare `uid=alice` -- no suffix at all -- skipped the check and
	// bound. Validation you can bypass by omitting the thing being validated is
	// not validation. Caught by a test, not by reading it.
	rest := strings.TrimPrefix(strings.TrimPrefix(dn, first), ",")
	if !equalFold(strings.TrimSpace(rest), s.cfg.BaseDN) {
		return "", fmt.Errorf("DN is not under %s", s.cfg.BaseDN)
	}
	return value, nil
}

func (s *Server) underBase(dn string) bool {
	dn, base := normalDN(dn), normalDN(s.cfg.BaseDN)
	return dn == base || strings.HasSuffix(dn, ","+base)
}

// writeRootDSE answers the pre-bind capability probe.
func (s *Server) writeRootDSE(c net.Conn, messageID int64, req *searchRequest) bool {
	e := &entry{DN: "", Attrs: map[string][]string{
		"objectClass":          {"top", "LDAProotDSE"},
		"namingContexts":       {s.cfg.BaseDN},
		"supportedLDAPVersion": {"3"},
		// No supportedExtension, and specifically no StartTLS: advertising an
		// extension that is refused is how a client decides to try it, fails,
		// and falls back to plaintext.
		"supportedControl":  {oidPagedResults},
		"subschemaSubentry": {subschemaDN},
		"vendorName":        {"Signari"},
	}}
	if !s.write(c, newMessage(messageID, newSearchEntry(e, req.Attrs, req.TypesOnly))) {
		return false
	}
	return s.write(c, newMessage(messageID, newResult(appSearchResultDone, resultSuccess, "", "")))
}

func (s *Server) write(c net.Conn, p *ber.Packet) bool {
	if err := c.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return false
	}
	if _, err := c.Write(p.Bytes()); err != nil {
		return false
	}
	return true
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// surnameFrom takes the last word of a display name.
//
// A guess, and labelled as one. It exists only for rows that predate the
// surname column: the alternative for those is publishing a `person` entry with
// no `sn`, which every schema-aware client is entitled to reject. A row written
// through this directory carries the surname the client actually sent, and this
// function is not consulted.
func surnameFrom(displayName string) string {
	fields := strings.Fields(displayName)
	if len(fields) == 0 {
		return ""
	}
	return fields[len(fields)-1]
}
