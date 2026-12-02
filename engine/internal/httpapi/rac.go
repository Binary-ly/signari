package httpapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/rac"
	"signari.dev/engine/internal/store"
)

// Remote access through the browser.
//
// The browser speaks the Guacamole protocol over a WebSocket; this endpoint
// authenticates the person, decides whether they may reach the host, opens a
// connection to guacd, and then copies bytes.
//
// # Everything before the copying is the product
//
// guacd will connect to whatever it is told to connect to. It has no notion of
// a user and cannot be given one. So the order here is not incidental:
//
//	1. the request's origin         is this OUR page asking
//	2. a signed-in session          who
//	3. the access policy            may they be here at all, right now
//	4. the connection's group       is this machine theirs to reach
//	5. an audit entry               recorded before a single byte moves
//	6. guacd
//
// Step 1 was missing from this list and from this position, and the omission was
// not cosmetic. The WebSocket library checks the origin during the upgrade --
// correctly, and it is still doing so -- but the upgrade is the LAST thing that
// happens here. guacd had already been dialled, which means a connection to the
// target host was already open, a session row was already written and an audit
// entry already recorded, before anything asked who was asking.
//
// A WebSocket handshake carries cookies like any other request, so a page on
// another origin could open one against a signed-in victim: every check above
// passes, because the victim genuinely is entitled to that host. The attacker
// cannot read a byte -- the upgrade is refused a moment later -- but the
// connection to the internal machine happened, and it happens again on every
// reload of their page. An origin check that runs after the side effects is a
// check on the wrong thing.
//
// Steps 2 and 3 are separate on purpose. Policy answers "is this person, on
// this device, from this network, permitted"; the group answers "is this
// particular machine theirs". Collapsing them would mean either every host
// shares one rule or the policy language grows a copy of group membership.

// racHandshakeTimeout bounds the guacd handshake.
const racHandshakeTimeout = 10 * time.Second

// guacdTLSFromEnv reads how guacd is reached. A value that does not work is
// refused here, because the fallback would be credentials in the clear.
func guacdTLSFromEnv(addr string) (*tls.Config, error) {
	ca := os.Getenv("SIGNARI_GUACD_CA")
	if os.Getenv("SIGNARI_GUACD_TLS") != "1" {
		if ca != "" {
			return nil, errors.New("SIGNARI_GUACD_CA is set and SIGNARI_GUACD_TLS is not 1, so it would be ignored")
		}
		return nil, nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("SIGNARI_GUACD_ADDR %q needs a host and port for TLS: %w", addr, err)
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return nil, fmt.Errorf("reading SIGNARI_GUACD_CA: %w", err)
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("SIGNARI_GUACD_CA %s holds no certificate", ca)
		}
	}
	return config, nil
}

// handleRACConnect proxies a browser to guacd.
func (s *Server) handleRACConnect(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	if s.guacdAddr == "" {
		// Not configured. Said plainly rather than 404: an operator who has
		// registered connections and not set the address should be told which
		// half is missing.
		writeError(w, http.StatusServiceUnavailable, "unavailable",
			"remote access is not configured on this server")
		return
	}

	// Before the session is even looked up, because everything below it has an
	// effect somewhere: a policy evaluation, an audit row, a TCP connection to a
	// machine somebody cares about.
	if !sameOriginRequest(r) {
		s.log.InfoContext(ctx, "remote access refused: cross-origin upgrade",
			"origin", r.Header.Get("Origin"), "correlation_id", correlationID(ctx))
		writeError(w, http.StatusForbidden, "access_denied",
			"a remote access session may only be opened from this site")
		return
	}

	sid, userID, orgID, ok := s.currentSession(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "sign in first")
		return
	}

	slug := r.PathValue("slug")
	conn, err := store.LoadRACConnection(ctx, s.db, orgID, slug)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "no such connection")
		return
	}

	// The access policy, exactly as every other authorization goes through it.
	mfa, amr := sessionFactors(ctx, s.db, sid)
	if pd := s.checkAccessPolicy(ctx, r, orgID, "rac:"+slug, userID,
		"remote_access", mfa, amr); pd != nil {
		s.log.InfoContext(ctx, "remote access refused by policy", "connection", slug,
			"rule", pd.Rule, "correlation_id", correlationID(ctx))
		writeError(w, http.StatusForbidden, "access_denied", pd.Message)
		return
	}

	// And the connection's own group requirement.
	allowed, err := store.MayUse(ctx, s.db, conn, userID)
	if err != nil {
		s.log.ErrorContext(ctx, "checking remote access group", "err", err)
		writeError(w, http.StatusInternalServerError, "server_error", "unavailable")
		return
	}
	if !allowed {
		// The same answer as an unknown connection. Distinguishing them would
		// let anybody enumerate which machines exist by asking for each in turn.
		writeError(w, http.StatusNotFound, "not_found", "no such connection")
		return
	}

	width := intParam(r, "width", 1024)
	height := intParam(r, "height", 768)
	dpi := intParam(r, "dpi", 96)

	target, err := conn.Resolve(s.cfg.Root, width, height, dpi)
	if err != nil {
		s.log.ErrorContext(ctx, "resolving a remote connection", "err", err, "connection", slug)
		writeError(w, http.StatusInternalServerError, "server_error", "unavailable")
		return
	}

	// Recorded BEFORE anything is opened. An audit entry written after a
	// successful connection misses every attempt that failed at guacd -- which
	// is the half somebody investigating an incident wants.
	s.auditDetached(ctx, audit.Event{
		Type: "rac.session_requested", OrgID: orgID, SubjectID: userID,
		CorrelationID: correlationID(ctx),
		Detail: map[string]any{
			"connection": slug, "protocol": conn.Protocol, "host": conn.Hostname,
		},
	})

	// A place first, so a machine with room for two is never asked for a third.
	// A failure to record is a refusal when there is a cap to keep, and when
	// there is none it costs only the record, as it always did.
	sessionID, err := store.ReserveRACSession(ctx, s.db, conn, userID)
	switch {
	case errors.Is(err, store.ErrRACFull):
		writeError(w, http.StatusTooManyRequests, "connection_full", err.Error())
		return
	case err != nil && conn.MaxConnections > 0:
		s.log.ErrorContext(ctx, "reserving a remote session", "err", err)
		writeError(w, http.StatusInternalServerError, "server_error", "unavailable")
		return
	case err != nil:
		s.log.ErrorContext(ctx, "recording a remote session", "err", err)
	}
	guac, err := rac.DialTLS(s.guacdAddr, target, racHandshakeTimeout, s.guacdTLS)
	if err != nil {
		s.log.ErrorContext(ctx, "connecting to guacd", "err", err, "connection", slug)
		if sessionID != "" {
			_ = store.EndRACSession(ctx, s.db, sessionID, "the remote host could not be reached")
		}
		writeError(w, http.StatusBadGateway, "upstream_error",
			"the remote host could not be reached")
		return
	}
	defer func() { _ = guac.Close() }()
	if sessionID != "" {
		if err := store.NoteRACSession(ctx, s.db, sessionID, guac.ID); err != nil {
			s.log.ErrorContext(ctx, "recording a remote session", "err", err)
		}
	}
	started := time.Now()

	// The tunnel outlives the listener's request timeouts by design: the upgrade
	// hijacks the connection, which clears them (see listener.go), and its
	// lifetime is bounded instead by the re-checks below.
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols: []string{"guacamole"},
		// nil means same-origin only: the library compares the Origin host to
		// the request Host (`authenticateOrigin`, coder/websocket v1.8.15).
		//
		// Kept even though the handler now checks the origin itself, before any
		// of this runs. Two checks of one rule is usually a smell; here the
		// earlier one exists to protect the SIDE EFFECTS above and this one
		// protects the STREAM, and a future edit that reorders the handler
		// should not be able to open a cross-origin socket by accident.
		OriginPatterns: nil,
	})
	if err != nil {
		s.log.InfoContext(ctx, "websocket upgrade refused", "err", err)
		if sessionID != "" {
			_ = store.EndRACSession(ctx, s.db, sessionID, "upgrade failed")
		}
		return
	}

	// Asked again while the channel is open: the session behind it, the access
	// policy and the connection's group, the three things that admitted the
	// person a moment ago. Each can stop being true -- a sign-out, a revoked
	// session, a deactivated account (which revokes every session), a new deny
	// rule, a removed membership -- and none of them used to reach a channel
	// already open. A check that cannot be made ends the channel rather than
	// assuming it would have passed.
	recheck := func(ctx context.Context) (bool, string) {
		if conn.MaxDuration > 0 && time.Since(started) >= conn.MaxDuration {
			return false, "the connection's maximum duration passed"
		}
		if sessionID != "" {
			if err := store.TouchRACSession(ctx, s.db, sessionID); err != nil {
				s.log.ErrorContext(ctx, "noting a remote session", "err", err)
			}
		}
		live, err := store.SessionLive(ctx, s.db, sid)
		if err != nil {
			s.log.ErrorContext(ctx, "re-checking a remote session", "err", err)
			return false, "the session could not be re-checked"
		}
		if !live {
			return false, "the sign-in session ended"
		}
		mfa, amr := sessionFactors(ctx, s.db, sid)
		if pd := s.checkAccessPolicy(ctx, r, orgID, "rac:"+slug, userID,
			"remote_access", mfa, amr); pd != nil {
			return false, "refused by the access policy: " + pd.Rule
		}
		if still, err := store.MayUse(ctx, s.db, conn, userID); err != nil {
			s.log.ErrorContext(ctx, "re-checking remote access group", "err", err)
			return false, "the session could not be re-checked"
		} else if !still {
			return false, "no longer in the connection's group"
		}
		return true, ""
	}
	reason := rac.Proxy(ctx, wsPeer{ws}, guac, recheck)

	if sessionID != "" {
		if err := store.EndRACSession(context.Background(), s.db, sessionID, reason); err != nil {
			s.log.ErrorContext(ctx, "closing the remote session record", "err", err)
		}
	}
	s.auditDetached(context.Background(), audit.Event{
		Type: "rac.session_ended", OrgID: orgID, SubjectID: userID,
		CorrelationID: correlationID(ctx),
		Detail:        map[string]any{"connection": slug, "reason": reason},
	})
	_ = ws.Close(websocket.StatusNormalClosure, "")
}

// wsPeer adapts a WebSocket to rac.Peer.
//
// The adapter is here rather than in the rac package so that package does not
// depend on a WebSocket library to describe something that is not about
// WebSockets.
type wsPeer struct{ ws *websocket.Conn }

func (p wsPeer) ReadMessage(ctx context.Context) ([]byte, error) {
	typ, data, err := p.ws.Read(ctx)
	if err != nil {
		if websocket.CloseStatus(err) == websocket.StatusNormalClosure {
			return nil, rac.ErrNormalClose
		}
		return nil, err
	}
	if typ != websocket.MessageText {
		// The Guacamole protocol is text. A binary frame is either a confused
		// client or somebody probing.
		return nil, errors.New("client sent a binary frame")
	}
	return data, nil
}

func (p wsPeer) WriteMessage(ctx context.Context, data []byte) error {
	err := p.ws.Write(ctx, websocket.MessageText, data)
	if err != nil && websocket.CloseStatus(err) == websocket.StatusNormalClosure {
		return rac.ErrNormalClose
	}
	return err
}

// handleRACList shows what a user may reach.
func (s *Server) handleRACList(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, userID, orgID, ok := s.currentSession(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "sign in first")
		return
	}
	conns, err := store.ListRACConnections(ctx, s.db, orgID, userID)
	if err != nil {
		s.log.ErrorContext(ctx, "listing remote connections", "err", err)
		writeError(w, http.StatusInternalServerError, "server_error", "unavailable")
		return
	}

	out := make([]map[string]any, 0, len(conns))
	for _, c := range conns {
		// Deliberately no parameters and no credentials: this answers "what may
		// I reach", not "how does the server reach it".
		out = append(out, map[string]any{
			"slug": c.Slug, "name": c.DisplayName, "protocol": c.Protocol,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"connections": out})
}

func intParam(r *http.Request, name string, def int) int {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 || n > 10000 {
		return def
	}
	return n
}

// sameOriginRequest reports whether a request came from this server's own pages.
//
// ASVS 5.0.0 V4.4.2: "during the initial HTTP WebSocket handshake, the Origin
// header field is checked against a list of origins allowed for the
// application."
//
// The same rule the WebSocket library applies, hoisted so it can run before the
// handler does anything: Origin's host must equal the Host the request was sent
// to.
//
// An ABSENT Origin is allowed, which is the library's behaviour too and is
// deliberate rather than inherited. Browsers always send Origin on a WebSocket
// handshake and on any cross-site form post, so absence means a non-browser
// client -- a CLI, a test, a native app -- and those are not the thing this
// defends against. A browser cannot suppress the header, so nothing an attacker
// controls reaches this branch.
func sameOriginRequest(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}
