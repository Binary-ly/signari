package httpapi

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"sync"

	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/clientip"
	"signari.dev/engine/internal/logging"
)

// WithCorrelation assigns every request an id and puts it on the context.
//
// One id ties the log lines, the audit rows and the code shown to the user
// together. The point is the last of those: when someone says "it said
// 7QF-2K9", support can pull the entire decision trace for that request instead
// of asking what time it was and guessing. Nothing in this field does that
// today, and it costs a uuid per request.
func (s *Server) withCorrelation(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Deliberately NOT taken from an inbound header. A caller-supplied
		// correlation id lets one client forge entries that appear to belong to
		// another's request trace, and there is no upstream here whose id we
		// need to preserve.
		id := newCorrelationID()
		if id == "" {
			// No entropy. Serving a request we cannot trace is worse than
			// failing it loudly on a machine that has bigger problems.
			writeError(w, http.StatusInternalServerError, "server_error", "unavailable")
			return
		}
		// Through the logging package, so every line logged with this
		// request's context names it without the call site having to.
		ctx := logging.WithCorrelation(r.Context(), id)

		// Echoed so an operator reading a proxy log or a client's network trace
		// can find the same request. Safe to expose: it identifies a request,
		// not a principal, and it is unguessable.
		w.Header()["X-Correlation-Id"] = []string{id}

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// withEdgeContext applies withClientIP followed by withCorrelation using a
// single http.Request shallow copy instead of two. Individual withClientIP and
// withCorrelation methods remain unchanged for direct callers and tests.
func (s *Server) withEdgeContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied := s.clientIPs.Source() != clientip.Socket
		var remoteAddr string
		if !proxied {
			s.warnIfBehindAnUnnamedProxy(r)
		} else {
			ip := s.clientIPs.ClientIP(r)
			if len(ip) > 0 && ip[0] != '[' && !hasColon(ip) {
				remoteAddr = ip + ":0"
			} else {
				remoteAddr = net.JoinHostPort(ip, "0")
			}
		}
		id := newCorrelationID()
		if id == "" {
			writeError(w, http.StatusInternalServerError, "server_error", "unavailable")
			return
		}
		ctx := logging.WithCorrelation(r.Context(), id)
		w.Header()["X-Correlation-Id"] = []string{id}
		r2 := r.WithContext(ctx)
		if proxied {
			r2.RemoteAddr = remoteAddr
		}
		next.ServeHTTP(w, r2)
	})
}

// correlationID returns the id for this request, or "" outside a request.
func correlationID(ctx context.Context) string { return logging.Correlation(ctx) }

// shortCode renders a correlation id as something a person can read aloud.
//
// Nine characters from an alphabet with no 0/O or 1/I/L, grouped in threes. A
// user reading a uuid over the phone will get it wrong; this is the difference
// between a support call that can look up the request and one that cannot.
//
// It is a display form of the full id, not a replacement: the id is what is
// stored and searched. The short code narrows a search to a handful of rows,
// which is all support needs to start.
func shortCode(id string) string {
	const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	if id == "" {
		return ""
	}
	// Derived from the id so the same request always yields the same code,
	// rather than being independently random and needing its own column.
	out := make([]byte, 0, 11)
	for i, b := range []byte(id) {
		if i >= 9 {
			break
		}
		if i > 0 && i%3 == 0 {
			out = append(out, '-')
		}
		out = append(out, alphabet[int(b)%len(alphabet)])
	}
	return string(out)
}

// auditDetached writes an audit event in its own transaction.
//
// For decision points that have no transaction of their own -- a failed login
// writes nothing else, so there is nothing to join. Everywhere a transaction
// DOES exist, audit.Write must join it instead: an audit row that commits
// independently of the decision it describes can outlive a rollback and become
// a record of something that never happened.
//
// A failure here is logged, not returned. The operation these accompany has
// already been refused, so there is no outcome left to fail.
//
// Committed before this returns, with the records other requests are writing at
// the same moment: one transaction and one hold of the chain's lock for all of
// them (audit.Detached, E.32).
func (s *Server) auditDetached(ctx context.Context, e audit.Event) {
	if err := s.detachedAudit.Write(ctx, s.db, e); err != nil {
		s.log.ErrorContext(ctx, "auditing", "event", e.Type, "err", err)
	}
}

const hexDigits = "0123456789abcdef"

type corrRandChunk struct {
	buf [4096]byte
	off int
}

var corrRandPool = sync.Pool{
	New: func() any {
		return &corrRandChunk{off: 4096}
	},
}

// newCorrelationID returns a RFC 4122 version 4 uuid.
//
// Drawn in 4 KiB chunks from crypto/rand.Reader per pooled buffer so every HTTP
// request gets 122 bits of CSPRNG trace entropy without paying a getrandom
// syscall and five intermediate string allocations per request. Bearer secrets
// (sessions, codes, jtis) still read directly from crypto/rand.Reader per call.
func newCorrelationID() string {
	ch := corrRandPool.Get().(*corrRandChunk)
	if ch.off+16 > len(ch.buf) {
		if _, err := io.ReadFull(rand.Reader, ch.buf[:]); err != nil {
			ch.off = len(ch.buf)
			corrRandPool.Put(ch)
			return ""
		}
		ch.off = 0
	}
	var b [16]byte
	copy(b[:], ch.buf[ch.off:ch.off+16])
	ch.off += 16
	corrRandPool.Put(ch)

	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10

	var dst [36]byte
	writeHexPair := func(di, si int) {
		v := b[si]
		dst[di] = hexDigits[v>>4]
		dst[di+1] = hexDigits[v&0x0f]
	}
	writeHexPair(0, 0)
	writeHexPair(2, 1)
	writeHexPair(4, 2)
	writeHexPair(6, 3)
	dst[8] = '-'
	writeHexPair(9, 4)
	writeHexPair(11, 5)
	dst[13] = '-'
	writeHexPair(14, 6)
	writeHexPair(16, 7)
	dst[18] = '-'
	writeHexPair(19, 8)
	writeHexPair(21, 9)
	dst[23] = '-'
	writeHexPair(24, 10)
	writeHexPair(26, 11)
	writeHexPair(28, 12)
	writeHexPair(30, 13)
	writeHexPair(32, 14)
	writeHexPair(34, 15)
	return string(dst[:])
}
