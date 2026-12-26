package store

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"signari.dev/engine/internal/risk"
)

// RecordAuthLocation stores where an authentication came from.
//
// Coordinates are rounded HERE, at the write. A precise value rounded only when
// displayed is still a precise value in the database, and the database is what
// leaks.
func RecordAuthLocation(ctx context.Context, db *pgxpool.Pool, userID, orgID string, loc risk.Location) error {
	if !loc.Known {
		// Recorded anyway, with source 'unknown'. The absence of a position is
		// itself worth keeping: it is what distinguishes "this user has never been
		// located" from "we have no history for them", and the second is what a
		// first sign-in looks like.
		_, err := db.Exec(ctx, `
			INSERT INTO core.auth_locations (user_id, org_id, source)
			VALUES ($1::uuid, $2::uuid, 'unknown')`, userID, orgID)
		return err
	}
	_, err := db.Exec(ctx, `
		INSERT INTO core.auth_locations
			(user_id, org_id, country, region, latitude, longitude, source)
		VALUES ($1::uuid, $2::uuid, NULLIF($3,''), NULLIF($4,''), $5, $6, 'geoip')`,
		userID, orgID, loc.Country, loc.Region,
		risk.RoundCoarse(loc.Latitude), risk.RoundCoarse(loc.Longitude))
	return err
}

// PreviousAuthLocation returns the most recent KNOWN position for a user.
//
// Skips the unknown rows deliberately: comparing against "we did not know where
// they were last time" answers nothing, and the last position we actually have
// is the only useful comparison.
func PreviousAuthLocation(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, userID string) (risk.Location, error) {
	var loc risk.Location
	var country, region *string
	var lat, lon *float64
	var at time.Time

	err := db.QueryRow(ctx, `
		SELECT country, region, latitude, longitude, occurred_at
		FROM core.auth_locations
		WHERE user_id = $1::uuid AND source = 'geoip' AND latitude IS NOT NULL
		ORDER BY occurred_at DESC
		LIMIT 1`, userID).Scan(&country, &region, &lat, &lon, &at)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return risk.Location{Known: false}, nil
		}
		return risk.Location{Known: false}, err
	}
	if lat == nil || lon == nil {
		return risk.Location{Known: false}, nil
	}
	loc.Latitude, loc.Longitude, loc.At, loc.Known = *lat, *lon, at, true
	if country != nil {
		loc.Country = *country
	}
	if region != nil {
		loc.Region = *region
	}
	return loc, nil
}

// CountrySeen reports whether userID has signed in from country before, and
// whether there is any located history to ask. A person with no history has
// no "new" country: the first sign-in is not a risk signal.
func CountrySeen(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, userID, country string) (seen, history bool, err error) {
	err = db.QueryRow(ctx, `
		SELECT coalesce(bool_or(country = $2), false), count(*) > 0
		  FROM core.auth_locations
		 WHERE user_id = $1::uuid AND source = 'geoip' AND country IS NOT NULL`,
		userID, country).Scan(&seen, &history)
	return seen, history, err
}

// LocationCombiner coalesces concurrent RecordAuthLocation writes into a single
// synchronous multi-row INSERT so concurrent sign-ins share one WAL commit
// without losing durability. Every caller waits until its row is durably
// inserted, and nothing is retained once nothing is in flight.
type LocationCombiner struct {
	mu   sync.Mutex
	last *locationGroup
}

type locationEntry struct {
	userID, orgID   string
	country, region string
	lat, lon        float64
	known           bool
}

type locationGroup struct {
	entries []locationEntry
	open    bool
	turn    chan struct{}
	done    chan struct{}
	after   *locationGroup
	errs    []error
}

const (
	maxLocationGroup       = 64
	locationCombineTimeout = 10 * time.Second
)

// NewLocationCombiner returns a combiner with nothing in flight.
func NewLocationCombiner() *LocationCombiner { return &LocationCombiner{} }

// Record durably inserts one sign-in location through db, combining with
// concurrent callers arriving while an earlier insert is in flight. A nil
// receiver falls back to RecordAuthLocation directly.
func (lc *LocationCombiner) Record(ctx context.Context, db *pgxpool.Pool, userID, orgID string, loc risk.Location) error {
	if lc == nil {
		return RecordAuthLocation(ctx, db, userID, orgID, loc)
	}
	entry := locationEntry{
		userID:  userID,
		orgID:   orgID,
		country: loc.Country,
		region:  loc.Region,
		lat:     loc.Latitude,
		lon:     loc.Longitude,
		known:   loc.Known,
	}

	lc.mu.Lock()
	g, sends := lc.last, false
	switch {
	case g == nil:
		g = &locationGroup{open: true, turn: nobodyAhead, done: make(chan struct{})}
		lc.last = g
		sends = true
	case !g.open || len(g.entries) >= maxLocationGroup:
		next := &locationGroup{open: true, turn: make(chan struct{}), done: make(chan struct{})}
		g.after = next
		lc.last = next
		g = next
		sends = true
	}
	mine := len(g.entries)
	g.entries = append(g.entries, entry)
	lc.mu.Unlock()

	if sends {
		lc.send(ctx, db, g)
	} else {
		<-g.done
	}
	return g.errs[mine]
}

func (lc *LocationCombiner) send(ctx context.Context, db *pgxpool.Pool, g *locationGroup) {
	<-g.turn
	lc.mu.Lock()
	g.open = false
	es := g.entries
	lc.mu.Unlock()

	g.errs = make([]error, len(es))
	defer func() {
		close(g.done)
		lc.mu.Lock()
		if g.after != nil {
			close(g.after.turn)
		} else {
			lc.last = nil
		}
		lc.mu.Unlock()
	}()

	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), locationCombineTimeout)
	defer cancel()

	if len(es) == 1 {
		e := es[0]
		g.errs[0] = RecordAuthLocation(wctx, db, e.userID, e.orgID, risk.Location{
			Country: e.country, Region: e.region, Latitude: e.lat, Longitude: e.lon, Known: e.known,
		})
		return
	}

	n := len(es)
	users := make([]string, n)
	orgs := make([]string, n)
	countries := make([]*string, n)
	regions := make([]*string, n)
	lats := make([]*float64, n)
	lons := make([]*float64, n)
	sources := make([]string, n)
	for i, e := range es {
		users[i] = e.userID
		orgs[i] = e.orgID
		if !e.known {
			sources[i] = "unknown"
			continue
		}
		sources[i] = "geoip"
		if e.country != "" {
			c := e.country
			countries[i] = &c
		}
		if e.region != "" {
			r := e.region
			regions[i] = &r
		}
		la := risk.RoundCoarse(e.lat)
		lo := risk.RoundCoarse(e.lon)
		lats[i] = &la
		lons[i] = &lo
	}
	_, err := db.Exec(wctx, `
		INSERT INTO core.auth_locations (user_id, org_id, country, region, latitude, longitude, source)
		SELECT u::uuid, o::uuid, c, r, la, lo, s
		  FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::double precision[], $6::double precision[], $7::text[])
		    AS t(u, o, c, r, la, lo, s)`,
		users, orgs, countries, regions, lats, lons, sources)
	if err == nil {
		return
	}
	// If the combined insert failed, isolate each row so one fault cannot drop another.
	for i, e := range es {
		g.errs[i] = RecordAuthLocation(wctx, db, e.userID, e.orgID, risk.Location{
			Country: e.country, Region: e.region, Latitude: e.lat, Longitude: e.lon, Known: e.known,
		})
	}
}
