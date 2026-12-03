package kit

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestASearchMatchesItself(t *testing.T) {
	if got := EscapeLike(`50%_off\`); got != `50\%\_off\\` {
		t.Errorf("escaped as %q", got)
	}
}

func TestACutCountsCharactersNotBytes(t *testing.T) {
	long := strings.Repeat("ب", 70)
	c := Cut(&long, 60)
	if c.Text != strings.Repeat("ب", 60)+"…" || c.Title != long {
		t.Errorf("cut to %q, titled %q", c.Text, c.Title)
	}
	short := "short"
	if c := Cut(&short, 60); c.Text != short || c.Title != "" {
		t.Errorf("a short text is cut: %+v", c)
	}
	if c := Cut(nil, 60); c.Text != "" || c.Missing != "" {
		t.Errorf("nothing is shown as %+v, want a dash", c)
	}
}

func TestATimeIsShownInUTCInDigits(t *testing.T) {
	at := time.Date(2026, 12, 3, 10, 4, 5, 0, time.FixedZone("Tripoli", 2*60*60))
	c := Time(at)
	if c.When != "2026-12-03 08:04:05 UTC" || c.Time != "2026-12-03T08:04:05Z" {
		t.Errorf("shown as %q (%q)", c.When, c.Time)
	}
	if c := OptionalTime(nil, "never"); c.Kind != KindText || c.Missing != "never" {
		t.Errorf("no time is shown as %+v", c)
	}
}

func TestBadgesLeaveOutEmptyValues(t *testing.T) {
	if c := Badges("pwd", "", "otp"); len(c.Badges) != 2 {
		t.Errorf("badges %v", c.Badges)
	}
	if c := Badges(); len(c.Badges) != 0 {
		t.Errorf("no values make badges %v", c.Badges)
	}
}

func TestALinkStaysOnThisConsole(t *testing.T) {
	if got := Relative("http://forged.example.test/scopes?cursor=abc&q=x"); got != "/scopes?cursor=abc&q=x" {
		t.Errorf("kept as %q", got)
	}
}

func TestALinkKeepsWhatTheRequestAskedFor(t *testing.T) {
	l := List[struct{}]{Key: "scopes"}
	query := url.Values{"q": {"a b"}, "cursor": {"c"}, "columns": {"all"}}
	if got := l.link(query, "direction", "desc", false); got != "/scopes?columns=all&direction=desc&q=a+b" {
		t.Errorf("a new order links to %q, want the first page of it", got)
	}
	if got := l.link(query, "columns", "", true); got != "/scopes?cursor=c&q=a+b" {
		t.Errorf("fewer columns links to %q, want the same page", got)
	}
	if got := l.link(url.Values{"columns": {"all"}}, "columns", "", true); got != "/scopes" {
		t.Errorf("nothing left links to %q", got)
	}
	if query.Get("cursor") != "c" {
		t.Error("a link changed the request's own query")
	}
}

func TestADeclarationThatCannotWorkIsCaught(t *testing.T) {
	good := List[struct{}]{
		Key: "x", Title: "X", Scope: "config:read", Empty: "None",
		Columns:  []string{"A", "B"},
		Cells:    func(struct{}) []Cell { return []Cell{Text(""), Text("")} },
		Order:    []Order{{Column: "id"}},
		Sortable: 0,
	}
	if err := good.Check(); err != nil {
		t.Fatal(err)
	}
	for name, broken := range map[string]func(*List[struct{}]){
		"one cell short":    func(l *List[struct{}]) { l.Cells = func(struct{}) []Cell { return []Cell{Text("")} } },
		"no order":          func(l *List[struct{}]) { l.Order = nil },
		"sortable past end": func(l *List[struct{}]) { l.Sortable = 2 },
		"sortable hidden":   func(l *List[struct{}]) { l.Hidden = 1; l.Sortable = 1 },
		"all hidden":        func(l *List[struct{}]) { l.Hidden = 2; l.Sortable = -1 },
		"no role":           func(l *List[struct{}]) { l.Scope = "" },
	} {
		l := good
		broken(&l)
		if l.Check() == nil {
			t.Errorf("%s passes", name)
		}
	}
}
