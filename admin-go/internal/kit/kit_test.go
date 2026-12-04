package kit

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.laravel.com/model"

	"signari.dev/console/internal/engine"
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
	query := url.Values{"q": {"a b"}, "cursor": {"c"}, "page": {"3"}, "columns": {"all"}, "state": {"ok"}}
	if got := l.link(query, false, "direction", "desc"); got != "/scopes?columns=all&direction=desc&q=a+b&state=ok" {
		t.Errorf("a new order links to %q, want the first page of it", got)
	}
	if got := l.link(query, false, "sort", "2", "direction", "asc"); got != "/scopes?columns=all&direction=asc&q=a+b&sort=2&state=ok" {
		t.Errorf("ordering by another column links to %q", got)
	}
	if got := l.link(query, true, "columns", ""); got != "/scopes?cursor=c&page=3&q=a+b&state=ok" {
		t.Errorf("fewer columns links to %q, want the same page", got)
	}
	if got := l.link(url.Values{"columns": {"all"}}, true, "columns", ""); got != "/scopes" {
		t.Errorf("nothing left links to %q", got)
	}
	if query.Get("cursor") != "c" {
		t.Error("a link changed the request's own query")
	}
}

func TestOnlyAColumnTheScreenOffersIsOrderedBy(t *testing.T) {
	l := List[struct{}]{Sorts: map[int]By{2: {Column: "name"}, 3: {Column: "last_used_at", Nulls: true}}}
	if i, by := l.sortedBy("3"); i != 3 || by.Column != "last_used_at" || !by.Nulls {
		t.Errorf("sort=3 is column %d by %+v", i, by)
	}
	for _, value := range []string{"", "1", "-1", "2 ", "name", "99"} {
		if i, _ := l.sortedBy(value); i != -1 {
			t.Errorf("sort=%q orders by column %d", value, i)
		}
	}
}

func TestALengthOfTimeIsWrittenAsAnInterval(t *testing.T) {
	for d, want := range map[time.Duration]string{
		5*time.Minute + 12*time.Second + 400*time.Millisecond: "00:05:12",
		26*time.Hour + 3*time.Minute:                          "1 day 02:03:00",
		50*time.Hour + 4*time.Second:                          "2 days 02:00:04",
		-time.Second:                                          "00:00:00",
	} {
		if got := Lasted(d).Text; got != want {
			t.Errorf("%v is written %q, want %q", d, got, want)
		}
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
		"sort past end":     func(l *List[struct{}]) { l.Sorts = map[int]By{2: {Column: "x"}} },
		"sort twice":        func(l *List[struct{}]) { l.Sorts = map[int]By{0: {Column: "x"}} },
		"sort by nothing":   func(l *List[struct{}]) { l.Sorts = map[int]By{1: {}} },
		"hint past end":     func(l *List[struct{}]) { l.Hints = map[int]string{2: "x"} },
		"filter no label": func(l *List[struct{}]) {
			l.Filters = []Filter[struct{}]{{Key: "k", Column: "c", Options: []Option{{"a", "A"}}}}
		},
		"filter on q": func(l *List[struct{}]) {
			l.Filters = []Filter[struct{}]{{Key: "q", Label: "Q", Column: "c", Options: []Option{{"a", "A"}}}}
		},
		"filter no values": func(l *List[struct{}]) { l.Filters = []Filter[struct{}]{{Key: "k", Label: "K", Column: "c"}} },
		"filter no column": func(l *List[struct{}]) {
			l.Filters = []Filter[struct{}]{{Key: "k", Label: "K", Options: []Option{{"a", "A"}}}}
		},
		"filter both kinds": func(l *List[struct{}]) {
			l.Filters = []Filter[struct{}]{{Key: "k", Label: "K", Column: "c", Options: []Option{{"a", "A"}}, When: func(b *model.Builder[struct{}]) *model.Builder[struct{}] { return b }}}
		},
		"filter twice": func(l *List[struct{}]) {
			f := Filter[struct{}]{Key: "k", Label: "K", Column: "c", Options: []Option{{"a", "A"}}}
			l.Filters = []Filter[struct{}]{f, f}
		},
		"action, no row key":   func(l *List[struct{}]) { l.Actions = []Action[struct{}]{act("end")}; l.ID = nil },
		"action key with /":    func(l *List[struct{}]) { l.Actions = []Action[struct{}]{act("end/now")} },
		"action without a key": func(l *List[struct{}]) { l.Actions = []Action[struct{}]{act("")} },
		"action twice":         func(l *List[struct{}]) { l.Actions = []Action[struct{}]{act("end"), act("end")} },
		"action without a role": func(l *List[struct{}]) {
			a := act("end")
			a.Scope = ""
			l.Actions = []Action[struct{}]{a}
		},
		"action that does nothing": func(l *List[struct{}]) {
			a := act("end")
			a.Do = nil
			l.Actions = []Action[struct{}]{a}
		},
		"action that says nothing when done": func(l *List[struct{}]) {
			a := act("end")
			a.Done = ""
			l.Actions = []Action[struct{}]{a}
		},
		"field without a name":  func(l *List[struct{}]) { l.Actions = []Action[struct{}]{asking(field("", "Email", FieldEmail))} },
		"field without a label": func(l *List[struct{}]) { l.Actions = []Action[struct{}]{asking(field("email", "", FieldEmail))} },
		"field of no type":      func(l *List[struct{}]) { l.Actions = []Action[struct{}]{asking(field("email", "Email", "password"))} },
		"field named version":   func(l *List[struct{}]) { l.Actions = []Action[struct{}]{asking(field("version", "V", FieldText))} },
		"field named back":      func(l *List[struct{}]) { l.Actions = []Action[struct{}]{asking(field("back", "B", FieldText))} },
		"field named _token":    func(l *List[struct{}]) { l.Actions = []Action[struct{}]{asking(field("_token", "T", FieldText))} },
		"field twice": func(l *List[struct{}]) {
			l.Actions = []Action[struct{}]{asking(field("email", "Email", FieldEmail), field("email", "Email", FieldEmail))}
		},
		"field longer than it may be": func(l *List[struct{}]) {
			f := field("note", "Note", FieldTextarea)
			f.Max, f.Default = 2, "abc"
			l.Actions = []Action[struct{}]{asking(f)}
		},
		"field at most less than nothing": func(l *List[struct{}]) {
			f := field("note", "Note", FieldText)
			f.Max = -1
			l.Actions = []Action[struct{}]{asking(f)}
		},
		"action of no colour Filament has": func(l *List[struct{}]) {
			a := act("end")
			a.Color = "red"
			l.Actions = []Action[struct{}]{a}
		},
		"header action key with /":    func(l *List[struct{}]) { l.Header = []HeaderAction{head("re/word")} },
		"header action without a key": func(l *List[struct{}]) { l.Header = []HeaderAction{head("")} },
		"header action twice":         func(l *List[struct{}]) { l.Header = []HeaderAction{head("reword"), head("reword")} },
		"header action without a role": func(l *List[struct{}]) {
			h := head("reword")
			h.Scope = ""
			l.Header = []HeaderAction{h}
		},
		"header action that does nothing": func(l *List[struct{}]) {
			h := head("reword")
			h.Do = nil
			l.Header = []HeaderAction{h}
		},
		"header action that says nothing when done": func(l *List[struct{}]) {
			h := head("reword")
			h.Done = ""
			l.Header = []HeaderAction{h}
		},
		"header action with a field named back": func(l *List[struct{}]) {
			h := head("reword")
			h.Fields = []Field{field("back", "B", FieldText)}
			l.Header = []HeaderAction{h}
		},
	} {
		l := good
		l.ID = func(struct{}) string { return "x" }
		broken(&l)
		if l.Check() == nil {
			t.Errorf("%s passes", name)
		}
	}
	withAction := good
	withAction.ID = func(struct{}) string { return "x" }
	note := field("note", "Note", FieldTextarea)
	note.Max, note.Default = 3, "abc"
	quiet := act("restore")
	quiet.Color = ColorGray
	withAction.Actions = []Action[struct{}]{act("end"), asking(field("email", "Email", FieldEmail), note), quiet}
	// A header action may share a row action's key: their addresses differ.
	withAction.Header = []HeaderAction{head("end"), head("reword")}
	if err := withAction.Check(); err != nil {
		t.Errorf("a list with actions: %v", err)
	}
}

func field(name, label, kind string) Field { return Field{Name: name, Label: label, Type: kind} }

func act(key string) Action[struct{}] {
	return Action[struct{}]{
		Key: key, Label: "End", Done: "Ended", Scope: "users:write",
		Do: func(context.Context, *engine.Client, struct{}, Input) error { return nil },
	}
}

// asking is an action that asks for fields.
func asking(fields ...Field) Action[struct{}] {
	a := act("add")
	a.Fields = fields
	return a
}

// head is a header action.
func head(key string) HeaderAction {
	return HeaderAction{
		Key: key, Label: "Reword", Done: "Reworded", Scope: "organizations:write",
		Fields: []Field{field("text", "Says", FieldTextarea)},
		Do:     func(context.Context, *engine.Client, Input) error { return nil },
	}
}

// What the operator types is checked as Laravel's required, email and max rules check it,
// and told in their language, the field named by its label as Filament names it; a length
// is counted in characters, not bytes.
func TestAnActionChecksWhatWasTyped(t *testing.T) {
	note := field("note", "Note", FieldTextarea)
	note.Max = 5
	fields := []Field{field("email", "Email", FieldEmail), note}
	ctx := context.Background()
	for _, c := range []struct {
		form   map[string]string
		detail string
	}{
		{map[string]string{"email": " ", "note": "x"}, "The email field is required."},
		{map[string]string{"note": "x"}, "The email field is required."},
		{map[string]string{"email": "nobody", "note": "x"}, "The email field must be a valid email address."},
		{map[string]string{"email": "Ann <ann@example.com>", "note": "x"}, "The email field must be a valid email address."},
		{map[string]string{"email": "ann@example.com", "note": ""}, "The note field is required."},
		{map[string]string{"email": "ann@example.com", "note": "abcdef"}, "The note field must not be greater than 5 characters."},
		{map[string]string{"email": "ann@example.com", "note": "بببببب"}, "The note field must not be greater than 5 characters."},
	} {
		_, err := input(ctx, fields, c.form)
		refused, ok := err.(*Refused)
		if !ok || refused.Notice != engine.MsgNothingChanged || refused.Detail != c.detail {
			t.Errorf("%v: refused %+v, want %q", c.form, err, c.detail)
		}
	}
	in, err := input(ctx, fields, map[string]string{"email": " ann@example.com ", "note": " ببببب ", "version": "v"})
	if err != nil || len(in) != 2 || in["email"] != "ann@example.com" || in["note"] != "ببببب" {
		t.Errorf("a good form gives %v, %v; want its two fields, trimmed, and nothing else", in, err)
	}
}

// Keys holds every word a screen's actions show: the labels, what each says when done, and
// each field's label and help.
func TestAListsKeysHoldItsActionsWords(t *testing.T) {
	text := field("text", "Says", FieldTextarea)
	text.Help = "Plain text."
	h := head("reword")
	h.Fields = []Field{text}
	l := List[struct{}]{Title: "T", Empty: "E", Actions: []Action[struct{}]{asking(field("email", "Email", FieldEmail))}, Header: []HeaderAction{h}}
	keys := strings.Join(l.Keys(), "|")
	for _, want := range []string{"End", "Ended", "Email", "Reword", "Reworded", "Says", "Plain text."} {
		if !strings.Contains("|"+keys+"|", "|"+want+"|") {
			t.Errorf("keys %q lack %q", keys, want)
		}
	}
}
