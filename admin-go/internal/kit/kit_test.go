package kit

import (
	"context"
	"net/url"
	"slices"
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
		"field of no type":      func(l *List[struct{}]) { l.Actions = []Action[struct{}]{asking(field("email", "Email", ""))} },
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
		"field of no type the modal has": func(l *List[struct{}]) {
			l.Actions = []Action[struct{}]{asking(field("when", "When", "date"))}
		},
		"text field rows high": func(l *List[struct{}]) {
			f := field("note", "Note", FieldText)
			f.Rows = 3
			l.Actions = []Action[struct{}]{asking(f)}
		},
		"text area fewer than no rows high": func(l *List[struct{}]) {
			f := field("note", "Note", FieldTextarea)
			f.Rows = -1
			l.Actions = []Action[struct{}]{asking(f)}
		},
		"heading that does not name the row it says it names": func(l *List[struct{}]) {
			a := act("end")
			a.Heading, a.Subject = "End the session", "session"
			l.Actions = []Action[struct{}]{a}
		},
		"field at least less than nothing": func(l *List[struct{}]) {
			f := field("note", "Note", FieldText)
			f.Min = -1
			l.Actions = []Action[struct{}]{asking(f)}
		},
		"field at least more than at most": func(l *List[struct{}]) {
			f := field("note", "Note", FieldText)
			f.Min, f.Max = 5, 3
			l.Actions = []Action[struct{}]{asking(f)}
		},
		"select with no choices": func(l *List[struct{}]) {
			l.Actions = []Action[struct{}]{asking(field("factor", "Method", FieldSelect))}
		},
		"choices with no select": func(l *List[struct{}]) { l.Actions = []Action[struct{}]{choosing()} },
		"choices on a page that names nobody": func(l *List[struct{}]) {
			l.Actions = []Action[struct{}]{choosing(field("factor", "Method", FieldSelect))}
		},
		"choices with two selects": func(l *List[struct{}]) {
			l.Actions = []Action[struct{}]{choosing(field("factor", "Method", FieldSelect), field("other", "Other", FieldSelect))}
		},
		"header action with a select": func(l *List[struct{}]) {
			h := head("reword")
			h.Fields = []Field{field("factor", "Method", FieldSelect)}
			l.Header = []HeaderAction{h}
		},
		"download that says it is done": func(l *List[struct{}]) {
			a := act("export")
			a.Downloads = true
			l.Actions = []Action[struct{}]{a}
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
	withAction.Name = func(struct{}) string { return "X" }
	note := field("note", "Note", FieldTextarea)
	note.Max, note.Default = 3, "abc"
	quiet := act("restore")
	quiet.Color = ColorGray
	named := act("disable")
	named.Color, named.Heading, named.Subject, named.Description = ColorDanger, "Disable :client", "client", "It stops."
	back, rotate := act("enable"), act("rotate")
	back.Color, rotate.Color = ColorSuccess, ColorWarning
	uris := field("uris", "URIs", FieldTextarea)
	uris.Rows = 3
	secret := field("secret", "Secret", FieldPassword)
	secret.Optional = true
	register := asking(field("public", "Public", FieldToggle), uris, secret)
	register.Key = "register"
	password := field("password", "Password", FieldPassword)
	password.Min, password.Max = 8, 8
	remove := choosing(field("factor", "Method", FieldSelect), password)
	remove.Confirms = true
	export := act("export")
	export.Downloads, export.Done = true, ""
	withAction.Actions = []Action[struct{}]{act("end"), asking(field("email", "Email", FieldEmail), note), quiet, named, back, rotate, register, remove, export}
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
		Do: func(context.Context, *engine.Client, struct{}, Input) (Outcome, error) { return Outcome{}, nil },
	}
}

// asking is an action that asks for fields.
func asking(fields ...Field) Action[struct{}] {
	a := act("add")
	a.Fields = fields
	return a
}

// choosing is an action whose choices are read for each row, which asks for fields.
func choosing(fields ...Field) Action[struct{}] {
	a := asking(fields...)
	a.Key = "remove"
	a.Choices = func(context.Context, *engine.Client, struct{}) ([]Option, error) { return nil, nil }
	return a
}

// head is a header action.
func head(key string) HeaderAction {
	return HeaderAction{
		Key: key, Label: "Reword", Done: "Reworded", Scope: "organizations:write",
		Fields: []Field{field("text", "Says", FieldTextarea)},
		Do:     func(context.Context, *engine.Client, Input) (Outcome, error) { return Outcome{}, nil },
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
		_, err := input(ctx, fields, nil, c.form)
		refused, ok := err.(*Refused)
		if !ok || refused.Notice != engine.MsgNothingChanged || refused.Detail != c.detail {
			t.Errorf("%v: refused %+v, want %q", c.form, err, c.detail)
		}
	}
	in, err := input(ctx, fields, nil, map[string]string{"email": " ann@example.com ", "note": " ببببب ", "version": "v"})
	if err != nil || len(in) != 2 || in["email"] != "ann@example.com" || in["note"] != "ببببب" {
		t.Errorf("a good form gives %v, %v; want its two fields, trimmed, and nothing else", in, err)
	}
}

// A field that is not required may be left empty, and is still checked when it is not; a
// toggle is never required, and is on only as a checkbox sends it, "1": anything else is
// off.
func TestAnOptionalFieldAndAToggle(t *testing.T) {
	name := field("name", "Display name", FieldText)
	name.Optional, name.Max = true, 3
	fields := []Field{name, field("public", "Public", FieldToggle)}
	ctx := context.Background()
	for _, c := range []struct {
		form         map[string]string
		name, public string
	}{
		{map[string]string{}, "", ""},
		{map[string]string{"name": "  ", "public": "1"}, "", "1"},
		{map[string]string{"name": "Ann", "public": " 1 "}, "Ann", "1"},
		{map[string]string{"public": "on"}, "", ""},
		{map[string]string{"public": "true"}, "", ""},
		{map[string]string{"public": "0"}, "", ""},
	} {
		in, err := input(ctx, fields, nil, c.form)
		if err != nil || len(in) != 2 || in["name"] != c.name || in["public"] != c.public {
			t.Errorf("%v gives %v, %v; want name %q and public %q", c.form, in, err, c.name, c.public)
		}
	}
	_, err := input(ctx, fields, nil, map[string]string{"name": "Anna"})
	if refused, ok := err.(*Refused); !ok || refused.Detail != "The display name field must not be greater than 3 characters." {
		t.Errorf("an optional field too long is %v", err)
	}
}

// A select's pick must be one of the action's choices, as Filament's Select checks it with
// Laravel's in rule; and a field with a minimum takes no fewer characters, counted as
// characters, as Laravel's min rule counts a string's, which an optional one left empty
// does not have to meet.
func TestASelectPicksAChoiceAndAMinimumIsMet(t *testing.T) {
	password := field("password", "Password", FieldPassword)
	password.Min = 8
	nickname := field("nickname", "Nickname", FieldText)
	nickname.Optional, nickname.Min = true, 3
	fields := []Field{field("factor", "Sign-in method", FieldSelect), password, nickname}
	choices := []Option{{"totp", "Authenticator app"}, {"webauthn:k1", "Passkey — Key"}}
	ctx := context.Background()
	for _, c := range []struct {
		form    map[string]string
		choices []Option
		detail  string
	}{
		{map[string]string{"password": "12345678"}, choices, "The sign-in method field is required."},
		{map[string]string{"factor": "sms_otp", "password": "12345678"}, choices, "The selected sign-in method is invalid."},
		{map[string]string{"factor": "webauthn", "password": "12345678"}, choices, "The selected sign-in method is invalid."},
		{map[string]string{"factor": "totp", "password": "12345678"}, nil, "The selected sign-in method is invalid."},
		{map[string]string{"factor": "totp", "password": "1234567"}, choices, "The password field must be at least 8 characters."},
		{map[string]string{"factor": "totp", "password": "ببببببب"}, choices, "The password field must be at least 8 characters."},
		{map[string]string{"factor": "totp", "password": "12345678", "nickname": "ab"}, choices, "The nickname field must be at least 3 characters."},
	} {
		_, err := input(ctx, fields, c.choices, c.form)
		refused, ok := err.(*Refused)
		if !ok || refused.Notice != engine.MsgNothingChanged || refused.Detail != c.detail {
			t.Errorf("%v: refused %+v, want %q", c.form, err, c.detail)
		}
	}
	in, err := input(ctx, fields, choices, map[string]string{"factor": " webauthn:k1 ", "password": "بببببببب"})
	if err != nil || in["factor"] != "webauthn:k1" || in["password"] != "بببببببب" || in["nickname"] != "" {
		t.Errorf("a good form gives %v, %v; want the passkey picked, the password, and no nickname", in, err)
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

	// And what a confirmation says above its button, and under what a refusal is told; an
	// action that says none of it adds no empty key.
	named := act("disable")
	named.Heading, named.Subject, named.Description, named.NotDone = "Disable :client", "client", "It stops.", "Not disabled"
	h.NotDone = "Not reworded"
	export := act("export")
	export.Downloads, export.Done = true, ""
	l = List[struct{}]{Title: "T", Empty: "E", Actions: []Action[struct{}]{named, act("end"), export}, Header: []HeaderAction{h}}
	all := l.Keys()
	for _, want := range []string{"Disable :client", "It stops.", "Not disabled", "Not reworded"} {
		if !slices.Contains(all, want) {
			t.Errorf("keys %q lack %q", all, want)
		}
	}
	if slices.Contains(all, "") {
		t.Errorf("keys %q hold an empty one", all)
	}
}

// A cell of many badges shows its first Limit and the rest on request, counted; one within
// its limit, or with none, shows them all and offers nothing more.
func TestACellShowsItsFirstBadgesAndTheRestOnRequest(t *testing.T) {
	for _, c := range []struct {
		badges     []string
		limit      int
		head, tail []string
	}{
		{[]string{"a", "b", "c"}, 1, []string{"a"}, []string{"b", "c"}},
		{[]string{"a", "b"}, 1, []string{"a"}, []string{"b"}},
		{[]string{"a"}, 1, []string{"a"}, nil},
		{[]string{"a", "b", "c"}, 3, []string{"a", "b", "c"}, nil},
		{[]string{"a", "b", "c"}, 0, []string{"a", "b", "c"}, nil},
		{nil, 1, []string{}, nil},
	} {
		cell := Badges(c.badges...).Limited(c.limit)
		if !slices.Equal(cell.Head(), c.head) || !slices.Equal(cell.Tail(), c.tail) || cell.More() != int64(len(c.tail)) {
			t.Errorf("%v limited to %d: %v, then %v (%d more); want %v, then %v",
				c.badges, c.limit, cell.Head(), cell.Tail(), cell.More(), c.head, c.tail)
		}
	}
}
