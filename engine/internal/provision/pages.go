package provision

import (
	"fmt"
	"strings"
)

// One inventory per target list. Both account recreation and group
// membership reconciliation need all pages, with unambiguous remote IDs.
type inventory struct {
	cursors map[string]bool
	ids     map[string]bool
}

func (p *inventory) visit(cursor string) error {
	if p.cursors == nil {
		p.cursors = make(map[string]bool)
		p.ids = make(map[string]bool)
	}
	if p.cursors[cursor] || len(p.cursors) >= 10000 {
		return fmt.Errorf("target paging repeated or exceeded 10000 pages")
	}
	p.cursors[cursor] = true
	return nil
}

func (p *inventory) record(id string) error {
	if strings.TrimSpace(id) == "" || p.ids[id] {
		return fmt.Errorf("missing or repeated ID in target list")
	}
	p.ids[id] = true
	return nil
}

// Graph supplies the whole URL. Keep the query opaque and require the
// configured origin and API prefix including the slash at the boundary.
func (e *Entra) continuation(next string) (string, error) {
	rest, ok := strings.CutPrefix(next, e.base()+"/")
	if !ok || rest == "" || strings.Contains(rest, "#") {
		return "", fmt.Errorf("invalid Microsoft Graph continuation URL")
	}
	return "/" + rest, nil
}
