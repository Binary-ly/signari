// Package lang holds the console's translations: one JSON file per language, mapping
// each English string to its translation. English is the key itself, so it has no file.
//
// ar.json is the PHP console's admin/lang/ar.json, unchanged; a test keeps the two
// identical until the PHP console is removed.
package lang

import "embed"

//go:embed *.json
var Files embed.FS
