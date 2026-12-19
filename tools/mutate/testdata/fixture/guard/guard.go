package guard

// limit is a constant expression, which the compiler works out: never mutated.
const limit = 1 << 4

// exact is set before any test runs, so its mutant needs no coverage to be run.
var exact = limit == 16

// Adult says whether someone of this age may sign in alone. Its test holds the
// boundary, so both mutants of >= are caught.
func Adult(age int) bool { return age >= 18 }

// Both is a check its test holds only half of: && turned into || still passes.
func Both(a, b bool) bool { return a && b }

// Role decides in a case expression, which a coverage profile puts in no block.
func Role(level int) string {
	switch {
	case level > 9:
		return "admin"
	}
	return "user"
}

// Unused is never run by a test, so its mutant is not covered.
func Unused(n int) bool { return n != limit }
