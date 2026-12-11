package guard

import "testing"

func TestAdult(t *testing.T) {
	if Adult(17) || !Adult(18) {
		t.Fatal("the boundary moved")
	}
}

func TestBoth(t *testing.T) {
	if !Both(true, true) {
		t.Fatal("both true is not both")
	}
}

func TestRole(t *testing.T) {
	if Role(9) != "user" || Role(10) != "admin" {
		t.Fatal("the roles moved")
	}
}

func TestExact(t *testing.T) {
	if !exact {
		t.Fatal("the limit moved")
	}
}
