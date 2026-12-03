package boundary_test

// Spike S4: can the suite run as the restricted role, and does it know when it is not?
//
// It passes when the console's connection is accepted and a superuser's is refused,
// naming what is wrong with it. The second half is the guard's own test: a check that
// accepted a superuser would let every other test here pass vacuously.

import (
	"context"
	"strings"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/db/postgres"

	"signari.dev/console/internal/boundary"
	"signari.dev/console/internal/spiketest"
)

func TestTheSuiteRunsAsTheConsolesRole(t *testing.T) {
	client := spiketest.App(t, nil, nil)
	if err := boundary.CheckRole(client.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestASuperuserIsRefused(t *testing.T) {
	conn, err := db.Open(db.Config{URL: spiketest.MaintenanceURL(t)}, postgres.Driver)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	err = boundary.CheckRole(conn.Context(context.Background()))
	if err == nil {
		t.Fatal("a superuser connection was accepted as the console's")
	}
	for _, want := range []string{"is a superuser", "can reach schema core directly"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say the role %s: %v", want, err)
		}
	}
}
