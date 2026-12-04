package models_test

// A person and a client are refused at the model, as the PHP console's EngineUser and
// EngineClient refuse them: before a statement is sent, in the PHP console's words, which
// say where the change goes instead. The database refuses the rest (models_test.go).

import (
	"context"
	"errors"
	"testing"

	"go.laravel.com/model"

	"signari.dev/console/internal/spiketest"
	"signari.dev/console/models"
)

func TestAPersonAndAClientAreRefusedAtTheModel(t *testing.T) {
	client := spiketest.App(t, nil, nil)
	ctx := client.Context()
	nobody := "00000000-0000-0000-0000-000000000000"
	email := "x@y.z"

	for _, c := range []struct {
		write func(ctx context.Context) error
		says  string
	}{
		// EngineUser has no create of its own: PHP's EngineUser::create reaches its save.
		{func(ctx context.Context) error { return model.Create(ctx, &models.User{Email: &email}) },
			"EngineUser::save() is not permitted. The admin has no write access to schema core (ADR-004); user changes go through the engine Admin API."},
		{func(ctx context.Context) error { return model.Save(ctx, &models.User{ID: nobody}) },
			"EngineUser::save() is not permitted. The admin has no write access to schema core (ADR-004); user changes go through the engine Admin API."},
		{func(ctx context.Context) error { return model.Delete(ctx, &models.User{ID: nobody}) },
			"EngineUser::delete() is not permitted. The admin has no write access to schema core (ADR-004); user changes go through the engine Admin API."},
		{func(ctx context.Context) error { return model.Create(ctx, &models.Client{ID: "made-here"}) },
			"EngineClient::create() is not permitted. The admin has no write access to schema core (ADR-004); client changes go through the engine Admin API."},
		{func(ctx context.Context) error { return model.Save(ctx, &models.Client{ID: "made-here"}) },
			"EngineClient::save() is not permitted. The admin has no write access to schema core (ADR-004); client changes go through the engine Admin API."},
		{func(ctx context.Context) error { return model.Delete(ctx, &models.Client{ID: "made-here"}) },
			"EngineClient::delete() is not permitted. The admin has no write access to schema core (ADR-004); client changes go through the engine Admin API."},
	} {
		err := c.write(ctx)
		var refused *models.ReadOnlyError
		if !errors.As(err, &refused) || refused.Error() != c.says {
			t.Errorf("got %v, want %q", err, c.says)
		}
	}
}
