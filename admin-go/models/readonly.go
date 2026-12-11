package models

import (
	"context"
	"fmt"

	"go.laravel.com/db"
)

// The console writes nothing to the engine's schema: it has no privilege there (ADR-004),
// and a change goes through the Admin API, as the engine checks and records it. A person
// and a client, the rows a console is likeliest to be tempted to write, are refused at the
// model too, as the PHP console's EngineUser and EngineClient refuse them: before a
// statement is sent, with a sentence that says where the change goes instead, and not as a
// grant error from the database on the first screen that tries.

// ReadOnlyError is a write refused at the model.
type ReadOnlyError struct {
	Model, Op, Instead string
}

func (e *ReadOnlyError) Error() string {
	return fmt.Sprintf("%s::%s() is not permitted. The admin has no write access to schema core (ADR-004); %s changes go through the engine Admin API.",
		e.Model, e.Op, e.Instead)
}

// Creating refuses a person made at the model. EngineUser has no create of its own, so
// PHP's EngineUser::create reaches its save, and names save: so does this.
func (*User) Creating(context.Context) error {
	return &ReadOnlyError{Model: "EngineUser", Op: "save", Instead: "user"}
}

// Updating refuses a person saved at the model.
func (*User) Updating(context.Context, db.Values) error {
	return &ReadOnlyError{Model: "EngineUser", Op: "save", Instead: "user"}
}

// Deleting refuses a person deleted at the model.
func (*User) Deleting(context.Context) error {
	return &ReadOnlyError{Model: "EngineUser", Op: "delete", Instead: "user"}
}

// Creating refuses a client made at the model.
func (*Client) Creating(context.Context) error {
	return &ReadOnlyError{Model: "EngineClient", Op: "create", Instead: "client"}
}

// Updating refuses a client saved at the model.
func (*Client) Updating(context.Context, db.Values) error {
	return &ReadOnlyError{Model: "EngineClient", Op: "save", Instead: "client"}
}

// Deleting refuses a client deleted at the model.
func (*Client) Deleting(context.Context) error {
	return &ReadOnlyError{Model: "EngineClient", Op: "delete", Instead: "client"}
}
