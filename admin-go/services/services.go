// Package services holds what the console builds once at startup and shares across
// requests: today, its Signari sign-in client.
//
// The variables are the PHP console's (admin/config/services.php), so one environment
// configures either console.
package services

import (
	"cmp"
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	"signari.dev/console/internal/signin"
)

// Services is the console's shared state.
type Services struct {
	// SignIn signs operators in through Signari. Not Configured when SIGNARI_ISSUER or
	// SIGNARI_CONSOLE_CLIENT_ID is unset, and then no one can sign in.
	SignIn *signin.Client
	// AdminToken is SIGNARI_ADMIN_TOKEN, the deployment's own Admin API token, which the
	// break-glass account writes with, and every operator on a console with no Signari
	// sign-in. The engine records each change made with it as break-glass. Empty when
	// unset, and then such an operator can read but not write.
	AdminToken string
}

// New builds the services from the environment.
func New(env *config.Env, app *laravel.App) Services {
	client := &signin.Client{
		Issuer:       env.String("SIGNARI_ISSUER", ""),
		ClientID:     env.String("SIGNARI_CONSOLE_CLIENT_ID", ""),
		ClientSecret: env.String("SIGNARI_CONSOLE_CLIENT_SECRET", ""),
		// Unset, the console's own callback, as the PHP console's url('/signari/callback'):
		// at APP_URL, read as Laravel Go reads it, since a request for any other host is
		// refused.
		RedirectURI: cmp.Or(env.String("SIGNARI_CONSOLE_REDIRECT_URI", ""),
			strings.TrimRight(env.String("APP_URL", "http://localhost"), "/")+"/signari/callback"),
		AdminURL: env.String("SIGNARI_ADMIN_URL", "http://127.0.0.1:8090"),
		HTTP:     &http.Client{Timeout: 5 * time.Second},
	}
	if cert, key := env.String("SIGNARI_ADMIN_CLIENT_CERT", ""), env.String("SIGNARI_ADMIN_CLIENT_KEY", ""); cert != "" || key != "" {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			// A console that cannot present its certificate cannot reach an engine that
			// asks for one; failing here says why, where a refused request would not.
			panic(fmt.Errorf("services: SIGNARI_ADMIN_CLIENT_CERT and SIGNARI_ADMIN_CLIENT_KEY: %w", err))
		}
		client.AdminHTTP = &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}},
		}
	}

	return Services{SignIn: client, AdminToken: env.String("SIGNARI_ADMIN_TOKEN", "")}
}

// From reads the services from a request's or the application's context.
func From(ctx context.Context) *Services {
	return laravel.ServicesOf[*Services](ctx)
}
