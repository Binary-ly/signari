# Go quickstart

An application that signs people in with Signari using nothing outside Go's
standard library: the authorization code flow with PKCE, and the ID token's
signature, issuer, audience, expiry and nonce checked here, in `main.go`.

[Quickstart: a Go application](../../docs/quickstart-go.md) explains each step and
how to run it on its own. In the compose stack's `demo` profile it runs as `demo`,
at `http://localhost:8097/login`.
