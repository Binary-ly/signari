# Express quickstart

An Express application that signs people in with Signari through openid-client:
the authorization code flow with PKCE, and the ID token checked, its signature
against Signari's published keys included.

[Quickstart: an Express application](../../docs/quickstart-express.md) explains each
step and how to run it on its own. In the compose stack's `demo` profile it runs as
`demo-express`, at `http://localhost:8091/login`.
