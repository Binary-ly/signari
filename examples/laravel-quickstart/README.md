# Laravel quickstart

A Laravel application that signs people in with Signari through
jumbojett/openid-connect-php: the authorization code flow with PKCE, and the ID
token checked, its signature included. That library verifies RSA signatures only,
so its client is set to RS256.

[Quickstart: a Laravel application](../../docs/quickstart-laravel.md) explains each
step and how to run it on its own. In the compose stack's `demo` profile it runs as
`demo-laravel`, at `http://localhost:8095/login`.
