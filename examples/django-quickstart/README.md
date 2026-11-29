# Django quickstart

A Django application that signs people in with Signari through Authlib: the
authorization code flow with PKCE, the state checked against the browser's
session, and the ID token checked, its signature included. `requirements.txt`
pins every package with its hashes.

[Quickstart: a Django application](../../docs/quickstart-django.md) explains each
step and how to run it on its own. In the compose stack's `demo` profile it runs as
`demo-django`, at `http://localhost:8093/login/`.
