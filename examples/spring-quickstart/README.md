# Spring Boot quickstart

A Spring Boot application that signs people in with Signari through Spring
Security's OAuth 2.0 client, with the two settings Signari needs that Spring does
not assume: PKCE for a confidential client, and ES256 for the ID token's
signature. `SecurityConfig.java` has both.

[Quickstart: a Spring Boot application](../../docs/quickstart-spring.md) explains
each step and how to run it on its own. In the compose stack's `demo` profile it
runs as `demo-spring`, at `http://localhost:8094/`.
