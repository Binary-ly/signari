# ADR-009: Signing keys are `crypto.Signer`s

## Status

Accepted, August 2026.

## Context

Keys held in a hardware security module (HSM) or a key service never expose their
private material. Code that expects `*rsa.PrivateKey` or `*ecdsa.PrivateKey` cannot
use them.

## Decision

Token-signing code only sees `keys.Key`, whose `Signer()` returns a
`crypto.Signer`. ES256 is the default algorithm. RS256 keys are always published,
because OpenID Connect requires RS256. EdDSA is per application only.

## Consequences

- PKCS#11 modules and Vault's transit engine are key backends, not separate code
  paths. See `docs/signing-keys-in-a-module.md`.
- An application that cannot verify EdDSA fails to verify tokens, so EdDSA is
  never a default.
