-- signari:compatible-with-previous
--
-- 0311_credential_encryption_policy.sql
--
-- Issuers can require encrypted wallet requests or both requests and
-- responses. Existing issuers keep optional encryption. Upgrade every
-- serving node before enabling a requirement. Older nodes ignore it.

ALTER TABLE core.instances ADD COLUMN credential_encryption text NOT NULL DEFAULT 'optional'
    CHECK (credential_encryption IN ('optional', 'request', 'both'));
