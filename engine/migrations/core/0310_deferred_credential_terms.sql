-- signari:compatible-with-previous
--
-- 0310_deferred_credential_terms.sql
--
-- A wallet request that waits for approval keeps the credential settings
-- its key proof was checked against. Finish outstanding requests before
-- upgrading all issuers together. Requests made by older issuers lack these
-- settings and must be submitted again on the new version.

ALTER TABLE core.credential_requests ADD COLUMN issuance_terms jsonb;
