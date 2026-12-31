-- 0313_refresh_client_instance.sql
-- Client attestation §9.3. A wallet instance key can differ from the DPoP
-- key used for an individual access token. Require a fresh sign-in for old
-- attested families with no verified instance key. Never infer it from DPoP.
ALTER TABLE core.refresh_token_families ADD COLUMN client_instance_jkt text;
