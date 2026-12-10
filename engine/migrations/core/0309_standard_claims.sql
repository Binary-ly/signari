-- signari:compatible-with-previous
--
-- 0309_standard_claims.sql
--
-- Each person's standard claims, OpenID Connect Core §5.1, so the profile, address and phone
-- scopes release them (§5.4): middle_name, nickname, profile, picture, website, gender, birthdate
-- and zoneinfo beside the names 0105 added and the locale the person's notices are written in;
-- address, §5.1.1's object; and phone_number with when it was verified. Each is null until it is
-- set, a claim is released only when its value is, and each is erased with the person's row, as
-- the names are. The phone number is the claim's alone: it is not the number SMS sign-in codes
-- go to, which an organisation may keep only as a hash (0173).
--
-- An application may also keep these claims out of its ID tokens, which §5.4 has carry them only
-- when no access token is issued: scope_claims_in_id_token, true by default so that no application
-- reading them from its ID tokens loses them. With it false an ID token carries only the claims
-- the authorization request's claims parameter asked for in its id_token member (§5.5), and those
-- are kept with the code and the refresh family. An older binary reads and writes none of these,
-- and its ID tokens carry every claim the scopes release, as before this.

ALTER TABLE core.users ADD COLUMN middle_name text;
ALTER TABLE core.users ADD COLUMN nickname text;
ALTER TABLE core.users ADD COLUMN profile_url text;
ALTER TABLE core.users ADD COLUMN picture_url text;
ALTER TABLE core.users ADD COLUMN website_url text;
ALTER TABLE core.users ADD COLUMN gender text;
-- §5.1: YYYY-MM-DD, the year 0000 when it is withheld, or YYYY alone.
ALTER TABLE core.users ADD COLUMN birthdate text
    CONSTRAINT users_birthdate_form CHECK (birthdate ~ '^[0-9]{4}(-[0-9]{2}-[0-9]{2})?$');
ALTER TABLE core.users ADD COLUMN zoneinfo text;
ALTER TABLE core.users ADD COLUMN phone_number text;
ALTER TABLE core.users ADD COLUMN phone_number_verified_at timestamptz;
ALTER TABLE core.users ADD COLUMN address jsonb
    CONSTRAINT users_address_object CHECK (jsonb_typeof(address) = 'object');

ALTER TABLE core.clients
    ADD COLUMN scope_claims_in_id_token boolean NOT NULL DEFAULT true;

ALTER TABLE core.authorization_codes
    ADD COLUMN id_token_claims text[] NOT NULL DEFAULT '{}';

ALTER TABLE core.refresh_token_families
    ADD COLUMN id_token_claims text[] NOT NULL DEFAULT '{}';
