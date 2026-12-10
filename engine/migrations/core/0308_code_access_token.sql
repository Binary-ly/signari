-- signari:compatible-with-previous
--
-- 0308_code_access_token.sql
--
-- A redeemed authorization code records the access token its exchange minted, so that a second
-- redemption of the code revokes that token as well as the refresh-token families of its session.
-- RFC 6749 §4.1.2 says the authorization server SHOULD revoke "all tokens previously issued based
-- on that authorization code" when a code is used more than once. An access token reaches the
-- revocation through its refresh family only when there is one: a sign-in without offline_access
-- has none, so its access token kept answering at userinfo after the code was replayed. Null for
-- a code redeemed by an older binary, which writes none, and whose replay then revokes the
-- families alone, as before this.

ALTER TABLE core.authorization_codes ADD COLUMN access_token_jti text;
ALTER TABLE core.authorization_codes ADD COLUMN access_token_expires_at timestamptz;
