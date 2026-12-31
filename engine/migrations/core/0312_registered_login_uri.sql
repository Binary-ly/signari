-- signari:compatible-with-previous
--
-- 0312_registered_login_uri.sql
--
-- An application can register an HTTPS address for starting sign-in.
-- Its choice stays separate from the link an administrator approves for
-- the portal. Update all servers before using this registration field.

ALTER TABLE core.clients ADD COLUMN registered_initiate_login_uri text;
