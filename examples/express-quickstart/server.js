// An Express application that signs people in with Signari through openid-client: the
// authorization code flow with PKCE, the state and nonce of each sign-in checked, and the
// ID token's signature checked against the published keys as well as its issuer, audience
// and expiry. See docs/quickstart-express.md.
//
//   SIGNARI_ISSUER=https://id.example.com CLIENT_ID=quickstart CLIENT_SECRET=... \
//   REDIRECT_URI=http://127.0.0.1:3000/callback npm start
import { timingSafeEqual } from "node:crypto";
import express from "express";
import * as client from "openid-client";

const issuer = process.env.SIGNARI_ISSUER;
const clientId = process.env.CLIENT_ID;
const redirectUri = process.env.REDIRECT_URI;
if (!issuer || !clientId || !redirectUri) {
  console.error("set SIGNARI_ISSUER, CLIENT_ID and REDIRECT_URI, and CLIENT_SECRET for a confidential client");
  process.exit(1);
}
const secret = process.env.CLIENT_SECRET;

// Discovery checks the document's issuer is the one asked for. client_secret_basic for a
// confidential client, the client_id alone for a public one, whose proof is PKCE.
// enableNonRepudiationChecks has the ID token's signature checked against jwks_uri too:
// OpenID Connect lets a client rely on TLS instead for a token from the token endpoint,
// and this one does both.
const config = await client.discovery(new URL(issuer), clientId, undefined,
  secret ? client.ClientSecretBasic(secret) : client.None(),
  { execute: [client.enableNonRepudiationChecks] });

// One sign-in between the redirect out and the callback, by its state, for ten minutes.
const pending = new Map();
const escape = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

// The state in a cookie too, which ties a sign-in to the browser that began it.
// Without it the callback would finish a sign-in for any browser that brought the
// state back: somebody could begin one, stop at the callback, and send that link to
// another person, who would then be signed in here as them. RFC 6749 section 10.12
// says a client MUST protect its redirection URI from that.
const STATE_COOKIE = "signari_state";
const stateCookie = { httpOnly: true, sameSite: "lax", path: new URL(redirectUri).pathname,
  maxAge: 10 * 60 * 1000, secure: redirectUri.startsWith("https:") };
const cookieOf = (req, name) => (req.headers.cookie ?? "").split(/; */)
  .find((c) => c.startsWith(`${name}=`))?.slice(name.length + 1);
const same = (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

const app = express();

app.get("/", (req, res) => {
  res.type("html").send(`<p><a href="/login">Sign in with Signari</a></p>`);
});

app.get("/login", async (req, res) => {
  // Signari requires PKCE of every client, confidential ones included, and S256 only.
  const verifier = client.randomPKCECodeVerifier();
  const state = client.randomState();
  const nonce = client.randomNonce();
  // Sign-ins nobody came back from are dropped here, so they cannot pile up.
  for (const [s, held] of pending) {
    if (Date.now() - held.made > 10 * 60 * 1000) pending.delete(s);
  }
  pending.set(state, { verifier, nonce, made: Date.now() });
  res.cookie(STATE_COOKIE, state, stateCookie);
  const url = client.buildAuthorizationUrl(config, {
    redirect_uri: redirectUri,
    scope: "openid email profile",
    code_challenge: await client.calculatePKCECodeChallenge(verifier),
    code_challenge_method: "S256",
    state,
    nonce,
  });
  res.redirect(url.href);
});

app.get("/callback", async (req, res) => {
  const state = String(req.query.state ?? "");
  const began = cookieOf(req, STATE_COOKIE) ?? "";
  res.clearCookie(STATE_COOKIE, { path: stateCookie.path });
  if (!state || !same(began, state)) {
    res.status(400).type("text").send("this sign-in was not begun in this browser");
    return;
  }
  const held = pending.get(state);
  pending.delete(state);
  if (!held || Date.now() - held.made > 10 * 60 * 1000) {
    res.status(400).type("text").send("this sign-in was not started here, or it took too long");
    return;
  }
  try {
    const here = new URL(req.originalUrl, redirectUri);
    const tokens = await client.authorizationCodeGrant(config, here, {
      pkceCodeVerifier: held.verifier,
      expectedState: state,
      expectedNonce: held.nonce,
      idTokenExpected: true,
    });
    const claims = tokens.claims();
    res.type("html").send(`<p>Signed in as ${escape(claims.email ?? claims.sub)}</p>`);
  } catch (err) {
    // The server's own words, which docs/troubleshooting.md explains.
    res.status(400).type("text").send(`the sign-in was refused: ${err.error_description ?? err.message}`);
  }
});

const { port } = new URL(redirectUri);
app.listen(Number(process.env.PORT ?? port ?? 3000), "127.0.0.1");
