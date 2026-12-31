// Separate wallet, credential issuer, verifier and OpenID application.
// Only the test issuer sees the account password. The verifier asks for
// the stable subject alone, so the wallet keeps the email disclosure.
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createServer as http } from "node:http";
import { createServer as https } from "node:https";
import { setTimeout as sleep } from "node:timers/promises";
import { inflateSync } from "node:zlib";
import { createLocalJWKSet, EncryptJWT, exportJWK, generateKeyPair, importJWK, jwtVerify, SignJWT } from "jose";

const issuer = "https://127.0.0.1:8444";
const verifier = "https://localhost:8443";
const wallet = "https://127.0.0.1:8766";
const application = "http://127.0.0.1:8765";
const vp = verifier + "/oid4vp/badge";
const type = "https://example.com/staff-id";
const random = () => randomBytes(32).toString("base64url");
const hash = value => createHash("sha256").update(value).digest("base64url");
const quote = JSON.stringify;

function requireTest(ok, message) {
  if (!ok) throw new Error(message);
}

async function request(url, options = {}, expected = 200) {
  const destination = new URL(url);
  requireTest([issuer, verifier].includes(destination.origin) && !destination.username && !destination.password,
    "Unexpected test destination");
  const res = await fetch(url, { ...options, redirect: "error", signal: AbortSignal.timeout(8000) });
  requireTest(res.status === expected, "Unexpected HTTP " + res.status + " at " + destination.pathname.split("/")[1]);
  return res;
}

async function json(url, options, expected) {
  return (await request(url, options, expected)).json();
}

const form = values => ({ method: "POST", body: new URLSearchParams(values) });
function begin(client, redirect, extra) {
  const proof = random(), state = random();
  const params = new URLSearchParams({
    response_type: "code", client_id: client, redirect_uri: redirect, state,
    code_challenge_method: "S256", code_challenge: hash(proof), ...extra,
  });
  return { params, state, client, redirect, proof };
}

async function exchange(origin, flow, reply) {
  requireTest(reply.get("iss") === origin && reply.get("state") === flow.state &&
    ["iss", "code", "state"].every(k => reply.getAll(k).length === 1 && reply.get(k)) &&
    !reply.has("error"), "Code, issuer or state missing from the callback");
  return json(origin + "/oauth2/token", form({
    grant_type: "authorization_code", code: reply.get("code"), client_id: flow.client,
    redirect_uri: flow.redirect, code_verifier: flow.proof,
  }));
}

const staff = { id: "StaffID", vct: type, revocable: true };
const visitor = { id: "VisitPass", vct: "https://example.com/visitor", revocable: false };

async function offerState(address) {
  const response = await request(address);
  requireTest(response.headers.get("cache-control") === "no-store", "Cacheable credential offer");
  const offer = await response.json();
  const grant = offer.grants?.authorization_code;
  requireTest(offer.credential_issuer === issuer && quote(offer.credential_configuration_ids) === quote([visitor.id]) &&
    Object.keys(offer.grants).length === 1 && grant?.issuer_state && Object.keys(grant).length === 1,
    "Unexpected sign-in offer");
  return grant.issuer_state;
}

async function receiveBadge(tokens, config) {
  const details = tokens.authorization_details;
  const grant = details?.[0];
  requireTest(tokens.access_token && !tokens.id_token && !tokens.refresh_token &&
    details?.length === 1 && grant.type === "openid_credential" && grant.credential_configuration_id === config.id &&
    grant.credential_identifiers?.length === 1 && !grant.signari_credential_version, "Credential grant mismatch");
  const meta = await json(issuer + "/.well-known/openid-credential-issuer");
  requireTest(meta.credential_issuer === issuer && meta.nonce_endpoint === issuer + "/oid4vci/nonce" &&
    meta.credential_endpoint === issuer + "/oid4vci/credential", "Credential metadata mismatch");
  const { c_nonce: nonce } = await json(meta.nonce_endpoint, { method: "POST" });
  requireTest(nonce, "Missing nonce");
  const { privateKey, publicKey } = await generateKeyPair("ES256");
  const jwk = await exportJWK(publicKey);
  const proof = await new SignJWT({ nonce }).setProtectedHeader({ typ: "openid4vci-proof+jwt", alg: "ES256", jwk })
    .setAudience(issuer).setIssuer("badge-wallet").setIssuedAt().sign(privateKey);
  const headers = { Authorization: "Bearer " + tokens.access_token, "Content-Type": "application/json" };
  const data = await json(meta.credential_endpoint, { method: "POST", headers,
    body: quote({ credential_identifier: grant.credential_identifiers[0], proofs: { jwt: [proof] } }) });
  requireTest(data.credentials?.length === 1, "Expected one badge");
  const parts = data.credentials[0].credential.split("~");
  const signed = parts[0], encoded = parts[1];
  requireTest(parts.length === 3 && parts[2] === "", "Expected one selective disclosure");
  const metadata = await json(issuer + "/.well-known/jwt-vc-issuer");
  requireTest(metadata.issuer === issuer && metadata.jwks_uri === issuer + "/oauth2/jwks", "Credential key metadata");
  const keys = createLocalJWKSet(await json(metadata.jwks_uri));
  const { payload } = await jwtVerify(signed, keys, { issuer, algorithms: ["ES256"], typ: "dc+sd-jwt",
    requiredClaims: ["iat", "exp", "cnf", "sub", ...(config.revocable ? ["status"] : [])] });
  const [, name, value] = JSON.parse(Buffer.from(encoded, "base64url"));
  requireTest(payload.vct === config.vct && payload.cnf.jwk.x === jwk.x && payload.cnf.jwk.y === jwk.y &&
    !("email" in payload) && !("preferred_username" in payload) && !("email_verified" in payload) &&
    payload._sd_alg === "sha-256" && payload._sd.includes(hash(encoded)) &&
    name === "email" && value === "linked@example.test", "Credential did not match consent");
  return { signed, privateKey, keys, place: payload.status?.status_list };
}

async function badgeStatus({ place, keys }) {
  requireTest(place.uri.startsWith(issuer + "/oid4vci/status/") && Number.isSafeInteger(place.idx) &&
    place.idx >= 0, "Bad badge status reference");
  const signed = await (await request(place.uri)).text();
  const { payload } = await jwtVerify(signed, keys, { issuer, subject: place.uri, algorithms: ["ES256"],
    typ: "statuslist+jwt", requiredClaims: ["iat", "exp"] });
  const list = payload.status_list;
  const bytes = inflateSync(Buffer.from(list.lst, "base64url"), { maxOutputLength: 1024 * 1024 });
  requireTest(list.bits === 1 && place.idx < bytes.length * 8, "Invalid status list");
  return (bytes[Math.floor(place.idx / 8)] >> (place.idx % 8)) & 1;
}

async function present(params, badge, revoked) {
  const client = "x509_san_dns:localhost";
  const uri = params.get("request_uri");
  requireTest(params.get("client_id") === client && params.get("request_uri_method") === "post" &&
    uri?.startsWith(vp + "/request/"), "Unexpected presentation request URI");
  const challenge = random();
  const response = await request(uri, form({ wallet_nonce: challenge }));
  const pinned = new X509Certificate(readFileSync(process.env.SIGNARI_TEST_VERIFIER_CERT));
  const { payload: ask, protectedHeader: header } = await jwtVerify(await response.text(), pinned.publicKey,
    { algorithms: ["ES256"], typ: "oauth-authz-req+jwt", audience: "https://self-issued.me/v2",
      requiredClaims: ["iat", "exp", "nonce", "state"] });
  requireTest(header.x5c[0] === pinned.raw.toString("base64") && pinned.checkHost("localhost") &&
    Date.parse(pinned.validFrom) <= Date.now() && Date.parse(pinned.validTo) > Date.now() &&
    ask.client_id === client && ask.wallet_nonce === challenge && ask.response_uri === vp + "/response" &&
    ask.response_type === "vp_token" && ask.response_mode === "direct_post.jwt", "Verifier identity or request mismatch");
  const queries = ask.dcql_query.credentials;
  const query = queries[0];
  const types = query?.meta?.vct_values;
  requireTest(Array.isArray(queries) && queries.length === 1 && query?.format === "dc+sd-jwt" &&
    Array.isArray(types) && types.length === 1 && types[0] === type &&
    query.claims.length === 1 && quote(query.claims[0].path) === '["sub"]', "Unexpected disclosure request");
  // RFC 9901 section 4.3.1. The selected SD-JWT includes the trailing
  // separator but no email. The verifier asked only for the signed subject.
  const selected = badge.signed + "~";
  const binding = await new SignJWT({ nonce: ask.nonce, sd_hash: hash(selected) })
    .setProtectedHeader({ typ: "kb+jwt", alg: "ES256" }).setAudience(client).setIssuedAt().sign(badge.privateKey);
  const target = ask.client_metadata.jwks.keys[0];
  requireTest(target.kid && target.alg === "ECDH-ES" && target.use === "enc" &&
    ask.client_metadata.encrypted_response_enc_values_supported.includes("A256GCM"), "Response key parameters");
  const encrypted = await new EncryptJWT({ state: ask.state, vp_token: { [query.id]: [selected + binding] } })
    .setProtectedHeader({ alg: target.alg, kid: target.kid, enc: "A256GCM" }).encrypt(await importJWK(target));
  const post = status => json(ask.response_uri, form({ response: encrypted }), status);
  const reply = await post(revoked ? 400 : 200);
  if (revoked) {
    requireTest(reply.error === "invalid_request" && !reply.redirect_uri, "Revoked credential accepted");
    return;
  }
  const done = new URL(reply.redirect_uri);
  requireTest(done.origin + done.pathname === vp + "/done" && done.searchParams.get("state") === ask.state &&
    done.searchParams.get("response_code"), "Invalid browser handoff");
  requireTest((await post(400)).error === "invalid_request", "A second presentation was accepted");
  return done.href;
}

// Loopback callbacks only. Keep the wallet's application key and the access
// tokens in this process. Chrome receives the authorization code redirects.
export async function testWalletSignIn({ goto, evalJS, check, clearCookies, password }) {
  const callbacks = new Map();
  const listener = paths => (req, res) => {
    const url = new URL(req.url, wallet);
    if (req.method !== "GET" || !paths.includes(url.pathname) || callbacks.has(url.pathname)) {
      return res.writeHead(400).end();
    }
    callbacks.set(url.pathname, url.searchParams);
    res.writeHead(200, { "Cache-Control": "no-store", "Content-Type": "text/plain", "Referrer-Policy": "no-referrer" });
    res.end("Test callback");
  };
  const tls = ext => readFileSync(new URL("../deploy/tls/engine." + ext, import.meta.url));
  const phone = https({ cert: tls("crt"), key: tls("key") }, listener(["/issued", "/present"]));
  const rp = http(listener(["/callback"]));
  async function wait(expr, name) {
    for (let i = 0; i < 90; i++) {
      if (await evalJS(expr).catch(() => false)) return;
      await sleep(100);
    }
    throw new Error("Wallet journey did not reach " + name);
  }
  async function take(path) {
    const origin = path === "/callback" ? application : wallet;
    await wait("location.origin+location.pathname===" + quote(origin + path), path);
    const params = callbacks.get(path);
    requireTest(params, "No callback received at " + path);
    callbacks.delete(path);
    return params;
  }
  async function consent(decision, { account, state } = {}) {
    const config = state ? visitor : staff;
    const metadata = await json(issuer + "/.well-known/openid-credential-issuer");
    const scope = metadata.credential_configurations_supported[config.id].scope;
    requireTest(scope && metadata.credential_issuer === issuer, "Missing wallet scope or wrong issuer");
    const details = quote([{
      type: "openid_credential", credential_configuration_id: config.id, locations: [issuer],
      claims: [{ path: ["email"], mandatory: true }],
    }]);
    const flow = begin("badge-wallet", wallet + "/issued", {
      scope, resource: issuer, prompt: "consent",
      ...(state ? { issuer_state: state } : { authorization_details: details }),
    });
    await goto(issuer + "/oauth2/authorize?" + flow.params);
    if (account) {
      await wait("location.origin===" + quote(issuer) + " && !!document.querySelector('input[name=password]')", "issuer sign-in");
      requireTest(await evalJS(`(() => {
        const f = document.querySelector("form[action='/login']");
        if (location.origin !== "${issuer}" || f?.method !== "post" || new URL(f.action).origin !== "${issuer}") return false;
        f.elements.username.value = ${quote(account)};
        f.elements.password.value = ${quote(password)};
        f.requestSubmit();
        return true;
      })()`), "Unexpected issuer login form");
    }
    if (decision === "refused") {
      const reply = await take("/issued");
      requireTest(reply.get("error") === "access_denied" && !reply.has("code") &&
        reply.get("state") === flow.state, "Invalid offer returned a code or lost state");
      return;
    }
    await wait(`location.origin === "${issuer}" && document.querySelector("form[action='/consent'] input[name=client_id]")?.value === "badge-wallet"`, "wallet consent");
    const rows = await evalJS(`Array.from(document.querySelectorAll(".detail .drow"), el => [
      el.querySelector(".dlabel").textContent, el.querySelector(".dval").textContent])`);
    const fields = new Map(rows);
    requireTest(fields.get("Credential") === config.id && fields.get("Always visible") === "sub" &&
      fields.get("Holder chooses") === "email" &&
      (state ? !fields.has("Required by wallet") : fields.get("Required by wallet") === "email"), "Unexpected consent fields");
    await evalJS(`document.querySelector("button[value=${decision}]").click()`);
    const reply = await take("/issued");
    if (decision === "allow") {
      const tokens = await exchange(issuer, flow, reply);
      check(state ? "visitor pass granted by its published scope" : "explicit badge selection takes precedence over scope",
        tokens.scope === scope && !tokens.authorization_details?.[0]?.signari_credential_scope);
      return tokens;
    }
    requireTest(reply.get("error") === "access_denied" && !reply.has("code") &&
      reply.get("state") === flow.state, "Declining consent issued a code or lost state");
  }

  async function start(silent = false) {
    const nonce = random();
    const flow = begin("federation-guide", application + "/callback",
      { scope: "openid email", nonce, ...(silent ? { prompt: "none" } : {}) });
    await goto(verifier + "/oauth2/authorize?" + flow.params);
    if (!silent) {
      const selector = 'a[href^="/oid4vp/badge/start?"]';
      await wait(`location.origin === "${verifier}" && !!document.querySelector('${selector}')`, "wallet provider");
      await evalJS(`document.querySelector('${selector}').click()`);
    }
    return { ...flow, nonce };
  }

  try {
    await once(phone.listen(8766, "127.0.0.1"), "listening");
    await once(rp.listen(8765, "127.0.0.1"), "listening");
    await clearCookies();
    const link = new URL(readFileSync(process.env.SIGNARI_TEST_VISIT_OFFER, "utf8").trim());
    const address = link.searchParams.get("credential_offer_uri");
    requireTest(link.protocol === "openid-credential-offer:" && !link.searchParams.has("credential_offer") &&
      address?.startsWith(issuer + "/oid4vci/offer/"), "Unexpected visitor offer address");
    const state = await offerState(address);
    await consent("refused", { account: "member@example.test", state });
    check("a different account cannot accept the visitor pass", true);
    await clearCookies();
    await consent("deny", { account: "linked@example.test", state });
    requireTest(await offerState(address) === state, "Declining spent or changed the offer");
    await receiveBadge(await consent("allow", { state }), visitor);
    check("the intended holder can return after declining and collect the visitor pass", true);
    await request(address, {}, 404);
    await consent("refused", { state });
    check("a used offer disappears and the issuer refuses its state on a new request", true);
    await clearCookies();
    await consent("deny", { account: "linked@example.test" });
    check("declining wallet consent returns no code to the wallet", true);
    const badge = await receiveBadge(await consent("allow"), staff);
    requireTest(await badgeStatus(badge) === 0, "Badge was not valid");
    check("holder consent matches the fixed subject and single email disclosure", true);
    await clearCookies();
    const flow = await start();
    const done = await present(await take("/present"), badge, false);
    await goto(done);
    const tokens = await exchange(verifier, flow, await take("/callback"));
    const keys = createLocalJWKSet(await json(verifier + "/oauth2/jwks"));
    const { payload } = await jwtVerify(tokens.id_token, keys, { issuer: verifier, audience: flow.client,
      algorithms: ["ES256"], requiredClaims: ["sub", "sid", "exp", "iat", "nonce", "amr"] });
    const profile = await json(verifier + "/oauth2/userinfo", { headers: { Authorization: "Bearer " + tokens.access_token } });
    requireTest(payload.nonce === flow.nonce && payload.amr.includes("fed") && profile.sub === payload.sub &&
      profile.email === "member@example.test", "Unexpected linked application account");
    check("encrypted presentation signs in the linked account without sharing the wallet email", true);
    console.log("REVOKE_TEST_BADGE");
    for (let i = 0; i < 40 && await badgeStatus(badge) !== 1; i++) await sleep(250);
    requireTest(await badgeStatus(badge) === 1, "Operator revocation did not appear on the list");
    await clearCookies();
    await start();
    await present(await take("/present"), badge, true);
    const silent = await start(true);
    const reply = await take("/callback");
    requireTest(reply.get("state") === silent.state && reply.get("error") === "login_required" && !reply.has("code"),
      "A refused badge established a session");
    check("the same badge after revocation cannot establish a fresh session", true);
  } finally {
    for (const server of [phone, rp]) {
      server.close();
      server.closeAllConnections();
    }
  }
}
