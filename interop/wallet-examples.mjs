// A wallet and verifier independent of the engine. Use the CLI's test offer
// from stdin. Only fixed phase names cross back to the operator process.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";
import { inflateSync } from "node:zlib";
import { createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify, SignJWT } from "jose";

const issuer = "https://localhost:8443";
const grant = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
const deferred = process.argv[2] === "StaffBadge";
const configuration = deferred ? "StaffBadge" : "IdentityCredential";

function check(condition, message) {
  if (!condition) throw new Error(message);
}

async function request(address, expected, options = {}) {
  const url = new URL(address);
  check(url.origin === issuer && !url.username && !url.password, "Unexpected issuer origin");
  const response = await fetch(url, { ...options, redirect: "error", signal: AbortSignal.timeout(10000) });
  const endpoint = url.pathname.startsWith("/oid4vci/offer/") ? "Offer" : url.pathname;
  check(response.status === expected, endpoint + " returned HTTP " + response.status);
  if (expected === 204) return;
  if (url.pathname.startsWith("/oid4vci/status/")) {
    check(response.headers.get("content-type") === "application/statuslist+jwt", "Status media type");
    return response.text();
  }
  if (options.method === "POST" || url.pathname.startsWith("/oid4vci/offer/")) {
    check(response.headers.get("cache-control")?.includes("no-store"), "Missing no-store at " + endpoint);
  }
  if (expected === 404) return;
  return response.json();
}

async function run() {
  const printed = readFileSync(0, "utf8");
  const link = new URL(printed.match(/^openid-credential-offer:\/\/\?[^\s]+/m)?.[0]);
  const tx = printed.match(/^transaction code: (\d+)$/m)?.[1];
  const offer = deferred ? await request(link.searchParams.get("credential_offer_uri"), 200)
                         : JSON.parse(link.searchParams.get("credential_offer"));
  check(offer.credential_issuer === issuer && offer.credential_configuration_ids.join() === configuration, "Wrong offer");
  const code = offer.grants[grant];
  check(tx?.length === 6 && code.tx_code?.length === 6 && code["pre-authorized_code"], "Offer transaction code");

  const metadata = await request(issuer + "/.well-known/openid-credential-issuer", 200);
  const server = await request(issuer + "/.well-known/openid-configuration", 200);
  const signing = await request(issuer + "/.well-known/jwt-vc-issuer", 200);
  check(metadata.credential_issuer === issuer && metadata.authorization_servers.includes(issuer)
    && signing.issuer === issuer && server.issuer === issuer, "Issuer metadata mismatch");
  const config = metadata.credential_configurations_supported[configuration];
  check(config.format === "dc+sd-jwt" && config.proof_types_supported.jwt.proof_signing_alg_values_supported.includes("ES256"),
    "Credential format or proof algorithm");
  const keys = createLocalJWKSet(await request(signing.jwks_uri, 200));
  const redeem = status => request(server.token_endpoint, status, { method: "POST",
    body: new URLSearchParams({ grant_type: grant, "pre-authorized_code": code["pre-authorized_code"], tx_code: tx }) });
  const tokens = await redeem(200);
  if (deferred) await request(link.searchParams.get("credential_offer_uri"), 404);
  check(tokens.access_token && !tokens.id_token && !tokens.refresh_token, "Unexpected token response");
  check((await redeem(400)).error === "invalid_grant", "Offer was not single use");
  const post = (endpoint, body, status) => request(endpoint, status, { method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + tokens.access_token },
    body: JSON.stringify(body) });
  const { c_nonce: nonce } = await request(metadata.nonce_endpoint, 200, { method: "POST" });
  check(nonce, "Missing issuer nonce");
  const { privateKey, publicKey } = await generateKeyPair("ES256");
  const jwk = await exportJWK(publicKey);
  const proof = await new SignJWT({ nonce }).setProtectedHeader({ typ: "openid4vci-proof+jwt", alg: "ES256", jwk })
    .setAudience(issuer).setIssuedAt().sign(privateKey);
  const selection = { credential_configuration_id: configuration, proofs: { jwt: [proof] } };
  let result = await post(metadata.credential_endpoint, selection, deferred ? 202 : 200);
  check((await post(metadata.credential_endpoint, selection, 400)).error === "invalid_nonce", "Reused proof");
  if (deferred) {
    check(!result.credentials && result.transaction_id && result.interval > 0 && result.interval <= 60, "Deferral response");
    const transaction = result.transaction_id;
    const collect = status => post(metadata.deferred_credential_endpoint, { transaction_id: transaction }, status);
    console.log("approve");
    await sleep(result.interval * 1000);
    result = await collect(200);
    check((await collect(400)).error === "invalid_transaction_id", "Reused transaction");
  }
  check(result.credentials.length === 1 && !result.transaction_id && !result.interval && result.notification_id,
    "Incomplete issuance response");
  const [signed, ...disclosures] = result.credentials[0].credential.split("~");
  const { payload } = await jwtVerify(signed, keys, { issuer, algorithms: ["ES256"], typ: config.format,
    requiredClaims: ["exp", "iat", "vct", "cnf"] });
  const bound = payload.cnf.jwk;
  check(bound.x === jwk.x && bound.y === jwk.y && bound.crv === jwk.crv && bound.kty === jwk.kty && !bound.d,
    "Holder key mismatch");
  check(payload.vct === config.vct && !("email" in payload) && payload._sd_alg === "sha-256", "Disclosure policy");
  check(disclosures.pop() === "", "SD-JWT terminator");
  const values = new Map();
  for (const encoded of disclosures) {
    const digest = createHash("sha256").update(encoded).digest("base64url");
    check(payload._sd.includes(digest), "Unsigned disclosure");
    const [salt, name, value] = JSON.parse(Buffer.from(encoded, "base64url"));
    check(salt && !values.has(name) && !(name in payload), "Unexpected disclosure");
    values.set(name, value);
  }
  check(values.get("email") === "holder@example.com", "Wallet email");
  if (!deferred) check(payload.sub && values.has("preferred_username") && values.has("email_verified"), "Missing claims");
  const notice = { notification_id: result.notification_id, event: "credential_accepted" };
  await post(metadata.notification_endpoint, notice, 204);
  await post(metadata.notification_endpoint, notice, 204);
  if (deferred) {
    const { uri, idx } = payload.status.status_list;
    check(Number.isSafeInteger(idx) && idx >= 0, "Status index");
    const status = async () => {
      const jwt = await request(uri, 200);
      const { payload: { status_list: list } } = await jwtVerify(jwt, keys, { algorithms: ["ES256"],
        issuer, subject: uri, typ: "statuslist+jwt", requiredClaims: ["iat", "exp"] });
      const bytes = inflateSync(Buffer.from(list.lst, "base64url"), { maxOutputLength: 1024 * 1024 });
      check(list.bits === 1 && idx < bytes.length * 8, "Status list bounds");
      return (bytes[Math.floor(idx / 8)] >> (idx % 8)) & 1;
    };
    check(await status() === 0, "New credential status");
    console.log("revoke");
    for (let i = 0; i < 40; i++) {
      await sleep(250);
      if (await status() === 1) return;
    }
    throw new Error("Revocation absent from signed status list");
  }
}

run().then(() => console.log("verified")).catch(error => {
  // No response bodies, credentials, transaction identifiers or URLs in CI output.
  const reason = error.constructor === Error && !error.message.includes("://") ? error.message : error.name;
  console.error("Wallet check failed at " + configuration + " (" + reason + ")");
  process.exitCode = 1;
});
