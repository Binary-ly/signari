// A separate relying party. It sees no browser cookies, engine key or database.
// Validate callbacks against the request and the issuer's published signing keys.
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import { once } from "node:events";
import { setTimeout as sleep } from "node:timers/promises";
import { createLocalJWKSet, jwtVerify } from "jose";

const issuer = "https://localhost:8443";
const grant = "urn:openid:params:grant-type:ciba";
const requestClaim = "urn:openid:params:jwt:claim:auth_req_id";
const refreshClaim = "urn:openid:params:jwt:claim:rt_hash";
const hash = s => createHash("sha256").update(s, "ascii").digest().subarray(0, 16).toString("base64url");

async function request(path, form, status = 200) {
  const response = await fetch(issuer + path, {
    method: form ? "POST" : "GET", body: form && new URLSearchParams(form),
    redirect: "error", signal: AbortSignal.timeout(5000),
  });
  if (response.status !== status) throw new Error(path + " returned HTTP " + response.status);
  return response.json().catch(() => { throw new Error("Invalid backchannel response"); });
}

async function until(test, step) {
  for (let n = 0; n < 150; n++) {
    if (await test()) return;
    await sleep(100);
  }
  throw new Error("Timed out waiting for " + step);
}

export async function testBackchannel({ goto, evalJS, check, clients, email }) {
  if (!clients.ping || !clients.push) throw new Error("Missing test clients");
  const keys = createLocalJWKSet(await request("/oauth2/jwks"));
  const tls = ext => readFileSync(new URL("../deploy/tls/engine." + ext, import.meta.url));
  let waiting;
  const server = createServer({ key: tls("key"), cert: tls("crt") }, async (req, res) => {
    const item = waiting;
    if (!item || req.method !== "POST" || req.url !== "/" + item.mode ||
        req.headers.authorization !== "Bearer " + item.token ||
        req.headers["content-type"] !== "application/json") return res.writeHead(401).end();
    try {
      let raw = "";
      for await (const chunk of req) {
        raw += chunk;
        if (raw.length > 65536) throw new Error();
      }
      const body = JSON.parse(raw);
      if (!item.deciding || body.auth_req_id !== item.id || item.response) throw new Error();
      if (item.retry && !item.first) {
        item.first = raw;
        return res.writeHead(503).end();
      }
      if (item.retry && item.first !== raw) throw new Error();
      item.response = body;
      res.writeHead(204).end();
    } catch {
      item.invalid = true;
      res.writeHead(400).end();
    }
  });
  server.listen(8445, "127.0.0.1");
  await once(server, "listening");
  try {
    for (const mode of ["push", "ping"]) {
      const credentials = { client_id: "counter-" + mode, client_secret: clients[mode] };
      for (const decision of ["approve", "deny"]) {
        const approved = decision === "approve";
        const label = randomBytes(5).toString("hex");
        const token = randomBytes(32).toString("base64url");
        const item = waiting = { mode, token, retry: mode === "push" && approved };
        const started = await request("/oauth2/backchannel", {
          ...credentials, scope: "openid profile offline_access", login_hint: email,
          binding_message: label, client_notification_token: token,
        });
        item.id = started.auth_req_id;
        if (!item.id || !(started.expires_in > 0) ||
            (mode === "push" ? "interval" in started : !(started.interval > 0))) {
          throw new Error("Invalid " + mode + " start response");
        }
        await goto(issuer + "/account/requests");
        const button = `[...document.querySelectorAll('form[action="/account/requests"]')]
          .find(form => form.querySelector('code')?.textContent === "${label}")?.querySelector('button[value="${decision}"]')`;
        await until(() => evalJS(`location.origin === "${issuer}" && Boolean(${button})`).catch(() => false), "matching approval form");
        item.deciding = true;
        await evalJS(`(${button}).click()`);
        await until(() => item.invalid || item.response, mode + " callback");
        if (item.invalid) throw new Error("Invalid or changed callback");
        let result = item.response;
        const redeem = { ...credentials, auth_req_id: item.id, grant_type: grant };
        if (mode === "ping") {
          if (Object.keys(result).length !== 1) throw new Error("Ping included unexpected fields");
          result = await request("/oauth2/token", redeem, approved ? 200 : 400);
        }
        if (!approved) {
          if (result.error !== "access_denied" || ["access_token", "refresh_token", "id_token"].some(k => k in result)) {
            throw new Error("Expected a refusal without credentials");
          }
          check(mode + " reports a refusal without tokens", true);
          continue;
        }
        const { payload } = await jwtVerify(result.id_token, keys, {
          issuer, audience: credentials.client_id, algorithms: ["ES256"],
          requiredClaims: ["sub", "exp", "iat", "sid", "amr", "at_hash"],
        }).catch(() => { throw new Error("Could not verify the signed " + mode + " response"); });
        if (!result.access_token || !result.refresh_token || !payload.amr.includes("mfa") ||
            payload.at_hash !== hash(result.access_token)) throw new Error("Missing factor or incorrect access token binding");
        if (mode === "push") {
          if (payload[requestClaim] !== item.id || payload[refreshClaim] !== hash(result.refresh_token)) {
            throw new Error("Incorrect push binding");
          }
          const refused = await request("/oauth2/token", redeem, 400);
          if (refused.error !== "unauthorized_client" || refused.access_token) throw new Error("A pushed request could be polled");
          check("push retries identical credentials after 503 and binds both tokens and the request", true);
        } else {
          if (requestClaim in payload || refreshClaim in payload) throw new Error("Push claims in a ping response");
          check("ping delivers the identifier alone and the application collects its tokens", true);
        }
      }
    }
  } finally {
    waiting = null;
    server.close();
  }
}
