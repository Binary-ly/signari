// Read the guide as data. The only requests are to the disposable issuer
// and an HTTPS callback on loopback. No credential appears in the log.
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { once } from "node:events";
import { createServer } from "node:https";
import { setTimeout as sleep } from "node:timers/promises";
import { createLocalJWKSet, jwtVerify } from "jose";

const issuer = "https://localhost:8443";
const register = "/oauth2/register";
const random = () => randomBytes(32).toString("base64url");

function example() {
  const text = readFileSync(new URL("../docs/dynamic-registration.md", import.meta.url), "utf8");
  if (!text.includes("signari registration enable -org '<uuid>' -max-clients 100") ||
      !text.includes('signari registration token  -org \'<uuid>\' -name "ci pipeline" -uses 3')) {
    throw new Error("Registration commands differ from the console fixture");
  }
  const body = JSON.parse(text.split("```json\n")[1].split("\n```")[0]);
  const members = ["redirect_uris", "client_name", "client_name#de", "client_name#ja-Jpan-JP"];
  if (Object.keys(body).length !== members.length || members.some(key => !(key in body)) ||
      !Array.isArray(body.redirect_uris) || body.redirect_uris.length !== 1 ||
      body.redirect_uris[0] !== "https://rp.example/cb") throw new Error("Unexpected registration example");
  return body;
}

async function request(path, { method = "GET", token, data, form, status = 200 } = {}) {
  const headers = {};
  if (token) headers.Authorization = "Bearer " + token;
  if (data) headers["Content-Type"] = "application/json";
  const response = await fetch(issuer + path, {
    method, headers, body: data ? JSON.stringify(data) : form,
    redirect: "error", signal: AbortSignal.timeout(5000),
  });
  if (response.status !== status) throw new Error(method + " expected " + status + ", got " + response.status);
  if (path.startsWith(register) && response.headers.get("cache-control") !== "no-store") {
    throw new Error("Registration response can be cached");
  }
  if (status === 204) {
    if (await response.text()) throw new Error("Expected an empty deletion response");
    return;
  }
  const body = await response.json().catch(() => { throw new Error("Expected JSON from issuer"); });
  if (status >= 400 && (!body.error || body.client_id || body.registration_access_token || body.client_secret)) {
    throw new Error("Unexpected registration error response");
  }
  return body;
}

async function waitFor(evalJS, expression, expected) {
  for (let n = 0; n < 60; n++) {
    if (await evalJS(expression).catch(() => false)) return;
    await sleep(100);
  }
  throw new Error("Self-registered client did not reach " + expected);
}

export async function testRegistration({ goto, evalJS, check, email, password, registrationToken }) {
  if (!registrationToken) throw new Error("Missing test registration token");
  const doc = example();
  const discovery = await request("/.well-known/openid-configuration");
  if (discovery.registration_endpoint !== issuer + register) throw new Error("Missing registration endpoint");

  const post = (data, status = 201) =>
    request(register, { method: "POST", token: registrationToken, data, status });
  const rejected = await post({ ...doc, redirect_uris: [] }, 400);
  if (rejected.error !== "invalid_redirect_uri") throw new Error("Missing redirect was not rejected");
  const made = await post({ ...doc, scope: "openid profile email admin" });
  const id = made.client_id;
  const token = made.registration_access_token;
  if (!/^dyn_[A-Za-z0-9_-]+$/.test(id) || !token || made.client_secret ||
      made.scope !== "openid profile email" ||
      made.registration_client_uri !== issuer + register + "/" + id) {
    throw new Error("Expected a public application with its own management credential");
  }
  const path = register + "/" + id;
  for (const wrong of [registrationToken, random()]) await request(path, { token: wrong, status: 401 });
  await request(register + "/console", { token, status: 401 });
  const read = await request(path, { token });
  if (Object.keys(doc).some(k => JSON.stringify(read[k]) !== JSON.stringify(doc[k])) ||
      read.registration_access_token || read.client_secret || read.token_endpoint_auth_method !== "none") {
    throw new Error("Registered names or public client authentication did not round trip");
  }
  check("only the matching management credential reads the guide's registration", true);

  const receipt = [];
  const tls = ext => readFileSync(new URL("../deploy/tls/engine." + ext, import.meta.url));
  const rp = createServer({ key: tls("key"), cert: tls("crt") }, (req, res) => {
    if (req.method !== "GET" || !req.url.startsWith("/cb?")) return res.writeHead(404).end();
    receipt.push(new URLSearchParams(req.url.slice(4)));
    res.writeHead(200, { "Content-Type": "text/plain", "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer" }).end("Registered application");
  });
  try {
    rp.listen(0, "127.0.0.1");
    await once(rp, "listening");
    const callback = "https://127.0.0.1:" + rp.address().port + "/cb";
    const updated = await request(path, { method: "PUT", token, data: {
      client_id: id, client_name: "Guide application", redirect_uris: [callback], scope: "openid profile email admin",
    } });
    const current = await request(path, { token });
    for (const result of [updated, current]) {
      if (result.scope !== "openid profile email" || result.redirect_uris?.length !== 1 ||
          result.redirect_uris[0] !== callback || result.client_name !== "Guide application" ||
          result.client_id !== id || result["client_name#de"] || result["client_name#ja-Jpan-JP"] ||
          result.registration_access_token || result.token_endpoint_auth_method !== "none") {
        throw new Error("Replacement did not preserve the current policy and replace old names");
      }
    }
    check("replacement removes omitted translations and limits requested scopes", true);

    const state = random(), nonce = random(), verifier = random();
    const params = new URLSearchParams({
      client_id: id, response_type: "code", redirect_uri: callback, scope: "openid profile", state, nonce,
      code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256",
    });
    await goto(issuer + "/oauth2/authorize?" + params);
    if (!await evalJS(`(() => {
      const f = document.querySelector("form[action='/login']");
      if (location.origin !== "${issuer}" || f?.method !== "post" ||
          new URL(f.action).origin !== "${issuer}" || !f.elements.authz?.value) return false;
      f.elements.username.value = ${JSON.stringify(email)};
      f.elements.password.value = ${JSON.stringify(password)};
      f.requestSubmit();
      return true;
    })()`)) throw new Error("Expected the issuer's sign-in form and a pending authorization");

    await waitFor(evalJS, `location.origin === "${issuer}" &&
      document.querySelector("form[action='/consent'] input[name=client_id]")?.value === "${id}" &&
      document.body.innerText.includes("Guide application") &&
      !!document.querySelector("button[value=allow]")`, "the named consent prompt");
    await evalJS('document.querySelector("button[value=allow]").click()');
    await waitFor(evalJS, `location.origin + location.pathname === "${callback}"`, "the registered callback");
    const reply = receipt[0];
    if (receipt.length !== 1 || !reply.get("code") || reply.get("state") !== state || reply.get("iss") !== issuer ||
        ["code", "iss", "state"].some(k => reply.getAll(k).length !== 1) || reply.has("error")) {
      throw new Error("Incorrect callback parameters");
    }
    const tokens = await request("/oauth2/token", { method: "POST", form: new URLSearchParams({
      client_id: id, grant_type: "authorization_code", code: reply.get("code"), redirect_uri: callback,
      code_verifier: verifier,
    }) });
    const keys = createLocalJWKSet(await request("/oauth2/jwks"));
    const { payload } = await jwtVerify(tokens.id_token, keys, {
      issuer, audience: id, algorithms: ["ES256"], requiredClaims: ["sub", "exp", "iat", "nonce"],
    });
    if (tokens.token_type !== "Bearer" || !tokens.access_token || tokens.scope !== "openid profile" ||
        payload.nonce !== nonce || !payload.sub) throw new Error("Unexpected authorization or ID token");
    const profile = await request("/oauth2/userinfo", { token: tokens.access_token });
    if (profile.sub !== payload.sub) throw new Error("Unexpected UserInfo subject");
    check("self-registered client signs in with consent, PKCE, signed ID token and matching UserInfo", true);

    await request(path, { method: "DELETE", token, status: 204 });
    await request(path, { token, status: 401 });
    for (let i = 0; i < 2; i++) {
      const next = await post(doc);
      if (!next.registration_access_token || !/^dyn_[A-Za-z0-9_-]+$/.test(next.client_id)) {
        throw new Error("Expected another registration");
      }
      await request(register + "/" + next.client_id, {
        token: next.registration_access_token, method: "DELETE", status: 204,
      });
    }
    if ((await post(doc, 401)).error !== "invalid_token") throw new Error("Expected an exhausted token");
    check("three successful registrations consume three uses even after deletion", true);
  } finally {
    rp.close();
    rp.closeAllConnections();
  }
}
