// Signari is a SAML service provider to one site and the OpenID Provider
// for an application on a third origin. Keep the code verifier outside
// Chrome. Neither a redirect nor an upstream session proves application access.
import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import { setTimeout as sleep } from "node:timers/promises";
import { createLocalJWKSet, jwtVerify } from "jose";

const issuer = "https://localhost:8443";
const partner = "https://127.0.0.1:8444";
const callback = "http://127.0.0.1:8765/callback";
const client = "federation-guide";
const random = () => randomBytes(32).toString("base64url");

async function json(path, options = {}) {
  const res = await fetch(issuer + path, {
    ...options, redirect: "error", signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) throw new Error(path + " returned HTTP " + res.status);
  return res.json().catch(() => { throw new Error(path + " returned invalid JSON"); });
}

export async function testFederation({ goto, evalJS, check, clearCookies, password }) {
  if (!password) throw new Error("Missing disposable upstream password");
  const replies = [];
  const rp = createServer((req, res) => {
    if (req.method !== "GET" || !req.url.startsWith("/callback?")) {
      res.writeHead(404).end();
      return;
    }
    replies.push(new URLSearchParams(req.url.slice("/callback?".length)));
    res.writeHead(200, { "Cache-Control": "no-store", "Content-Type": "text/plain",
      "Referrer-Policy": "no-referrer" }).end("Application callback");
  });
  rp.listen(8765, "127.0.0.1");
  await once(rp, "listening");

  async function begin(silent = false) {
    const state = random(), nonce = random(), verifier = random();
    const params = new URLSearchParams({
      client_id: client, response_type: "code", scope: "openid email",
      redirect_uri: callback, state, nonce,
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
    });
    if (silent) params.set("prompt", "none");
    await goto(issuer + "/oauth2/authorize?" + params);
    return { state, nonce, verifier };
  }

  async function waitFor(expr, stage) {
    for (let i = 0; i < 100; i++) {
      // A navigation briefly destroys the execution context.
      if (await evalJS(expr).catch(() => false)) return;
      await sleep(100);
    }
    throw new Error("Federation did not reach " + stage);
  }

  async function signIn(email) {
    await clearCookies();
    const flow = await begin();
    const selector = 'a[href^="/saml/source/partner/start?"]';
    await waitFor(`location.origin === "${issuer}" && !!document.querySelector('${selector}')`, "provider selection");
    await evalJS(`document.querySelector('${selector}').click()`);
    await waitFor(`location.origin === "${partner}" && !!document.querySelector('input[name=password]')`, "the partner login");
    // Check the actual form's destination before supplying synthetic credentials.
    const submitted = await evalJS(`(() => {
      const user = document.querySelector('input[name=username]');
      const pass = document.querySelector('input[name=password]');
      if (location.origin !== "${partner}" || !pass?.form || user?.form !== pass.form ||
          pass.form.method !== "post" || new URL(pass.form.action).origin !== "${partner}") return false;
      user.value = ${JSON.stringify(email)};
      pass.value = ${JSON.stringify(password)};
      pass.form.requestSubmit();
      return true;
    })()`);
    if (!submitted) throw new Error("Unexpected partner sign-in form");
    return flow;
  }

  async function reply(flow) {
    await waitFor(`location.origin + location.pathname === "${callback}"`, "the application callback");
    const params = replies.shift();
    if (!params || replies.length || params.getAll("state").length !== 1 ||
        params.get("state") !== flow.state || params.get("iss") !== issuer) {
      throw new Error("Unexpected federation callback, state or issuer");
    }
    return params;
  }

  try {
    // A matching address on the two sites has no link. Require a policy
    // refusal at the ACS, then prove prompt=none sees no broker session.
    await signIn("member@example.test");
    await waitFor(`location.origin + location.pathname === "${issuer}/saml/source/partner/acs" &&
      document.body.innerText.includes("provider cannot be linked to existing accounts")`,
      "the account linking refusal");
    if (replies.length) throw new Error("Unlinked user reached the application");
    const denied = await reply(await begin(true));
    if (denied.get("error") !== "login_required" || denied.has("code")) {
      throw new Error("An unlinked identity unexpectedly established a session");
    }
    check("unlinked partner account cannot sign in by matching email", true);

    const flow = await signIn("linked@example.test");
    const params = await reply(flow);
    if (params.has("error") || params.getAll("code").length !== 1 || !params.get("code")) {
      throw new Error("Linked identity did not receive a single code");
    }
    const tokens = await json("/oauth2/token", {
      method: "POST", body: new URLSearchParams({
        client_id: client, grant_type: "authorization_code", code: params.get("code"),
        redirect_uri: callback, code_verifier: flow.verifier,
      }),
    });
    const keys = createLocalJWKSet(await json("/oauth2/jwks"));
    const { payload } = await jwtVerify(tokens.id_token, keys, {
      issuer, audience: client, algorithms: ["ES256"],
      requiredClaims: ["sub", "sid", "exp", "iat", "nonce", "amr"],
    });
    if (payload.nonce !== flow.nonce || !payload.sub || !payload.sid ||
        !Array.isArray(payload.amr) || payload.amr.length !== 1 || payload.amr[0] !== "fed") {
      throw new Error("Federated identity, nonce or authentication methods did not match");
    }
    check("SAML sign-in returns to the application with verified code flow and federated authentication", true);
    const user = await json("/oauth2/userinfo", { headers: { Authorization: "Bearer " + tokens.access_token } });
    if (user.sub !== payload.sub || user.email !== "member@example.test") {
      throw new Error("UserInfo did not identify the linked local account");
    }
    check("UserInfo matches the local account explicitly linked to a different upstream address", true);
  } finally {
    rp.close();
    rp.closeAllConnections();
  }
}
