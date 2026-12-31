// End-to-end passkey test driven by a REAL browser with a virtual authenticator.
//
// Everything else in this repo tests the server's half of WebAuthn. That proves
// the code is self-consistent and proves nothing about whether a passkey signs
// anyone in: attestation parsing, COSE key decoding, signature verification and
// the signature counter have never seen output from an actual authenticator.
//
// Chrome's DevTools Protocol exposes a virtual authenticator -- a real WebAuthn
// implementation with a software-backed key -- so the whole ceremony runs
// genuinely, through navigator.credentials, over the real wire format, with only
// the hardware simulated.
//
// Usage:  node passkey-e2e.mjs <base-url> <email> <password>

import WebSocket from "ws";
import { spawn } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [BASE, EMAIL, argumentPassword] = process.argv.slice(2);
const PASSWORD = process.env.SIGNARI_TEST_PASSWORD || argumentPassword;
const partnerPassword = process.env.SIGNARI_TEST_UPSTREAM_PASSWORD;
const registrationToken = process.env.SIGNARI_TEST_REGISTRATION_TOKEN;
delete process.env.SIGNARI_TEST_REGISTRATION_TOKEN;
// The test driver fills in the forms. Its Chrome child needs no secrets.
const clients = { push: process.env.SIGNARI_TEST_PUSH_SECRET, ping: process.env.SIGNARI_TEST_PING_SECRET };
delete process.env.SIGNARI_TEST_PUSH_SECRET;
delete process.env.SIGNARI_TEST_PING_SECRET;
delete process.env.SIGNARI_TEST_PASSWORD;
delete process.env.SIGNARI_TEST_UPSTREAM_PASSWORD;
const CONSOLE = process.env.SIGNARI_TEST_CONSOLE;
const testPin = process.env.SIGNARI_TEST_SPKI;
if ((CONSOLE || testPin) && (CONSOLE !== "http://localhost:8000" || BASE !== "https://localhost:8443")) {
  throw new Error("The console test needs the isolated localhost fixtures");
}
if (!BASE || !EMAIL || !PASSWORD) {
  console.error("usage: node passkey-e2e.mjs <base-url> <email> <password>");
  process.exit(2);
}

const CHROME = process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const PORT = 9333;
const results = [];
const check = (name, ok, detail = "") => {
  results.push({ name, ok, detail });
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  -- " + detail : ""}`);
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Signed in iff an endpoint that requires a live session accepts us. Reading the
// cookie is not enough: a stale cookie the server no longer honours would look
// like a session and prove nothing.
const sessionStatus = evalJS => evalJS(
  `fetch('/account/passkeys/begin', {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json'}, body:'{}'}).then(r => r.status)`
);
const isSignedIn = async evalJS => (await sessionStatus(evalJS)) === 200;

// --- minimal CDP client -----------------------------------------------------
class CDP {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    ws.on("message", (raw) => {
      const msg = JSON.parse(raw);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result);
      }
    });
  }
  send(method, params = {}, sessionId) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params, sessionId }));
      setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          reject(new Error(`${method} timed out`));
        }
      }, 30000);
    });
  }
}

async function main() {
  const profile = mkdtempSync(join(tmpdir(), "signari-passkey-"));
  const chrome = spawn(CHROME, [
    `--remote-debugging-port=${PORT}`,
    `--user-data-dir=${profile}`,
    "--headless=new",
    // Like quickstarts-e2e, use only on the disposable hosted runner against
    // the two local fixtures. Its kernel blocks Chrome's user namespaces.
    ...(CONSOLE && process.env.GITHUB_ACTIONS === "true" && process.env.RUNNER_ENVIRONMENT === "github-hosted" ? ["--no-sandbox"] : []),
    ...(testPin ? ["--ignore-certificate-errors-spki-list=" + testPin] : []),
    "--no-first-run",
    "--no-default-browser-check",
    // The virtual authenticator needs a secure context; localhost qualifies, so
    // no certificate juggling is required.
    "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"] });
  let startupError = "";
  chrome.stderr.on("data", chunk => { startupError = (startupError + chunk).slice(-1200); });

  try {
    let wsURL;
    for (let i = 0; i < 120 && !wsURL; i++) {
      await sleep(250);
      try {
        const r = await fetch(`http://127.0.0.1:${PORT}/json/version`);
        wsURL = (await r.json()).webSocketDebuggerUrl;
      } catch { /* not up yet */ }
    }
    if (!wsURL) throw new Error("Chrome did not start: " + startupError);

    const ws = new WebSocket(wsURL, { maxPayload: 256 * 1024 * 1024 });
    await new Promise((res, rej) => { ws.once("open", res); ws.once("error", rej); });
    const cdp = new CDP(ws);
    // Record only fixture paths and response codes, never redirect queries,
    // cookies, headers, user names, credential identifiers or bodies.
    if (CONSOLE) ws.on("message", raw => {
      const {method, params} = JSON.parse(raw);
      if (method !== "Network.requestWillBeSent" || params.type !== "Document") return;
      const url = new URL(params.request.url);
      if (url.origin === BASE || url.origin === CONSOLE) {
        console.log("Document", params.redirectResponse?.status || "-", url.pathname);
      }
    });

    const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
    const S = (m, p) => cdp.send(m, p, sessionId);

    if (CONSOLE) await S("Network.enable");
    await S("Page.enable");
    await S("Runtime.enable");

    // A real WebAuthn implementation with a software key. Internal transport and
    // resident keys, matching what the server requires at registration.
    await S("WebAuthn.enable");
    const { authenticatorId } = await S("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });
    check("virtual authenticator attached", !!authenticatorId);

    const evalJS = async (expr, tab = sessionId) => {
      const r = await cdp.send("Runtime.evaluate", {
        expression: expr, awaitPromise: true, returnByValue: true,
      }, tab);
      if (r.exceptionDetails) {
        throw new Error(r.exceptionDetails.exception?.description || "js error");
      }
      return r.result.value;
    };
    const goto = async (url) => {
      await S("Page.navigate", { url });
      await sleep(700);
    };

    // Verify the same protected screen before and after the real OIDC flow.
    // Never log the redirect query, which can contain a code or state.
    const consoleAccess = async (expected) => {
      // Start from the console itself, as a person does. This establishes
      // the console session before the browser leaves for the issuer.
      await goto(CONSOLE + "/sign-in");
      const started = await evalJS(`(() => {
        const link = document.querySelector('a[href="/signari/redirect"]');
        if (!link) return false;
        link.click();
        return true;
      })()`);
      if (!started) throw new Error("Console did not offer Signari sign-in");
      const view = () => evalJS(`({
        origin: location.origin, path: location.pathname,
        signOut: !!document.querySelector('form[action$="/sign-out"]'),
        signIn: !!document.querySelector('[href$="/signari/redirect"]'),
        challenge: !!document.querySelector('input[name="code"],input[name="username"]'),
        error: document.querySelector('[role=alert]')?.textContent?.trim() || "",
        person: document.body.innerText.includes(${JSON.stringify(EMAIL)})
      })`);
      let page;
      for (let i = 0; i < 40; i++) {
        try { page = await view(); } catch { page = null; }
        if (page && ((page.origin === CONSOLE && (page.signOut || page.error))
            || (!expected && page.origin === BASE && page.challenge))) break;
        await sleep(250);
      }
      if (!page) throw new Error("No response to console sign-in");
      const outcome = ["Signari did not sign you in", "Signari did not sign a person in", "Signari cannot be reached", "Signari refused the sign-in",
        "You hold no administrative role", "That sign-in was not started here", "Your Signari sign-in has ended"]
        .find(prefix => page.error.startsWith(prefix));
      console.log("Console sign-in returned", page.origin, page.path, outcome || (page.error ? "other error" : ""));
      if (page.origin === CONSOLE && !expected && (!outcome || !["Signari did not sign you in", "Signari did not sign a person in", "Signari refused the sign-in"].includes(outcome))) {
        throw new Error("A broken redirect or a service failure cannot prove second-factor enforcement");
      }
      if (expected && !(page.origin === CONSOLE && page.signOut)) throw new Error("Console rejected the passkey session");
      if (!expected && !(page.origin === BASE && page.challenge ||
          page.origin === CONSOLE && !page.signOut && (page.signIn || page.path === "/sign-in"))) {
        throw new Error("Expected a second-factor challenge or console refusal");
      }
      await goto(CONSOLE + "/users");
      const users = await view();
      const allowed = users.origin === CONSOLE && users.path === "/users" && users.signOut && users.person;
      const refused = users.origin === CONSOLE && !users.signOut && !users.person &&
        (users.signIn || users.path === "/sign-in");
      check(expected ? "passkey admits owner to the Users screen" : "password alone cannot read Users",
        expected ? allowed : refused, users.path);
    };

    if (CONSOLE) {
      const { testMCP } = await import("./mcp-e2e.mjs");
      await testMCP({ goto, evalJS, check, email: EMAIL, password: PASSWORD,
        metadata: process.env.SIGNARI_TEST_MCP_METADATA });
      await S("Network.clearBrowserCookies");
      const { testRegistration } = await import("./registration-e2e.mjs");
      await testRegistration({ goto, evalJS, check, email: EMAIL, password: PASSWORD, registrationToken });
      await S("Network.clearBrowserCookies");
    }
    // --- 1. sign in with a password so we can register a passkey -------------
    await goto(`${BASE}/login`);
    const signedIn = await evalJS(`(async () => {
      const csrf = document.querySelector('input[name=csrf_token]').value;
      const body = new URLSearchParams({
        username: ${JSON.stringify(EMAIL)},
        password: ${JSON.stringify(PASSWORD)},
        csrf_token: csrf
      });
      const r = await fetch('/login', { method:'POST', body, credentials:'same-origin' });
      return r.status;
    })()`);
    check("password sign-in", signedIn === 200 || signedIn === 302, `status ${signedIn}`);

    let device;
    if (CONSOLE) {
      check("password session active on engine", await isSignedIn(evalJS));
      const { startDeviceTest } = await import("./device-e2e.mjs");
      device = await startDeviceTest({ goto, evalJS, check });
      await consoleAccess(false);
      await goto(BASE + "/account");
    }
    // --- 2. register a passkey through the real browser API ------------------
    const reg = await evalJS(`(async () => {
      try { return { ok: true, r: await window.signariRegisterPasskey('E2E key') }; }
      catch (e) { return { ok: false, err: String(e) }; }
    })()`);
    check("passkey registration ceremony", reg.ok, reg.ok ? "" : reg.err);

    const creds = await S("WebAuthn.getCredentials", { authenticatorId });
    check("authenticator holds a resident credential",
      creds.credentials.length === 1 && creds.credentials[0].isResidentCredential,
      `${creds.credentials.length} credential(s)`);

    // --- 3. sign out, then sign in with the passkey alone -------------------
    //
    // No explicit button click: the page's conditional UI starts the ceremony on
    // load and the virtual authenticator answers it. That is precisely the flow
    // passkeys exist for -- nobody types an identifier -- so it is the one worth
    // asserting. On success the page reloads itself, which is why the result is
    // read from the session afterwards rather than from the call.
    // Checked BEFORE navigating to /login. Landing on the sign-in page starts
    // conditional UI immediately, which signs the user straight back in -- so
    // asserting "signed out" there races the very feature under test and fails
    // for the best possible reason.
    // Keep the caller on the account page. The signed-out page has a
    // different content policy and cannot make the session probe.
    const confirmed = await evalJS(`(async () => {
      const page = await fetch('/oauth2/logout', {redirect: 'error'});
      if (!page.ok) return false;
      const html = new DOMParser().parseFromString(await page.text(), 'text/html');
      const form = html.querySelector('form[method="post"][action="/oauth2/logout"]');
      if (!form || !form.querySelector('input[name="csrf_token"]')) return false;
      const response = await fetch('/oauth2/logout', {
        method: 'POST', body: new URLSearchParams(new FormData(form)), redirect: 'error'
      });
      return response.ok;
    })()`);
    if (!confirmed) throw new Error("Sign-out confirmation failed");
    if (await sessionStatus(evalJS) !== 401) throw new Error("Expected 401 after confirmed sign-out");
    check("session cleared before the passkey attempt", true);

    // Simulate one user gesture. The login page reloads after an assertion
    // and its new conditional prompt must not trigger a second sign-in.
    let assertions = 0;
    let stopPresence;
    const onAssertion = raw => {
      const message = JSON.parse(raw);
      if (message.method !== "WebAuthn.credentialAsserted" ||
          message.params.authenticatorId !== authenticatorId) return;
      if (++assertions === 1) {
        stopPresence = S("WebAuthn.setAutomaticPresenceSimulation", {
          authenticatorId, enabled: false,
        }).catch(e => e);
      }
    };
    ws.on("message", onAssertion);
    await goto(`${BASE}/login`);
    let signedInByPasskey = false;
    for (let i = 0; i < 20 && !signedInByPasskey; i++) {
      await sleep(400);
      try { signedInByPasskey = await isSignedIn(evalJS); } catch { /* mid-reload */ }
    }
    if (!signedInByPasskey) throw new Error("A fresh engine passkey session was not established");
    check("usernameless passkey sign-in (conditional UI)", true);

    const stopped = await stopPresence;
    if (stopped instanceof Error) throw stopped;
    ws.off("message", onAssertion);
    if (assertions !== 1) throw new Error("Expected exactly one passkey assertion, got " + assertions);
    const after = await S("WebAuthn.getCredentials", { authenticatorId });
    check("authenticator signed a fresh assertion", after.credentials.some(c =>
      c.credentialId === creds.credentials[0].credentialId && c.signCount > creds.credentials[0].signCount));
    if (CONSOLE) {
      await consoleAccess(true);
      // Pair the companion before the decision, in a separate tab. No
      // application script needs access to the issuer's page or cookies.
      await device.finishWithPasskey(async (url, run) => {
        const { targetId } = await cdp.send("Target.createTarget", { url, background: true });
        try {
          const tab = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
          await run(expr => evalJS(expr, tab.sessionId));
        } finally {
          await cdp.send("Target.closeTarget", { targetId });
        }
      });
      const { testBackchannel } = await import("./ciba-e2e.mjs");
      await testBackchannel({ goto, evalJS, check, clients, email: EMAIL });
    }
    await S("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
    if (CONSOLE) {
      const { testFederation } = await import("./federation-e2e.mjs");
      await testFederation({ goto, evalJS, check, password: partnerPassword,
        clearCookies: () => S("Network.clearBrowserCookies") });
      const { testWalletSignIn } = await import("./wallet-signin.mjs");
      await testWalletSignIn({ goto, evalJS, check, password: partnerPassword,
        clearCookies: () => S("Network.clearBrowserCookies") });
    }
    ws.close();
  } finally {
    chrome.kill();
  }

  const failed = results.filter((r) => !r.ok).length;
  console.log(`\n  ${results.length - failed}/${results.length} passed`);
  process.exit(failed ? 1 : 0);
}

main().catch((e) => { console.error("harness error:", e.message); process.exit(3); });
