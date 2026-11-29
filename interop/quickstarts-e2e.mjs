// Does each quickstart in examples/ sign a person in, in a real browser?
//
// The compose stack's demo profile runs the Go quickstart and the five framework
// ones beside the engine, each registered as a public client by deploy/demo/client.yaml.
// This signs one person in to every one of them in Chrome, twice over:
//
//   with a password    each in a browser context of its own, so each shows the
//                      sign-in page and the password is typed there;
//   by single sign-on  one context throughout: the password once, at the first,
//                      and every one after it reached with no sign-in page at all.
//
// And then a third time, for each: a sign-in begun in one browser, its callback held
// back and opened in another, which the application must refuse.
//
// One passes only on its own "Signed in as <email>" page. A Content Security Policy
// violation on the way is printed, since it is why a browser stops where an HTTP
// client goes on (form-redirect-e2e.mjs says more).
//
// With SIGNUP_LINK set, the person first sets their password with that one-time
// link, as the README's Docker quick start has them do with the one bootstrap prints.
//
// Needs Node 22 or later for the built-in WebSocket, and nothing else.
//
// Usage:  [SIGNUP_LINK=<link>] node quickstarts-e2e.mjs <email> <password> <start-url>...

import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [EMAIL, PASSWORD, ...STARTS] = process.argv.slice(2);
if (!EMAIL || !PASSWORD || STARTS.length === 0) {
  console.error("usage: [SIGNUP_LINK=<link>] node quickstarts-e2e.mjs <email> <password> <start-url>...");
  process.exit(2);
}

const CHROME = process.env.CHROME ||
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const PORT = 9335;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class CDP {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    this.listeners = [];
    ws.addEventListener("message", (event) => {
      const msg = JSON.parse(event.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result);
      } else if (msg.method) {
        for (const l of this.listeners) {
          if (l.method === msg.method && l.sessionId === msg.sessionId) l.fn(msg.params);
        }
      }
    });
  }
  on(method, sessionId, fn) {
    this.listeners.push({ method, sessionId, fn });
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
      }, 15000);
    });
  }
}

// A tab in a browser context of its own: cookies, storage and sessions are the
// context's, so two contexts are two people's browsers.
async function newBrowser(cdp) {
  const { browserContextId } = await cdp.send("Target.createBrowserContext");
  const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank", browserContextId });
  const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
  const S = (m, p) => cdp.send(m, p, sessionId);
  await S("Page.enable");
  await S("Runtime.enable");
  // Recorded on every page, before anything on it can run. A form the policy stops
  // leaves the browser on the page that recorded it, which is where it is read.
  await S("Page.addScriptToEvaluateOnNewDocument", {
    source: `addEventListener('securitypolicyviolation', (e) =>
      sessionStorage.setItem('violation', e.violatedDirective + ' on ' + e.blockedURI));`,
  });
  const evalJS = async (expression) => {
    const { result } = await S("Runtime.evaluate", { expression, returnByValue: true });
    return result.value;
  };
  return {
    go: (url) => S("Page.navigate", { url }),
    evalJS,
    close: () => cdp.send("Target.disposeBrowserContext", { browserContextId }),
    // Holds back the first request to origin that carries a code and a state, the
    // callback, so the application never sees it, and resolves with its address.
    async stopAtCallback(origin) {
      let caught;
      const callback = new Promise((resolve) => { caught = resolve; });
      cdp.on("Fetch.requestPaused", sessionId, ({ requestId, request }) => {
        const u = new URL(request.url);
        if (u.searchParams.has("code") && u.searchParams.has("state")) {
          S("Fetch.failRequest", { requestId, errorReason: "Aborted" }).catch(() => {});
          caught(request.url);
        } else {
          S("Fetch.continueRequest", { requestId }).catch(() => {});
        }
      });
      await S("Fetch.enable", { patterns: [{ urlPattern: `${origin}/*`, requestStage: "Request" }] });
      return callback;
    },
  };
}

// What a page shows, or null between two documents.
const look = (tab) => tab.evalJS(`({
  at: location.origin + location.pathname,
  text: document.body ? document.body.innerText : "",
  password: !!document.querySelector('input[name=password]'),
  consent: !!document.querySelector('form[action*="consent"]'),
  violation: sessionStorage.getItem('violation'),
})`).catch(() => null);

const fillAndSubmit = (tab, fields) => tab.evalJS(`(() => {
  const fields = ${JSON.stringify(fields)};
  let form;
  for (const [name, value] of Object.entries(fields)) {
    const el = document.querySelector('input[name="' + name + '"]');
    if (!el.readOnly) { el.focus(); el.value = value; }
    form = el.form;
  }
  form.querySelector('button[type=submit], button:not([type])').click();
})()`);

// Goes to start and waits for the quickstart's "Signed in as" page, typing the
// password where the sign-in page asks for it and allowing a consent page where
// one appears. Gives up when the browser has stayed on one page for ten seconds.
async function signIn(tab, start) {
  await tab.go(start);
  let typed = false, consented = false, last = "", still = 0;
  for (let i = 0; i < 240; i++) {
    await sleep(250);
    const page = await look(tab);
    if (!page) continue;
    if (page.text.includes(`Signed in as ${EMAIL}`)) return { arrived: true, typed, at: page.at };
    if (page.at !== last) {
      console.log(`    at        ${page.at}`);
      last = page.at;
      still = 0;
    } else if (++still > 40) {
      return { arrived: false, typed, at: page.at, violation: page.violation, text: page.text };
    }
    if (page.password && !typed) {
      typed = true;
      await fillAndSubmit(tab, { username: EMAIL, password: PASSWORD });
    } else if (page.consent && !consented) {
      consented = true;
      console.log("    consent   allowing");
      await tab.evalJS(`(() => {
        const buttons = [...document.querySelector('form[action*="consent"]').querySelectorAll('button')];
        (buttons.find((b) => b.value === 'allow') || buttons[0]).click();
      })()`);
    }
  }
  return { arrived: false, typed, at: last };
}

// A sign-in begun in one browser and stopped at its callback, whose address is then
// opened in a second browser that began nothing. RFC 6749 section 10.12 says a client
// MUST protect its redirection URI from this, by a value that binds the request to
// the browser: an application that signs the second browser in lets anybody sign
// another person in to it as themselves, by sending them such a link.
async function replayCallback(cdp, start) {
  const first = await newBrowser(cdp);
  const caught = first.stopAtCallback(new URL(start).origin);
  let url = null, done = false;
  caught.then((u) => { url = u; done = true; });
  first.go(start).catch(() => {});
  // The password and a consent page answered as in signIn, until the callback is caught.
  let typed = false;
  for (let i = 0; i < 120 && !done; i++) {
    await sleep(250);
    try {
      const page = await look(first);
      if (page?.password && !typed) {
        typed = true;
        await fillAndSubmit(first, { username: EMAIL, password: PASSWORD });
      } else if (page?.consent) {
        await first.evalJS(`document.querySelector('form[action*="consent"] button[value=allow]').click()`);
      }
    } catch { /* between documents, or the callback was caught mid-step */ }
  }
  await first.close();
  if (!url) return { refused: false, why: "the sign-in never reached its callback" };

  const second = await newBrowser(cdp);
  await second.go(url);
  let page;
  for (let i = 0; i < 24; i++) {
    await sleep(250);
    page = await look(second);
    if (page?.text.includes("Signed in as")) break;
  }
  await second.close();
  return page?.text.includes("Signed in as")
    ? { refused: false, why: `a browser that began no sign-in was signed in: ${page.text.slice(0, 120)}` }
    : { refused: true, why: `refused: ${(page?.text || "").replace(/\s+/g, " ").slice(0, 120)}` };
}

// The one-time link's page takes a password and moves on; staying on it means refused.
async function signUp(tab, link) {
  await tab.go(link);
  for (let i = 0; i < 40; i++) {
    await sleep(250);
    const page = await look(tab);
    if (page && page.password) break;
  }
  await fillAndSubmit(tab, { email: EMAIL, password: PASSWORD });
  for (let i = 0; i < 40; i++) {
    await sleep(250);
    const page = await look(tab);
    if (page && !page.password) return true;
  }
  const page = await look(tab);
  console.log(`  FAIL  sign-up stayed on ${page?.at}: ${(page?.text || "").slice(0, 300)}`);
  return false;
}

function report(name, result, ok, why) {
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}: ${why}`);
  if (!ok && result.violation) console.log(`        violation ${result.violation}`);
  if (!ok && result.text) console.log(`        the page said: ${result.text.slice(0, 300).replace(/\s+/g, " ")}`);
}

const profile = mkdtempSync(join(tmpdir(), "signari-quickstarts-"));
const chrome = spawn(CHROME, [
  `--remote-debugging-port=${PORT}`,
  `--user-data-dir=${profile}`,
  "--headless=new",
  "--no-first-run",
  "--no-default-browser-check",
  // The engine serves https://localhost with deploy/tls's development certificate.
  "--ignore-certificate-errors",
  // A GitHub runner's kernel refuses the unprivileged user namespaces Chrome's
  // sandbox is made of; the pages here are the repository's own.
  ...(process.env.CI ? ["--no-sandbox"] : []),
  "about:blank",
], { stdio: ["ignore", "ignore", "pipe"] });
// What Chrome says, kept for the one case it matters: when it never comes up.
let chromeSaid = "";
chrome.stderr.on("data", (chunk) => { chromeSaid = (chromeSaid + chunk).slice(-4000); });

let failures = 0;
try {
  let wsURL;
  for (let i = 0; i < 120 && !wsURL; i++) {
    await sleep(250);
    try {
      const r = await fetch(`http://127.0.0.1:${PORT}/json/version`);
      wsURL = (await r.json()).webSocketDebuggerUrl;
    } catch { /* not up yet */ }
  }
  if (!wsURL) throw new Error(`Chrome did not expose a debugging endpoint in 30 seconds; it said:\n${chromeSaid}`);
  const ws = new WebSocket(wsURL);
  await new Promise((res, rej) => {
    ws.addEventListener("open", res, { once: true });
    ws.addEventListener("error", rej, { once: true });
  });
  const cdp = new CDP(ws);

  if (process.env.SIGNUP_LINK) {
    console.log("sign-up with the one-time link");
    const tab = await newBrowser(cdp);
    const ok = await signUp(tab, process.env.SIGNUP_LINK);
    await tab.close();
    if (!ok) throw new Error("the person could not set a password, so nothing after can sign in");
    console.log(`  PASS  ${EMAIL} set a password`);
  }

  console.log("with a password, each in a browser of its own");
  for (const start of STARTS) {
    console.log(`  ${start}`);
    const tab = await newBrowser(cdp);
    const result = await signIn(tab, start);
    await tab.close();
    const ok = result.arrived && result.typed;
    if (!ok) failures++;
    report(start, result, ok, result.arrived
      ? (result.typed ? `signed in as ${EMAIL}` : "signed in without being asked for a password, in a new browser")
      : `stopped at ${result.at}`);
  }

  console.log("by single sign-on, one browser throughout");
  const tab = await newBrowser(cdp);
  for (const [i, start] of STARTS.entries()) {
    console.log(`  ${start}`);
    const result = await signIn(tab, start);
    const ok = result.arrived && result.typed === (i === 0);
    if (!ok) failures++;
    report(start, result, ok, !result.arrived ? `stopped at ${result.at}`
      : i === 0 ? (result.typed ? "signed in with the password" : "signed in without a password, in a new browser")
      : result.typed ? "asked for the password again" : "signed in with no sign-in page");
  }
  await tab.close();

  console.log("a callback opened in a browser that did not begin the sign-in");
  for (const start of STARTS) {
    const result = await replayCallback(cdp, start);
    if (!result.refused) failures++;
    console.log(`  ${result.refused ? "PASS" : "FAIL"}  ${start}: ${result.why}`);
  }
  ws.close();
} catch (err) {
  failures++;
  console.log(`  FAIL  ${err.message}`);
} finally {
  chrome.kill();
  await sleep(300);
  rmSync(profile, { recursive: true, force: true });
}
console.log(failures ? `${failures} failed` : "all passed");
process.exit(failures ? 1 : 0);
