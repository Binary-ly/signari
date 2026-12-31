// The official MCP client talks to a minimal, stateless test resource.
// The browser never receives tokens. Never print SDK errors, which can
// include redirects, provider response bodies or private request fields.
import { once } from "node:events";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import { setTimeout as sleep } from "node:timers/promises";
import { createLocalJWKSet, jwtVerify } from "jose";
import { Client, StreamableHTTPClientTransport, auth, extractWWWAuthenticateParams } from "@modelcontextprotocol/client";

const issuer = "https://localhost:8443";
const resource = "https://127.0.0.1:8779/mcp";
const callback = "https://127.0.0.1:8780/callback";
const id = "tools-desktop";
const tls = ext => readFileSync(new URL("../deploy/tls/engine." + ext, import.meta.url));

async function ready(evalJS, expr) {
  for (let n = 0; n < 70; n++) {
    if (await evalJS(expr).catch(() => false)) return;
    await sleep(100);
  }
  throw new Error("Browser did not reach the expected page");
}

export async function testMCP({ goto, evalJS, check, email, password, metadata }) {
  let phase = "fixture setup";
  const servers = [];
  async function serve(url, handle) {
    const server = createServer({ cert: tls("crt"), key: tls("key") }, (req, res) => {
      res.setHeader("Cache-Control", "no-store");
      if (req.headers.host !== new URL(url).host) return res.writeHead(400).end();
      handle(req, res).catch(() => res.writeHead(500).end());
    });
    servers.push(server);
    server.listen(Number(new URL(url).port), "127.0.0.1");
    await once(server, "listening");
  }
  function requireOK(condition) { if (!condition) throw new Error(phase); }
  try {
    requireOK(metadata?.startsWith(issuer + "/.well-known/oauth-protected-resource/resources/"));
    const jwks = await fetch(issuer + "/oauth2/jwks", { redirect: "error" });
    requireOK(jwks.ok);
    const keys = createLocalJWKSet(await jwks.json());
    const receipt = [];
    await serve(callback, async (req, res) => {
      const url = new URL(req.url, callback);
      if (req.method !== "GET" || url.origin + url.pathname !== callback) return res.writeHead(404).end();
      receipt.push(url.searchParams);
      res.writeHead(200, { "Content-Type": "text/plain", "Referrer-Policy": "no-referrer" }).end("Received");
    });

    let lists = 0;
    await serve(resource, async (req, res) => {
      if (req.url !== "/mcp") return res.writeHead(404).end();
      if (req.method !== "POST") return res.writeHead(405).end();
      if (!req.headers.authorization?.startsWith("Bearer ")) {
        return res.writeHead(401, { "WWW-Authenticate": 'Bearer resource_metadata="' + metadata + '", scope="tools.read"' }).end();
      }
      const token = req.headers.authorization.slice(7);
      const verified = await jwtVerify(token, keys, { issuer, audience: resource, algorithms: ["ES256"],
        typ: "at+jwt", requiredClaims: ["sub", "iat", "exp", "scope"] }).catch(() => null);
      if (!verified) return res.writeHead(401).end();
      const { aud, scope } = verified.payload;
      if ([aud].flat().length !== 1 || !scope.split(" ").includes("tools.read")) return res.writeHead(403).end();
      const msg = JSON.parse((await reqToBytes(req)).toString());
      if (msg.method === "notifications/initialized") return res.writeHead(202).end();
      let result;
      if (msg.method === "initialize") {
        result = { protocolVersion: msg.params.protocolVersion, capabilities: { tools: {} },
          serverInfo: { name: "test-tools", version: "1" } };
      } else if (msg.method === "tools/list") {
        lists++;
        result = { tools: [{ name: "example", inputSchema: { type: "object" } }] };
      } else return res.writeHead(400).end();
      res.writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result }));
    });
    phase = "initial challenge";
    const challenge = await fetch(resource, { method: "POST", redirect: "error" });
    const { resourceMetadataUrl, scope } = extractWWWAuthenticateParams(challenge);
    requireOK(challenge.status === 401 && resourceMetadataUrl?.href === metadata && scope === "tools.read");

    let redirect, verifier, tokens, discovery;
    const state = randomBytes(24).toString("base64url");
    const provider = {
      redirectUrl: callback,
      clientMetadata: { redirect_uris: [callback], grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"], token_endpoint_auth_method: "none" },
      state: () => state,
      clientInformation: () => ({ client_id: id, issuer, token_endpoint_auth_method: "none" }),
      saveCodeVerifier(value) { verifier = value; }, codeVerifier: () => verifier,
      saveDiscoveryState(value) { discovery = value; }, discoveryState: () => discovery,
      saveTokens(value) { tokens = value; }, tokens: () => tokens,
      redirectToAuthorization(url) { redirect = url; },
      sdkLogger: { warn() {}, error() {} },
    };
    const grants = [];
    const fetchFn = async (input, init) => {
      const req = new Request(input, init);
      const url = new URL(req.url);
      requireOK(url.origin === issuer && !url.username && !url.password);
      const isToken = url.pathname === "/oauth2/token";
      if (isToken) {
        const form = new URLSearchParams(await req.clone().text());
        requireOK(form.getAll("resource").length === 1 && form.get("resource") === resource);
        grants.push(form.get("grant_type"));
      }
      const res = await fetch(req, { redirect: "error", signal: AbortSignal.timeout(5000) });
      if (isToken) {
        const body = await res.clone().json();
        requireOK(res.ok && !("id_token" in body) && body.token_type === "Bearer" && !!body.refresh_token);
      }
      return res;
    };
    const options = { serverUrl: resource, scope, resourceMetadataUrl, fetchFn };
    phase = "SDK discovery";
    requireOK(await auth(provider, options) === "REDIRECT");
    const q = redirect.searchParams;
    requireOK(discovery.resourceMetadata.resource === resource && discovery.authorizationServerMetadata.issuer === issuer &&
      redirect.origin + redirect.pathname === issuer + "/oauth2/authorize" && q.get("resource") === resource &&
      q.get("code_challenge_method") === "S256" && q.get("state") === state && q.get("prompt") === "consent" &&
      q.get("scope") === "tools.read offline_access");
    check("MCP client discovers Signari and requests only API access with PKCE", true);

    phase = "browser sign-in";
    await goto(redirect.href);
    requireOK(await evalJS(`(() => {
      const f = document.querySelector("form[action='/login']");
      if (location.origin !== "${issuer}" || f?.method !== "post" ||
          new URL(f.action).origin !== "${issuer}" || !f.elements.authz?.value) return false;
      f.elements.username.value = ${JSON.stringify(email)};
      f.elements.password.value = ${JSON.stringify(password)};
      f.requestSubmit();
      return true;
    })()`));
    phase = "consent";
    await ready(evalJS, `location.origin === "${issuer}" &&
      document.querySelector("form[action='/consent'] input[name=client_id]")?.value === "${id}" &&
      document.body.innerText.includes("Tools desktop") &&
      document.querySelector("input[name=scope][value='tools.read']") &&
      !!document.querySelector("button[value=allow]")`);
    await evalJS('document.querySelector("button[value=allow]").click()');
    phase = "callback";
    await ready(evalJS, `location.origin + location.pathname === "${callback}"`);
    const reply = receipt[0];
    requireOK(receipt.length === 1 && reply.get("code") && reply.get("state") === state && reply.get("iss") === issuer &&
      ["code", "state", "iss"].every(key => reply.getAll(key).length === 1) && !reply.has("error"));
    phase = "code exchange";
    requireOK(await auth(provider, { ...options, authorizationCode: reply.get("code"), iss: reply.get("iss") }) === "AUTHORIZED");

    async function list() {
      const client = new Client({ name: "tools-desktop", version: "1" });
      const transport = new StreamableHTTPClientTransport(new URL(resource), {
        requestInit: { headers: { Authorization: "Bearer " + tokens.access_token }, redirect: "error" },
      });
      try {
        await client.connect(transport);
        const { tools } = await client.listTools();
        requireOK(tools.length === 1 && tools[0].name === "example");
      } finally { await client.close(); }
    }
    phase = "tool list";
    await list();
    check("MCP tool list accepts the audience-bound access token after consent", true);
    phase = "refresh";
    const old = tokens;
    requireOK(await auth(provider, options) === "AUTHORIZED" && tokens.refresh_token !== old.refresh_token &&
      tokens.access_token !== old.access_token && grants.join(",") === "authorization_code,refresh_token");
    await list();
    requireOK(lists === 2);
    check("MCP client refreshes and lists tools again without an ID token", true);
  } catch {
    throw new Error("MCP guide failed during " + phase);
  } finally {
    for (const server of servers) {
      server.close();
      server.closeAllConnections();
    }
  }
}

async function reqToBytes(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > 65536) throw new Error("Request too large");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}
