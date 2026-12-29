// A synthetic TV paired to one companion. The worker owns the private device
// code, poll schedule and all tokens. Its parent only drives the browser.
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import { parentPort, workerData } from "node:worker_threads";
import { start, verifyDevice } from "./device-e2e.mjs";
import { collectDeviceGrant } from "./device-poll.mjs";

const notice = new AbortController();
const pairing = randomBytes(32).toString("base64url");
const nonce = randomBytes(24).toString("base64");
const tls = ext => readFileSync(new URL("../deploy/tls/engine." + ext, import.meta.url));
let origin;
let notified;
const server = createServer({ key: tls("key"), cert: tls("crt") }, (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if ("https://" + req.headers.host !== origin) return res.writeHead(400).end();
  if (req.method === "GET" && req.url === "/") {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; connect-src 'self'; script-src 'nonce-" + nonce + "'",
    });
    return res.end(`<!doctype html><title>Example TV companion</title>
      <button disabled>I've finished</button>
      <script nonce="${nonce}">
        const button = document.querySelector("button");
        function pair(key) {
          button.disabled = false;
          button.onclick = async () => {
            button.disabled = true;
            const result = await fetch("/done", {
              method: "POST", headers: { Authorization: "Bearer " + key },
              credentials: "omit", redirect: "error", referrerPolicy: "no-referrer",
            });
            button.dataset.status = result.status;
          };
        }
      </script>`);
  }
  // One empty message, scoped to this attempt. It conveys no decision.
  if (req.method !== "POST" || req.url !== "/done" || req.headers.origin !== origin ||
      req.headers.authorization !== "Bearer " + pairing || req.headers.cookie ||
      req.headers["content-length"] !== "0" || req.headers["transfer-encoding"]) {
    return res.writeHead(403).end();
  }
  if (notice.signal.aborted) return res.writeHead(409).end();
  notified = performance.now();
  notice.abort();
  res.writeHead(204).end();
});

try {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  origin = "https://127.0.0.1:" + server.address().port;
  const device = await start();
  const { user_code, verification_uri_complete, received } = device;
  parentPort.postMessage({ origin, pairing, user_code, verification_uri_complete, received });
  const polls = [];
  const body = await collectDeviceGrant({
    ...device,
    async exchange() {
      const sent = performance.now();
      const response = await device.exchange();
      polls.push({ sent, end: performance.now(), result: response.error ?? "issued" });
      return response;
    },
  }, workerData.paced ? undefined : notice.signal);
  if (!body.error) await verifyDevice(body);
  parentPort.postMessage({ polls, notified, outcome: body.error ?? "issued" });
} finally {
  server.close();
  server.closeAllConnections();
}
