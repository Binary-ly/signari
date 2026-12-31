// The driver pairs a second Chrome tab with the device, then operates the
// issuer and companion like a person would. Only HTTPS can wake the worker.
import { on } from "node:events";
import { setTimeout as sleep } from "node:timers/promises";
import { Worker } from "node:worker_threads";

async function until(test, step) {
  for (let i = 0; i < 60; i++) {
    if (await test()) return;
    await sleep(80);
  }
  throw new Error("Companion did not " + step);
}

export async function testReturnChannel({ decide, companion, check }) {
  for (const mode of ["paced", "notice", "early", "lost", "refuse"]) {
    const worker = new Worker(new URL("./device-worker.mjs", import.meta.url), {
      env: { NODE_EXTRA_CA_CERTS: process.env.NODE_EXTRA_CA_CERTS },
      workerData: { paced: mode === "paced" },
    });
    const messages = on(worker, "message", { signal: AbortSignal.timeout(30000), close: ["exit"] });
    async function receive() {
      const event = await messages.next();
      if (event.done) throw new Error("Device exited before reporting its result");
      return event.value[0];
    }
    try {
      const tv = await receive();
      const denied = mode === "refuse";
      const early = mode === "early";
      const sends = mode === "notice" || denied || early;
      let clicked;
      let confirmed;
      await companion(tv.origin + "/", async evaluate => {
        await until(() => evaluate(`location.origin === ${JSON.stringify(tv.origin)} &&
          typeof pair === "function"`).catch(() => false), "load the paired application");
        // Model prior pairing. The secret never appears in a URL or page markup.
        // A different pairing and a second delivery must both be refused.
        const post = key => evaluate(`fetch("/done", {method:"POST", credentials:"omit",
          headers:{Authorization:"Bearer " + ${JSON.stringify(key)}}}).then(r => r.status)`);
        if (await post("unpaired") !== 403) throw new Error("Unpaired notice accepted");
        await evaluate(`pair(${JSON.stringify(tv.pairing)})`);
        async function send() {
          await evaluate('document.querySelector("button").click()');
          await until(() => evaluate('document.querySelector("button").dataset.status === "204"'),
            "deliver a single empty notice");
        }
        if (early) {
          await send();
          if (await post(tv.pairing) !== 409) throw new Error("Repeated notice accepted");
        }
        await decide(tv, true, denied ? "deny" : "approve",
          denied ? 'document.querySelector("h1")?.innerText === "Request refused"'
            : 'document.querySelector("h1")?.innerText === "Device connected"',
          async () => {
            // Same click target for the paired and ordinary clients. Never
            // simulate delivery or issue a poll from the browser driver.
            await sleep(Math.max(0, tv.received + 6500 - performance.now()));
            clicked = performance.now();
          });
        confirmed = performance.now();
        if (sends && !early) await send();
      });
      const { polls, notified, outcome } = await receive();
      const first = polls[0];
      const last = polls.at(-1);
      const expected = denied ? "access_denied" : "issued";
      const pending = early || mode === "paced";
      if (!first || outcome !== expected || last.result !== expected ||
          polls.length !== (pending ? 2 : 1) ||
          (pending && (first.result !== "authorization_pending" || first.end > clicked ||
            last.sent - first.end < 5000)) ||
          first.sent - tv.received < (mode === "lost" ? 10000 : 5000) ||
          sends !== (notified !== undefined) ||
          (sends && (first.sent < notified || first.sent - tv.received >= 10000 ||
            (early ? notified >= clicked : notified < confirmed)))) {
        throw new Error("Unexpected device timing, outcome or poll count for " + mode);
      }
      check("device return channel " + mode, true);
      const elapsed = time => Math.round(time - tv.received);
      console.log("Device trial", JSON.stringify({
        mode, click_ms: elapsed(clicked), confirmed_ms: elapsed(confirmed),
        notice_ms: sends ? elapsed(notified) : null,
        polls: polls.map(p => ({ start_ms: elapsed(p.sent), end_ms: elapsed(p.end), result: p.result })),
      }));
    } finally {
      await messages.return();
      await worker.terminate();
    }
  }
}
