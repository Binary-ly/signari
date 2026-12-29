import test from "node:test";
import assert from "node:assert/strict";
import { collectDeviceGrant } from "./device-poll.mjs";

// Keep the 200 ms response time separate from the interval between polls.
async function trial(replies, { interval, expires_in = 120, noticeAt } = {}) {
  let time = 0;
  const polls = [];
  const wake = new AbortController();
  const timer = {
    now: () => time,
    async sleep(ms, _, { signal }) {
      if (signal && noticeAt <= time + ms) {
        time = noticeAt;
        wake.abort();
        throw new DOMException("Notice received", "AbortError");
      }
      time += ms;
    },
  };
  const result = await collectDeviceGrant({
    received: 0, interval, expires_in,
    async exchange() {
      const error = replies[polls.length];
      assert.ok(error, "unexpected extra request");
      polls.push(time);
      time += 200;
      if (error === "timeout") throw new DOMException("Timed out", "TimeoutError");
      if (error === "network") throw new Error("Connection failed");
      return error === "success" ? { access_token: "test" } : { error };
    },
  }, noticeAt === undefined ? undefined : wake.signal, timer);
  return [polls, result.error ?? "success"];
}

test("a paired notice wakes only the extra wait", async () => {
  assert.deepEqual(await trial(["success"], { noticeAt: 7100 }), [[7100], "success"]);
  assert.deepEqual(await trial(["authorization_pending", "success"], { noticeAt: 20 }),
    [[5000, 10200], "success"]);
  assert.deepEqual(await trial(["authorization_pending", "success"], { noticeAt: 11500 }),
    [[10000, 15200], "success"]);
});

test("slow_down adds five seconds permanently, including after a pending reply", async () => {
  assert.deepEqual(await trial(["slow_down", "authorization_pending", "slow_down", "success"],
    { interval: 3 }), [[3000, 11200, 19400, 32600], "success"]);
});

test("timeouts back off and other failures propagate", async () => {
  assert.deepEqual(await trial(["timeout", "timeout", "success"]),
    [[5000, 15200, 35400], "success"]);
  await assert.rejects(trial(["network"]), /Connection failed/);
});

test("no requests at or after expiry, even when waiting for a notice", async () => {
  assert.deepEqual(await trial([], { expires_in: 5 }), [[], "expired_token"]);
  assert.deepEqual(await trial([], { expires_in: 7, noticeAt: Infinity }), [[], "expired_token"]);
  assert.deepEqual(await trial(["timeout"], { expires_in: 15 }), [[5000], "expired_token"]);
  await assert.rejects(trial([], { interval: 0 }), /Invalid device timing/);
});

test("a refusal, an expired code and an unfamiliar error all stop the device", async () => {
  for (const error of ["access_denied", "expired_token", "invalid_grant", "other"]) {
    assert.deepEqual(await trial([error]), [[5000], error]);
  }
});
