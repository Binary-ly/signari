// A device waits for the token endpoint, never for proof of approval from
// the companion. All times in the loop are monotonic milliseconds.
import { setTimeout as sleep } from "node:timers/promises";

const clock = { now: () => performance.now(), sleep };

// exchange() makes exactly one request. It returns the decoded token response
// or OAuth error, throws TimeoutError on timeout and fails closed otherwise.
// An optional AbortSignal wakes only the extra wait before the first request.
export async function collectDeviceGrant(
  { received, expires_in, interval = 5, exchange }, notice, timer = clock,
) {
  if (![interval, expires_in].every(n => Number.isSafeInteger(n) && n > 0) ||
      !Number.isFinite(received)) throw new Error("Invalid device timing");
  const deadline = received + expires_in * 1000;
  let spacing = interval * 1000;
  let next = received + spacing;

  async function waitUntil(at, signal) {
    const until = Math.min(at, deadline);
    while (!signal?.aborted) {
      const left = until - timer.now();
      if (left <= 0) return;
      try {
        // Node reduces a delay above its 32-bit timer limit to one ms.
        await timer.sleep(Math.min(Math.ceil(left), 2 ** 31 - 1), undefined, { signal });
      } catch (err) {
        if (!signal?.aborted || err.name !== "AbortError") throw err;
      }
    }
  }

  // A missing notice costs at most one extra interval. Even a premature
  // notice cannot trigger an early poll or shorten subsequent waits.
  if (notice) await waitUntil(next + spacing, notice);
  for (;;) {
    await waitUntil(next);
    if (timer.now() >= deadline) return { error: "expired_token" };
    try {
      const body = await exchange();
      if (body.error !== "authorization_pending" && body.error !== "slow_down") return body;
      if (body.error === "slow_down") spacing += 5000;
    } catch (err) {
      if (err.name !== "TimeoutError") throw err;
      spacing *= 2;
    }
    next = timer.now() + spacing;
  }
}
