// RFC 8628 in the console browser fixture. Node plays the TV, with no
// cookies from Chrome. Only the short user code goes into the browser.
import { setTimeout as sleep } from "node:timers/promises";
import { createLocalJWKSet, jwtVerify } from "jose";

const issuer = "https://localhost:8443";
const client = "device-guide";
const grant = "urn:ietf:params:oauth:grant-type:device_code";

async function request(path, { form, access } = {}) {
  const response = await fetch(issuer + path, {
    method: form ? "POST" : "GET",
    body: form && new URLSearchParams(form),
    headers: access ? { Authorization: "Bearer " + access } : {},
    redirect: "error", signal: AbortSignal.timeout(5000),
  });
  if (response.status !== 200 && !(path === "/oauth2/token" && response.status === 400)) {
    throw new Error(path + " returned HTTP " + response.status);
  }
  // Never include a raw token response in an exception or the job log.
  const body = await response.json().catch(err => {
    if (err.name === "TimeoutError") throw err;
    throw new Error(path + " returned invalid JSON");
  });
  if (path === "/oauth2/token") {
    if (response.status === 400) {
      if (!body.error || ["access_token", "id_token", "refresh_token"].some(k => k in body)) {
        throw new Error("Expected an OAuth error without credentials");
      }
    } else if (!body.id_token || !body.access_token || "error" in body) {
      throw new Error("Approved device did not get both tokens");
    }
  }
  return body;
}

export async function start() {
  const data = await request("/oauth2/device_authorization", {
    form: { client_id: client, scope: "openid profile" },
  });
  const { device_code, user_code, verification_uri, verification_uri_complete, interval } = data;
  if (!device_code || !/^[A-Z]{4}-[A-Z]{4}$/.test(user_code) || user_code === device_code ||
      verification_uri !== issuer + "/device" ||
      verification_uri_complete !== verification_uri + "?user_code=" + user_code ||
      interval !== 5 || data.expires_in !== 600) {
    throw new Error("Device response differs from the guide");
  }
  // Use real elapsed time, including the browser steps. Leave a little
  // margin at the boundary and count from receipt of the previous response.
  const received = performance.now();
  let last = received;
  const exchange = () => request("/oauth2/token", {
    form: { grant_type: grant, device_code, client_id: client },
  });
  async function poll(expectedError) {
    const delay = last + interval * 1000 + 100 - performance.now();
    if (delay > 0) await sleep(delay);
    const body = await exchange();
    last = performance.now();
    if (body.error !== expectedError) throw new Error("Unexpected device response");
    return body;
  }
  return { user_code, verification_uri, verification_uri_complete, poll, received,
    interval, expires_in: data.expires_in, exchange };
}

export async function verifyDevice(tokens) {
  const keys = createLocalJWKSet(await request("/oauth2/jwks"));
  const { payload } = await jwtVerify(tokens.id_token, keys, {
    issuer, audience: client, algorithms: ["ES256"], requiredClaims: ["sub", "exp", "iat", "sid", "amr"],
  });
  const user = await request("/oauth2/userinfo", { access: tokens.access_token });
  if (!payload.sub || user.sub !== payload.sub || !payload.sid || !Array.isArray(payload.amr) ||
      !payload.amr.includes("mfa") || !payload.amr.some(m => m === "hwk" || m === "swk")) {
    throw new Error("Device did not receive the passkey session's identity and factors");
  }
}

export async function startDeviceTest({ goto, evalJS, check }) {
  const metadata = await request("/.well-known/openid-configuration");
  if (metadata.issuer !== issuer || metadata.jwks_uri !== issuer + "/oauth2/jwks" ||
      metadata.token_endpoint !== issuer + "/oauth2/token" ||
      metadata.device_authorization_endpoint !== issuer + "/oauth2/device_authorization" ||
      metadata.userinfo_endpoint !== issuer + "/oauth2/userinfo") {
    throw new Error("Unexpected device discovery endpoints");
  }
  async function waitFor(expr, stage) {
    for (let i = 0; i < 50; i++) {
      // Navigation briefly destroys the previous execution context.
      const ok = await evalJS(`location.origin === "${issuer}" && location.pathname === "/device" &&
        document.readyState === "complete" && (${expr})`).catch(() => false);
      if (ok) return;
      await sleep(100);
    }
    throw new Error("Device page did not show " + stage);
  }
  async function decide(tv, prefilled, decision, result, beforeClick) {
    await goto(prefilled ? tv.verification_uri_complete : tv.verification_uri);
    const code = JSON.stringify(tv.user_code);
    await waitFor(`document.querySelector("#uc")?.value === ${prefilled ? code : '""'}`, "code entry");
    if (!prefilled) await evalJS(`document.querySelector("#uc").value = ${code}`);
    await evalJS('document.querySelector("#uc").form.requestSubmit()');
    await waitFor(`document.querySelector('input[name=device_receipt]')?.value &&
      document.querySelector('input[name=user_code]')?.value === ${code} &&
      document.body.innerText.includes("Example TV") &&
      [...document.querySelectorAll("li")].map(li => li.textContent).join(" ") === "openid profile" &&
      document.querySelector('button[value=approve]') && document.querySelector('button[value=deny]') !== null`,
      "the application, both scopes and both decisions");
    if (beforeClick) await beforeClick();
    await evalJS(`document.querySelector("button[value=${decision}]").click()`);
    await waitFor(result, "the decision");
  }

  const tv = await start();
  await decide(tv, false, "approve", 'document.querySelector("[role=alert]")?.innerText.includes("requires a second factor")');
  await tv.poll("authorization_pending");
  check("password alone leaves the device waiting for a second factor", true);

  return {
    async finishWithPasskey(companion) {
      await decide(tv, true, "approve", 'document.querySelector("h1")?.innerText === "Device connected"');
      await verifyDevice(await tv.poll());
      check("same device request succeeds with passkey MFA and matching UserInfo", true);
      await tv.poll("expired_token");
      check("replaying the approved device code returns no tokens", true);

      const other = await start();
      await decide(other, true, "deny", 'document.querySelector("h1")?.innerText === "Request refused"');
      await other.poll("access_denied");
      check("refusing the second device returns no tokens", true);

      const { testReturnChannel } = await import("./device-return.mjs");
      await testReturnChannel({ decide, companion, check });
    },
  };
}
