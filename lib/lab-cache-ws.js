// Phase 6B lab twins: web-cache poisoning + WebSocket handshake.
// Fake data only, labelled, in-memory per-instance state.
//
// Cache twin (/lab/cache): reflects unkeyed headers
// (X-Forwarded-Host / X-Original-URL / X-Rewrite-URL / Forwarded)
// into the body and stores the response in an in-memory cache keyed
// ONLY by path+query (which includes the tester's unique bfc_cb
// cache-buster, so only that isolated key is ever poisoned). Serves
// Cache-Control: public with a session Set-Cookie and no Vary.
// Safe twin (/lab/cache-safe): ignores unkeyed headers, sends
// Cache-Control: private, no-store and Vary covering Cookie + the
// unkeyed headers.
//
// WebSocket twins (/lab/ws, /lab/ws-safe) are HTTP mock endpoints:
// Next route handlers cannot complete a WebSocket upgrade (a 101
// Response is not even constructible), so an Upgrade probe gets an
// explicit x-bfc-ws-handshake marker instead. Vulnerable twin
// accepts any Origin with no auth and echoes; safe twin rejects
// cross-origin (403) and unauthenticated (401, needs x-lab-user).
// Real frame exchange is proven in tests against a local ws server
// fixture and in the runner via native WebSocket.

const cacheStore = new Map();

const REFLECTED = ["x-forwarded-host", "x-original-url",
  "x-rewrite-url", "forwarded"];

export async function handleLabCache(req, { safe = false } = {}) {
  const url = new URL(req.url);
  if (safe) {
    return new Response(
      "<html><body><h1>Lab cache page (safe)</h1>" +
      "<p>Unkeyed headers are ignored here.</p></body></html>",
      { status: 200, headers: {
        "content-type": "text/html",
        "cache-control": "private, no-store",
        vary: "Cookie, X-Forwarded-Host, X-Original-URL, X-Rewrite-URL, Forwarded",
        "set-cookie": "lab-session=safe-fake; Path=/lab; HttpOnly; SameSite=Lax",
      } });
  }
  const key = `${url.pathname}${url.search}`;
  const hit = cacheStore.get(key);
  if (hit) {
    return new Response(hit, { status: 200, headers: {
      "content-type": "text/html",
      "cache-control": "public, max-age=60",
      age: "5", "x-cache": "HIT",
      "set-cookie": "lab-session=vuln-fake; Path=/; SameSite=None",
    } });
  }
  const reflected = REFLECTED
    .map((name) => [name, req.headers.get(name)])
    .filter(([, value]) => value)
    .map(([name, value]) => `<p>${name}: ${value}</p>`)
    .join("");
  const body = "<html><body><h1>Lab cache page (vulnerable)</h1>" +
    `<p>Host context:</p>${reflected || "<p>(no unkeyed headers)</p>"}` +
    "</body></html>";
  cacheStore.set(key, body);
  return new Response(body, { status: 200, headers: {
    "content-type": "text/html",
    "cache-control": "public, max-age=60",
    "x-cache": "MISS",
    "set-cookie": "lab-session=vuln-fake; Path=/; SameSite=None",
  } });
}

export async function handleLabWs(req, { safe = false } = {}) {
  const url = new URL(req.url);
  const isUpgrade = /websocket/i.test(req.headers.get("upgrade") || "");
  const info = {
    labWs: true, safe,
    note: "HTTP mock endpoint: Next route handlers cannot complete a " +
      "WebSocket upgrade; handshake acceptance is reported via the " +
      "x-bfc-ws-handshake header. Real frame exchange runs in the " +
      "self-hosted runner / local test fixture.",
    originValidation: safe, authRequired: safe, echo: true,
  };
  if (!isUpgrade) {
    return Response.json(info, { status: 426, headers: {
      upgrade: "websocket", connection: "Upgrade" } });
  }
  if (safe) {
    const origin = req.headers.get("origin");
    let originHost = null;
    try { originHost = origin ? new URL(origin).host : null; } catch { /* bad origin */ }
    if (origin && originHost !== url.host)
      return Response.json({ ...info, accepted: false,
        reason: "cross-origin handshake rejected" }, { status: 403 });
    if (!req.headers.get("x-lab-user"))
      return Response.json({ ...info, accepted: false,
        reason: "authentication required (x-lab-user)" }, { status: 401 });
  }
  return Response.json({ ...info, accepted: true }, { status: 200,
    headers: { "x-bfc-ws-handshake": "accepted", upgrade: "websocket" } });
}
