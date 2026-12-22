// Phase 6B WebSocket checks (opt-in, verified/runner only).
//
// One user-designated WebSocket endpoint. Probes (<=6 connections):
//   1. Cross-origin handshake (Origin: https://bfc-cross-origin
//      .example.invalid), carrying Account A auth when supplied —
//      the CSWSH shape (CWE-352) / missing origin validation
//      (CWE-1385) if accepted.
//   2. Unauthenticated same-origin handshake — accepted while the
//      endpoint is designated as auth-expected = probable missing
//      authorization (CWE-862).
//   3. Authenticated same-origin handshake (only when Account A
//      auth is supplied) — the control that should succeed.
//   4. Message echo (runner only): one harmless canary text frame;
//      verbatim echo unauthenticated is a candidate broadcast/
//      stored-XSS shape, never confirmed from echo alone.
//
// Honest mode split:
//  * Runner (full): handshake probes are raw HTTP Upgrade requests
//    (full Origin/auth header control) and the echo probe uses the
//    native WebSocket client (Node 22+ global; the browser-style
//    API cannot set custom headers, so the echo connection is
//    unauthenticated and headerless — documented, not hidden).
//  * Hosted (handshake-only): serverless fetch cannot complete a
//    WebSocket upgrade or exchange frames, so the hosted engine
//    sends HTTP Upgrade probe requests through the scope choke-
//    point and analyses status/headers only. No echo probe, and
//    acceptance verdicts rest on 101/lab-marker evidence only.
// Lab twins are HTTP mock endpoints (Next route handlers cannot
// complete an upgrade either — Response status 101 is not even
// constructible), returning an explicit x-bfc-ws-handshake marker;
// that limitation is stated wherever the twins are described.
//
// Message contents, auth values and cookie values never enter
// findings/coverage/report — statuses, origin shape, verdicts only.
import { randomBytes } from "node:crypto";
import { finding } from "./checks.js";

export const MAX_WS_REQUESTS = 6;
export const WS_CROSS_ORIGIN = "https://bfc-cross-origin.example.invalid";
export const WS_HOSTED_LIMITATION =
  "Hosted WebSocket checks are handshake-probe only: serverless fetch " +
  "cannot complete a WebSocket upgrade or exchange frames, so no " +
  "message-echo probe runs hosted. Full checks (raw Upgrade handshake " +
  "with Origin/auth control + native WebSocket echo) run in the " +
  "self-hosted runner (--websocket-url).";

// validateWsConfig(input, { baseUrl }) -> { ok, errors, config }
// input: { url (ws/wss/http/https), authExpected? (default true) }
export function validateWsConfig(input, { baseUrl } = {}) {
  const errors = [];
  let raw = input;
  if (typeof raw === "string") {
    try { raw = JSON.parse(raw); }
    catch { return { ok: false, errors: ["WebSocket config is not valid JSON."], config: null }; }
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw))
    return { ok: false, errors: ["WebSocket config must be an object {url, authExpected?}."], config: null };

  let url = null;
  if (typeof raw.url !== "string" || !raw.url.trim())
    errors.push("WebSocket check needs a user-designated endpoint URL (url).");
  else {
    try {
      url = new URL(raw.url.trim(), baseUrl || undefined);
      if (!["ws:", "wss:", "http:", "https:"].includes(url.protocol))
        errors.push("WebSocket URL must be ws(s) or http(s).");
      if (url.username || url.password)
        errors.push("WebSocket URL must not embed credentials.");
      url.hash = "";
    } catch { errors.push("WebSocket URL does not parse."); }
  }
  if (errors.length) return { ok: false, errors, config: null };

  const httpUrl = new URL(url.toString());
  httpUrl.protocol = url.protocol === "wss:" || url.protocol === "https:"
    ? "https:" : "http:";
  const wsUrl = new URL(url.toString());
  wsUrl.protocol = httpUrl.protocol === "https:" ? "wss:" : "ws:";
  return {
    ok: true, errors: [],
    config: {
      url: wsUrl.toString(),
      httpUrl: httpUrl.toString(),
      path: url.pathname,
      host: url.hostname.toLowerCase().replace(/\.$/, ""),
      origin: httpUrl.origin,
      authExpected: raw.authExpected !== false,
      plannedRequests: 4,
    },
  };
}

function headerGetter(headers) {
  if (!headers) return () => null;
  if (typeof headers.get === "function") return (n) => headers.get(n);
  const lower = {};
  for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = v;
  return (n) => lower[n.toLowerCase()] ?? null;
}

// Pure handshake analysis: did the server accept the upgrade?
export function analyzeWsHandshake({ status = 0, headers = null,
  error = false } = {}) {
  const get = headerGetter(headers);
  if (error || !status)
    return { accepted: false, verdict: "inconclusive",
      reasons: ["handshake probe errored or returned no status"] };
  if (status === 101 || get("x-bfc-ws-handshake") === "accepted")
    return { accepted: true, verdict: "accepted",
      reasons: [status === 101
        ? "server answered 101 Switching Protocols"
        : "lab mock endpoint reported handshake accepted (x-bfc-ws-handshake)"] };
  if (status === 401 || status === 403)
    return { accepted: false, verdict: "rejected-auth",
      reasons: [`handshake rejected with HTTP ${status}`] };
  if (status === 426)
    return { accepted: false, verdict: "inconclusive",
      reasons: ["HTTP 426 Upgrade Required without acceptance evidence; " +
        "endpoint may need a real upgrade the probe could not complete"] };
  return { accepted: false, verdict: "rejected",
    reasons: [`handshake not accepted (HTTP ${status})`] };
}

// Pure verdicts from probe outcomes.
export function wsDecision({ crossOrigin = null, unauth = null,
  auth = null, echo = null, authExpected = true, hasAuth = false } = {}) {
  const findings = [];
  if (crossOrigin?.accepted) {
    findings.push(hasAuth
      ? { kind: "cswsh", verdict: "probable", reasons: [
          "cross-origin handshake carrying Account A auth was accepted; " +
          "a malicious site could open an authenticated socket in a " +
          "victim browser (CSWSH shape)"] }
      : { kind: "origin-validation", verdict: "probable", reasons: [
          "cross-origin handshake was accepted; no Origin validation " +
          "observed (unauthenticated probe — authenticated CSWSH " +
          "reachability unproven without Account A auth)"] });
  }
  if (authExpected && unauth?.accepted)
    findings.push({ kind: "unauthenticated", verdict: "probable", reasons: [
      "unauthenticated same-origin handshake was accepted on an " +
      "endpoint designated as auth-expected"] });
  if (echo?.echoed && !echo.authenticated)
    findings.push({ kind: "echo", verdict: "candidate", reasons: [
      "server echoed an arbitrary unauthenticated canary message " +
      "verbatim; if messages are broadcast/rendered to other " +
      "clients this is a stored/broadcast XSS shape (unproven)"] });
  return findings;
}

const FINDING_SHAPES = {
  cswsh: {
    checkId: "tier2.ws.cswsh", cwe: "CWE-352", severity: "high",
    title: "Cross-Site WebSocket Hijacking shape: cross-origin authenticated handshake accepted",
    impact: "Any website a logged-in victim visits could open an authenticated WebSocket to this endpoint and read/write as the victim.",
    remediation: "Validate the Origin header against an allowlist on every WebSocket handshake; require a per-session token for sensitive sockets.",
  },
  "origin-validation": {
    checkId: "tier2.ws.origin-validation", cwe: "CWE-1385", severity: "medium",
    title: "WebSocket handshake accepts cross-origin connections",
    impact: "Missing Origin validation is the precondition for Cross-Site WebSocket Hijacking once cookie auth is involved.",
    remediation: "Validate the Origin header against an allowlist on every WebSocket handshake.",
  },
  unauthenticated: {
    checkId: "tier2.ws.unauthenticated", cwe: "CWE-862", severity: "medium",
    title: "WebSocket endpoint accepts unauthenticated connections",
    impact: "Unauthenticated clients can reach a socket designated as auth-expected, potentially reading realtime data or invoking actions.",
    remediation: "Authenticate the handshake (session/token) before upgrading; reject unauthenticated upgrades with 401/403.",
  },
  echo: {
    checkId: "tier2.ws.echo", cwe: "CWE-79", severity: "low",
    title: "WebSocket echoes arbitrary unauthenticated messages verbatim",
    impact: "If echoed messages are broadcast to or rendered in other clients, this is a stored/broadcast XSS shape.",
    remediation: "Authenticate the socket, validate/sanitize message content, and output-encode wherever messages are rendered.",
  },
};

// runWsChecks({ config, handshake, connect?, hasAuth, token? })
// handshake({ origin, auth }) -> {status, headers, error?, denied?}
// connect({ message }) -> {opened, echoed, error?} (runner only;
// omit for hosted handshake-only mode).
export async function runWsChecks({ config, handshake, connect = null,
  hasAuth = false, token = randomBytes(4).toString("hex") }) {
  const findings = [];
  const negatives = [];
  const coverage = [];
  let requestsUsed = 0;
  const mode = connect ? "full" : "handshake-only";
  const probe = async (args) => {
    if (requestsUsed >= MAX_WS_REQUESTS) return null;
    requestsUsed++;
    try { return await handshake(args); }
    catch { return { error: true, status: 0, headers: new Headers() }; }
  };

  const crossRes = await probe({ origin: WS_CROSS_ORIGIN, auth: hasAuth });
  const unauthRes = await probe({ origin: config.origin, auth: false });
  const authRes = hasAuth
    ? await probe({ origin: config.origin, auth: true }) : null;
  const crossOrigin = crossRes && !crossRes.denied
    ? analyzeWsHandshake(crossRes) : null;
  const unauth = unauthRes && !unauthRes.denied
    ? analyzeWsHandshake(unauthRes) : null;
  const auth = authRes && !authRes.denied
    ? analyzeWsHandshake(authRes) : null;

  let echo = null;
  if (connect && requestsUsed < MAX_WS_REQUESTS) {
    requestsUsed++;
    const message = `bfc-ws-canary-${token}`;
    try {
      const r = await connect({ url: config.url, message });
      echo = { attempted: true, opened: Boolean(r?.opened),
        echoed: Boolean(r?.echoed), authenticated: false,
        error: r?.error ? String(r.error).slice(0, 120) : null };
    } catch (e) {
      echo = { attempted: true, opened: false, echoed: false,
        authenticated: false, error: String(e?.message || e).slice(0, 120) };
    }
  }

  const shapes = wsDecision({ crossOrigin, unauth, auth, echo,
    authExpected: config.authExpected, hasAuth });
  for (const shape of shapes) {
    const spec = FINDING_SHAPES[shape.kind];
    findings.push(finding({
      checkId: spec.checkId, title: spec.title, cwe: spec.cwe,
      severity: spec.severity,
      confidence: shape.verdict === "candidate" ? "candidate" : "probable",
      url: config.httpUrl,
      evidence: `${shape.reasons.join("; ")}. Endpoint ${config.path}; ` +
        `cross-origin Origin ${WS_CROSS_ORIGIN}` +
        `${hasAuth ? " with Account A auth" : " unauthenticated"} ` +
        `-> HTTP ${crossRes?.status || "error"}; unauthenticated ` +
        `same-origin -> HTTP ${unauthRes?.status || "error"}` +
        `${authRes ? `; authenticated same-origin -> HTTP ${authRes.status || "error"}` : ""}` +
        `${echo ? `; echo probe ${echo.opened ? "opened" : "did not open"}${echo.echoed ? " and echoed the canary verbatim" : ""}` : "; no echo probe in handshake-only mode"}. ` +
        `Mode: ${mode}. Auth/message values are not recorded.`,
      impact: spec.impact, remediation: spec.remediation,
      bountyEligibility: "eligible-if-confirmed",
    }));
  }

  const anyProbe = [crossOrigin, unauth, auth].some(Boolean);
  const allInconclusive = anyProbe &&
    [crossOrigin, unauth].every((p) => !p || p.verdict === "inconclusive");
  let outcome;
  if (findings.length) outcome = "finding";
  else if (!anyProbe || allInconclusive) outcome = "inconclusive";
  else {
    outcome = "clean";
    negatives.push(`WebSocket at ${config.path}: cross-origin handshake ` +
      `not accepted and unauthenticated handshake ` +
      `${config.authExpected ? "rejected" : "not flagged (auth not expected)"} ` +
      `(${mode} mode; clean).`);
  }
  coverage.push(`WebSocket checks (opt-in, Phase 6B): ${requestsUsed}/${MAX_WS_REQUESTS} ` +
    `probe(s) to designated ${config.path} in ${mode} mode ` +
    `(cross-origin${hasAuth ? " + Account A auth (CSWSH shape)" : ""}, ` +
    `unauthenticated same-origin${hasAuth ? ", authenticated control" : ""}` +
    `${connect ? ", native WebSocket echo canary (unauthenticated, headerless)" : ""}). ` +
    (mode === "handshake-only" ? WS_HOSTED_LIMITATION : ""));

  return {
    outcome, findings, negatives, coverage, requestsUsed,
    advanced: {
      enabled: true, path: config.path, mode, requestsUsed,
      requestCap: MAX_WS_REQUESTS,
      verdict: findings.length ? "finding"
        : outcome === "clean" ? "clean" : "inconclusive",
      authExpected: config.authExpected,
      probes: {
        crossOrigin: crossOrigin && { status: crossRes?.status || 0,
          accepted: crossOrigin.accepted, verdict: crossOrigin.verdict,
          authenticated: hasAuth },
        unauth: unauth && { status: unauthRes?.status || 0,
          accepted: unauth.accepted, verdict: unauth.verdict },
        auth: auth && { status: authRes?.status || 0,
          accepted: auth.accepted, verdict: auth.verdict },
        echo,
      },
      limitation: mode === "handshake-only" ? WS_HOSTED_LIMITATION : null,
      valuesStored: false,
    },
  };
}

// Runner-side native WebSocket echo probe (Node 22+ global). The
// browser-style API cannot set Origin/auth headers — the connection
// is unauthenticated by construction and reported as such.
export function nativeWsConnect({ url, message, timeoutMs = 8000 }) {
  return new Promise((resolve) => {
    if (typeof WebSocket === "undefined") {
      resolve({ opened: false, echoed: false,
        error: "native WebSocket unavailable (needs Node 22+)" });
      return;
    }
    let opened = false;
    let settled = false;
    const done = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { ws.close(); } catch { /* already closed */ }
      resolve(result);
    };
    let ws;
    try { ws = new WebSocket(url); }
    catch (e) { resolve({ opened: false, echoed: false, error: e.message }); return; }
    const timer = setTimeout(
      () => done({ opened, echoed: false, error: "timeout" }), timeoutMs);
    ws.addEventListener("open", () => {
      opened = true;
      try { ws.send(message); } catch { /* close handler settles */ }
    });
    ws.addEventListener("message", (event) => {
      if (String(event.data).includes(message))
        done({ opened: true, echoed: true });
    });
    ws.addEventListener("error", () =>
      done({ opened, echoed: false, error: "websocket error" }));
    ws.addEventListener("close", () =>
      done({ opened, echoed: false, error: opened ? null : "closed before open" }));
  });
}

// Runner-side raw HTTP Upgrade handshake probe with full Origin/auth
// header control. Resolves {status, headers} — 101 on upgrade
// (socket destroyed immediately; no frames exchanged here).
export async function httpUpgradeProbe({ url, headers = {}, origin = null,
  timeoutMs = 8000 }) {
  const u = new URL(url);
  const isHttps = u.protocol === "https:" || u.protocol === "wss:";
  const mod = await import(isHttps ? "node:https" : "node:http");
  const key = randomBytes(16).toString("base64");
  return new Promise((resolve) => {
    let settled = false;
    const done = (result) => { if (!settled) { settled = true; resolve(result); } };
    const req = mod.request({
      hostname: u.hostname,
      port: u.port ? Number(u.port) : isHttps ? 443 : 80,
      path: `${u.pathname}${u.search}`,
      method: "GET",
      timeout: timeoutMs,
      headers: {
        ...headers,
        ...(origin ? { origin } : {}),
        connection: "Upgrade",
        upgrade: "websocket",
        "sec-websocket-key": key,
        "sec-websocket-version": "13",
      },
    });
    req.on("upgrade", (res, socket) => {
      done({ status: res.statusCode, headers: new Headers(res.headers) });
      socket.destroy();
    });
    req.on("response", (res) => {
      res.resume();
      done({ status: res.statusCode, headers: new Headers(res.headers) });
    });
    req.on("timeout", () => { req.destroy(); done({ error: true, status: 0 }); });
    req.on("error", () => done({ error: true, status: 0 }));
    req.end();
  });
}
