import { runTier2 } from "../../../lib/tier2.js";
import { decideScope } from "../../../lib/scope.js";
import { latestVerification, effectiveStatus, audit, verificationConfigured } from "../../../lib/verify.js";
import { saveTier2Scan } from "../../../lib/store.js";
import { parseAuthHeaders } from "../../../lib/auth-headers.js";
import { apiJson, requestId, clientIp, rateLimitInfo } from "../../../lib/api-helpers.js";
import { mintCanaryToken, hashCanaryToken, canaryConfigured } from "../../../lib/canary.js";
import { validateWorkflowDefinition } from "../../../lib/workflow.js";
import { validateRaceConfig } from "../../../lib/race.js";
import { validateGraphqlDeepConfig } from "../../../lib/graphql-deep.js";
import {
  validateUploadConfig, validateSstiConfig, validateXxeConfig,
} from "../../../lib/upload-checks.js";
import { validateCacheConfig } from "../../../lib/cache-checks.js";
import { validateAudit7bConfig } from "../../../lib/audit7b.js";
import { validateWsConfig } from "../../../lib/ws-checks.js";
import { getCanaryStatus, canaryStoreConfigured } from "../../../lib/canary-store.js";
export const runtime = "nodejs";
export const maxDuration = 120;
// Tier 2 active checks: scope gate first, always. Without DATABASE_URL
// there is no verification store, so Tier 2 refuses honestly (503) rather
// than guessing authorization. Rate limits are in-memory per instance:
// 3 runs/hour/IP and a 10-minute per-host cooldown.
const ipHits = new Map();
const hostCooldown = new Map();
export async function POST(req) {
  const rid = requestId(req);
  let body; try { body = await req.json(); } catch { return apiJson({ error: "Invalid JSON." }, { status: 400, requestId: rid }); }
  if (!verificationConfigured())
    return apiJson({ error: "Tier 2 needs server persistence (DATABASE_URL) for the ownership-verification store, which is not configured on this deployment. Tier 1 scanning is unaffected." }, { status: 503, requestId: rid });
  const ip = clientIp(req);
  const now = Date.now();
  const recent = (ipHits.get(ip) || []).filter((t) => now - t < 3600_000);
  if (recent.length >= 3)
    return apiJson({ error: "Rate limit: 3 Tier 2 runs/hour per IP. Try again later." }, { status: 429, requestId: rid, rateLimit: rateLimitInfo(recent, 3, 3600_000, now) });
  const rl = () => rateLimitInfo(recent, 3, 3600_000, now);

  const probe = decideScope(body.url, null);
  let verification = null;
  if (probe.host) {
    try {
      const row = await latestVerification(probe.host);
      if (row) verification = { host: row.host, status: effectiveStatus(row), expiresAt: row.expires_at };
    } catch (e) {
      console.error("tier2 scope lookup failed:", e?.name || "Error");
      return apiJson({ error: "Scope storage is unavailable right now; Tier 2 stays denied." }, { status: 502, requestId: rid, rateLimit: rl() });
    }
  }
  const decision = decideScope(body.url, verification);
  if (!decision.allowed) {
    await audit(decision.host, "tier2.denied",
      `path=${decision.path || "-"} req=${rid} reasons=${decision.reasons.join(" | ")}`);
    return apiJson(
      { error: "Tier 2 denied by scope gate.", reasons: decision.reasons, host: decision.host },
      { status: 403, requestId: rid, rateLimit: rl() });
  }
  const lastRun = hostCooldown.get(decision.host) || 0;
  if (now - lastRun < 600_000)
    return apiJson({ error: `Per-host cooldown: Tier 2 for ${decision.host} ran recently; wait 10 minutes between active runs.` }, { status: 429, requestId: rid, rateLimit: { limit: 1, remaining: 0, resetSeconds: Math.max(0, (600_000 - (now - lastRun)) / 1000) } });
  recent.push(now); ipHits.set(ip, recent);
  hostCooldown.set(decision.host, now);
  const planner = ["agent", "baseline"].includes(body.planner) ? body.planner : undefined;
  // Phase 2B advanced options. Auth header values are per-request,
  // memory-only: validated here, passed to the engine, and never
  // logged, audited, persisted or echoed (reports carry names only).
  const authA = parseAuthHeaders(body.authA);
  const authB = parseAuthHeaders(body.authB);
  if (!authA.ok || !authB.ok)
    return apiJson({ error: `Invalid test-account auth headers: ${(!authA.ok ? authA : authB).error}` }, { status: 400, requestId: rid, rateLimit: rl() });
  const seeds = (Array.isArray(body.seeds) ? body.seeds : []).slice(0, 50)
    .map((seed) => typeof seed === "string"
      ? { url: seed.slice(0, 2048), source: "seed" }
      : { url: String(seed?.url || "").slice(0, 2048), source: String(seed?.source || "seed").slice(0, 20) })
    .filter((seed) => seed.url);
  const checks = {
    idor: body.checks?.idor === true,
    graphql: body.checks?.graphql === true,
    corsDeep: body.checks?.corsDeep === true,
    rateLimit: body.checks?.rateLimit === true, // opt-in only
    // Phase 3B opt-ins (all default off; POSTs behind separate flags)
    storedXss: body.checks?.storedXss === true,
    storedXssPost: body.checks?.storedXssPost === true,
    domXss: body.checks?.domXss === true,
    authHardening: body.checks?.authHardening === true,
    logoutInvalidation: body.checks?.logoutInvalidation === true,
    apiFuzz: body.checks?.apiFuzz === true,
    massAssignmentPost: body.checks?.massAssignmentPost === true,
    blindSsrf: body.checks?.blindSsrf === true,
    authFlow: body.checks?.authFlow === true, // Phase 4B opt-in
    workflow: body.checks?.workflow === true, // Phase 5A opt-in
    race: body.checks?.race === true, // Phase 5B opt-in
    graphqlDeep: body.checks?.graphqlDeep === true, // Phase 5C opt-in
    upload: body.checks?.upload === true, // Phase 6A opt-in
    ssti: body.checks?.ssti === true, // Phase 6A opt-in
    xxe: body.checks?.xxe === true, // Phase 6A opt-in
    cache: body.checks?.cache === true, // Phase 6B opt-in
    websocket: body.checks?.websocket === true, // Phase 6B opt-in
    authCrawl: body.checks?.authCrawl === true, // Phase 7A opt-in
    authzMatrix: body.checks?.authzMatrix === true, // Phase 7A opt-in
    audit7b: body.checks?.audit7b === true, // Phase 7B opt-in
  };
  const idorObjects = (Array.isArray(body.idorObjects) ? body.idorObjects : []).slice(0, 10)
    .map((pair) => ({ aUrl: String(pair?.aUrl || "").slice(0, 2048), bUrl: String(pair?.bUrl || "").slice(0, 2048) }));
  const pathOpt = (v) => typeof v === "string" && v ? v.slice(0, 2048) : undefined;
  // Phase 4B auth flow: test-account credentials are per-request,
  // memory-only — validated for shape/length here, passed to the
  // engine, and never logged, audited, persisted or echoed. Reports
  // carry account labels (A/B) and cookie names only.
  const credOpt = (v) => (v && typeof v === "object" &&
    typeof v.username === "string" && typeof v.password === "string" &&
    v.username && v.password && v.username.length <= 256 && v.password.length <= 1024)
    ? { username: v.username, password: v.password } : undefined;
  const authFlow = checks.authFlow && body.authFlow && typeof body.authFlow === "object" ? {
    loginUrl: pathOpt(body.authFlow.loginUrl),
    protectedUrl: pathOpt(body.authFlow.protectedUrl) || pathOpt(body.protectedUrl),
    transferUrl: pathOpt(body.authFlow.transferUrl),
    accounts: { a: credOpt(body.authFlow.accounts?.a),
      b: credOpt(body.authFlow.accounts?.b) },
  } : undefined;
  // Phase 5A workflow: user-designated steps (object or JSON string).
  // Validated here so definition errors are a clean 400; parameter and
  // extracted values are memory-only and never logged/persisted.
  let workflow;
  if (checks.workflow) {
    const rawWorkflow = body.workflow;
    const size = typeof rawWorkflow === "string" ? rawWorkflow.length
      : JSON.stringify(rawWorkflow ?? null).length;
    if (rawWorkflow === undefined || rawWorkflow === null || rawWorkflow === "")
      return apiJson({ error: "Workflow check needs a workflow definition (steps JSON)." },
        { status: 400, requestId: rid, rateLimit: rl() });
    if (size > 20_000)
      return apiJson({ error: "Workflow definition is too large (cap 20000 characters)." },
        { status: 400, requestId: rid, rateLimit: rl() });
    const validated = validateWorkflowDefinition(rawWorkflow, { baseUrl: body.url });
    if (!validated.ok)
      return apiJson({ error: `Workflow definition invalid: ${validated.errors.join(" ")}` },
        { status: 400, requestId: rid, rateLimit: rl() });
    workflow = rawWorkflow;
  }
  // Phase 5B race: user-designated endpoint + stated expected-success
  // limit. Validated here for a clean 400; parameter values are
  // memory-only and never logged/persisted/echoed (names only).
  let race;
  if (checks.race) {
    if (!body.race || typeof body.race !== "object")
      return apiJson({ error: "Race check needs a designated endpoint: race {url, method, params, expectedMaxSuccess, count}." },
        { status: 400, requestId: rid, rateLimit: rl() });
    const size = JSON.stringify(body.race).length;
    if (size > 10_000)
      return apiJson({ error: "Race config is too large (cap 10000 characters)." },
        { status: 400, requestId: rid, rateLimit: rl() });
    const validated = validateRaceConfig(body.race, { baseUrl: body.url });
    if (!validated.ok)
      return apiJson({ error: `Race config invalid: ${validated.errors.join(" ")}` },
        { status: 400, requestId: rid, rateLimit: rl() });
    race = body.race;
  }
  // Phase 5C GraphQL deep: designated endpoint + optional sensitive
  // field path. Validated here for a clean 400; the sensitive-field
  // VALUE is never logged/persisted/echoed (presence only).
  let graphqlDeep;
  if (checks.graphqlDeep) {
    const rawDeep = body.graphqlDeep && typeof body.graphqlDeep === "object"
      ? body.graphqlDeep : {};
    if (JSON.stringify(rawDeep).length > 10_000)
      return apiJson({ error: "GraphQL deep config is too large (cap 10000 characters)." },
        { status: 400, requestId: rid, rateLimit: rl() });
    const deepInput = {
      ...(typeof rawDeep.url === "string" && rawDeep.url
        ? { url: rawDeep.url.slice(0, 2048) } : {}),
      ...(typeof rawDeep.sensitiveField === "string" && rawDeep.sensitiveField
        ? { sensitiveField: rawDeep.sensitiveField.slice(0, 256) } : {}),
    };
    const validated = validateGraphqlDeepConfig(deepInput, { baseUrl: body.url });
    if (!validated.ok)
      return apiJson({ error: `GraphQL deep config invalid: ${validated.errors.join(" ")}` },
        { status: 400, requestId: rid, rateLimit: rl() });
    graphqlDeep = deepInput;
  }

  // Phase 6A upload/SSTI/XXE canaries: designated endpoints only,
  // validated here for a clean 400. Upload content is generated
  // server-side (harmless markers); nothing user-supplied is stored.
  let upload, ssti, xxe;
  if (checks.upload) {
    if (!body.upload || typeof body.upload !== "object")
      return apiJson({ error: "Upload check needs a designated endpoint: upload {url, field}." },
        { status: 400, requestId: rid, rateLimit: rl() });
    const input = {
      url: pathOpt(body.upload.url),
      field: typeof body.upload.field === "string" ? body.upload.field.slice(0, 64) : undefined,
      listingUrl: pathOpt(body.upload.listingUrl),
      servedBaseUrl: pathOpt(body.upload.servedBaseUrl),
    };
    const validated = validateUploadConfig(input, { baseUrl: body.url });
    if (!validated.ok)
      return apiJson({ error: `Upload config invalid: ${validated.errors.join(" ")}` },
        { status: 400, requestId: rid, rateLimit: rl() });
    upload = input;
  }
  if (checks.ssti) {
    const rawSsti = body.ssti && typeof body.ssti === "object" ? body.ssti : {};
    const input = {
      ...(typeof rawSsti.url === "string" && rawSsti.url
        ? { url: rawSsti.url.slice(0, 2048) } : {}),
      ...(typeof rawSsti.param === "string" && rawSsti.param
        ? { param: rawSsti.param.slice(0, 64) } : {}),
    };
    const validated = validateSstiConfig(input, { baseUrl: body.url });
    if (!validated.ok)
      return apiJson({ error: `SSTI config invalid: ${validated.errors.join(" ")}` },
        { status: 400, requestId: rid, rateLimit: rl() });
    ssti = input;
  }
  if (checks.xxe) {
    if (!body.xxe || typeof body.xxe !== "object")
      return apiJson({ error: "XXE check needs a designated XML endpoint: xxe {url}." },
        { status: 400, requestId: rid, rateLimit: rl() });
    const input = {
      url: pathOpt(body.xxe.url),
      externalCanary: body.xxe.externalCanary !== false,
    };
    const validated = validateXxeConfig(input, { baseUrl: body.url });
    if (!validated.ok)
      return apiJson({ error: `XXE config invalid: ${validated.errors.join(" ")}` },
        { status: 400, requestId: rid, rateLimit: rl() });
    xxe = input;
  }
  // Phase 6B cache/WebSocket: designated URL/endpoint only,
  // validated here for a clean 400. Hosted WebSocket is
  // handshake-probe only (no frame exchange in serverless fetch).
  let cache, websocket;
  if (checks.cache) {
    if (!body.cache || typeof body.cache !== "object")
      return apiJson({ error: "Cache check needs a designated URL: cache {url, authenticated?}." },
        { status: 400, requestId: rid, rateLimit: rl() });
    const input = {
      url: pathOpt(body.cache.url),
      authenticated: body.cache.authenticated === true,
    };
    const validated = validateCacheConfig(input, { baseUrl: body.url });
    if (!validated.ok)
      return apiJson({ error: `Cache config invalid: ${validated.errors.join(" ")}` },
        { status: 400, requestId: rid, rateLimit: rl() });
    cache = input;
  }
  if (checks.websocket) {
    if (!body.websocket || typeof body.websocket !== "object")
      return apiJson({ error: "WebSocket check needs a designated endpoint: websocket {url, authExpected?}." },
        { status: 400, requestId: rid, rateLimit: rl() });
    const input = {
      url: pathOpt(body.websocket.url),
      authExpected: body.websocket.authExpected !== false,
    };
    const validated = validateWsConfig(input, { baseUrl: body.url });
    if (!validated.ok)
      return apiJson({ error: `WebSocket config invalid: ${validated.errors.join(" ")}` },
        { status: 400, requestId: rid, rateLimit: rl() });
    websocket = input;
  }

  // Phase 7B audit families: grouped designated endpoints,
  // validated here for a clean 400. Reset token sample is
  // memory-only (analysed, never logged/persisted/echoed).
  let audit7b;
  if (checks.audit7b) {
    if (!body.audit7b || typeof body.audit7b !== "object")
      return apiJson({ error: "Audit 7B needs designated family endpoints: audit7b {traversal?, injection?, ...}." },
        { status: 400, requestId: rid, rateLimit: rl() });
    const raw = body.audit7b;
    const sec = (s, fields) => {
      if (!s || typeof s !== "object") return undefined;
      const out = {};
      for (const f of fields) {
        if (f === "body") { if (s.body && typeof s.body === "object") out.body = s.body; }
        else if (f === "samples") { if (Array.isArray(s.samples)) out.samples = s.samples.slice(0, 10).map((v) => String(v).slice(0, 4096)); }
        else if (f === "attempts") { if (s.attempts !== undefined) out.attempts = Number(s.attempts); }
        else if (typeof s[f] === "string" && s[f]) out[f] = s[f].slice(0, 2048);
      }
      return out;
    };
    const input = {
      families: Array.isArray(raw.families) ? raw.families.slice(0, 13) : undefined,
      traversal: sec(raw.traversal, ["url", "param", "marker"]),
      injection: sec(raw.injection, ["url", "field"]),
      hostHeader: sec(raw.hostHeader, ["url", "resetUrl"]),
      cacheDeception: sec(raw.cacheDeception, ["url"]),
      oauth: sec(raw.oauth, ["authorizeUrl", "discoveryUrl"]),
      reset: sec(raw.reset, ["tokenSample", "checkUrl"]),
      massAssignment: sec(raw.massAssignment, ["url", "method", "body", "unauthUrl"]),
      prototype: sec(raw.prototype, ["url", "readbackUrl"]),
      hpp: sec(raw.hpp, ["url", "param"]),
      deserialization: sec(raw.deserialization, ["samples"]),
      sensitiveRateLimit: sec(raw.sensitiveRateLimit,
        ["url", "attempts", "usernameField", "passwordField"]),
    };
    const validated = validateAudit7bConfig(input, { baseUrl: body.url });
    if (!validated.ok)
      return apiJson({ error: `Audit 7B config invalid: ${validated.errors.join(" ")}` },
        { status: 400, requestId: rid, rateLimit: rl() });
    audit7b = input;
  }
  const storedXss = body.storedXss && typeof body.storedXss === "object" ? {
    submitUrl: pathOpt(body.storedXss.submitUrl),
    listingUrl: pathOpt(body.storedXss.listingUrl),
    param: typeof body.storedXss.param === "string" ? body.storedXss.param.slice(0, 64) : undefined,
    method: body.storedXss.method === "POST" ? "POST" : "GET",
  } : undefined;
  const apiOperations = (Array.isArray(body.apiOperations) ? body.apiOperations : [])
    .slice(0, 50).map((op) => ({
      method: "get", pathTemplate: String(op?.pathTemplate || "/").slice(0, 512),
      url: String(op?.url || "").slice(0, 2048),
      params: (Array.isArray(op?.params) ? op.params : []).slice(0, 20).map((p) => ({
        name: String(p?.name || "").slice(0, 64), in: p?.in === "path" ? "path" : "query",
        type: ["integer", "number", "boolean", "string"].includes(p?.type) ? p.type : null,
      })),
    })).filter((op) => op.url);
  // Blind-SSRF canary service (Phase 3B): minted per parameter from
  // this deployment's own signed endpoint. Without the operator
  // secret/DB the engine reports the check as not configured.
  const canary = (checks.blindSsrf || checks.xxe) && canaryConfigured() && canaryStoreConfigured() ? {
    create: async () => {
      const { token } = mintCanaryToken(process.env.BFC_CANARY_SECRET);
      const origin = new URL(req.url).origin;
      return {
        url: `${origin}/api/canary/${token}`,
        poll: async () => (await getCanaryStatus(hashCanaryToken(token))) || { hit: false },
      };
    },
  } : null;
  try {
    const report = await runTier2(body.url, {
      verification, auditFn: audit, planner, seeds,
      authA: authA.headers, authB: authB.headers, checks, idorObjects,
      graphqlUrl: pathOpt(body.graphqlUrl), corsUrl: pathOpt(body.corsUrl),
      rateLimitUrl: pathOpt(body.rateLimitUrl),
      storedXss, apiOperations, canary,
      logoutUrl: pathOpt(body.logoutUrl), protectedUrl: pathOpt(body.protectedUrl),
      massAssignmentUrl: pathOpt(body.massAssignmentUrl),
      // Sample reset token: memory-only, analysed for pattern, never
      // logged/audited/persisted/echoed (report carries length only).
      resetTokenSample: typeof body.resetTokenSample === "string"
        ? body.resetTokenSample.slice(0, 512) : undefined,
      authFlow, workflow, race, graphqlDeep, upload, ssti, xxe,
      cache, websocket, audit7b,
      // Phase 7C semantic plan: schema text capped, plan-only unless execute.
      semantic: body.semantic && typeof body.semantic === "object" ? {
        openApi: typeof body.semantic.openApi === "string" ? body.semantic.openApi.slice(0, 200000) : body.semantic.openApi,
        graphqlSchema: typeof body.semantic.graphqlSchema === "string" ? body.semantic.graphqlSchema.slice(0, 100000) : undefined,
        execute: body.semantic.execute === true,
      } : undefined,
    });
    const saved = await saveTier2Scan(report);
    return apiJson({
      ...report,
      persisted: saved.persisted,
      ...(saved.persisted ? {} : { persistenceNote: "This Tier 2 report could not be saved server-side; it is shown here only." }),
    }, { requestId: rid, rateLimit: rl() });
  } catch (e) {
    if (e.status === 400)
      return apiJson({ error: e.message }, { status: 400, requestId: rid, rateLimit: rl() });
    if (e.status === 403)
      return apiJson({ error: e.message, reasons: e.reasons || [] }, { status: 403, requestId: rid, rateLimit: rl() });
    console.error("tier2 run failed:", e?.name || "Error");
    return apiJson({ error: "Tier 2 run failed. Try again in a moment." }, { status: 502, requestId: rid, rateLimit: rl() });
  }
}
