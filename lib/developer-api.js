// Developer platform surface (Phase 3C): v1 API route constants,
// generated OpenAPI spec, report summaries and batch orchestration.
//
// The OpenAPI document is built from the same constants the route
// handlers use, so docs cannot silently drift from the surface.
// Batch running is dependency-injected (scan/save/quota) for tests.
import { apiJson, bearerToken } from "./api-helpers.js";
import { apiKeyService, DEFAULT_RATE_PER_DAY } from "./api-keys.js";
import { countBySeverity, highestSeverity } from "./severity.js";
import { validateTargetUrl } from "./policy.js";

export const API_VERSION = "v1";
export const DOCS_PATH = "/developers";
export const OPENAPI_PATH = "/api/v1/openapi.json";
export const MAX_BATCH_URLS = 20;

export const V1_ROUTES = [
  { method: "get", path: "/api/v1/health", summary: "Service health (no auth)", auth: false },
  { method: "post", path: "/api/v1/scan", summary: "Run a Tier 1 passive scan of one URL", auth: true, quota: true },
  { method: "get", path: "/api/v1/scan/{id}", summary: "Fetch a persisted Tier 1 report by id", auth: true },
  { method: "post", path: "/api/v1/tier2", summary: "Run Tier 2 active checks (ownership-verified exact host only, same scope gate as the web UI)", auth: true, quota: true },
  { method: "post", path: "/api/batch", summary: `Batch Tier 1 scan of up to ${MAX_BATCH_URLS} URLs (sequential)`, auth: true, quota: true },
  { method: "post", path: "/api/keys", summary: "Create an API key (shown once, hash stored)", auth: false },
  { method: "get", path: "/api/keys", summary: "Inspect your API key + today's quota usage", auth: true },
  { method: "delete", path: "/api/keys", summary: "Revoke your API key", auth: true },
];

export function unauthorizedBody() {
  return {
    error: "Missing or invalid API key. Send it as: Authorization: Bearer bfc_live_…",
    docs: DOCS_PATH,
    openapi: OPENAPI_PATH,
    createKey: "POST /api/keys",
  };
}

// Authenticate a v1/batch request. Returns { ok, auth } or
// { ok:false, response } ready to return from the route handler.
export async function requireApiKey(req, { requestId: rid = null, service = null } = {}) {
  const svc = service || apiKeyService();
  const auth = await svc.authenticate(bearerToken(req));
  if (!auth.ok) {
    const body = auth.status === 401 ? unauthorizedBody() : { error: auth.error, docs: DOCS_PATH };
    return {
      ok: false,
      response: apiJson(body, {
        status: auth.status || 401, requestId: rid,
        headers: auth.status === 401 ? { "www-authenticate": "Bearer" } : {},
      }),
    };
  }
  return { ok: true, auth, service: svc };
}

export function summarizeReport(report, { reportPath = null } = {}) {
  const findings = report?.findings || [];
  return {
    id: report?.id || null,
    host: report?.target?.host || null,
    finalUrl: report?.target?.finalUrl || report?.target?.startUrl || null,
    startedAt: report?.startedAt || null,
    rulesetVersion: report?.rulesetVersion || null,
    persisted: Boolean(report?.persisted),
    ...(reportPath ? { reportPath } : {}),
    counts: countBySeverity(findings),
    highestSeverity: highestSeverity(findings),
    topFindings: topFindings(findings),
  };
}

export function topFindings(findings = [], limit = 5) {
  const rank = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  return [...(findings || [])]
    .sort((a, b) => (rank[b.severity] || 0) - (rank[a.severity] || 0))
    .slice(0, limit)
    .map((f) => ({ title: f.title, severity: f.severity, confidence: f.confidence, checkId: f.checkId }));
}

export function summarizeScanResult(report, { reportPath = null } = {}) {
  const base = summarizeReport(report, { reportPath });
  base.topFindings = topFindings(report?.findings || []);
  return base;
}

// Sequential batch Tier 1. Each URL consumes one quota unit (checked
// per URL so a batch that runs out mid-way returns partial results
// with the remainder listed as quota failures, never silently
// dropped). Invalid URLs fail per-item without burning quota.
export async function runBatch(urls, deps = {}) {
  const scanFn = deps.scanFn;
  const saveFn = deps.saveFn || (async () => ({ persisted: false }));
  const consumeFn = deps.consumeFn || (async () => ({ ok: true, rateLimit: null }));
  if (!Array.isArray(urls) || urls.length === 0)
    return { ok: false, status: 400, error: "urls must be a non-empty array of URL strings." };
  if (urls.length > MAX_BATCH_URLS)
    return { ok: false, status: 400, error: `Batch is capped at ${MAX_BATCH_URLS} URLs per request (got ${urls.length}). Split the list.` };

  const results = [];
  let lastRateLimit = null;
  let quotaExhausted = false;
  for (const raw of urls) {
    const url = typeof raw === "string" ? raw.trim() : "";
    if (quotaExhausted) {
      results.push({ url, ok: false, error: "Daily API-key quota exhausted before this URL was scanned." });
      continue;
    }
    const v = validateTargetUrl(url);
    if (!v.ok) {
      results.push({ url, ok: false, error: v.error });
      continue;
    }
    const quota = await consumeFn();
    if (!quota.ok) {
      quotaExhausted = true;
      lastRateLimit = quota.rateLimit || lastRateLimit;
      results.push({ url, ok: false, error: quota.error });
      continue;
    }
    lastRateLimit = quota.rateLimit || lastRateLimit;
    try {
      const report = await scanFn(v.url.toString());
      const saved = await saveFn(report);
      const persisted = Boolean(saved?.persisted);
      results.push({
        url, ok: true,
        ...summarizeScanResult({ ...report, persisted }, {
          reportPath: persisted ? `/scan/${report.id}` : null,
        }),
      });
    } catch (e) {
      results.push({ url, ok: false, error: e?.message || "Scan failed." });
    }
  }
  const succeeded = results.filter((r) => r.ok).length;
  return {
    ok: true,
    total: results.length,
    succeeded,
    failed: results.length - succeeded,
    results,
    rateLimit: lastRateLimit,
    note: "Scans run sequentially under the same Tier 1 budget (≤20 target requests each). Report links are private-by-link; anyone with a link can view that report.",
  };
}

export function buildOpenApiSpec(origin = "https://bugfinder-creed.vercel.app") {
  const bearer = [{ bearerAuth: [] }];
  const errorResponse = (description) => ({
    description,
    content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } },
  });
  const paths = {};
  for (const route of V1_ROUTES) {
    const openApiPath = route.path;
    paths[openApiPath] = paths[openApiPath] || {};
    const op = {
      summary: route.summary,
      operationId: `${route.method}_${route.path.replace(/[^a-z0-9]+/gi, "_")}`,
      responses: {
        200: { description: "OK", content: { "application/json": { schema: { type: "object" } } } },
        400: errorResponse("Invalid input"),
        ...(route.auth ? { 401: errorResponse("Missing/invalid/revoked API key") } : {}),
        ...(route.quota ? { 429: errorResponse("Daily API-key quota exhausted (X-RateLimit-* headers carry limit/remaining/reset)") } : {}),
        503: errorResponse("Server persistence not configured on this deployment"),
      },
    };
    if (route.auth) op.security = bearer;
    if (route.path === "/api/v1/scan" && route.method === "post")
      op.requestBody = { required: true, content: { "application/json": { schema: { $ref: "#/components/schemas/ScanRequest" } } } };
    if (route.path === "/api/v1/tier2")
      op.requestBody = { required: true, content: { "application/json": { schema: { $ref: "#/components/schemas/Tier2Request" } } } };
    if (route.path === "/api/batch")
      op.requestBody = { required: true, content: { "application/json": { schema: { $ref: "#/components/schemas/BatchRequest" } } } };
    if (route.path === "/api/keys" && route.method === "post")
      op.requestBody = { required: false, content: { "application/json": { schema: { type: "object", properties: { label: { type: "string", maxLength: 80, example: "ci" } } } } } };
    if (route.path.includes("{id}"))
      op.parameters = [{ name: "id", in: "path", required: true, schema: { type: "string", pattern: "^[a-f0-9]{24}$" }, description: "Persisted scan id (24 hex)" }];
    paths[openApiPath][route.method] = op;
  }
  return {
    openapi: "3.1.0",
    info: {
      title: "BugFinder Creed Developer API",
      version: "1.0.0",
      description: [
        "Evidence-first security assessment API. Tier 1 is a bounded passive scan of any public URL.",
        "Tier 2 active checks run only on ownership-verified exact hosts behind the same deny-by-default scope gate as the web UI — an API key never widens scope.",
        `Authentication: Authorization: Bearer bfc_live_… (create one via POST /api/keys; shown once, hash stored). Default quota ${DEFAULT_RATE_PER_DAY} scans/day/key (UTC), X-RateLimit-* headers on responses.`,
        "A clean report means \"no findings from these checks\", never \"this site is secure\". Only test systems you own or are authorized to test.",
      ].join("\n\n"),
      contact: { url: `${origin}${DOCS_PATH}` },
    },
    servers: [{ url: origin }],
    paths,
    components: {
      securitySchemes: {
        bearerAuth: { type: "http", scheme: "bearer", description: "BugFinder Creed API key (bfc_live_…)" },
      },
      schemas: {
        Error: {
          type: "object",
          properties: {
            error: { type: "string" },
            docs: { type: "string", example: DOCS_PATH },
            reasons: { type: "array", items: { type: "string" }, description: "Scope-gate denial reasons (Tier 2)" },
          },
          required: ["error"],
        },
        ScanRequest: {
          type: "object",
          properties: { url: { type: "string", format: "uri", example: "https://example.com" } },
          required: ["url"],
        },
        Tier2Request: {
          type: "object",
          properties: {
            url: { type: "string", format: "uri", example: "https://your-verified-host.example/lab" },
            planner: { type: "string", enum: ["agent", "baseline"], description: "Check ordering; default decided by the published eval gate" },
          },
          required: ["url"],
        },
        BatchRequest: {
          type: "object",
          properties: {
            urls: {
              type: "array", minItems: 1, maxItems: MAX_BATCH_URLS,
              items: { type: "string", format: "uri" },
              example: ["https://example.com", "https://example.org"],
            },
          },
          required: ["urls"],
        },
        FindingSummary: {
          type: "object",
          properties: {
            title: { type: "string" },
            severity: { type: "string", enum: ["critical", "high", "medium", "low", "info"] },
            confidence: { type: "string", enum: ["confirmed", "probable", "candidate", "informational"] },
            checkId: { type: "string" },
          },
        },
      },
    },
  };
}
