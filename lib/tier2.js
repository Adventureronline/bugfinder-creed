// Tier 2 active checks: bounded crawl + safe proof checks ONLY behind
// the scope gate; every request + redirect hop re-checked before fetch.
// Hard budgets: <=120 requests, <=90s, GET-only except documented
// opt-in POSTs (GraphQL introspection/deep read-only shapes, stored-XSS
// + mass-assignment behind separate opt-ins, form login <=3 attempts
// MFA/lockout stop, designated workflow steps, one race burst, upload/
// XXE canaries, cache/WebSocket probes — each opt-in, designated
// endpoint, capped; see /method + README per phase). Sequential
// >=200ms spacing (race burst excepted), 512KB cap, stop after 5
// consecutive 5xx/network errors. Tier 3 absent: no brute force, DoS,
// exploitation, extraction, auth/MFA/CAPTCHA bypass. Phase 7A: every
// report carries scope-policy snapshot + decision log, redacted replay
// corpus, coverage ledger; opt-in stateful auth crawl + authorization
// matrix; single-finding retest filter. Split for deploy size:
// tier2-core.js constants/helpers, tier2-advanced.js executors.
import { randomBytes } from "node:crypto";
import { decideScope } from "./scope.js";
import { finding } from "./checks.js";
import { applyTriage, triageNote } from "./triage.js";
import {
  PLANNER_VERSION, BASELINE_ORDER, CHECK_COST, baselinePlan, agentPick,
  newBandit, banditUpdate, filterByScope, resolvePlanner, plannerGate,
} from "./planner.js";
import { stripSensitiveParams } from "./har.js";
import { parseAuthHeaders, authHeaderNames } from "./auth-headers.js";
import { validateIdorPair } from "./idor.js";
import { buildApiFuzzPlan } from "./api-fuzz.js";
import { normalizeAuthFlowAccounts } from "./auth-flow.js";
import { validateWorkflowDefinition } from "./workflow.js";
import { validateRaceConfig } from "./race.js";
import { validateGraphqlDeepConfig } from "./graphql-deep.js";
import {
  validateUploadConfig, validateSstiConfig, validateXxeConfig,
} from "./upload-checks.js";
import { validateCacheConfig } from "./cache-checks.js";
import { validateWsConfig } from "./ws-checks.js";
import {
  TIER2_RULESET, TIER2_LIMITS, REDIRECT_PARAMS, EXPOSED_PATHS,
  SENSITIVE_PARAM, extractLinksAndForms, directoryListing, verboseError,
  defaultFetcher, sleep,
} from "./tier2-core.js";
import { createExecutors } from "./tier2-advanced.js";
import { buildScopeSnapshot, createPolicyLog } from "./scope-snapshot.js";
import { createReplayCorpus } from "./replay-corpus.js";
import { buildCoverageLedger } from "./coverage-ledger.js";
import { buildCoverageLines } from "./coverage-lines.js";
import { retestTypeFor } from "./fix-verify.js";

export {
  TIER2_RULESET, TIER2_UA, TIER2_LIMITS, REDIRECT_PARAMS, isCrawlableUrl,
  xssPayload, xssReflection, sqlErrorSignature, sqliDecision,
  openRedirectDecision, EXPOSED_PATHS, exposedFileDecision,
  directoryListing, verboseError, extractLinksAndForms,
} from "./tier2-core.js";

// runTier2(rawUrl, opts): verification|scopeDecider, fetcher, auditFn,
// limits, planner, seeds, authA/authB (memory-only), checks opt-ins,
// per-check configs, retest {checkId} single-check filter (Phase 7A).
// Throws {status:403, reasons} before any fetch if scope denies.
export async function runTier2(rawUrl, opts = {}) {
  const ceilings = { ...TIER2_LIMITS, ...(opts.limitCeilings || {}) };
  const limits = { ...ceilings };
  for (const [k, v] of Object.entries(opts.limits || {}))
    if (k in limits && typeof v === "number") limits[k] = Math.min(v, ceilings[k]); // never above hard caps
  const scopeDecider = opts.scopeDecider || ((u) => decideScope(u, opts.verification || null));
  const identificationHeaders = { ...(opts.identification?.headers || {}) };
  if (opts.identification?.userAgent) identificationHeaders["user-agent"] = opts.identification.userAgent;
  const fetcher = opts.fetcher || defaultFetcher;
  const auditFn = opts.auditFn || (async () => {});
  const startedAt = new Date().toISOString();
  const deadline = Date.now() + limits.maxDurationMs;

  const first = scopeDecider(rawUrl);
  if (!first.allowed) {
    await auditFn(first.host, "tier2.denied", `path=${first.path || "-"} reasons=${first.reasons.join(" | ")}`);
    const e = new Error("Tier 2 denied by scope gate.");
    e.status = 403; e.reasons = first.reasons; e.host = first.host;
    throw e;
  }
  const host = first.host;
  const startUrl = new URL(/^https?:\/\//i.test(rawUrl.trim()) ? rawUrl.trim() : `https://${rawUrl.trim()}`);
  startUrl.hash = "";
  const plannerMode = resolvePlanner(opts.planner);
  // Phase 2B options. Auth header VALUES live only in these two local
  // objects for the run; nothing below copies them into findings,
  // coverage, audit or the report (names only).
  const authParsedA = parseAuthHeaders(opts.authA);
  const authParsedB = parseAuthHeaders(opts.authB);
  if (!authParsedA.ok || !authParsedB.ok) {
    const e = new Error(`Invalid test-account auth headers: ${(!authParsedA.ok ? authParsedA : authParsedB).error}`);
    e.status = 400; throw e;
  }
  // Mutable: Phase 4B auth flow may populate captured session cookies
  // into these objects for later checks (manual headers win if given).
  const authA = { ...authParsedA.headers };
  const authB = { ...authParsedB.headers };
  const authFlowOpt = (opts.authFlow && typeof opts.authFlow === "object")
    ? opts.authFlow : {};
  const authFlowAccounts = normalizeAuthFlowAccounts(authFlowOpt.accounts);
  const checksOpt = opts.checks || {};
  const idorPairs = [];
  const idorPairErrors = [];
  for (const pair of (opts.idorObjects || []).slice(0, limits.maxIdorObjects)) {
    const aUrl = pair?.aUrl || pair?.a || null;
    const bUrl = pair?.bUrl || pair?.b || null;
    const v = aUrl && bUrl ? validateIdorPair(aUrl, bUrl) : { ok: false, error: "IDOR pair needs aUrl and bUrl." };
    if (v.ok) idorPairs.push({ aUrl, bUrl });
    else idorPairErrors.push(v.error);
  }
  const wantIdor = checksOpt.idor !== false && idorPairs.length > 0;
  const wantGraphql = checksOpt.graphql === true;
  const wantCorsDeep = checksOpt.corsDeep === true;
  const wantRateLimit = checksOpt.rateLimit === true; // opt-in only, default off
  // Phase 3B opt-ins (all default OFF; zero requests when off).
  const wantStoredXss = checksOpt.storedXss === true;
  const wantStoredXssPost = checksOpt.storedXssPost === true; // separate POST opt-in
  const wantDomXss = checksOpt.domXss === true;
  const wantAuthHardening = checksOpt.authHardening === true;
  const wantLogoutCheck = checksOpt.logoutInvalidation === true;
  const wantApiFuzz = checksOpt.apiFuzz === true;
  const wantMassAssignmentPost = checksOpt.massAssignmentPost === true; // separate POST opt-in
  const wantBlindSsrf = checksOpt.blindSsrf === true;
  const wantAuthFlow = checksOpt.authFlow === true; // Phase 4B, opt-in
  const wantWorkflow = checksOpt.workflow === true; // Phase 5A, opt-in
  const wantRace = checksOpt.race === true; // Phase 5B, opt-in
  const wantGraphqlDeep = checksOpt.graphqlDeep === true; // Phase 5C, opt-in
  const wantUpload = checksOpt.upload === true; // Phase 6A, opt-in
  const wantSsti = checksOpt.ssti === true; // Phase 6A, opt-in
  const wantXxe = checksOpt.xxe === true; // Phase 6A, opt-in
  const wantCache = checksOpt.cache === true; // Phase 6B, opt-in
  const wantWebsocket = checksOpt.websocket === true; // Phase 6B, opt-in
  const wantAuthCrawl = checksOpt.authCrawl === true; // Phase 7A, opt-in
  const wantAuthzMatrix = checksOpt.authzMatrix === true; // Phase 7A, opt-in
  const retestType = opts.retest?.checkId ? retestTypeFor(opts.retest.checkId) : null;
  // Phase 7A always-on audit artefacts.
  const policyLog = createPolicyLog();
  const replayCorpus = createReplayCorpus();
  let currentCheck = "crawl";
  await auditFn(host, "tier2.start", `path=${startUrl.pathname} budget=${limits.maxRequests}req/${limits.maxDurationMs}ms planner=${plannerMode}`);

  const state = { requests: 0, consecutiveErrors: 0, stopped: null, lastAt: 0, scopeDenials: 0, firstConfirmedAtRequest: null };
  const findings = [];
  const negatives = [];
  const coverage = [];
  const trace = [];
  let traceStep = 0;
  const addTrace = (entry) => trace.push({ step: ++traceStep, requestsUsedAfter: state.requests, ...entry });
  const pushFinding = (f) => {
    findings.push(f);
    if (f.confidence === "confirmed" && state.firstConfirmedAtRequest === null)
      state.firstConfirmedAtRequest = state.requests;
  };

  // Single egress choke-point: scope re-check + budget + spacing per request.
  // scopeException: { exactUrl } — the ONE documented denylist
  // exception (Phase 3B logout invalidation): when the user
  // explicitly supplies a logout URL and opts in, that exact URL may
  // be fetched once even though its path segment is denylisted.
  // Every other scope rule still applies (the denial must be ONLY
  // the denylist reason), redirects from it are not followed, and
  // no other URL gets the exception.
  async function request(urlStr, { followRedirects = true, headers = null, method = "GET", body = undefined, scopeException = null, replayCheck = null, replayIdentity = null } = {}) {
    const checkLabel = replayCheck || currentCheck;
    let url = urlStr;
    for (let hop = 0; hop <= limits.maxRedirects; hop++) {
      const decision = scopeDecider(url);
      if (!decision.allowed && scopeException && hop === 0 &&
          (url === scopeException.exactUrl ||
            (scopeException.exactUrls || []).includes(url)) &&
          decision.reasons.length === 1 && /denylisted/.test(decision.reasons[0])) {
        // fall through: fetch the exact user-designated URL once
        // (logout check, or one designated workflow step URL)
      } else if (!decision.allowed) {
        state.scopeDenials++;
        policyLog.record({ check: checkLabel, target: decision.path || url,
          decision: "deny", reason: decision.reasons.join(" | ") });
        const deniedRes = { denied: true, reasons: decision.reasons, url, status: 0, body: "", headers: new Headers(), size: 0 };
        replayCorpus.record({ check: checkLabel, identity: replayIdentity,
          request: { method, url, headers, body }, response: deniedRes });
        return deniedRes;
      }
      if (state.requests >= limits.maxRequests) { state.stopped = state.stopped || "request budget exhausted"; return null; }
      if (Date.now() > deadline) { state.stopped = state.stopped || "time budget exhausted"; return null; }
      if (state.consecutiveErrors >= limits.maxConsecutiveErrors) {
        state.stopped = state.stopped || `stopped after ${limits.maxConsecutiveErrors} consecutive 5xx/network errors`;
        return null;
      }
      const wait = state.lastAt + limits.minIntervalMs - Date.now();
      if (wait > 0) await sleep(wait);
      state.lastAt = Date.now();
      state.requests++;
      let res;
      try {
        res = await fetcher(url, { method, body,
          headers: { ...identificationHeaders, ...(headers || {}) } });
      } catch {
        state.consecutiveErrors++;
        const errRes = { error: true, url, status: 0, body: "", headers: new Headers(), size: 0, contentType: "" };
        replayCorpus.record({ check: checkLabel, identity: replayIdentity,
          request: { method, url, headers, body }, response: errRes });
        return errRes;
      }
      if (res.status >= 500) state.consecutiveErrors++; else state.consecutiveErrors = 0;
      const location = res.headers?.get?.("location");
      if (followRedirects && method === "GET" && [301, 302, 303, 307, 308].includes(res.status) && location) {
        url = new URL(location, url).toString(); // next hop re-scope-checked above
        continue;
      }
      const finalRes = { ...res, url, location: location || null };
      replayCorpus.record({ check: checkLabel, identity: replayIdentity,
        request: { method, url, headers, body }, response: finalRes });
      return finalRes;
    }
    return { error: true, url, status: 0, body: "", headers: new Headers(), size: 0, contentType: "", note: "too many redirects" };
  }

  const withParam = (urlStr, param, value) => {
    const u = new URL(urlStr);
    u.searchParams.set(param, value);
    return u.toString();
  };
  const paramKey = (p) => {
    const u = new URL(p.url);
    return `${u.pathname}|${p.param}`;
  };

  // --- bounded crawl (same exact host, depth <=2, <=25 pages) ---
  const visited = new Set();
  const queue = [{ url: startUrl.toString(), depth: 0 }];
  // Phase 2B seeds (HAR/OpenAPI): re-sanitised here even though the
  // parsers already stripped credentials — sensitive query params are
  // removed, and only exact-host, scope-allowed seeds are queued.
  // Dropped seeds are counted in coverage, never fetched.
  const seedStats = { supplied: 0, queued: 0, dropped: 0, sources: {} };
  const seedUrls = [];
  for (const seed of (opts.seeds || []).slice(0, 50)) {
    seedStats.supplied++;
    const rawSeedUrl = typeof seed === "string" ? seed : seed?.url;
    const source = (typeof seed === "object" && seed?.source) || "seed";
    seedStats.sources[source] = (seedStats.sources[source] || 0) + 1;
    let clean;
    try { clean = stripSensitiveParams(new URL(rawSeedUrl, startUrl).toString()).url; }
    catch { seedStats.dropped++; continue; }
    const seedHost = new URL(clean).hostname.toLowerCase().replace(/\.$/, "");
    if (seedHost !== host || !scopeDecider(clean).allowed) { seedStats.dropped++; continue; }
    seedStats.queued++;
    seedUrls.push(clean);
    queue.push({ url: clean, depth: 0 });
  }
  const paramMap = new Map();
  for (const seedUrl of seedUrls)
    for (const [k, v] of new URL(seedUrl).searchParams)
      if (!SENSITIVE_PARAM.test(k))
        paramMap.set(paramKey({ url: seedUrl, param: k }), { url: seedUrl, param: k, value: v, source: "seed" });
  for (const [k, v] of startUrl.searchParams)
    if (!SENSITIVE_PARAM.test(k))
      paramMap.set(paramKey({ url: startUrl.toString(), param: k }),
        { url: startUrl.toString(), param: k, value: v, source: "start-url" });
  let pages = 0, postForms = 0, getForms = 0;
  const crawlResponses = [];
  const discoveredForms = []; // {action, method, inputs, pageUrl}
  const discoveredScripts = new Set();
  // Structured planner signals extracted by code during crawl. Raw page
  // text is never handed to the planner (prompt-injection contract).
  const reflectedParams = new Set();
  const tech = { php: false, wordpress: false, gitHint: false };
  while (queue.length && pages < limits.maxCrawlPages && !state.stopped) {
    const { url, depth } = queue.shift();
    const norm = url.replace(/\/$/, "") || url;
    if (visited.has(norm)) continue;
    visited.add(norm);
    const res = await request(url);
    if (!res) break;
    if (res.denied || res.error) continue;
    pages++;
    crawlResponses.push(res);
    {
      const server = `${res.headers?.get?.("server") || ""} ${res.headers?.get?.("x-powered-by") || ""}`.toLowerCase();
      const bodyText = String(res.body || "");
      if (/php/.test(server) || /\.php\b/i.test(res.url)) tech.php = true;
      if (/wp-content|wp-includes|wordpress/i.test(bodyText)) tech.wordpress = true;
      if (/\.git\//.test(bodyText)) tech.gitHint = true;
      try {
        for (const [k, v] of new URL(res.url).searchParams)
          if (v && v.length >= 3 && bodyText.includes(v))
            reflectedParams.add(`${new URL(res.url).pathname}|${k}`);
      } catch {}
    }
    if (!/html/i.test(res.contentType || "") && !/<html|<!doctype/i.test(res.body || "")) continue;
    const { urls, params, forms } = extractLinksAndForms(res.body, res.url, host);
    for (const f of forms) {
      (f.method === "get" ? getForms++ : postForms++);
      discoveredForms.push({ ...f, pageUrl: res.url });
    }
    for (const m of String(res.body || "").matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi)) {
      try {
        const su = new URL(m[1], res.url);
        if (su.hostname.toLowerCase().replace(/\.$/, "") === host)
          discoveredScripts.add(su.toString());
      } catch {}
    }
    for (const p of params) if (!paramMap.has(paramKey(p))) paramMap.set(paramKey(p), p);
    if (depth < limits.maxCrawlDepth)
      for (const u of urls) if (!visited.has(u.replace(/\/$/, ""))) queue.push({ url: u, depth: depth + 1 });
  }
  const allParams = [...paramMap.values()];
  coverage.push(`Crawl: ${pages} page(s) on exact host ${host} (depth <=${limits.maxCrawlDepth}, cap ${limits.maxCrawlPages}); ${allParams.length} unique parameter instance(s), ${getForms} GET form(s), ${postForms} POST form(s) recorded but never submitted.`);
  if (queue.length) coverage.push(`Crawl truncated: ${queue.length} discovered URL(s) not visited (page/budget cap).`);
  if (seedStats.supplied)
    coverage.push(`Seeds: ${seedStats.supplied} supplied (${Object.entries(seedStats.sources).map(([k, v]) => `${k} ${v}`).join(", ")}), ` +
      `${seedStats.queued} queued as crawl seeds, ${seedStats.dropped} dropped (off-host, scope-denied or invalid — never fetched). ` +
      `Seed URLs were stripped of credential query parameters; HAR header values and POST bodies never reach the engine.`);
  for (const err of idorPairErrors) coverage.push(`IDOR pair skipped: ${err}`);

  // --- candidate check-instances (slice 6 planner input) ---
  // Candidates carry ONLY structured signals; no raw page text reaches
  // the planner, so instruction-like page content cannot steer it.
  addTrace({ action: "crawl", target: startUrl.pathname, outcome: "done",
    reasons: [`${pages} page(s), ${allParams.length} parameter instance(s)`] });
  const caps = {
    xss: limits.maxXssParams, sqli: limits.maxSqliParams,
    redirect: limits.maxRedirectParams, exposed: EXPOSED_PATHS.length,
    idor: limits.maxIdorObjects, graphql: 1, corsDeep: 1, rateLimit: 1,
    storedXss: limits.maxStoredXssSubmissions, domXss: limits.maxDomXssBundles,
    authHardening: 1, apiFuzz: 1, blindSsrf: limits.maxBlindSsrfParams,
    authFlow: 1, workflow: 1, race: 1, graphqlDeep: 1,
    upload: 1, ssti: limits.maxSstiParams, xxe: 1,
    cache: 1, websocket: 1, authCrawl: 1, authzMatrix: 1,
  };
  const candidates = [];
  let candIndex = 0;
  for (const p of allParams) {
    const pathname = new URL(p.url).pathname;
    const signals = {
      reflectedValue: reflectedParams.has(paramKey(p)),
      formType: p.source,
      phpPath: /\.php$/i.test(pathname),
      techPhp: tech.php, techWordpress: tech.wordpress, gitHint: tech.gitHint,
      wpHint: tech.wordpress,
      numericValue: /^\d+$/.test(p.value || ""),
    };
    if (REDIRECT_PARAMS.has(p.param.toLowerCase())) {
      candidates.push({ type: "redirect", url: p.url, param: p.param, value: p.value,
        path: pathname, paramKey: paramKey(p), index: candIndex++, signals });
    } else {
      candidates.push({ type: "xss", url: p.url, param: p.param, value: p.value,
        path: pathname, paramKey: paramKey(p), index: candIndex++, signals });
      candidates.push({ type: "sqli", url: p.url, param: p.param, value: p.value,
        path: pathname, paramKey: paramKey(p), index: candIndex++, signals });
    }
  }
  for (const spec of EXPOSED_PATHS) {
    candidates.push({ type: "exposed", url: new URL(spec.path, startUrl).toString(),
      path: spec.path, spec, index: candIndex++,
      signals: { exposedPath: spec.path, techPhp: tech.php, techWordpress: tech.wordpress,
        wpHint: tech.wordpress, gitHint: tech.gitHint, phpPath: /\.php/i.test(spec.path) } });
  }
  // Phase 2B candidates (opt-in; structured signals only, as always).
  const advanced = {
    seeds: seedStats,
    auth: { aHeaderNames: authHeaderNames(authA), bHeaderNames: authHeaderNames(authB), stored: false },
    checks: { idor: wantIdor, graphql: wantGraphql, corsDeep: wantCorsDeep, rateLimit: wantRateLimit,
      storedXss: wantStoredXss, storedXssPost: wantStoredXssPost, domXss: wantDomXss,
      authHardening: wantAuthHardening, logoutInvalidation: wantLogoutCheck,
      apiFuzz: wantApiFuzz, massAssignmentPost: wantMassAssignmentPost, blindSsrf: wantBlindSsrf,
      authFlow: wantAuthFlow, workflow: wantWorkflow, race: wantRace,
      graphqlDeep: wantGraphqlDeep, upload: wantUpload, ssti: wantSsti,
      xxe: wantXxe, cache: wantCache, websocket: wantWebsocket,
      authCrawl: wantAuthCrawl, authzMatrix: wantAuthzMatrix },
    idor: [], graphql: null, corsDeep: null, rateLimit: null,
    storedXss: [], domXss: [], authHardening: null, apiFuzz: [], blindSsrf: [],
    authFlow: null, workflow: null, race: null, graphqlDeep: null,
    upload: null, ssti: [], xxe: null, cache: null, websocket: null,
    authCrawl: null, authzMatrix: null,
  };
  if (wantIdor) {
    const flowCanSupply = wantAuthFlow && authFlowAccounts.length >= 2;
    if ((!Object.keys(authA).length || !Object.keys(authB).length) && !flowCanSupply) {
      coverage.push("IDOR differential not run: both Account A and Account B test-account header sets are required (memory-only, never stored), or Phase 4B auth flow with two test accounts.");
      advanced.checks.idor = false;
    } else {
      for (const pair of idorPairs)
        candidates.push({ type: "idor", url: pair.aUrl, bUrl: pair.bUrl,
          path: new URL(pair.aUrl).pathname, index: candIndex++,
          signals: { userSuppliedPair: true } });
    }
  }
  const graphqlDetectedUrl = [...seedUrls, ...crawlResponses.map((r) => r.url)]
    .find((u) => /graphql/i.test(new URL(u).pathname)) || null;
  if (wantGraphql) {
    const gqlUrl = opts.graphqlUrl
      ? new URL(opts.graphqlUrl, startUrl).toString()
      : graphqlDetectedUrl || new URL("/graphql", startUrl).toString();
    candidates.push({ type: "graphql", url: gqlUrl, path: new URL(gqlUrl).pathname,
      index: candIndex++, signals: { graphqlDetected: Boolean(graphqlDetectedUrl || opts.graphqlUrl) } });
  }
  if (wantGraphqlDeep) {
    const rawDeep = (opts.graphqlDeep && typeof opts.graphqlDeep === "object")
      ? opts.graphqlDeep : {};
    const deepUrl = rawDeep.url
      ? new URL(rawDeep.url, startUrl).toString()
      : opts.graphqlUrl
        ? new URL(opts.graphqlUrl, startUrl).toString()
        : graphqlDetectedUrl || new URL("/graphql", startUrl).toString();
    const validated = validateGraphqlDeepConfig(
      { ...rawDeep, url: deepUrl }, { baseUrl: startUrl.toString() });
    if (!validated.ok) {
      coverage.push(`GraphQL deep check not run: config invalid — ${validated.errors.join(" ")}`);
      advanced.checks.graphqlDeep = false;
      advanced.graphqlDeep = { enabled: false, reason: "invalid-config",
        errors: validated.errors, valuesStored: false };
    } else {
      candidates.push({ type: "graphqlDeep", url: validated.config.url,
        config: validated.config, path: validated.config.path,
        index: candIndex++,
        signals: { graphqlDetected: Boolean(graphqlDetectedUrl || rawDeep.url || opts.graphqlUrl),
          sensitiveField: Boolean(validated.config.sensitiveField) } });
    }
  }
  if (wantCorsDeep) {
    const corsUrl = opts.corsUrl ? new URL(opts.corsUrl, startUrl).toString() : startUrl.toString();
    candidates.push({ type: "corsDeep", url: corsUrl, path: new URL(corsUrl).pathname,
      index: candIndex++, signals: {} });
  }
  if (wantRateLimit) {
    const rlUrl = opts.rateLimitUrl ? new URL(opts.rateLimitUrl, startUrl).toString() : startUrl.toString();
    candidates.push({ type: "rateLimit", url: rlUrl, path: new URL(rlUrl).pathname,
      index: candIndex++, signals: {} });
  }
  // --- Phase 3B candidates (all opt-in; structured signals only) ---
  if (wantStoredXss) {
    const cfg = opts.storedXss || {};
    if (cfg.submitUrl) {
      const submitUrl = new URL(cfg.submitUrl, startUrl).toString();
      const method = String(cfg.method || "GET").toUpperCase();
      if (method === "POST" && !wantStoredXssPost) {
        coverage.push("Stored-XSS check not run: POST submission requires the separate storedXssPost opt-in (state-changing).");
        advanced.checks.storedXss = false;
      } else {
        candidates.push({ type: "storedXss", url: submitUrl,
          listingUrl: cfg.listingUrl ? new URL(cfg.listingUrl, startUrl).toString() : submitUrl,
          param: cfg.param || "comment", method,
          path: new URL(submitUrl).pathname, index: candIndex++,
          signals: { userSupplied: true } });
      }
    } else {
      // Discover comment-like forms from the crawl. GET forms always;
      // POST forms only with the separate POST opt-in.
      const TEXT_INPUT = /^(comment|message|name|title|text|body|review|feedback|note|description)$/i;
      let added = 0;
      for (const form of discoveredForms) {
        if (added >= limits.maxStoredXssSubmissions) break;
        const input = form.inputs.find((i) => TEXT_INPUT.test(i) && !SENSITIVE_PARAM.test(i));
        if (!input) continue;
        if (form.method === "post" && !wantStoredXssPost) continue;
        if (!["get", "post"].includes(form.method)) continue;
        candidates.push({ type: "storedXss", url: form.action,
          listingUrl: form.pageUrl, param: input,
          method: form.method.toUpperCase(),
          path: new URL(form.action).pathname, index: candIndex++,
          signals: { userSupplied: false } });
        added++;
      }
      if (!added) {
        coverage.push("Stored-XSS check not run: no user-supplied submit URL and no comment-like form discovered in crawl" +
          (wantStoredXssPost ? "." : " (POST forms need the separate storedXssPost opt-in)."));
        advanced.checks.storedXss = false;
      }
    }
  }
  if (wantDomXss) {
    const scripts = [...discoveredScripts].slice(0, limits.maxDomXssBundles);
    if (!scripts.length) {
      coverage.push("DOM XSS static analysis not run: no same-host script bundles discovered in crawl.");
      advanced.checks.domXss = false;
    }
    for (const scriptUrl of scripts)
      candidates.push({ type: "domXss", url: scriptUrl,
        path: new URL(scriptUrl).pathname, index: candIndex++, signals: {} });
  }
  if (wantAuthHardening || wantLogoutCheck) {
    const protectedUrl = opts.protectedUrl
      ? new URL(opts.protectedUrl, startUrl).toString() : startUrl.toString();
    candidates.push({ type: "authHardening", url: protectedUrl,
      logoutUrl: opts.logoutUrl ? new URL(opts.logoutUrl, startUrl).toString() : null,
      path: new URL(protectedUrl).pathname, index: candIndex++,
      signals: { logoutSupplied: Boolean(opts.logoutUrl && wantLogoutCheck) } });
  }
  if (wantApiFuzz) {
    const plan = buildApiFuzzPlan({
      operations: Array.isArray(opts.apiOperations) ? opts.apiOperations : [],
      seedUrls,
      massAssignmentUrl: opts.massAssignmentUrl
        ? new URL(opts.massAssignmentUrl, startUrl).toString() : null,
      massAssignmentPost: wantMassAssignmentPost,
    });
    if (!plan.length) {
      coverage.push("API fuzzing not run: no OpenAPI operations or seed URLs to derive probes from" +
        (opts.massAssignmentUrl && !wantMassAssignmentPost
          ? "; mass-assignment POST needs its separate opt-in." : "."));
      advanced.checks.apiFuzz = false;
    } else {
      candidates.push({ type: "apiFuzz", url: plan[0].url, plan,
        path: plan[0].path, index: candIndex++,
        signals: { fromOpenApi: (opts.apiOperations || []).length > 0 } });
    }
  }
  if (wantBlindSsrf) {
    if (!opts.canary || typeof opts.canary.create !== "function") {
      coverage.push("Blind-SSRF canary check not run: no canary service configured on this deployment (needs BFC_CANARY_SECRET + DATABASE_URL, or a runner --canary-base).");
      advanced.checks.blindSsrf = false;
    } else {
      const URL_PARAM = /^(url|callback|webhook|image|img|fetch|src|endpoint|proxy|feed|import|avatar|picture|link|uri|href|target_url|image_url|file_url)$/i;
      const urlParams = allParams.filter((p) => URL_PARAM.test(p.param));
      if (!urlParams.length) {
        coverage.push("Blind-SSRF canary check not run: no URL-like parameters (url/callback/webhook/image/fetch/…) discovered.");
        advanced.checks.blindSsrf = false;
      }
      for (const p of urlParams.slice(0, limits.maxBlindSsrfParams))
        candidates.push({ type: "blindSsrf", url: p.url, param: p.param,
          path: new URL(p.url).pathname, index: candIndex++, signals: {} });
    }
  }
  // --- Phase 4B auth-flow candidate (opt-in; credentials memory-only) ---
  if (wantAuthFlow) {
    if (!authFlowAccounts.length) {
      coverage.push("Auth flow not run: no test-account credentials supplied " +
        "(runner: BFC_TEST_USER_A/BFC_TEST_PASS_A env; hosted: per-request fields). " +
        "Credentials are memory-only and never stored.");
      advanced.checks.authFlow = false;
      advanced.authFlow = { enabled: false, reason: "no-credentials-supplied",
        credentialsStored: false };
    } else {
      const discoveredLoginPage = discoveredForms
        .find((f) => f.inputs.some((i) => i.toLowerCase() === "password"))?.pageUrl;
      const loginUrl = authFlowOpt.loginUrl
        ? new URL(authFlowOpt.loginUrl, startUrl).toString()
        : discoveredLoginPage || startUrl.toString();
      candidates.push({ type: "authFlow", url: loginUrl,
        loginUrl,
        protectedUrl: authFlowOpt.protectedUrl
          ? new URL(authFlowOpt.protectedUrl, startUrl).toString()
          : (opts.protectedUrl ? new URL(opts.protectedUrl, startUrl).toString() : null),
        transferUrl: authFlowOpt.transferUrl
          ? new URL(authFlowOpt.transferUrl, startUrl).toString() : null,
        path: new URL(loginUrl).pathname, index: candIndex++,
        signals: { twoAccounts: authFlowAccounts.length >= 2,
          transferSupplied: Boolean(authFlowOpt.transferUrl) } });
    }
  }
  // --- Phase 5A workflow candidate (opt-in; user-designated steps) ---
  // Candidate URL is the (already scope-allowed) start URL: step URLs
  // are scope-pre-checked inside runWorkflow, where the exact-URL
  // denylist exception for designated steps lives. Any other scope
  // denial there means zero workflow requests.
  if (wantWorkflow) {
    if (opts.workflow === undefined || opts.workflow === null || opts.workflow === "") {
      coverage.push("Workflow check not run: no workflow definition supplied " +
        "(hosted: workflow JSON in Advanced; runner: --workflow <file>).");
      advanced.checks.workflow = false;
      advanced.workflow = { enabled: false, reason: "no-definition-supplied",
        valuesStored: false };
    } else {
      const validated = validateWorkflowDefinition(opts.workflow,
        { baseUrl: startUrl.toString() });
      if (!validated.ok) {
        coverage.push(`Workflow check not run: definition invalid — ${validated.errors.join(" ")}`);
        advanced.checks.workflow = false;
        advanced.workflow = { enabled: false, reason: "invalid-definition",
          errors: validated.errors, valuesStored: false };
      } else {
        candidates.push({ type: "workflow", url: startUrl.toString(),
          workflow: validated.workflow,
          path: validated.workflow.steps[0].path, index: candIndex++,
          signals: { steps: validated.workflow.steps.length,
            postSteps: validated.workflow.steps.some((s) => s.method === "POST"),
            orderInversion: validated.workflow.checks.orderInversion } });
      }
    }
  }
  // --- Phase 5B race candidate (opt-in; user-designated endpoint) ---
  // Candidate URL is the (already scope-allowed) start URL, like the
  // workflow candidate: the designated endpoint is scope-pre-checked
  // inside execRace, where the exact-URL denylist exception lives.
  // Any other scope denial there means zero race requests.
  if (wantRace) {
    if (opts.race === undefined || opts.race === null || opts.race === "") {
      coverage.push("Race-condition check not run: no designated endpoint supplied " +
        "(hosted: race fields in Advanced; runner: --race-url + --race-expected).");
      advanced.checks.race = false;
      advanced.race = { enabled: false, reason: "no-endpoint-supplied",
        valuesStored: false };
    } else {
      const validated = validateRaceConfig(opts.race,
        { baseUrl: startUrl.toString() });
      if (!validated.ok) {
        coverage.push(`Race-condition check not run: config invalid — ${validated.errors.join(" ")}`);
        advanced.checks.race = false;
        advanced.race = { enabled: false, reason: "invalid-config",
          errors: validated.errors, valuesStored: false };
      } else {
        candidates.push({ type: "race", url: startUrl.toString(),
          race: validated.race, path: validated.race.path,
          index: candIndex++,
          signals: { variant: validated.race.variant,
            count: validated.race.count,
            expectedMaxSuccess: validated.race.expectedMaxSuccess } });
      }
    }
  }

  // --- Phase 6A upload candidate (opt-in; designated endpoint) ---
  // Candidate URL is the scope-allowed start URL (workflow/race
  // shape): the designated endpoint is scope-pre-checked by the
  // request choke-point with the exact-URL denylist exception.
  if (wantUpload) {
    if (opts.upload === undefined || opts.upload === null || opts.upload === "") {
      coverage.push("Upload canary check not run: no designated upload endpoint supplied " +
        "(hosted: upload fields in Advanced; runner: --upload-url + --upload-field).");
      advanced.checks.upload = false;
      advanced.upload = { enabled: false, reason: "no-endpoint-supplied",
        contentStored: false };
    } else {
      const validated = validateUploadConfig(opts.upload,
        { baseUrl: startUrl.toString() });
      if (!validated.ok) {
        coverage.push(`Upload canary check not run: config invalid — ${validated.errors.join(" ")}`);
        advanced.checks.upload = false;
        advanced.upload = { enabled: false, reason: "invalid-config",
          errors: validated.errors, contentStored: false };
      } else {
        candidates.push({ type: "upload", url: startUrl.toString(),
          config: validated.config, path: validated.config.path,
          index: candIndex++,
          signals: { field: validated.config.field } });
      }
    }
  }
  // --- Phase 6A SSTI candidates (opt-in; designated or discovered) ---
  if (wantSsti) {
    const validated = validateSstiConfig(opts.ssti || {},
      { baseUrl: startUrl.toString() });
    if (!validated.ok) {
      coverage.push(`SSTI canary check not run: config invalid — ${validated.errors.join(" ")}`);
      advanced.checks.ssti = false;
    } else if (validated.config.designated) {
      candidates.push({ type: "ssti", url: validated.config.url,
        param: validated.config.param, path: validated.config.path,
        paramKey: `${validated.config.path}|${validated.config.param}`,
        index: candIndex++, signals: { userSupplied: true } });
    } else {
      const sstiParams = allParams
        .filter((p) => !REDIRECT_PARAMS.has(p.param.toLowerCase()))
        .slice(0, limits.maxSstiParams);
      if (!sstiParams.length) {
        coverage.push("SSTI canary check not run: no designated param and no non-redirect parameters discovered in crawl.");
        advanced.checks.ssti = false;
      }
      for (const p of sstiParams)
        candidates.push({ type: "ssti", url: p.url, param: p.param,
          path: new URL(p.url).pathname, paramKey: paramKey(p),
          index: candIndex++,
          signals: { userSupplied: false,
            reflectedValue: reflectedParams.has(paramKey(p)) } });
    }
  }
  // --- Phase 6A XXE candidate (opt-in; designated XML endpoint) ---
  if (wantXxe) {
    if (opts.xxe === undefined || opts.xxe === null || opts.xxe === "") {
      coverage.push("XXE canary check not run: no designated XML endpoint supplied " +
        "(hosted: XXE fields in Advanced; runner: --xxe-url).");
      advanced.checks.xxe = false;
      advanced.xxe = { enabled: false, reason: "no-endpoint-supplied",
        bodiesStored: false };
    } else {
      const validated = validateXxeConfig(opts.xxe,
        { baseUrl: startUrl.toString() });
      if (!validated.ok) {
        coverage.push(`XXE canary check not run: config invalid — ${validated.errors.join(" ")}`);
        advanced.checks.xxe = false;
        advanced.xxe = { enabled: false, reason: "invalid-config",
          errors: validated.errors, bodiesStored: false };
      } else {
        candidates.push({ type: "xxe", url: startUrl.toString(),
          config: validated.config, path: validated.config.path,
          index: candIndex++,
          signals: { externalCanary: Boolean(validated.config.externalCanary &&
            opts.canary && typeof opts.canary.create === "function") } });
      }
    }
  }
  // --- Phase 6B cache candidate (opt-in; designated URL) ---
  // Candidate URL is the scope-allowed start URL (upload shape):
  // the designated URL is scope-checked per request at the
  // choke-point, with the exact-URL denylist exception for the
  // designated URL + its bfc_cb buster variants only.
  if (wantCache) {
    if (opts.cache === undefined || opts.cache === null || opts.cache === "") {
      coverage.push("Cache check not run: no designated URL supplied " +
        "(hosted: cache fields in Advanced; runner: --cache-url).");
      advanced.checks.cache = false;
      advanced.cache = { enabled: false, reason: "no-endpoint-supplied",
        valuesStored: false };
    } else {
      const validated = validateCacheConfig(opts.cache,
        { baseUrl: startUrl.toString() });
      if (!validated.ok) {
        coverage.push(`Cache check not run: config invalid — ${validated.errors.join(" ")}`);
        advanced.checks.cache = false;
        advanced.cache = { enabled: false, reason: "invalid-config",
          errors: validated.errors, valuesStored: false };
      } else {
        candidates.push({ type: "cache", url: startUrl.toString(),
          config: validated.config, path: validated.config.path,
          index: candIndex++,
          signals: { authenticated: validated.config.authenticated,
            headers: validated.config.headers.length } });
      }
    }
  }
  // --- Phase 6B WebSocket candidate (opt-in; designated endpoint) ---
  if (wantWebsocket) {
    if (opts.websocket === undefined || opts.websocket === null || opts.websocket === "") {
      coverage.push("WebSocket check not run: no designated endpoint supplied " +
        "(hosted: WebSocket fields in Advanced; runner: --websocket-url).");
      advanced.checks.websocket = false;
      advanced.websocket = { enabled: false, reason: "no-endpoint-supplied",
        valuesStored: false };
    } else {
      const validated = validateWsConfig(opts.websocket,
        { baseUrl: startUrl.toString() });
      if (!validated.ok) {
        coverage.push(`WebSocket check not run: config invalid — ${validated.errors.join(" ")}`);
        advanced.checks.websocket = false;
        advanced.websocket = { enabled: false, reason: "invalid-config",
          errors: validated.errors, valuesStored: false };
      } else {
        candidates.push({ type: "websocket", url: startUrl.toString(),
          config: validated.config, path: validated.config.path,
          index: candIndex++,
          signals: { authExpected: validated.config.authExpected,
            fullMode: typeof opts.wsConnect === "function" } });
      }
    }
  }
  // --- Phase 7A candidates (opt-in; need authenticated identity) ---
  if (wantAuthCrawl)
    candidates.push({ type: "authCrawl", url: startUrl.toString(),
      path: startUrl.pathname, index: candIndex++,
      signals: { authFlow: wantAuthFlow } });
  if (wantAuthzMatrix)
    candidates.push({ type: "authzMatrix", url: startUrl.toString(),
      path: startUrl.pathname, index: candIndex++,
      signals: { idorPairs: idorPairs.length } });
  // Single-finding retest (Phase 7A): keep only the mapped check type.
  const scopedCandidates = retestType
    ? candidates.filter((c) => c.type === retestType)
    : candidates;
  if (opts.retest?.checkId)
    coverage.push(`Retest mode: single check "${opts.retest.checkId}" mapped to "${retestType || "unknown"}"; ` +
      `${scopedCandidates.length} candidate instance(s) kept, all other checks skipped. Crawl still ran for surface.`);
  // Every proposal is scope-filtered before execution (both planners);
  // the request choke-point re-checks again per request/redirect.
  const { kept, dropped } = filterByScope(scopedCandidates, opts.verification || null, scopeDecider);
  if (dropped.length) {
    coverage.push(`Planner: ${dropped.length} proposed check-instance(s) dropped by the scope gate before execution; none were fetched.`);
    for (const d of dropped)
      policyLog.record({ check: d.type, target: d.path, decision: "deny",
        reason: "proposal dropped by scope gate before execution" });
  }

  const stats = {
    xss: { tested: 0, clean: 0 }, sqli: { tested: 0, clean: 0 },
    redirect: { tested: 0, clean: 0 }, exposed: { tested: 0, clean: 0 },
    idor: { tested: 0, clean: 0 }, graphql: { tested: 0, clean: 0 },
    corsDeep: { tested: 0, clean: 0 }, rateLimit: { tested: 0, clean: 0 },
    storedXss: { tested: 0, clean: 0 }, domXss: { tested: 0, clean: 0 },
    authHardening: { tested: 0, clean: 0 }, apiFuzz: { tested: 0, clean: 0 },
    blindSsrf: { tested: 0, clean: 0 }, authFlow: { tested: 0, clean: 0 },
    workflow: { tested: 0, clean: 0 }, race: { tested: 0, clean: 0 },
    graphqlDeep: { tested: 0, clean: 0 },
    upload: { tested: 0, clean: 0 }, ssti: { tested: 0, clean: 0 },
    xxe: { tested: 0, clean: 0 }, cache: { tested: 0, clean: 0 },
    websocket: { tested: 0, clean: 0 },
    authCrawl: { tested: 0, clean: 0 }, authzMatrix: { tested: 0, clean: 0 },
  };
  const executedCounts = { xss: 0, sqli: 0, redirect: 0, exposed: 0, idor: 0, graphql: 0, corsDeep: 0, rateLimit: 0,
    storedXss: 0, domXss: 0, authHardening: 0, apiFuzz: 0, blindSsrf: 0, authFlow: 0, workflow: 0, race: 0, graphqlDeep: 0, upload: 0, ssti: 0, xxe: 0, cache: 0, websocket: 0, authCrawl: 0, authzMatrix: 0 };
  const canaryUrl = "https://example.org/bfc-canary";

  const shared = { authFlowExecuted: false, exposedBaseline: undefined };
  const executors = createExecutors({
    opts, limits, scopeDecider, identificationHeaders, fetcher, deadline,
    host, startUrl, authA, authB, authFlowAccounts,
    wantStoredXssPost, wantAuthHardening, wantLogoutCheck,
    wantMassAssignmentPost, state, findings, negatives, coverage,
    addTrace, pushFinding, request, withParam, crawlResponses,
    discoveredForms, advanced, stats, shared, canaryUrl, seedUrls, idorPairs,
  });
  const targetLabel = (c) => c.param ? `${c.path}?${c.param}=` : c.path;
  // Baseline estimate: crawl requests + expected cost of the baseline
  // plan's candidate set + soft-404 baseline fetch.
  const baselineCandidates = baselinePlan(kept, caps);
  const baselineEstimate = state.requests +
    baselineCandidates.reduce((n, c) => n + (CHECK_COST[c.type] ?? 1), 0) +
    (baselineCandidates.some((c) => c.type === "exposed") ? 1 : 0);
  let earlyStop = null;
  const outcomes = {};
  const runExecutor = async (c) => {
    currentCheck = c.type;
    policyLog.record({ check: c.type, target: c.path, decision: "allow",
      reason: "scope gate allowed exact host + path at proposal and per-request" });
    const outcome = await executors[c.type](c);
    currentCheck = "crawl";
    outcomes[c.type] = outcomes[c.type] || {};
    outcomes[c.type][outcome] = (outcomes[c.type][outcome] || 0) + 1;
    return outcome;
  };

  if (plannerMode === "baseline") {
    for (const c of baselineCandidates) {
      if (state.stopped) break;
      executedCounts[c.type]++;
      const outcome = await runExecutor(c);
      addTrace({ action: c.type, target: targetLabel(c), outcome,
        reasons: ["fixed-order:baseline"] });
    }
  } else {
    const bandit = newBandit();
    const remaining = [...kept];
    while (remaining.length && !state.stopped) {
      const { pick, scored, reason, bestEv } = agentPick(remaining, bandit, executedCounts, caps);
      if (!pick) {
        earlyStop = reason === "expected-value-below-threshold"
          ? `best remaining expected value ${bestEv} findings/request is below the pre-registered threshold`
          : "all remaining candidates exhausted their per-type caps";
        addTrace({ action: "stop", target: `${remaining.length} candidate(s) not run`,
          outcome: "early-stop", score: bestEv, reasons: [reason] });
        break;
      }
      // Dependency: auth-dependent checks run after the auth-flow
      // candidate (captured sessions feed IDOR/auth checks), whatever
      // order the agent proposed. Baseline order already puts it first.
      const AUTH_DEPENDENT = new Set(["idor", "authCrawl", "authzMatrix", "graphql", "graphqlDeep", "storedXss",
        "authHardening", "apiFuzz", "blindSsrf", "workflow", "race",
        "upload", "ssti", "xxe", "cache", "websocket"]);
      if (AUTH_DEPENDENT.has(pick.type) && !shared.authFlowExecuted) {
        const depIndex = remaining.findIndex((c) => c.type === "authFlow");
        if (depIndex >= 0) {
          const [dep] = remaining.splice(depIndex, 1);
          executedCounts[dep.type]++;
          const depOutcome = await runExecutor(dep);
          if (depOutcome !== "skipped") banditUpdate(bandit, dep, depOutcome);
          addTrace({ action: dep.type, target: targetLabel(dep),
            outcome: depOutcome, reasons: ["dependency:before-auth-dependent-check"] });
        }
      }
      remaining.splice(remaining.indexOf(pick), 1);
      executedCounts[pick.type]++;
      const outcome = await runExecutor(pick);
      if (outcome !== "skipped") banditUpdate(bandit, pick, outcome);
      addTrace({ action: pick.type, target: targetLabel(pick), outcome,
        score: scored.expectedValue, prior: scored.prior,
        reasons: scored.reasons.length ? scored.reasons : ["base-prior"] });
    }
  }

  buildCoverageLines({ coverage, stats, limits, kept, EXPOSED_PATHS,
    advanced, idorPairs, plannerMode, PLANNER_VERSION, earlyStop,
    BASELINE_ORDER, wantGraphql, wantGraphqlDeep, wantCorsDeep,
    wantRateLimit, wantStoredXss, wantStoredXssPost, wantDomXss,
    wantAuthHardening, wantLogoutCheck, wantApiFuzz,
    wantMassAssignmentPost, wantAuthFlow, wantWorkflow, wantRace,
    wantUpload, wantSsti, wantXxe, wantCache, wantWebsocket,
    wantAuthCrawl, wantAuthzMatrix, wantBlindSsrf, opts });

  // --- misc: directory listing + verbose errors from crawl (zero requests) ---
  let listingClean = 0, errorClean = 0;
  for (const res of crawlResponses) {
    if (directoryListing(res.body)) {
      pushFinding(finding({
        checkId: "tier2.dirlist", title: "Directory listing exposed", cwe: "CWE-548",
        severity: "medium", confidence: "probable", url: res.url,
        evidence: `GET ${res.url} returned an auto-generated "Index of" listing (HTTP ${res.status}).`,
        impact: "File inventory disclosure can reveal backups, configs and unlinked endpoints.",
        remediation: "Disable autoindex/directory listing on the web server.",
        bountyEligibility: "eligible-if-confirmed",
      }));
    } else listingClean++;
    const ve = verboseError(res.body);
    if (ve && res.status >= 400) {
      pushFinding(finding({
        checkId: "tier2.verbose-error", title: "Verbose error page leaks internals", cwe: "CWE-209",
        severity: "low", confidence: "probable", url: res.url,
        evidence: `HTTP ${res.status} response contains error detail signature "${ve}".`,
        impact: "Stack traces disclose framework versions, file paths and query structure that aid targeted attacks.",
        remediation: "Return generic error pages in production; log details server-side only.",
        bountyEligibility: "usually-out-of-scope",
      }));
    } else errorClean++;
  }
  if (listingClean) negatives.push(`Directory listing: none on ${listingClean} crawled page(s).`);
  if (errorClean) negatives.push(`Verbose errors: none observed on ${errorClean} crawled page(s).`);
  addTrace({ action: "misc", target: `${pages} crawled page(s)`, outcome: "done",
    reasons: ["directory-listing + verbose-error from crawl responses (no extra requests)"] });

  if (state.stopped) coverage.push(`Run stopped early: ${state.stopped}. Results are partial.`);
  if (state.scopeDenials) coverage.push(`Scope gate denied ${state.scopeDenials} in-run request(s) (redirects/paths leaving the verified scope); those were not fetched.`);
  coverage.push(opts.scopeInfo?.type === "program"
    ? "Limits: GET only except documented opt-in POSTs (fixed read-only GraphQL introspection; stored-XSS form submission and mass-assignment probe behind separate opt-ins; form-login POST with supplied test accounts behind the auth-flow opt-in, <=3 attempts, MFA/CAPTCHA/lockout stop; POST steps inside a user-designated workflow behind the workflow opt-in, <=8 steps/<=30 requests, safe test data only; one user-designated race endpoint behind the race opt-in, <=20 parallel identical requests/burst, <=2 bursts, stated expected-success limit, safe test coupon/account only; GraphQL deep probes behind their opt-in, read-only __typename shapes + one designated sensitive-field read, <=12 requests, no real mutation; upload canaries behind their opt-in, <=4 harmless marker files to one designated endpoint, no code uploaded; XXE canaries behind their opt-in, <=2 XML POSTs to one designated endpoint, single internal entity + optional signed-canary external entity; cache canaries behind their opt-in, <=10 GETs to one designated URL each under a unique bfc_cb cache-buster; WebSocket probes behind their opt-in, <=6 handshake/echo probes to one designated endpoint, hosted handshake-only); no JavaScript execution; test-account auth headers (if supplied) are memory-only and never stored. Self-hosted runner under attested program scope; curated Nuclei candidates, if requested, are listed separately and are never confirmed. Clean means no findings from these checks, never \"secure\"."
    : "Limits: GET only except documented opt-in POSTs (fixed read-only GraphQL introspection; stored-XSS form submission and mass-assignment probe behind separate opt-ins; form-login POST with supplied test accounts behind the auth-flow opt-in, <=3 attempts, MFA/CAPTCHA/lockout stop; POST steps inside a user-designated workflow behind the workflow opt-in, <=8 steps/<=30 requests, safe test data only; one user-designated race endpoint behind the race opt-in, <=20 parallel identical requests/burst, <=2 bursts, stated expected-success limit, safe test coupon/account only; GraphQL deep probes behind their opt-in, read-only __typename shapes + one designated sensitive-field read, <=12 requests, no real mutation; upload canaries behind their opt-in, <=4 harmless marker files to one designated endpoint, no code uploaded; XXE canaries behind their opt-in, <=2 XML POSTs to one designated endpoint, single internal entity + optional signed-canary external entity; cache canaries behind their opt-in, <=10 GETs to one designated URL each under a unique bfc_cb cache-buster; WebSocket probes behind their opt-in, <=6 handshake probes to one designated endpoint, handshake-only hosted); no JavaScript execution, no Nuclei templates in the hosted engine (curated Nuclei ships in the self-hosted runner, slice 8); test-account auth headers (if supplied) are memory-only and never stored. Clean means no findings from these checks, never \"secure\".");

  // Slice 5 ML triage: probability + reorder within confidence class only
  // (active mode); never creates/deletes/severity-changes findings.
  const rankedFindings = applyTriage(findings);
  const triage = triageNote();
  if (triage) coverage.push(triage);
  const summary = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of rankedFindings) summary[f.severity] = (summary[f.severity] || 0) + 1;
  const report = {
    id: randomBytes(12).toString("hex"),
    tier: 2,
    rulesetVersion: TIER2_RULESET,
    startedAt,
    finishedAt: new Date().toISOString(),
    target: { input: rawUrl, host, startUrl: startUrl.toString() },
    scope: opts.scopeInfo || { type: "ownership-verified" },
    findings: rankedFindings,
    triage,
    negatives,
    coverage,
    summary,
    requestsUsed: state.requests,
    requestBudget: limits.maxRequests,
    crawl: { pages, paramsFound: allParams.length, getForms, postForms },
    scopeSnapshot: buildScopeSnapshot({
      host, startPath: startUrl.pathname, scopeInfo: opts.scopeInfo || null,
      verification: opts.verification || null,
      categories: advanced.checks, limits, startedAt,
      rulesetVersion: TIER2_RULESET,
      auth: {
        method: wantAuthFlow && (Object.keys(authA).length || Object.keys(authB).length)
          ? "headers+auth-flow" : wantAuthFlow ? "auth-flow"
          : (Object.keys(authA).length || Object.keys(authB).length) ? "headers" : "none",
        aHeaderNames: authHeaderNames(authA), bHeaderNames: authHeaderNames(authB),
        accounts: authFlowAccounts.length,
      },
    }),
    policyLog: policyLog.summary(),
    replay: replayCorpus.summary(),
    coverageLedger: buildCoverageLedger({
      crawl: { pages, paramsFound: allParams.length, getForms, postForms,
        truncatedUrls: queue.length },
      candidates: scopedCandidates, outcomes, stats,
      checksOpt: advanced.checks, advanced,
      dropped: dropped.length, stoppedEarly: state.stopped,
      scopeDenials: state.scopeDenials,
      requestsUsed: state.requests, requestBudget: limits.maxRequests,
      authCrawl: advanced.authCrawl?.enabled ? advanced.authCrawl : null,
      authzMatrix: advanced.authzMatrix?.enabled ? advanced.authzMatrix : null,
      replay: replayCorpus.summary(),
    }),
    ...(opts.retest?.checkId ? { retest: { checkId: opts.retest.checkId, type: retestType } } : {}),
    advanced,
    stoppedEarly: state.stopped,
    planner: {
      mode: plannerMode,
      version: PLANNER_VERSION,
      defaultMode: plannerGate()?.agentIsDefault ? "agent" : "baseline",
      trace,
      earlyStop,
      firstConfirmedAtRequest: state.firstConfirmedAtRequest,
      baselineEstimateRequests: baselineEstimate,
      requestsSavedVsBaselineEstimate: baselineEstimate - state.requests,
      scopeDroppedProposals: dropped.length,
    },
  };
  await auditFn(host, "tier2.finish",
    `requests=${state.requests}/${limits.maxRequests} pages=${pages} params=${allParams.length} findings=${findings.length} planner=${plannerMode}${state.stopped ? ` stopped=${state.stopped}` : ""}`);
  return report;
}
