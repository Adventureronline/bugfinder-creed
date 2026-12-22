// Tier 2 active checks (slice 4): bounded crawl + safe proof checks that
// run ONLY behind the slice-3 scope gate. Every single request URL —
// including every redirect hop — is re-checked with decideScope() before
// it is fetched; a deny aborts that request, never "tries anyway".
//
// Hard budgets (not user-tunable upward): <=120 target requests, <=90s,
// GET only (documented opt-in exceptions: the fixed read-only GraphQL
// introspection POST (2B), stored-XSS form POST and mass-assignment
// POST (3B, each behind its own explicit opt-in), form-login POST
// with the user's own test accounts (4B, <=3 attempts total, never
// retried, MFA/CAPTCHA/lockout stop), and POST steps inside a
// user-designated multi-step workflow (5A, <=8 steps / <=30 workflow
// requests, safe test data only), and ONE user-designated race-
// condition burst (5B, <=20 parallel identical requests/burst,
// <=2 bursts, expected-success limit stated by the tester, safe
// test coupon/account only — the one deliberate exception to
// sequential spacing, inside the burst only), >=200ms between requests to
// the host (sequential fetching, so
// concurrency is 1, under the <=3 cap), 512KB streamed response cap,
// stop after 5 consecutive 5xx/network errors.
//
// Tier 3 techniques are absent: no brute force (login is one attempt
// per supplied test account, capped), no DoS, no exploitation, no data
// extraction, no auth/MFA/CAPTCHA bypass, no script-execution payloads,
// no time-based SQLi. State-changing POSTs exist only behind the
// documented opt-ins above.
import { createHash, randomBytes } from "node:crypto";
import { decideScope, denylistedSegment } from "./scope.js";
import { validateTargetUrl, resolveAndValidate } from "./policy.js";
import { finding, truncate } from "./checks.js";
import { readBodyCapped } from "./scan.js";
import { applyTriage, triageNote } from "./triage.js";
import {
  PLANNER_VERSION, BASELINE_ORDER, CHECK_COST, baselinePlan, agentPick,
  newBandit, banditUpdate, filterByScope, resolvePlanner, plannerGate,
} from "./planner.js";
import { stripSensitiveParams } from "./har.js";
import { parseAuthHeaders, authHeaderNames } from "./auth-headers.js";
import {
  MAX_IDOR_OBJECTS, validateIdorPair, summarizeResponse, bodySimilarity, idorDecision,
} from "./idor.js";
import {
  GRAPHQL_INTROSPECTION_QUERY, MAX_GRAPHQL_REQUESTS, graphqlDecision,
  MAX_CORS_DEEP_REQUESTS, corsOriginVariants, corsDeepDecision,
  MAX_RATE_LIMIT_REQUESTS, rateLimitDecision,
} from "./api-checks.js";
import { domXssFindings } from "./dom-xss.js";
import {
  cookieScopeFindings, logoutDecision, analyzeResetToken, resetTokenFinding,
} from "./auth-hardening.js";
import {
  MAX_API_FUZZ_REQUESTS, MASS_ASSIGNMENT_FIELD, buildApiFuzzPlan,
  typeConfusionDecision, massAssignmentDecision, methodTamperingDecision,
} from "./api-fuzz.js";
import {
  runAuthFlow, parseHtmlForms, normalizeAuthFlowAccounts,
  MAX_LOGIN_ATTEMPTS,
} from "./auth-flow.js";
import {
  validateWorkflowDefinition, runWorkflow,
  MAX_WORKFLOW_STEPS, MAX_WORKFLOW_REQUESTS,
} from "./workflow.js";
import {
  validateRaceConfig, runRace, raceFinding,
  MAX_RACE_COUNT, MAX_RACE_BURSTS, MAX_RACE_REQUESTS,
} from "./race.js";

export const TIER2_RULESET = "tier2-0.7.0";
export const TIER2_UA =
  "BugFinderCreed/0.2 Tier2 (+https://github.com/Adventureronline/bugfinder-creed; ownership-verified active checks)";
export const TIER2_LIMITS = {
  maxRequests: 120,
  maxDurationMs: 90_000,
  minIntervalMs: 200,
  maxBodyBytes: 512 * 1024,
  maxConsecutiveErrors: 5,
  maxCrawlPages: 25,
  maxCrawlDepth: 2,
  maxXssParams: 20,
  maxSqliParams: 10,
  maxRedirectParams: 10,
  requestTimeoutMs: 10_000,
  maxRedirects: 3,
  maxIdorObjects: MAX_IDOR_OBJECTS,
  maxGraphqlRequests: MAX_GRAPHQL_REQUESTS,
  maxCorsDeepRequests: MAX_CORS_DEEP_REQUESTS,
  maxRateLimitRequests: MAX_RATE_LIMIT_REQUESTS,
  maxStoredXssSubmissions: 2,
  maxDomXssBundles: 3,
  maxApiFuzzRequests: MAX_API_FUZZ_REQUESTS,
  maxBlindSsrfParams: 3,
  maxLoginAttempts: MAX_LOGIN_ATTEMPTS,
  maxWorkflowSteps: MAX_WORKFLOW_STEPS,
  maxWorkflowRequests: MAX_WORKFLOW_REQUESTS,
  maxRaceCount: MAX_RACE_COUNT,
  maxRaceBursts: MAX_RACE_BURSTS,
  maxRaceRequests: MAX_RACE_REQUESTS,
};

const STATIC_EXT = /\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|pdf|zip|gz|mp4|webm|mp3|map|txt|xml|json)$/i;
// Never inject into credential/session/CSRF-like parameters.
const SENSITIVE_PARAM = /(?:pass|pwd|token|secret|csrf|session|auth|otp|pin|cvv|card)/i;
export const REDIRECT_PARAMS = new Set([
  "url", "next", "redirect", "redirect_url", "redirecturl", "return", "return_url",
  "returnurl", "to", "dest", "destination", "continue", "target", "goto", "link", "r",
]);

// ---------- pure decision helpers (unit-tested) ----------

export function isCrawlableUrl(rawUrl, host) {
  let url;
  try { url = new URL(rawUrl); } catch { return false; }
  if (!["http:", "https:"].includes(url.protocol)) return false;
  if (url.hostname.toLowerCase().replace(/\.$/, "") !== host) return false; // exact host only
  if (url.username || url.password) return false;
  const port = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80;
  if (![80, 443].includes(port)) return false;
  if (denylistedSegment(url.pathname)) return false;
  if (STATIC_EXT.test(url.pathname)) return false;
  return true;
}

function decodeHtmlEntities(s) {
  return String(s)
    .replace(/&lt;/gi, "<").replace(/&gt;/gi, ">").replace(/&quot;/gi, '"')
    .replace(/&#0?39;|&apos;/gi, "'").replace(/&amp;/gi, "&");
}

// Canary payload carries HTML metacharacters but is not executable markup:
// no tag name, no script. Confirmed = reflected byte-for-byte unescaped.
export function xssPayload(canary) {
  return `bfc${canary}"'<>`;
}
export function xssReflection(body, canary) {
  const payload = xssPayload(canary);
  const text = String(body || "");
  if (text.includes(payload)) return "unescaped";
  if (decodeHtmlEntities(text).includes(payload)) return "escaped";
  if (text.includes(`bfc${canary}`)) return "partial"; // reflected, metachars stripped/encoded differently
  return "absent";
}

const SQL_ERROR_SIGNATURES = [
  /you have an error in your sql syntax/i,
  /mysql_fetch|mysqli?_|pg_query|sqlite3?\.|sqlite_error|ora-\d{5}|microsoft ole db|odbc.*driver/i,
  /syntax error at or near/i,
  /unclosed quotation mark/i,
  /quoted string not properly terminated/i,
  /sqlstate\[[a-z0-9]+\]/i,
  /warning:\s*(?:mysql|pg_|sqlite)/i,
];
export function sqlErrorSignature(body) {
  const text = String(body || "");
  for (const re of SQL_ERROR_SIGNATURES) {
    const m = text.match(re);
    if (m) return m[0].slice(0, 80);
  }
  return null;
}

// Normalised similarity: token-set Jaccard after stripping digits and the
// injected values, so counters/timestamps don't fake a differential.
function similarity(a, b) {
  const tok = (s) => new Set(String(s || "").toLowerCase().replace(/\d+/g, "#").split(/[^a-z#]+/).filter((t) => t.length > 2));
  const A = tok(a), B = tok(b);
  if (!A.size && !B.size) return 1;
  let inter = 0;
  for (const t of A) if (B.has(t)) inter++;
  return inter / (A.size + B.size - inter || 1);
}

// baseline/quote/trueCond/falseCond: {status, body} | null
export function sqliDecision({ baseline, quote, trueCond, falseCond }) {
  if (!baseline || !quote) return { verdict: "inconclusive", reasons: ["baseline or quote probe missing"] };
  const baseErr = sqlErrorSignature(baseline.body);
  const quoteErr = sqlErrorSignature(quote.body);
  if (quoteErr && !baseErr)
    return { verdict: "probable", reasons: [`single-quote probe produced a SQL error signature ("${quoteErr}") absent from baseline`] };
  // If a lone quote already changed the result set (no error), the input is
  // most likely being treated as a literal value (parameterized lookup or
  // filter) — a boolean pair would then "differentially diverge" on a safe
  // page. That is inconclusive, not probable.
  if (similarity(baseline.body, quote.body) < 0.7)
    return { verdict: "inconclusive", reasons: [
      "single-quote probe changed the response without a SQL error (input likely treated as a literal/filtered); boolean differential not trusted"] };
  if (trueCond && falseCond) {
    const simTrue = similarity(baseline.body, trueCond.body);
    const simFalse = similarity(baseline.body, falseCond.body);
    const simPair = similarity(trueCond.body, falseCond.body);
    if (simTrue >= 0.85 && simFalse <= 0.7 && simPair <= 0.75)
      return { verdict: "probable", reasons: [
        `boolean differential: AND 1=1 matches baseline (similarity ${simTrue.toFixed(2)}), ` +
        `AND 1=2 diverges (${simFalse.toFixed(2)}); no data was extracted`] };
    return { verdict: "clean", reasons: [
      `no SQL error on quote probe; boolean pair did not differentially diverge ` +
      `(true ${simTrue.toFixed(2)}, false ${simFalse.toFixed(2)} vs baseline)`] };
  }
  return { verdict: "clean", reasons: ["no SQL error signature on single-quote probe"] };
}

export function openRedirectDecision(status, location, canaryUrl) {
  if (![301, 302, 303, 307, 308].includes(status) || !location)
    return { verdict: "clean", reasons: [`no redirect (HTTP ${status})`] };
  let target;
  try { target = new URL(location, canaryUrl); } catch {
    return { verdict: "inconclusive", reasons: [`unparseable Location header`] };
  }
  const canary = new URL(canaryUrl);
  if (target.hostname === canary.hostname && target.pathname === canary.pathname)
    return { verdict: "confirmed", reasons: [`Location header points to attacker-supplied ${canaryUrl}`] };
  return { verdict: "clean", reasons: [`redirect stayed on-site or allowlisted (${target.hostname}${target.pathname})`] };
}

// Curated exposed-file list. Contents are NEVER stored or returned — only
// status, byte size and which signature type matched. /lab/.env is our own
// labelled lab fixture (fake data) so detection is provable end-to-end;
// on any other host it simply 404s like the rest.
export const EXPOSED_PATHS = [
  { path: "/.env", signature: "dotenv with secret-like keys", re: /^(?:[A-Z][A-Z0-9_]*=.*\n?){2,}/m, also: /(?:SECRET|PASSWORD|DATABASE_URL|API_KEY|PRIVATE_KEY)/ },
  { path: "/.git/HEAD", signature: "git HEAD ref", re: /^ref:\s+refs\//m },
  { path: "/.git/config", signature: "git config", re: /\[core\][\s\S]*repositoryformatversion/ },
  { path: "/backup.sql", signature: "SQL dump", re: /(?:CREATE TABLE|INSERT INTO|--\s*(?:MySQL|PostgreSQL) dump)/i },
  { path: "/wp-config.php.bak", signature: "WordPress config backup", re: /DB_(?:NAME|USER|PASSWORD)/ },
  { path: "/.aws/credentials", signature: "AWS credentials file", re: /aws_access_key_id\s*=/i },
  { path: "/config.php.bak", signature: "PHP config backup", re: /<\?php[\s\S]*(?:password|passwd|secret)/i },
  { path: "/.svn/entries", signature: "Subversion entries", re: /^\d+\s*\ndir\s*\n/m },
  { path: "/.DS_Store", signature: "macOS DS_Store", re: /Bud1/ },
  { path: "/phpinfo.php", signature: "phpinfo() page", re: /phpinfo\(\)|PHP Version \d+\.\d+/ },
  { path: "/lab/.env", signature: "BugFinder Creed lab fixture env (fake data, intentional)", re: /BFC_LAB_FAKE/ },
];

// probe/baseline: {status, body, size} — body is inspected in memory only
// and never copied into the result.
export function exposedFileDecision(spec, probe, baseline) {
  if (!probe) return { verdict: "inconclusive", reasons: ["probe failed"] };
  if (probe.status !== 200)
    return { verdict: "clean", reasons: [`HTTP ${probe.status}`] };
  const body = String(probe.body || "");
  const sigMatch = spec.re.test(body) && (!spec.also || spec.also.test(body));
  if (!sigMatch)
    return { verdict: "clean", reasons: ["HTTP 200 but content does not match the file signature (likely a soft-404/catch-all page)"] };
  if (baseline && baseline.status === 200 &&
      createHash("sha256").update(body).digest("hex") ===
      createHash("sha256").update(String(baseline.body || "")).digest("hex"))
    return { verdict: "clean", reasons: ["response identical to random-path soft-404 baseline"] };
  return { verdict: "confirmed", reasons: [
    `HTTP 200, ${probe.size ?? body.length} bytes, content matches signature "${spec.signature}" and differs from soft-404 baseline; contents were not stored`] };
}

export function directoryListing(body) {
  const text = String(body || "");
  // Apache/nginx "Index of /path" plus Express serve-index
  // "<title>listing directory /path</title>" (OWASP Juice Shop /ftp,
  // Phase 3A benchmark FN).
  return /<title>Index of \//i.test(text) || /<h1>Index of \//i.test(text) ||
    /<title>listing directory \//i.test(text);
}
const VERBOSE_ERROR = /(?:stack trace|traceback \(most recent call last\)|at [\w.$]+\([\w./]+:\d+:\d+\)|fatal error:.*on line \d+|exception in thread|django\.|werkzeug|laravel.*exception)/i;
export function verboseError(body) {
  const m = String(body || "").match(VERBOSE_ERROR);
  return m ? m[0].slice(0, 80) : null;
}

// Extract same-host links, query-param instances and GET forms from HTML.
// POST forms are recorded as coverage only — never submitted.
export function extractLinksAndForms(body, baseUrl, host) {
  const urls = new Set();
  const params = [];
  const forms = [];
  const html = String(body || "");
  const pushParam = (urlStr, name, value, source) => {
    if (!name || SENSITIVE_PARAM.test(name)) return;
    params.push({ url: urlStr, param: name, value: value ?? "", source });
  };
  for (const m of html.matchAll(/<a\b[^>]*\bhref\s*=\s*["']([^"'#]+)["']/gi)) {
    let u;
    try { u = new URL(m[1], baseUrl); } catch { continue; }
    u.hash = "";
    if (isCrawlableUrl(u.toString(), host)) {
      urls.add(u.toString());
      for (const [k, v] of u.searchParams) pushParam(u.toString(), k, v, "link");
    }
  }
  for (const m of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const attrs = m[1];
    const method = (attrs.match(/\bmethod\s*=\s*["']?(\w+)/i)?.[1] || "get").toLowerCase();
    const actionRaw = attrs.match(/\baction\s*=\s*["']([^"']*)["']/i)?.[1] || baseUrl;
    let action;
    try { action = new URL(actionRaw, baseUrl); } catch { continue; }
    action.hash = "";
    const inputs = [...m[2].matchAll(/<input\b[^>]*\bname\s*=\s*["']([^"']+)["'][^>]*>/gi)].map((x) => x[1]);
    forms.push({ action: action.toString(), method, inputs });
    if (method === "get" && isCrawlableUrl(action.toString(), host)) {
      for (const name of inputs) {
        const u = new URL(action);
        if (!u.searchParams.has(name)) u.searchParams.set(name, "1");
        pushParam(u.toString(), name, u.searchParams.get(name), "get-form");
      }
      urls.add(action.toString());
    }
  }
  return { urls: [...urls], params, forms };
}

// ---------- engine ----------

async function defaultFetcher(url, { headers: extraHeaders, method = "GET", body = undefined } = {}) {
  const v = validateTargetUrl(url);
  if (!v.ok) throw new Error(`Blocked by policy: ${v.error}`);
  await resolveAndValidate(v.host);
  const res = await fetch(url, {
    method, redirect: "manual", body,
    headers: { "user-agent": TIER2_UA, accept: "text/html,application/xhtml+xml,*/*;q=0.8", ...(extraHeaders || {}) },
    signal: AbortSignal.timeout(TIER2_LIMITS.requestTimeoutMs),
  });
  const { buf, truncated } = await readBodyCapped(res, TIER2_LIMITS.maxBodyBytes);
  return {
    status: res.status,
    headers: res.headers,
    body: buf.toString("utf8"),
    size: buf.length,
    truncated,
    contentType: res.headers.get("content-type") || "",
  };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// runTier2(rawUrl, { verification, fetcher?, auditFn?, limits?, planner?,
//   scopeDecider?, identification?, limitCeilings?, scopeInfo?,
//   seeds?, authA?, authB?, checks?, idorObjects?, graphqlUrl?, corsUrl?,
//   rateLimitUrl?, authFlow?, workflow?, race? })  Phase 5B race:
//   a user-designated endpoint + expectedMaxSuccess (checks.race
//   opt-in); one parallel burst shape, Account A auth, values never
//   reported. Phase 5A workflow: a
//   user-designated multi-step definition (object or JSON string,
//   checks.workflow opt-in); POSTs only inside it, denylist exception
//   for its exact step URLs only, values never reported. Phase 4B
//   authFlow: { loginUrl?,
//   protectedUrl?, transferUrl?, accounts } with the user's OWN test-
//   account credentials — memory-only, never persisted/logged/reported;
//   captured session cookies populate authA/authB for later checks when
//   no manual headers were supplied. Phase 2B: seeds from HAR/OpenAPI (already stripped
//   of credentials; re-sanitised here), authA/authB are the user's own
//   test-account header sets — memory-only, never persisted/logged/
//   reported (header names only). checks: { idor, graphql, corsDeep,
//   rateLimit } opt-ins; rateLimit defaults OFF.
// scopeDecider (slice 8 runner): replaces ownership verification with a
// program-scope decision function; every other scope rule, budget and
// choke-point behaviour is identical. Hosted callers never pass it.
// identification: { userAgent?, headers? } sent on every request.
// limitCeilings: runner-only hard-cap overrides (hosted caps unchanged).
// planner: 'baseline' | 'agent' (slice 6). Default comes from the
// pre-registered eval gate in lib/planner-metrics.json; both planners run
// the same checks under the same budgets/scope choke-point — the agent
// only chooses order and may stop early.
// verification: {host,status,expiresAt} | null — from latestVerification().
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
  async function request(urlStr, { followRedirects = true, headers = null, method = "GET", body = undefined, scopeException = null } = {}) {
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
        return { denied: true, reasons: decision.reasons, url, status: 0, body: "", headers: new Headers(), size: 0 };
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
        return { error: true, url, status: 0, body: "", headers: new Headers(), size: 0, contentType: "" };
      }
      if (res.status >= 500) state.consecutiveErrors++; else state.consecutiveErrors = 0;
      const location = res.headers?.get?.("location");
      if (followRedirects && method === "GET" && [301, 302, 303, 307, 308].includes(res.status) && location) {
        url = new URL(location, url).toString(); // next hop re-scope-checked above
        continue;
      }
      return { ...res, url, location: location || null };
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
    authFlow: 1, workflow: 1, race: 1,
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
      authFlow: wantAuthFlow, workflow: wantWorkflow, race: wantRace },
    idor: [], graphql: null, corsDeep: null, rateLimit: null,
    storedXss: [], domXss: [], authHardening: null, apiFuzz: [], blindSsrf: [],
    authFlow: null, workflow: null, race: null,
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
  // Every proposal is scope-filtered before execution (both planners);
  // the request choke-point re-checks again per request/redirect.
  const { kept, dropped } = filterByScope(candidates, opts.verification || null, scopeDecider);
  if (dropped.length)
    coverage.push(`Planner: ${dropped.length} proposed check-instance(s) dropped by the scope gate before execution; none were fetched.`);

  const stats = {
    xss: { tested: 0, clean: 0 }, sqli: { tested: 0, clean: 0 },
    redirect: { tested: 0, clean: 0 }, exposed: { tested: 0, clean: 0 },
    idor: { tested: 0, clean: 0 }, graphql: { tested: 0, clean: 0 },
    corsDeep: { tested: 0, clean: 0 }, rateLimit: { tested: 0, clean: 0 },
    storedXss: { tested: 0, clean: 0 }, domXss: { tested: 0, clean: 0 },
    authHardening: { tested: 0, clean: 0 }, apiFuzz: { tested: 0, clean: 0 },
    blindSsrf: { tested: 0, clean: 0 }, authFlow: { tested: 0, clean: 0 },
    workflow: { tested: 0, clean: 0 }, race: { tested: 0, clean: 0 },
  };
  const executedCounts = { xss: 0, sqli: 0, redirect: 0, exposed: 0, idor: 0, graphql: 0, corsDeep: 0, rateLimit: 0,
    storedXss: 0, domXss: 0, authHardening: 0, apiFuzz: 0, blindSsrf: 0, authFlow: 0, workflow: 0, race: 0 };
  let exposedBaseline = undefined; // fetched lazily on first exposed check
  const canaryUrl = "https://example.org/bfc-canary";

  // Each executor returns 'finding' | 'clean' | 'inconclusive' | 'skipped'.
  async function execXss(c) {
    const canary = randomBytes(4).toString("hex");
    const probeUrl = withParam(c.url, c.param, xssPayload(canary));
    const res = await request(probeUrl);
    if (!res || res.denied || res.error) return "skipped";
    stats.xss.tested++;
    const verdict = xssReflection(res.body, canary);
    if (verdict === "unescaped" && /html/i.test(res.contentType || "text/html")) {
      pushFinding(finding({
        checkId: "tier2.xss.reflected", title: `Reflected XSS canary unescaped in parameter "${c.param}"`, cwe: "CWE-79",
        severity: "high", confidence: "confirmed", url: probeUrl,
        evidence: `GET ${truncate(probeUrl, 200)} reflected canary payload bfc${canary}"'<> byte-for-byte unescaped in an HTML response (HTTP ${res.status}). No script payload was sent or executed; unescaped reflection of < > " ' proves the output-encoding gap.`,
        impact: "An attacker link could inject markup/script into a victim's session on this host.",
        remediation: "Contextually output-encode reflected values (HTML entity encoding) and add a strict CSP as defence in depth.",
        bountyEligibility: "eligible-if-confirmed",
      }));
      return "finding";
    }
    stats.xss.clean++;
    if (verdict === "escaped")
      negatives.push(`XSS canary on ${c.path}?${c.param}= reflected HTML-escaped (clean).`);
    return verdict === "partial" ? "inconclusive" : "clean";
  }

  async function execSqli(c) {
    const baseVal = c.value || "1";
    const baseline = await request(withParam(c.url, c.param, baseVal));
    if (!baseline || baseline.denied || baseline.error) return "skipped";
    const quote = await request(withParam(c.url, c.param, `${baseVal}'`));
    if (!quote || quote.denied || quote.error) return "skipped";
    stats.sqli.tested++;
    let trueCond = null, falseCond = null;
    if (!sqlErrorSignature(quote.body) &&
        sqliDecision({ baseline, quote }).verdict !== "inconclusive") {
      trueCond = await request(withParam(c.url, c.param, `${baseVal} AND 1=1`));
      falseCond = await request(withParam(c.url, c.param, `${baseVal} AND 1=2`));
      if (trueCond?.denied || trueCond?.error) trueCond = null;
      if (falseCond?.denied || falseCond?.error) falseCond = null;
    }
    const decision = sqliDecision({ baseline, quote, trueCond, falseCond });
    if (decision.verdict === "probable") {
      pushFinding(finding({
        checkId: "tier2.sqli.differential", title: `Possible SQL injection in parameter "${c.param}"`, cwe: "CWE-89",
        severity: "high", confidence: "probable", url: withParam(c.url, c.param, baseVal),
        evidence: `${decision.reasons.join("; ")}. Probes were a single quote and a harmless AND 1=1 / AND 1=2 pair on ${c.path}; no data was extracted and no time-based test was used.`,
        impact: "If confirmed, database contents and authentication could be compromised.",
        remediation: "Use parameterized queries/prepared statements everywhere; never concatenate input into SQL.",
        bountyEligibility: "eligible-if-confirmed",
      }));
      return "finding";
    }
    if (decision.verdict === "clean") stats.sqli.clean++;
    return decision.verdict === "inconclusive" ? "inconclusive" : "clean";
  }

  async function execRedirect(c) {
    const probeUrl = withParam(c.url, c.param, canaryUrl);
    const res = await request(probeUrl, { followRedirects: false }); // never follow off-host
    if (!res || res.denied || res.error) return "skipped";
    stats.redirect.tested++;
    const decision = openRedirectDecision(res.status, res.location, canaryUrl);
    if (decision.verdict === "confirmed") {
      pushFinding(finding({
        checkId: "tier2.open-redirect", title: `Open redirect via parameter "${c.param}"`, cwe: "CWE-601",
        severity: "medium", confidence: "confirmed", url: probeUrl,
        evidence: `GET ${truncate(probeUrl, 200)} returned HTTP ${res.status} with Location: ${res.location}. The external target was not followed.`,
        impact: "Trusted-domain links can bounce victims to phishing/malware sites.",
        remediation: "Allowlist redirect destinations (relative paths or known hosts); reject absolute external URLs.",
        bountyEligibility: "eligible-if-confirmed",
      }));
      return "finding";
    }
    stats.redirect.clean++;
    return decision.verdict === "inconclusive" ? "inconclusive" : "clean";
  }

  async function execExposed(c) {
    if (exposedBaseline === undefined) {
      const baselinePath = `/bfc-nonexistent-${randomBytes(6).toString("hex")}`;
      exposedBaseline = await request(new URL(baselinePath, startUrl).toString());
      addTrace({ action: "exposed-baseline", target: "(random-path soft-404 baseline)",
        outcome: exposedBaseline && !exposedBaseline.denied && !exposedBaseline.error ? "done" : "skipped",
        reasons: ["soft-404 baseline for exposed-file comparison"] });
    }
    const res = await request(c.url, { followRedirects: false });
    if (!res || res.denied || res.error) return "skipped";
    stats.exposed.tested++;
    const decision = exposedFileDecision(c.spec, res,
      exposedBaseline && !exposedBaseline.denied && !exposedBaseline.error ? exposedBaseline : null);
    if (decision.verdict === "confirmed") {
      pushFinding(finding({
        checkId: "tier2.exposed-file", title: `Exposed file: ${c.spec.path}`, cwe: "CWE-538",
        severity: c.spec.path.includes(".env") || c.spec.path.includes("credentials") || c.spec.path.includes("wp-config") ? "critical" : "high",
        confidence: "confirmed", url: c.url,
        evidence: decision.reasons.join("; ") + ".",
        impact: "Exposed config/secret files can hand attackers credentials and full compromise.",
        remediation: "Remove the file from the web root, rotate any secrets it contained, and block dotfiles/backups at the server.",
        bountyEligibility: "eligible-if-confirmed",
      }));
      return "finding";
    }
    stats.exposed.clean++;
    return decision.verdict === "inconclusive" ? "inconclusive" : "clean";
  }

  // --- Phase 2B executors ---
  // IDOR: 6 GETs per pair (owner/cross/unauth x2). Bodies compared in
  // memory; only status/size/sha256/key-names are kept. Auth header
  // values are passed per-request and never copied anywhere.
  async function execIdor(c) {
    if (!Object.keys(authA).length || !Object.keys(authB).length) {
      coverage.push("IDOR differential inconclusive: test-account sessions unavailable at execution time " +
        "(manual headers missing and auth flow did not capture both sessions).");
      advanced.checks.idor = false;
      return "inconclusive";
    }
    const directions = [
      { label: "A object fetched as B", objectUrl: c.url, ownerHeaders: authA, crossHeaders: authB },
      { label: "B object fetched as A", objectUrl: c.bUrl, ownerHeaders: authB, crossHeaders: authA },
    ];
    let outcome = "clean";
    for (const d of directions) {
      const owner = await request(d.objectUrl, { headers: d.ownerHeaders, followRedirects: false });
      if (!owner) return "skipped";
      const cross = await request(d.objectUrl, { headers: d.crossHeaders, followRedirects: false });
      if (!cross) return "skipped";
      const unauth = await request(d.objectUrl, { followRedirects: false });
      if (!unauth) return "skipped";
      stats.idor.tested++;
      const ownerSum = summarizeResponse(owner);
      const crossSum = summarizeResponse(cross);
      const unauthSum = summarizeResponse(unauth);
      const decision = idorDecision({
        owner: ownerSum, cross: crossSum, unauth: unauthSum,
        simCrossOwner: bodySimilarity(owner.body, cross.body),
        simUnauthOwner: bodySimilarity(owner.body, unauth.body),
      });
      advanced.idor.push({
        direction: d.label, objectPath: new URL(d.objectUrl).pathname,
        owner: ownerSum, cross: crossSum, unauth: unauthSum,
        verdict: decision.verdict,
      });
      if (decision.verdict === "probable") {
        outcome = "finding";
        pushFinding(finding({
          checkId: "tier2.idor.differential",
          title: `Probable IDOR: ${d.label} returns the owner's object`,
          cwe: "CWE-639", severity: "high", confidence: "probable", url: d.objectUrl,
          evidence: `${decision.reasons.join("; ")}. Test accounts: A headers [${authHeaderNames(authA).join(", ")}], ` +
            `B headers [${authHeaderNames(authB).join(", ")}] (values memory-only, never stored). ` +
            `Confirm manually with your two test accounts before submitting.`,
          impact: "Any authenticated user may read other users' objects by changing the id (broken object-level authorization).",
          remediation: "Enforce per-object ownership/authorization server-side on every object access; do not rely on unguessable ids.",
          bountyEligibility: "eligible-if-confirmed",
        }));
      } else if (decision.verdict === "clean") {
        stats.idor.clean++;
        negatives.push(`IDOR differential (${d.label}): ${decision.reasons.join("; ")}.`);
      } else if (outcome === "clean") {
        outcome = "inconclusive";
        coverage.push(`IDOR differential (${d.label}) inconclusive: ${decision.reasons.join("; ")}.`);
      }
    }
    return outcome;
  }

  // GraphQL introspection: the single documented POST exception —
  // fixed read-only query, 1 request, redirects never followed.
  async function execGraphql(c) {
    const res = await request(c.url, {
      method: "POST", followRedirects: false,
      headers: { "content-type": "application/json", ...authA },
      body: JSON.stringify({ query: GRAPHQL_INTROSPECTION_QUERY }),
    });
    if (!res || res.denied || res.error) return "skipped";
    stats.graphql.tested++;
    const decision = graphqlDecision({ status: res.status, body: res.body });
    advanced.graphql = { path: c.path, status: res.status, verdict: decision.verdict,
      typeCount: decision.typeCount ?? null, authenticated: Object.keys(authA).length > 0 };
    if (decision.verdict === "confirmed") {
      pushFinding(finding({
        checkId: "tier2.graphql.introspection", title: "GraphQL introspection enabled",
        cwe: "CWE-200", severity: "low", confidence: "confirmed", url: c.url,
        evidence: `POST ${c.path} with a fixed read-only introspection query: ${decision.reasons.join("; ")}.`,
        impact: "Attackers can enumerate the full API schema (types, fields, mutations) to plan targeted authorization attacks.",
        remediation: "Disable introspection in production (or gate it behind admin auth); enforce field-level authorization regardless.",
        bountyEligibility: "usually-out-of-scope",
      }));
      return "finding";
    }
    if (decision.verdict === "clean") {
      stats.graphql.clean++;
      negatives.push(`GraphQL introspection on ${c.path}: ${decision.reasons.join("; ")}.`);
      return "clean";
    }
    coverage.push(`GraphQL introspection on ${c.path} inconclusive: ${decision.reasons.join("; ")}.`);
    return "inconclusive";
  }

  async function execCorsDeep(c) {
    const results = [];
    for (const variant of corsOriginVariants(c.url).slice(0, limits.maxCorsDeepRequests)) {
      const res = await request(c.url, { headers: { origin: variant.origin }, followRedirects: false });
      if (!res) break;
      if (res.denied || res.error) continue;
      results.push({
        kind: variant.kind, origin: variant.origin, status: res.status,
        acao: res.headers?.get?.("access-control-allow-origin") || null,
        acac: res.headers?.get?.("access-control-allow-credentials") || null,
      });
    }
    if (!results.length) return "skipped";
    stats.corsDeep.tested++;
    const decision = corsDeepDecision(results);
    advanced.corsDeep = { path: c.path, variants: results, verdict: decision.verdict };
    if (decision.verdict === "finding") {
      const worst = decision.issues.some((i) => i.confidence === "confirmed")
        ? { severity: "high", confidence: "confirmed" }
        : { severity: decision.issues[0].severity, confidence: "probable" };
      pushFinding(finding({
        checkId: "tier2.cors.deep", title: "CORS origin reflection (deep probe)",
        cwe: "CWE-942", severity: worst.severity, confidence: worst.confidence, url: c.url,
        evidence: decision.issues.map((i) => i.reason).join("; ") +
          `. Probed ${results.length} attacker-controlled Origin variant(s) on ${c.path}; no credentials were sent.`,
        impact: "A malicious site may read authenticated API responses cross-origin if credentialed reflection is present.",
        remediation: "Allowlist exact trusted origins; never reflect arbitrary Origin, especially with credentials; reject null/suffix look-alikes.",
        bountyEligibility: "eligible-if-confirmed",
      }));
      return "finding";
    }
    stats.corsDeep.clean++;
    negatives.push(`CORS deep probe on ${c.path}: no attacker Origin variant reflected (${results.length} variant(s) tested).`);
    return "clean";
  }

  // Rate-limit presence: opt-in only. Sequential GETs to a user-chosen
  // harmless path, engine spacing still applies, stops on 429 or 5xx.
  async function execRateLimit(c) {
    const results = [];
    for (let i = 0; i < limits.maxRateLimitRequests; i++) {
      const res = await request(c.url, { followRedirects: false });
      if (!res) break;
      if (res.denied) break;
      results.push({ status: res.status,
        retryAfter: res.headers?.get?.("retry-after") || null });
      if (res.status === 429 || res.status >= 500 || res.error) break;
    }
    if (!results.length) return "skipped";
    stats.rateLimit.tested++;
    const decision = rateLimitDecision(results);
    advanced.rateLimit = { path: c.path, requests: results.length,
      statuses: results.map((r) => r.status), verdict: decision.verdict };
    if (decision.verdict === "probable") {
      pushFinding(finding({
        checkId: "tier2.rate-limit.absent", title: "No rate limiting observed on probed path",
        cwe: "CWE-770", severity: "low", confidence: "probable", url: c.url,
        evidence: decision.reasons.join("; "),
        impact: "Unthrottled endpoints ease credential stuffing, scraping and resource exhaustion (impact depends on the endpoint).",
        remediation: "Apply per-IP/per-account rate limits (429 + Retry-After) on sensitive endpoints; add CAPTCHA/backoff on auth flows.",
        bountyEligibility: "usually-out-of-scope",
      }));
      return "finding";
    }
    if (decision.verdict === "clean") {
      stats.rateLimit.clean++;
      negatives.push(`Rate-limit probe on ${c.path}: ${decision.reasons.join("; ")}.`);
      return "clean";
    }
    coverage.push(`Rate-limit probe on ${c.path} inconclusive: ${decision.reasons.join("; ")}.`);
    return "inconclusive";
  }


  // --- Phase 3B executors (all opt-in, budget-counted, scope-checked) ---

  // Stored XSS: submit a unique non-script canary, then RE-FETCH the
  // listing page (without the canary in the URL) — confirmed only if
  // the payload persisted and renders unescaped. POST submission is
  // a documented state-changing exception behind its own opt-in.
  async function execStoredXss(c) {
    const canary = randomBytes(4).toString("hex");
    const payload = xssPayload(canary);
    let submitRes;
    if (c.method === "POST") {
      if (!wantStoredXssPost) return "skipped";
      submitRes = await request(c.url, {
        method: "POST", followRedirects: false, headers: { ...authA,
          "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ [c.param]: payload }).toString(),
      });
    } else {
      submitRes = await request(withParam(c.url, c.param, payload),
        { headers: { ...authA } });
    }
    if (!submitRes || submitRes.denied || submitRes.error) return "skipped";
    // Listing re-fetch must not carry the payload in its URL, or a
    // reflected value would masquerade as stored.
    const listing = new URL(c.listingUrl);
    if (listing.searchParams.get(c.param)?.includes(canary))
      listing.searchParams.delete(c.param);
    const listRes = await request(listing.toString(), { headers: { ...authA } });
    if (!listRes || listRes.denied || listRes.error) return "skipped";
    stats.storedXss.tested++;
    const verdict = xssReflection(listRes.body, canary);
    advanced.storedXss.push({ submitPath: c.path, param: c.param, method: c.method,
      listingPath: listing.pathname, verdict });
    if (verdict === "unescaped" && /html/i.test(listRes.contentType || "text/html")) {
      pushFinding(finding({
        checkId: "tier2.xss.stored",
        title: `Stored XSS canary persisted unescaped via parameter "${c.param}"`,
        cwe: "CWE-79", severity: "high", confidence: "confirmed", url: listing.toString(),
        evidence: `Submitted canary payload bfc${canary}"'<> via ${c.method} ${c.path} (${c.param}); ` +
          `re-fetching ${listing.pathname} (canary not in the URL) rendered it byte-for-byte unescaped in HTML ` +
          `(HTTP ${listRes.status}). No script payload was sent. CLEANUP: delete the test entry containing ` +
          `"bfc${canary}" from ${listing.pathname} — the scanner cannot remove it for you.`,
        impact: "Stored script would execute for every viewer of the listing page in this origin.",
        remediation: "Contextually output-encode stored values on render; validate/sanitize on input as defence in depth; delete the test entry.",
        bountyEligibility: "eligible-if-confirmed",
      }));
      return "finding";
    }
    stats.storedXss.clean++;
    negatives.push(`Stored-XSS canary via ${c.path}?${c.param}= (${c.method}): ${verdict === "escaped"
      ? "persisted but rendered HTML-escaped (clean)" : "not found unescaped on listing re-fetch (clean)"}.`);
    return verdict === "partial" ? "inconclusive" : "clean";
  }

  // DOM XSS static analysis on a fetched same-host bundle. The bundle
  // fetch is a normal scope-checked, budget-counted request; the
  // analysis itself executes nothing.
  async function execDomXss(c) {
    const res = await request(c.url, { headers: { accept: "*/*" } });
    if (!res || res.denied || res.error) return "skipped";
    stats.domXss.tested++;
    const found = domXssFindings(res.body, c.url);
    advanced.domXss.push({ path: c.path, status: res.status, flows: found.length });
    for (const f of found) pushFinding(f);
    if (found.length) return "finding";
    stats.domXss.clean++;
    negatives.push(`DOM XSS static analysis on ${c.path}: no source->sink flow found (location/document/postMessage sources to HTML/eval sinks).`);
    return "clean";
  }

  // Auth hardening: cookie scope from observed Set-Cookie headers
  // (crawl + one authenticated fetch), optional logout invalidation
  // (the single denylist exception, exact user-supplied URL only),
  // optional reset-token sample pattern (pure, value never stored).
  async function execAuthHardening(c) {
    stats.authHardening.tested++;
    const result = { cookieScope: null, logout: null, resetToken: null };
    advanced.authHardening = result;
    let outcome = "clean";
    if (wantAuthHardening) {
      const setCookies = [];
      for (const res of crawlResponses) {
        const sc = typeof res.headers?.getSetCookie === "function"
          ? res.headers.getSetCookie() : [];
        setCookies.push(...sc);
      }
      if (Object.keys(authA).length) {
        const res = await request(c.url, { headers: { ...authA }, followRedirects: false });
        if (res && !res.denied && !res.error) {
          const sc = typeof res.headers?.getSetCookie === "function"
            ? res.headers.getSetCookie() : [];
          setCookies.push(...sc);
        }
      }
      const scope = cookieScopeFindings(setCookies, host, c.url);
      result.cookieScope = { cookiesObserved: setCookies.length,
        findings: scope.findings.length };
      for (const f of scope.findings) { pushFinding(f); outcome = "finding"; }
      negatives.push(...scope.negatives);
      if (opts.resetTokenSample) {
        const analysis = analyzeResetToken(opts.resetTokenSample);
        result.resetToken = analysis.ok
          ? { length: analysis.length, entropyBits: analysis.entropyBits,
              verdict: analysis.verdict, stored: false }
          : { error: analysis.error, stored: false };
        const f = resetTokenFinding(analysis, c.url);
        if (f) { pushFinding(f); outcome = "finding"; }
        else if (analysis.ok)
          negatives.push(`Password-reset token sample: no weak pattern (${analysis.reasons.join("; ")}). Value not stored.`);
      }
    }
    if (wantLogoutCheck) {
      if (!c.logoutUrl) {
        coverage.push("Logout-invalidation check not run: no logout URL supplied.");
      } else if (!Object.keys(authA).length) {
        coverage.push("Logout-invalidation check not run: Account A test auth headers are required.");
      } else {
        const before = await request(c.url, { headers: { ...authA }, followRedirects: false });
        const logoutRes = before && !before.denied && !before.error
          ? await request(c.logoutUrl, { headers: { ...authA }, followRedirects: false,
              scopeException: { exactUrl: c.logoutUrl } })
          : null;
        const after = logoutRes && !logoutRes.denied && !logoutRes.error
          ? await request(c.url, { headers: { ...authA }, followRedirects: false })
          : null;
        const hash = (r) => r ? createHash("sha256").update(String(r.body || "")).digest("hex") : null;
        const decision = logoutDecision({
          before: before ? { status: before.status, hash: hash(before) } : null,
          after: after ? { status: after.status, hash: hash(after) } : null,
        });
        result.logout = { protectedPath: c.path,
          logoutPath: new URL(c.logoutUrl).pathname,
          beforeStatus: before?.status ?? null, afterStatus: after?.status ?? null,
          verdict: decision.verdict };
        if (decision.verdict === "probable") {
          outcome = "finding";
          pushFinding(finding({
            checkId: "auth.logout.not-invalidated",
            title: "Session not invalidated after logout",
            cwe: "CWE-613", severity: "medium", confidence: "probable", url: c.url,
            evidence: `${decision.reasons.join("; ")}. Sequence: GET ${c.path} with Account A auth (HTTP ${before.status}), ` +
              `GET ${new URL(c.logoutUrl).pathname} (user-supplied logout URL, the single documented denylist exception), ` +
              `GET ${c.path} again (HTTP ${after.status}). Auth values memory-only, never stored. ` +
              `Your test session may now be logged out — expected.`,
            impact: "Anyone holding the session token (shared device, leaked cookie) keeps access after the user logs out.",
            remediation: "Invalidate the session server-side on logout (revoke token/session row); rotate session id on login.",
            bountyEligibility: "eligible-if-confirmed",
          }));
        } else if (decision.verdict === "clean") {
          negatives.push(`Logout invalidation: ${decision.reasons.join("; ")}.`);
        } else {
          coverage.push(`Logout invalidation inconclusive: ${decision.reasons.join("; ")}.`);
          if (outcome === "clean") outcome = "inconclusive";
        }
      }
    }
    if (outcome === "clean") stats.authHardening.clean++;
    return outcome;
  }

  // API schema fuzzing: bounded plan (<=10 requests) from OpenAPI
  // operations / seeds. GET/HEAD/OPTIONS only, except the
  // mass-assignment POST behind its own opt-in to the designated
  // endpoint with one harmless field.
  async function execApiFuzz(c) {
    let outcome = "clean";
    let used = 0;
    for (const probe of c.plan) {
      if (used >= limits.maxApiFuzzRequests || state.stopped) break;
      if (probe.kind === "type-confusion") {
        const url = probe.paramIn === "path"
          ? probe.url.replace(/\/[^/]+(?=\/|$)/, "/bfc-not-a-number")
          : withParam(probe.url, probe.param, "bfc-not-a-number");
        const res = await request(url, { headers: { ...authA }, followRedirects: false });
        used++;
        if (!res || res.denied || res.error) continue;
        stats.apiFuzz.tested++;
        const decision = typeConfusionDecision({ param: probe.param,
          declaredType: probe.declaredType, status: res.status, body: res.body });
        advanced.apiFuzz.push({ kind: probe.kind, path: probe.path,
          param: probe.param, status: res.status, verdict: decision.verdict });
        if (decision.verdict === "probable") {
          outcome = "finding";
          pushFinding(finding({
            checkId: "tier2.api.type-confusion",
            title: `API type confusion: "${probe.param}" (${probe.declaredType}) crashes handler`,
            cwe: "CWE-20", severity: "low", confidence: "probable", url: probe.url,
            evidence: decision.reasons.join("; ") + ".",
            impact: "Unhandled wrong-type input can error-oracle internals and, deeper in the stack, reach unsafe coercions.",
            remediation: "Validate/coerce types at the boundary; return 400 for wrong-type input, never 500.",
            bountyEligibility: "usually-out-of-scope",
          }));
        } else if (decision.verdict === "clean") stats.apiFuzz.clean++;
        else coverage.push(`API type-confusion on ${probe.path}?${probe.param}= inconclusive: ${decision.reasons.join("; ")}.`);
      } else if (probe.kind === "method-tampering") {
        const opt = await request(probe.url, { method: "OPTIONS", headers: { ...authA }, followRedirects: false });
        used++;
        if (!opt || opt.denied || opt.error) continue;
        const head = await request(probe.url, { method: "HEAD", headers: { ...authA }, followRedirects: false });
        used++;
        stats.apiFuzz.tested++;
        const decision = methodTamperingDecision({
          allowHeader: opt.headers?.get?.("allow") || "",
          optionsStatus: opt.status, headStatus: head?.status ?? 0 });
        advanced.apiFuzz.push({ kind: probe.kind, path: probe.path,
          status: opt.status, verdict: decision.verdict });
        if (decision.verdict === "probable") {
          outcome = "finding";
          pushFinding(finding({
            checkId: "tier2.api.method-tampering",
            title: "Dangerous HTTP methods advertised on read endpoint",
            cwe: "CWE-749", severity: decision.severity || "low",
            confidence: "probable", url: probe.url,
            evidence: decision.reasons.join("; ") + ".",
            impact: "State-changing or TRACE methods on read endpoints widen the attack surface if per-method auth is missing.",
            remediation: "Disable TRACE; allow only the methods each endpoint needs and enforce auth per method.",
            bountyEligibility: "usually-out-of-scope",
          }));
        } else stats.apiFuzz.clean++;
      } else if (probe.kind === "mass-assignment") {
        if (!wantMassAssignmentPost) continue; // POST opt-in is separate
        const res = await request(probe.url, {
          method: "POST", followRedirects: false,
          headers: { ...authA, "content-type": "application/json" },
          body: JSON.stringify({ [MASS_ASSIGNMENT_FIELD]: true }),
        });
        used++;
        if (!res || res.denied || res.error) continue;
        stats.apiFuzz.tested++;
        const decision = massAssignmentDecision({ status: res.status, body: res.body });
        advanced.apiFuzz.push({ kind: probe.kind, path: probe.path,
          status: res.status, verdict: decision.verdict });
        if (decision.verdict === "probable") {
          outcome = "finding";
          pushFinding(finding({
            checkId: "tier2.api.mass-assignment",
            title: "Mass assignment: unknown field bound and echoed",
            cwe: "CWE-915", severity: "medium", confidence: "probable", url: probe.url,
            evidence: decision.reasons.join("; ") + ".",
            impact: "If privileged fields (role, owner, balance) bind the same way, attackers can escalate by adding fields to requests.",
            remediation: "Allowlist bindable fields per endpoint (DTOs); never bind request bodies wholesale to models.",
            bountyEligibility: "eligible-if-confirmed",
          }));
        } else if (decision.verdict === "clean") stats.apiFuzz.clean++;
        else coverage.push(`API mass-assignment probe on ${probe.path} inconclusive: ${decision.reasons.join("; ")}.`);
      }
    }
    return outcome;
  }

  // Blind SSRF canary: inject OUR canary URL into a URL-like param on
  // the verified host, then poll the canary status. A hit proves the
  // target server fetched an attacker-supplied URL. The canary is a
  // public endpoint returning fixed text — no internal access, no
  // data returned to the target.
  async function execBlindSsrf(c) {
    let canary;
    try { canary = await opts.canary.create(); }
    catch { coverage.push("Blind-SSRF canary creation failed; check not run for this parameter."); return "skipped"; }
    if (!canary?.url || typeof canary.poll !== "function") return "skipped";
    const probeUrl = withParam(c.url, c.param, canary.url);
    const res = await request(probeUrl, { headers: { ...authA }, followRedirects: false });
    if (!res || res.denied || res.error) return "skipped";
    stats.blindSsrf.tested++;
    const delayMs = typeof opts.canaryPollDelayMs === "number" ? opts.canaryPollDelayMs : 2000;
    let status = { hit: false };
    for (let attempt = 0; attempt < 3; attempt++) {
      if (delayMs > 0) await sleep(delayMs);
      try { status = await canary.poll(); } catch { status = { hit: false }; }
      if (status?.hit) break;
    }
    advanced.blindSsrf.push({ path: c.path, param: c.param,
      targetStatus: res.status, hit: Boolean(status?.hit),
      hitAt: status?.hitAt || null });
    if (status?.hit) {
      pushFinding(finding({
        checkId: "tier2.ssrf.blind",
        title: `Blind SSRF: server fetched canary URL via parameter "${c.param}"`,
        cwe: "CWE-918", severity: "high", confidence: "confirmed", url: c.url,
        evidence: `GET ${c.path}?${c.param}=<canary-url> (HTTP ${res.status}) caused the target server to fetch ` +
          `our signed canary endpoint${status.hitAt ? ` at ${status.hitAt}` : ""} (hit recorded server-side; ` +
          `source IP stored only as a salted hash). The canary returns fixed text — no internal address was ` +
          `targeted and no data was returned to the target.`,
        impact: "Server-side request forgery: internal services/metadata endpoints may be reachable depending on egress controls.",
        remediation: "Allowlist fetch destinations (scheme+host), block private/link-local ranges after DNS resolution, disable redirects to internal hosts.",
        bountyEligibility: "eligible-if-confirmed",
      }));
      return "finding";
    }
    stats.blindSsrf.clean++;
    negatives.push(`Blind-SSRF canary via ${c.path}?${c.param}=: no canary hit within the poll window (clean or fetch blocked/delayed).`);
    return "clean";
  }

  // Phase 4B auth flow: form login with the user's own test accounts.
  // Captured session cookies populate authA/authB (only when no manual
  // headers were supplied) so IDOR/auth checks can use them. Credential
  // and cookie values never enter findings/coverage/report.
  let authFlowExecuted = false;
  async function execAuthFlow(c) {
    authFlowExecuted = true;
    const discovered = [];
    for (const res of crawlResponses) {
      if (/html/i.test(res.contentType || "") || /<form/i.test(res.body || ""))
        discovered.push(...parseHtmlForms(res.body, res.url));
    }
    const result = await runAuthFlow({
      request,
      loginUrl: c.loginUrl,
      protectedUrl: c.protectedUrl,
      transferUrl: c.transferUrl,
      accounts: authFlowAccounts,
      discoveredForms: discovered,
      maxAttempts: limits.maxLoginAttempts,
    });
    stats.authFlow.tested++;
    advanced.authFlow = result.advanced;
    for (const f of result.findings) pushFinding(f);
    negatives.push(...result.negatives);
    coverage.push(...result.coverage);
    const capturedA = result.authHeadersByLabel.A;
    const capturedB = result.authHeadersByLabel.B;
    if (capturedA && !Object.keys(authA).length) Object.assign(authA, capturedA);
    if (capturedB && !Object.keys(authB).length) Object.assign(authB, capturedB);
    advanced.auth = { aHeaderNames: authHeaderNames(authA),
      bHeaderNames: authHeaderNames(authB), stored: false };
    if (result.outcome === "clean") stats.authFlow.clean++;
    return result.outcome;
  }

  // Phase 5A workflow: baseline + skip/tamper/replay/inversion
  // scenarios, per-scenario cookie jars, extracted variables memory-
  // only. Account A auth (manual or auth-flow-captured) rides along;
  // the skip scenario still uses a fresh jar (no prior-step state).
  async function execWorkflow(c) {
    const result = await runWorkflow({
      workflow: c.workflow, request, scopeDecider,
      authHeaders: authA, maxRequests: limits.maxWorkflowRequests,
    });
    stats.workflow.tested++;
    advanced.workflow = result.advanced;
    for (const f of result.findings) pushFinding(f);
    negatives.push(...result.negatives);
    coverage.push(...result.coverage);
    if (result.outcome === "clean") stats.workflow.clean++;
    return result.outcome;
  }

  // Phase 5B race condition: ONE user-designated endpoint, identical
  // requests in a synchronized parallel burst (the deliberate
  // exception to sequential >=200ms spacing, inside the burst only).
  // Scope is pre-checked here: a denylisted segment on the exact
  // designated URL is the documented exception (same shape as the
  // logout/workflow exceptions); any other denial means zero race
  // requests. Redirects are never followed. Account A auth rides
  // along; parameter/auth values never enter the report.
  async function execRace(c) {
    const race = c.race;
    const decision = scopeDecider(race.url);
    const denylistOnly = !decision.allowed && decision.reasons.length === 1 &&
      /denylisted/.test(decision.reasons[0]);
    if (!decision.allowed && !denylistOnly) {
      state.scopeDenials++;
      coverage.push(`Race-condition check not run: designated endpoint ${race.path} ` +
        `denied by the scope gate (${decision.reasons.join(" ")}); zero race requests sent.`);
      advanced.checks.race = false;
      advanced.race = { enabled: false, reason: "scope-denied",
        path: race.path, valuesStored: false };
      return "skipped";
    }
    const planned = race.count * race.bursts;
    if (planned > limits.maxRaceRequests ||
        state.requests + planned > limits.maxRequests ||
        Date.now() > deadline ||
        state.consecutiveErrors >= limits.maxConsecutiveErrors) {
      coverage.push(`Race-condition check not run: planned ${planned} burst request(s) ` +
        `do not fit the remaining request/time budget (${state.requests}/${limits.maxRequests} used); ` +
        `a partial burst would not be a valid race test, so zero race requests were sent.`);
      advanced.race = { enabled: false, reason: "budget",
        path: race.path, valuesStored: false };
      return "skipped";
    }
    // Identical request shape for every burst member.
    let burstUrl = race.url;
    let body;
    const headers = { ...identificationHeaders, ...authA };
    if (race.method === "GET") {
      const u = new URL(race.url);
      for (const [k, v] of Object.entries(race.params)) u.searchParams.set(k, v);
      burstUrl = u.toString();
    } else if (race.bodyType === "json") {
      body = JSON.stringify(race.params);
      headers["content-type"] = "application/json";
    } else {
      body = new URLSearchParams(race.params).toString();
      headers["content-type"] = "application/x-www-form-urlencoded";
    }
    const send = async () => {
      state.requests++;
      try {
        return await fetcher(burstUrl, { method: race.method, body, headers });
      } catch {
        return { error: true, status: 0, body: "", headers: new Headers(),
          size: 0, contentType: "" };
      }
    };
    const result = await runRace({ race, send });
    state.lastAt = Date.now();
    stats.race.tested++;
    advanced.race = result.advanced;
    if (result.stoppedReason === "5xx-storm") {
      state.consecutiveErrors = limits.maxConsecutiveErrors;
      state.stopped = state.stopped ||
        `stopped after race burst 5xx storm (${result.serverErrors} server/network errors)`;
    } else {
      state.consecutiveErrors = 0;
    }
    if (result.verdict === "probable") {
      pushFinding(raceFinding(race, result));
    } else if (result.verdict === "clean") {
      stats.race.clean++;
      negatives.push(`Race condition at ${race.path}: ${result.successes} success(es) ` +
        `within the stated limit of ${race.expectedMaxSuccess} across ` +
        `${result.requestsUsed} parallel request(s); the rest were rejected (clean).`);
    } else {
      coverage.push(`Race condition at ${race.path} inconclusive: ${result.reasons.join("; ")}.`);
    }
    return result.outcome;
  }

  const executors = { authFlow: execAuthFlow, workflow: execWorkflow, race: execRace, xss: execXss, sqli: execSqli, redirect: execRedirect, exposed: execExposed,
    idor: execIdor, graphql: execGraphql, corsDeep: execCorsDeep, rateLimit: execRateLimit,
    storedXss: execStoredXss, domXss: execDomXss, authHardening: execAuthHardening,
    apiFuzz: execApiFuzz, blindSsrf: execBlindSsrf };
  const targetLabel = (c) => c.param ? `${c.path}?${c.param}=` : c.path;
  // Baseline estimate: crawl requests + expected cost of the baseline
  // plan's candidate set + soft-404 baseline fetch.
  const baselineCandidates = baselinePlan(kept, caps);
  const baselineEstimate = state.requests +
    baselineCandidates.reduce((n, c) => n + (CHECK_COST[c.type] ?? 1), 0) +
    (baselineCandidates.some((c) => c.type === "exposed") ? 1 : 0);
  let earlyStop = null;

  if (plannerMode === "baseline") {
    for (const c of baselineCandidates) {
      if (state.stopped) break;
      executedCounts[c.type]++;
      const outcome = await executors[c.type](c);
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
      const AUTH_DEPENDENT = new Set(["idor", "graphql", "storedXss",
        "authHardening", "apiFuzz", "blindSsrf", "workflow", "race"]);
      if (AUTH_DEPENDENT.has(pick.type) && !authFlowExecuted) {
        const depIndex = remaining.findIndex((c) => c.type === "authFlow");
        if (depIndex >= 0) {
          const [dep] = remaining.splice(depIndex, 1);
          executedCounts[dep.type]++;
          const depOutcome = await executors[dep.type](dep);
          if (depOutcome !== "skipped") banditUpdate(bandit, dep, depOutcome);
          addTrace({ action: dep.type, target: targetLabel(dep),
            outcome: depOutcome, reasons: ["dependency:before-auth-dependent-check"] });
        }
      }
      remaining.splice(remaining.indexOf(pick), 1);
      executedCounts[pick.type]++;
      const outcome = await executors[pick.type](pick);
      if (outcome !== "skipped") banditUpdate(bandit, pick, outcome);
      addTrace({ action: pick.type, target: targetLabel(pick), outcome,
        score: scored.expectedValue, prior: scored.prior,
        reasons: scored.reasons.length ? scored.reasons : ["base-prior"] });
    }
  }

  coverage.push(`Reflected-XSS canary: tested ${stats.xss.tested} parameter instance(s) (cap ${limits.maxXssParams}); ${stats.xss.clean} clean.`);
  const xssCandidates = kept.filter((c) => c.type === "xss").length;
  if (xssCandidates > stats.xss.tested)
    coverage.push(`XSS coverage gap: ${xssCandidates - stats.xss.tested} parameter instance(s) were not canary-tested (cap, budget or planner early-stop).`);
  coverage.push(`SQLi differential: tested ${stats.sqli.tested} parameter instance(s) (cap ${limits.maxSqliParams}, redirect-named params excluded); ${stats.sqli.clean} clean. No extraction, no time-based probes.`);
  coverage.push(stats.redirect.tested || kept.some((c) => c.type === "redirect")
    ? `Open redirect: tested ${stats.redirect.tested} redirect-named parameter(s); ${stats.redirect.clean} clean.`
    : "Open redirect: no redirect-named parameters (url/next/redirect/return/to/…) discovered in crawl — not tested.");
  coverage.push(`Exposed files: probed ${stats.exposed.tested} of ${EXPOSED_PATHS.length} curated path(s) against a random-path soft-404 baseline; ${stats.exposed.clean} clean. File contents are never stored or returned.`);
  if (advanced.checks.idor)
    coverage.push(`IDOR differential: tested ${stats.idor.tested} direction(s) across ${idorPairs.length} object pair(s) ` +
      `(cap ${limits.maxIdorObjects} pairs, 6 GETs/pair: owner/cross/unauthenticated); ${stats.idor.clean} clean. ` +
      `Bodies compared in memory only — status/size/sha256 stored, content never. ` +
      `Test-account header values are memory-only and appear nowhere in this report.`);
  if (wantGraphql)
    coverage.push(`GraphQL introspection: ${stats.graphql.tested} fixed read-only POST query to ${advanced.graphql?.path || "(not run)"} ` +
      `(documented exception to GET-only; cap ${limits.maxGraphqlRequests} request, no mutation, no data query).`);
  if (wantCorsDeep)
    coverage.push(`CORS deep probe: ${advanced.corsDeep?.variants.length ?? 0} attacker Origin variant(s) ` +
      `(evil/null/suffix-trick/http-downgrade, cap ${limits.maxCorsDeepRequests}); no credentials sent.`);
  if (wantRateLimit)
    coverage.push(`Rate-limit probe (opt-in): ${advanced.rateLimit?.requests ?? 0} GET(s) to ${advanced.rateLimit?.path || "(not run)"} ` +
      `(cap ${limits.maxRateLimitRequests}, engine spacing applies, stops on 429/5xx).`);
  if (wantStoredXss)
    coverage.push(`Stored-XSS canary (opt-in): tested ${stats.storedXss.tested} submission(s) (cap ${limits.maxStoredXssSubmissions}, ` +
      `${wantStoredXssPost ? "GET + POST forms" : "GET forms only; POST needs separate opt-in"}); ${stats.storedXss.clean} clean. ` +
      `Canary is non-script; confirmed findings include cleanup guidance for the test entry.`);
  if (wantDomXss)
    coverage.push(`DOM XSS static analysis (opt-in): analyzed ${stats.domXss.tested} same-host bundle(s) (cap ${limits.maxDomXssBundles}); ` +
      `source->sink flows are candidates — no JavaScript executed, reachability unproven.`);
  if (wantAuthHardening || wantLogoutCheck)
    coverage.push(`Auth hardening (opt-in): cookie-scope from observed Set-Cookie headers` +
      `${wantLogoutCheck ? "; logout invalidation via the single documented denylist exception for the exact user-supplied logout URL" : ""}` +
      `${opts.resetTokenSample ? "; reset-token sample pattern analysed in memory (value never stored)" : ""}.`);
  if (wantApiFuzz)
    coverage.push(`API schema fuzzing (opt-in): ${stats.apiFuzz.tested} probe(s) executed (cap ${limits.maxApiFuzzRequests} requests; ` +
      `GET/HEAD/OPTIONS${wantMassAssignmentPost ? " + one harmless-field mass-assignment POST to the designated endpoint" : "; mass-assignment POST not opted in"}).`);
  if (wantAuthFlow)
    coverage.push(`Auth flow (opt-in, Phase 4B): form login with supplied test accounts ` +
      `(cap ${limits.maxLoginAttempts} attempts total, one per account, never retried; ` +
      `MFA/CAPTCHA/lockout stop for a manual step). Session cookies captured in memory only ` +
      `feed later checks when no manual auth headers were supplied; CSRF/session findings are ` +
      `candidate/probable from form/cookie evidence — state-changing forms are inspected, never submitted.`);
  if (wantWorkflow && advanced.workflow?.enabled)
    coverage.push(`Workflow (opt-in, Phase 5A): verdicts baseline=${advanced.workflow.verdicts.baseline}, ` +
      `skip=${advanced.workflow.verdicts.skip}, tamper=${advanced.workflow.verdicts.tamper}, ` +
      `replay=${advanced.workflow.verdicts.replay}, orderInversion=${advanced.workflow.verdicts.orderInversion}; ` +
      `step trace (names/paths/statuses, variable names only) in the advanced section.`);
  if (wantRace && advanced.race?.enabled)
    coverage.push(`Race condition (opt-in, Phase 5B): ${advanced.race.method} ${advanced.race.path} ` +
      `fired as ${advanced.race.requestsUsed} identical parallel request(s) ` +
      `(${advanced.race.countPerBurst}/burst x ${advanced.race.burstsRun} burst(s), cap ${limits.maxRaceCount}/burst, ` +
      `${limits.maxRaceBursts} bursts, no retries, redirects not followed); ` +
      `${advanced.race.successes} success(es) vs stated limit ${advanced.race.expectedMaxSuccess} ` +
      `-> ${advanced.race.verdict}. Safe test data only — a successful race consumes the ` +
      `resource multiple times by design. Parameter/auth values never recorded.`);
  if (wantBlindSsrf)
    coverage.push(`Blind-SSRF canary (opt-in): tested ${stats.blindSsrf.tested} URL-like parameter(s) (cap ${limits.maxBlindSsrfParams}); ` +
      `canary is our own signed public endpoint (1h expiry, fixed-text response, IP stored only as salted hash).`);
  coverage.push(plannerMode === "agent"
    ? `Planner: agent (${PLANNER_VERSION}) ordered check-instances by expected value per request from structured signals only (param/path/reflection/tech/outcome bandit), re-planning after each result${earlyStop ? `; stopped early — ${earlyStop}` : ""}. No LLM; deterministic scope/budget code decided what could run. Decision trace below.`
    : `Planner: deterministic baseline (fixed order ${BASELINE_ORDER.join(" → ")}). Decision trace below.`);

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
    ? "Limits: GET only except documented opt-in POSTs (fixed read-only GraphQL introspection; stored-XSS form submission and mass-assignment probe behind separate opt-ins; form-login POST with supplied test accounts behind the auth-flow opt-in, <=3 attempts, MFA/CAPTCHA/lockout stop; POST steps inside a user-designated workflow behind the workflow opt-in, <=8 steps/<=30 requests, safe test data only; one user-designated race endpoint behind the race opt-in, <=20 parallel identical requests/burst, <=2 bursts, stated expected-success limit, safe test coupon/account only); no JavaScript execution; test-account auth headers (if supplied) are memory-only and never stored. Self-hosted runner under attested program scope; curated Nuclei candidates, if requested, are listed separately and are never confirmed. Clean means no findings from these checks, never \"secure\"."
    : "Limits: GET only except documented opt-in POSTs (fixed read-only GraphQL introspection; stored-XSS form submission and mass-assignment probe behind separate opt-ins; form-login POST with supplied test accounts behind the auth-flow opt-in, <=3 attempts, MFA/CAPTCHA/lockout stop; POST steps inside a user-designated workflow behind the workflow opt-in, <=8 steps/<=30 requests, safe test data only; one user-designated race endpoint behind the race opt-in, <=20 parallel identical requests/burst, <=2 bursts, stated expected-success limit, safe test coupon/account only); no JavaScript execution, no Nuclei templates in the hosted engine (curated Nuclei ships in the self-hosted runner, slice 8); test-account auth headers (if supplied) are memory-only and never stored. Clean means no findings from these checks, never \"secure\".");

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
