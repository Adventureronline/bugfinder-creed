// Tier 2 active checks (slice 4): bounded crawl + safe proof checks that
// run ONLY behind the slice-3 scope gate. Every single request URL —
// including every redirect hop — is re-checked with decideScope() before
// it is fetched; a deny aborts that request, never "tries anyway".
//
// Hard budgets (not user-tunable upward): <=120 target requests, <=90s,
// GET only, >=200ms between requests to the host (sequential fetching, so
// concurrency is 1, under the <=3 cap), 512KB streamed response cap,
// stop after 5 consecutive 5xx/network errors.
//
// Tier 3 techniques are absent: no brute force, no DoS, no exploitation,
// no data extraction, no auth bypass, no POST/state-changing requests,
// no script-execution payloads, no time-based SQLi.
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

export const TIER2_RULESET = "tier2-0.2.0";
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
  /mysql_fetch|mysqli?_|pg_query|sqlite3?\.|ora-\d{5}|microsoft ole db|odbc.*driver/i,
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
  return /<title>Index of \//i.test(body || "") || /<h1>Index of \//i.test(body || "");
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

async function defaultFetcher(url, { headers: extraHeaders } = {}) {
  const v = validateTargetUrl(url);
  if (!v.ok) throw new Error(`Blocked by policy: ${v.error}`);
  await resolveAndValidate(v.host);
  const res = await fetch(url, {
    method: "GET", redirect: "manual",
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
//   scopeDecider?, identification?, limitCeilings?, scopeInfo? })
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
  async function request(urlStr, { followRedirects = true } = {}) {
    let url = urlStr;
    for (let hop = 0; hop <= limits.maxRedirects; hop++) {
      const decision = scopeDecider(url);
      if (!decision.allowed) {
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
        res = await fetcher(url, { method: "GET", headers: identificationHeaders });
      } catch {
        state.consecutiveErrors++;
        return { error: true, url, status: 0, body: "", headers: new Headers(), size: 0, contentType: "" };
      }
      if (res.status >= 500) state.consecutiveErrors++; else state.consecutiveErrors = 0;
      const location = res.headers?.get?.("location");
      if (followRedirects && [301, 302, 303, 307, 308].includes(res.status) && location) {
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
  const paramMap = new Map();
  for (const [k, v] of startUrl.searchParams)
    if (!SENSITIVE_PARAM.test(k))
      paramMap.set(paramKey({ url: startUrl.toString(), param: k }),
        { url: startUrl.toString(), param: k, value: v, source: "start-url" });
  let pages = 0, postForms = 0, getForms = 0;
  const crawlResponses = [];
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
    for (const f of forms) (f.method === "get" ? getForms++ : postForms++);
    for (const p of params) if (!paramMap.has(paramKey(p))) paramMap.set(paramKey(p), p);
    if (depth < limits.maxCrawlDepth)
      for (const u of urls) if (!visited.has(u.replace(/\/$/, ""))) queue.push({ url: u, depth: depth + 1 });
  }
  const allParams = [...paramMap.values()];
  coverage.push(`Crawl: ${pages} page(s) on exact host ${host} (depth <=${limits.maxCrawlDepth}, cap ${limits.maxCrawlPages}); ${allParams.length} unique parameter instance(s), ${getForms} GET form(s), ${postForms} POST form(s) recorded but never submitted.`);
  if (queue.length) coverage.push(`Crawl truncated: ${queue.length} discovered URL(s) not visited (page/budget cap).`);

  // --- candidate check-instances (slice 6 planner input) ---
  // Candidates carry ONLY structured signals; no raw page text reaches
  // the planner, so instruction-like page content cannot steer it.
  addTrace({ action: "crawl", target: startUrl.pathname, outcome: "done",
    reasons: [`${pages} page(s), ${allParams.length} parameter instance(s)`] });
  const caps = {
    xss: limits.maxXssParams, sqli: limits.maxSqliParams,
    redirect: limits.maxRedirectParams, exposed: EXPOSED_PATHS.length,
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
  // Every proposal is scope-filtered before execution (both planners);
  // the request choke-point re-checks again per request/redirect.
  const { kept, dropped } = filterByScope(candidates, opts.verification || null, scopeDecider);
  if (dropped.length)
    coverage.push(`Planner: ${dropped.length} proposed check-instance(s) dropped by the scope gate before execution; none were fetched.`);

  const stats = {
    xss: { tested: 0, clean: 0 }, sqli: { tested: 0, clean: 0 },
    redirect: { tested: 0, clean: 0 }, exposed: { tested: 0, clean: 0 },
  };
  const executedCounts = { xss: 0, sqli: 0, redirect: 0, exposed: 0 };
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

  const executors = { xss: execXss, sqli: execSqli, redirect: execRedirect, exposed: execExposed };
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
    ? "Limits: GET only, no authentication, no JavaScript execution, no POST forms. Self-hosted runner under attested program scope; curated Nuclei candidates, if requested, are listed separately and are never confirmed. Clean means no findings from these checks, never \"secure\"."
    : "Limits: GET only, no authentication, no JavaScript execution, no POST forms, no Nuclei templates in the hosted engine (curated Nuclei ships in the self-hosted runner, slice 8). Clean means no findings from these checks, never \"secure\".");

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
