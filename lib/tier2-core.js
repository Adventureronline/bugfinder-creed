// Tier 2 core (split from tier2.js for deploy size): ruleset/limits
// constants, pure decision helpers, crawl extraction, default fetcher.
// Behaviour unchanged — pure move.
import { createHash } from "node:crypto";
import { denylistedSegment } from "./scope.js";
import { validateTargetUrl, resolveAndValidate } from "./policy.js";
import { readBodyCapped } from "./scan.js";
import { MAX_IDOR_OBJECTS } from "./idor.js";
import {
  MAX_GRAPHQL_REQUESTS, MAX_CORS_DEEP_REQUESTS, MAX_RATE_LIMIT_REQUESTS,
} from "./api-checks.js";
import { MAX_API_FUZZ_REQUESTS } from "./api-fuzz.js";
import { MAX_LOGIN_ATTEMPTS } from "./auth-flow.js";
import { MAX_WORKFLOW_STEPS, MAX_WORKFLOW_REQUESTS } from "./workflow.js";
import { MAX_RACE_COUNT, MAX_RACE_BURSTS, MAX_RACE_REQUESTS } from "./race.js";
import { MAX_GRAPHQL_DEEP_REQUESTS } from "./graphql-deep.js";
import {
  MAX_UPLOADS, MAX_UPLOAD_REQUESTS, MAX_SSTI_PARAMS, MAX_XXE_REQUESTS,
} from "./upload-checks.js";
import { MAX_CACHE_REQUESTS } from "./cache-checks.js";
import { MAX_WS_REQUESTS } from "./ws-checks.js";
import { MAX_AUDIT7B_REQUESTS } from "./audit7b.js";

export const TIER2_RULESET = "tier2-0.12.0";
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
  maxGraphqlDeepRequests: MAX_GRAPHQL_DEEP_REQUESTS,
  maxUploads: MAX_UPLOADS,
  maxUploadRequests: MAX_UPLOAD_REQUESTS,
  maxSstiParams: MAX_SSTI_PARAMS,
  maxXxeRequests: MAX_XXE_REQUESTS,
  maxCacheRequests: MAX_CACHE_REQUESTS,
  maxWsRequests: MAX_WS_REQUESTS,
  maxAuthCrawlPages: 10, // per identity (Phase 7A)
  maxAuthzEndpoints: 6, // x unauth/A/B (Phase 7A)
  maxAudit7bRequests: MAX_AUDIT7B_REQUESTS, // Phase 7B grouped families
};

const STATIC_EXT = /\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|pdf|zip|gz|mp4|webm|mp3|map|txt|xml|json)$/i;
// Never inject into credential/session/CSRF-like parameters.
export const SENSITIVE_PARAM = /(?:pass|pwd|token|secret|csrf|session|auth|otp|pin|cvv|card)/i;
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

export async function defaultFetcher(url, { headers: extraHeaders, method = "GET", body = undefined } = {}) {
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

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
