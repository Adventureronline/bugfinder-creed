// Phase 3A benchmark: expanded labelled fixture app (vulnerable/fixed
// twins across classes) run through the real Tier 2 engine, plus a
// Juice Shop harness that runs the same engine against a locally
// started OWASP Juice Shop via an injected scope decider.
//
// Production scope is NOT weakened: the harness decider exists only in
// this module's benchmark entry points and allows exactly one origin
// (the local benchmark target). Hosted decideScope still blocks
// localhost/private IPs — asserted in tests.
import { runTier2 } from "./tier2.js";
import { readBodyCapped } from "./scan.js";
import { checkHeaders, checkCookies, checkSecrets } from "./checks.js";
import { analyzeJwt, b64urlEncode } from "./jwt.js";
import { takeoverFinding, jsIntelFindings, extractJsIntel } from "./recon.js";
import { domXssFindings } from "./dom-xss.js";

export const BENCH_HOST = "bench.example.com";
const VERIFIED = { host: BENCH_HOST, status: "verified",
  expiresAt: new Date(Date.now() + 86400_000).toISOString() };

const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;")
  .replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");

// Fixture app factory. vuln=true serves the vulnerable twin of every
// route; vuln=false the fixed twin. Same routes, same seeds — the only
// difference is the planted behaviour, so FP/FN attribution is clean.
export function makeBenchmarkFetcher({ vuln }) {
  let rateCount = 0;
  const storedComments = []; // Phase 3B stored-XSS fixture state
  const page = (body, status = 200, headers = {}) => ({
    status, body, size: body.length, contentType: "text/html",
    headers: new Headers(headers),
  });
  const json = (obj, status = 200, headers = {}) => {
    const body = JSON.stringify(obj);
    return { status, body, size: body.length, contentType: "application/json",
      headers: new Headers(headers) };
  };
  return async (url, opts = {}) => {
    const u = new URL(url);
    const p = u.pathname;
    const q = u.searchParams.get("q") || "";
    const id = u.searchParams.get("id") || "1";
    const headers = opts.headers || {};
    const user = headers["x-bench-user"] || headers["X-Bench-User"] || null;

    if (p === "/bench" || p === "/bench/")
      return page(`<html><body><h1>Benchmark fixture (${vuln ? "vulnerable" : "fixed"})</h1></body></html>`);
    // reflected XSS, body context
    if (p === "/bench/search")
      return page(`<html><body>Results for: ${vuln ? q : esc(q)}</body></html>`);
    // reflected XSS, attribute context
    if (p === "/bench/attr")
      return page(`<html><body><input value="${vuln ? q : esc(q)}"></body></html>`);
    // stored XSS: submission stores the value; the listing page
    // renders stored values unescaped (vuln) or escaped (fixed).
    // Phase 3B engine submits a canary and re-fetches the listing.
    if (p === "/bench/comment") {
      const comment = u.searchParams.get("comment") || q;
      if (comment) storedComments.push(comment);
      return page(`<html><body>Comment received.</body></html>`);
    }
    if (p === "/bench/comments")
      return page(`<html><body><ul>${storedComments.map((c) =>
        `<li>${vuln ? c : esc(c)}</li>`).join("")}</ul></body></html>`);
    // SQLi error-based
    if (p === "/bench/item") {
      if (vuln && id.includes("'"))
        return page(`<html><body>You have an error in your SQL syntax near the supplied value</body></html>`);
      return page(/^\d+$/.test(id)
        ? `<html><body>1 item found: Widget with a fairly long description text here</body></html>`
        : `<html><body>0 items found for that identifier value</body></html>`);
    }
    // SQLi boolean differential (quote probe must stay similar to
    // baseline, AND 1=1 matches, AND 1=2 diverges)
    if (p === "/bench/bool") {
      if (!vuln)
        return page(/^\d+$/.test(id)
          ? `<html><body>product catalogue listing widget gadget sprocket available in stock now</body></html>`
          : `<html><body>product catalogue listing widget gadget sprocket available in stock now</body></html>`);
      if (/AND\s+1\s*=\s*2/i.test(id))
        return page(`<html><body>no matching records in the database table</body></html>`);
      return page(`<html><body>product catalogue listing widget gadget sprocket available in stock now</body></html>`);
    }
    // open redirect
    if (p === "/bench/redirect") {
      const next = u.searchParams.get("next") || "/bench";
      const loc = vuln ? next
        : (next.startsWith("/") && !next.startsWith("//") ? next : "/bench");
      return page("", 302, { location: loc });
    }
    // directory listing / verbose error (crawl-observed)
    if (p === "/bench/files/")
      return vuln
        ? page(`<html><head><title>Index of /bench/files</title></head><body><h1>Index of /bench/files</h1><a href="secret.txt">secret.txt</a></body></html>`)
        : page(`<html><body>Forbidden</body></html>`, 403);
    if (p === "/bench/error")
      return vuln
        ? page(`<html><body>Stack trace: at BenchHandler.run (bench.js:42:13) fatal error: uncaught exception</body></html>`, 500)
        : page(`<html><body>Something went wrong. Reference code BENCH-500.</body></html>`, 500);
    // exposed files
    if (p === "/.env")
      return vuln
        ? { status: 200, body: "DATABASE_URL=postgres://bench:bench@db/bench\nAPI_KEY=bench-fake-key\nSECRET=bench-fake\n",
            size: 80, contentType: "text/plain", headers: new Headers() }
        : page("<html><body>Not found</body></html>", 404);
    if (p === "/.git/HEAD")
      return vuln
        ? { status: 200, body: "ref: refs/heads/main\n", size: 21,
            contentType: "text/plain", headers: new Headers() }
        : page("<html><body>Not found</body></html>", 404);
    if (p === "/lab/.env") // our own lab fixture path: absent in bench app
      return page("<html><body>Not found</body></html>", 404);
    // IDOR objects: 1=alice, 2=bob
    const objMatch = p.match(/^\/bench\/object\/(\d+)$/);
    if (objMatch) {
      const owner = objMatch[1] === "1" ? "alice" : "bob";
      if (!user) return json({ error: "unauthenticated" }, 401);
      if (!vuln && user !== owner) return json({ error: "forbidden" }, 403);
      return json({ id: Number(objMatch[1]), owner, email: `${owner}@bench.example`, plan: "pro", balance: 42 });
    }
    // GraphQL introspection
    if (p === "/bench/graphql") {
      if (!vuln) return json({ errors: [{ message: "introspection disabled" }] }, 403);
      return json({ data: { __schema: { queryType: { name: "Query" },
        types: [{ name: "Query" }, { name: "User" }, { name: "Order" }] } } });
    }
    // CORS deep probe target
    if (p === "/bench/api") {
      const origin = headers.origin || headers.Origin;
      const h = {};
      if (vuln && origin) {
        h["access-control-allow-origin"] = origin;
        h["access-control-allow-credentials"] = "true";
      } else if (origin === `https://${BENCH_HOST}`) {
        h["access-control-allow-origin"] = origin;
      }
      return json({ ok: true }, 200, h);
    }
    // rate-limit target
    if (p === "/bench/ping") {
      rateCount++;
      if (!vuln && rateCount > 3)
        return json({ error: "slow down" }, 429, { "retry-after": "60" });
      return json({ pong: true });
    }
    return page("<html><body>Not found</body></html>", 404);
  };
}

const SEEDS = [
  "/bench/search?q=widget", "/bench/attr?q=widget", "/bench/comment?q=hello",
  "/bench/item?id=1", "/bench/bool?id=1", "/bench/redirect?next=/bench",
  "/bench/files/", "/bench/error",
].map((path) => ({ url: `https://${BENCH_HOST}${path}`, source: "benchmark" }));

// Ground truth: one row per labelled instance. match = checkId +
// url substring that a finding must carry to count as detecting it.
export const BENCHMARK_GROUND_TRUTH = [
  { class: "xss-reflected", checkId: "tier2.xss.reflected", match: "/bench/search?", note: "body-context reflection" },
  { class: "xss-reflected", checkId: "tier2.xss.reflected", match: "/bench/attr?", note: "attribute-context reflection" },
  { class: "xss-stored", checkId: "tier2.xss.stored", match: "/bench/comments", note: "Phase 3B: canary submitted via GET form, listing re-fetched; confirmed only if persisted unescaped" },
  { class: "sqli", checkId: "tier2.sqli.differential", match: "/bench/item?", note: "error-based" },
  { class: "sqli", checkId: "tier2.sqli.differential", match: "/bench/bool?", note: "boolean differential" },
  { class: "open-redirect", checkId: "tier2.open-redirect", match: "/bench/redirect?", note: "next param" },
  { class: "exposed-file", checkId: "tier2.exposed-file", match: "/.env", note: "dotenv with secret-like keys" },
  { class: "exposed-file", checkId: "tier2.exposed-file", match: "/.git/HEAD", note: "git HEAD ref" },
  { class: "dirlist", checkId: "tier2.dirlist", match: "/bench/files", note: "Index of listing" },
  { class: "verbose-error", checkId: "tier2.verbose-error", match: "/bench/error", note: "stack trace in body" },
  { class: "idor", checkId: "tier2.idor.differential", match: "/bench/object/1", note: "A object fetched as B" },
  { class: "idor", checkId: "tier2.idor.differential", match: "/bench/object/2", note: "B object fetched as A" },
  { class: "graphql", checkId: "tier2.graphql.introspection", match: "/bench/graphql", note: "introspection enabled" },
  { class: "cors", checkId: "tier2.cors.deep", match: "/bench/api", note: "credentialed origin reflection" },
  { class: "rate-limit", checkId: "tier2.rate-limit.absent", match: "/bench/ping", note: "no 429 in 20 requests" },
];

// Tier 1 / pure-function labelled pairs (headers, cookies, secrets,
// JWT, takeover shape, source map). Each returns findings for vuln and
// fixed inputs; detection = expected checkId present.
export function tier1BenchmarkCases() {
  const url = `https://${BENCH_HOST}/`;
  const strongHeaders = new Headers({
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; script-src 'self' 'nonce-abc' 'strict-dynamic'; frame-ancestors 'self'; object-src 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
  });
  const weakHeaders = new Headers({
    "content-security-policy": "default-src *; script-src 'unsafe-inline' 'unsafe-eval'",
    "server": "Apache/2.4.49",
    "x-powered-by": "PHP/7.4.3",
  });
  const jwtNone = `${b64urlEncode({ alg: "none", typ: "JWT" })}.${b64urlEncode({ sub: "1", role: "admin" })}.`;
  const now = Math.floor(Date.now() / 1000);
  const jwtGood = `${b64urlEncode({ alg: "RS256", typ: "JWT" })}.${b64urlEncode({ sub: "1", iat: now, exp: now + 3600 })}.fakesig`;
  const bundle = `fetch("/api/users");\n//# sourceMappingURL=main.js.map`;
  return [
    { class: "headers", checkId: "hdr.csp.unsafe-inline",
      vuln: () => checkHeaders(weakHeaders, url, true).findings,
      fixed: () => checkHeaders(strongHeaders, url, true).findings },
    { class: "headers", checkId: "hdr.csp.missing",
      vuln: () => checkHeaders(new Headers(), url, true).findings,
      fixed: () => checkHeaders(strongHeaders, url, true).findings },
    { class: "cookies", checkId: "cookie.httponly.missing",
      vuln: () => checkCookies(["PHPSESSID=abc123; Path=/"], url, true).findings,
      fixed: () => checkCookies(["PHPSESSID=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"], url, true).findings },
    { class: "cookies", checkId: "cookie.secure.missing",
      vuln: () => checkCookies(["sessionid=abc123; Path=/; HttpOnly"], url, true).findings,
      fixed: () => checkCookies(["sessionid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"], url, true).findings },
    { class: "secret", checkId: "secret.pattern",
      vuln: () => checkSecrets(`<script>var k="AKIAIOSFODNN7EXAMPLE";</script>`, url).findings ?? checkSecrets(`<script>var k="AKIAIOSFODNN7EXAMPLE";</script>`, url),
      fixed: () => checkSecrets(`<script>var k="public-config";</script>`, url).findings ?? checkSecrets(`<script>var k="public-config";</script>`, url) },
    { class: "jwt", checkId: "jwt.alg-none",
      vuln: () => analyzeJwt(jwtNone).issues.map((i) => ({ checkId: `jwt.${i.id}` })),
      fixed: () => analyzeJwt(jwtGood).issues.map((i) => ({ checkId: `jwt.${i.id}` })) },
    { class: "takeover", checkId: "dns.subdomain-takeover.candidate",
      vuln: () => { const f = takeoverFinding({ subdomain: "old.bench.example.com", cname: "bench.github.io", dangling: true }); return f ? [f] : []; },
      fixed: () => { const f = takeoverFinding({ subdomain: "old.bench.example.com", cname: "bench.github.io", dangling: false }); return f ? [f] : []; } },
    { class: "sourcemap", checkId: "js.sourcemap.exposed",
      vuln: () => jsIntelFindings(extractJsIntel(bundle, `https://${BENCH_HOST}/main.js`), { sourceMapStatus: 200 }),
      fixed: () => jsIntelFindings(extractJsIntel(bundle, `https://${BENCH_HOST}/main.js`), { sourceMapStatus: 404 }) },
    { class: "dom-xss", checkId: "dom.xss.candidate",
      vuln: () => domXssFindings(
        "var q = location.hash.slice(1); document.getElementById('o').innerHTML = q;",
        `https://${BENCH_HOST}/main.js`),
      fixed: () => domXssFindings(
        "var q = location.hash.slice(1); document.getElementById('o').textContent = q;" +
        "var h = DOMPurify.sanitize(location.search); el.innerHTML = h;",
        `https://${BENCH_HOST}/main.js`) },
  ];
}

function scoreInstances(instances) {
  // instances: [{class, label: 'vuln'|'fixed', detected: bool}]
  const byClass = {};
  for (const inst of instances) {
    const c = byClass[inst.class] ||= { tp: 0, fn: 0, fp: 0, tn: 0 };
    if (inst.label === "vuln") inst.detected ? c.tp++ : c.fn++;
    else inst.detected ? c.fp++ : c.tn++;
  }
  const finish = (c) => ({
    ...c,
    precision: c.tp + c.fp ? Number((c.tp / (c.tp + c.fp)).toFixed(3)) : null,
    recall: c.tp + c.fn ? Number((c.tp / (c.tp + c.fn)).toFixed(3)) : null,
  });
  const totals = { tp: 0, fn: 0, fp: 0, tn: 0 };
  for (const c of Object.values(byClass))
    for (const k of Object.keys(totals)) totals[k] += c[k];
  return {
    byClass: Object.fromEntries(Object.entries(byClass).map(([k, c]) => [k, finish(c)])),
    totals: finish(totals),
  };
}

async function runFixtureApp(vuln) {
  return runTier2(`https://${BENCH_HOST}/bench`, {
    verification: VERIFIED,
    fetcher: makeBenchmarkFetcher({ vuln }),
    planner: "baseline",
    limits: { minIntervalMs: 0 },
    limitCeilings: { maxRequests: 300, maxDurationMs: 120_000 },
    seeds: SEEDS,
    authA: "x-bench-user: alice",
    authB: "x-bench-user: bob",
    checks: { idor: true, graphql: true, corsDeep: true, rateLimit: true, storedXss: true },
    storedXss: { submitUrl: `https://${BENCH_HOST}/bench/comment`, param: "comment",
      listingUrl: `https://${BENCH_HOST}/bench/comments`, method: "GET" },
    idorObjects: [{ aUrl: `https://${BENCH_HOST}/bench/object/1`,
                    bUrl: `https://${BENCH_HOST}/bench/object/2` }],
    graphqlUrl: `https://${BENCH_HOST}/bench/graphql`,
    corsUrl: `https://${BENCH_HOST}/bench/api`,
    rateLimitUrl: `https://${BENCH_HOST}/bench/ping`,
  });
}

export async function runFixtureBenchmark() {
  const [vulnReport, fixedReport] = [await runFixtureApp(true), await runFixtureApp(false)];
  const detected = (report, gt) =>
    report.findings.some((f) => f.checkId === gt.checkId && f.url.includes(gt.match));
  const instances = [];
  const failures = [];
  for (const gt of BENCHMARK_GROUND_TRUTH) {
    const tp = detected(vulnReport, gt);
    const fp = detected(fixedReport, gt);
    instances.push({ class: gt.class, label: "vuln", detected: tp });
    instances.push({ class: gt.class, label: "fixed", detected: fp });
    if (!tp) failures.push({ kind: "FN", class: gt.class, checkId: gt.checkId, match: gt.match, note: gt.note });
    if (fp) failures.push({ kind: "FP", class: gt.class, checkId: gt.checkId, match: gt.match, note: gt.note });
  }
  // Unmatched findings on the fixed app are FPs outside ground truth;
  // unmatched on vuln app are listed for adjudication, not auto-TP.
  const matched = (report) => new Set(report.findings.filter((f) =>
    BENCHMARK_GROUND_TRUTH.some((gt) => f.checkId === gt.checkId && f.url.includes(gt.match))));
  const fixedUnmatched = fixedReport.findings.filter((f) => !matched(fixedReport).has(f));
  const vulnUnmatched = vulnReport.findings.filter((f) => !matched(vulnReport).has(f));
  for (const f of fixedUnmatched)
    failures.push({ kind: "FP-unmatched", class: f.checkId, checkId: f.checkId, match: f.url, note: f.title });

  const tier1Instances = [];
  const tier1Failures = [];
  for (const c of tier1BenchmarkCases()) {
    const has = (list) => (list || []).some((f) => f.checkId === c.checkId);
    const tp = has(c.vuln()), fp = has(c.fixed());
    tier1Instances.push({ class: c.class, label: "vuln", detected: tp });
    tier1Instances.push({ class: c.class, label: "fixed", detected: fp });
    if (!tp) tier1Failures.push({ kind: "FN", class: c.class, checkId: c.checkId });
    if (fp) tier1Failures.push({ kind: "FP", class: c.class, checkId: c.checkId });
  }

  const tier2Score = scoreInstances(instances);
  const tier1Score = scoreInstances(tier1Instances);
  const allScore = scoreInstances([...instances, ...tier1Instances]);
  return {
    kind: "expanded-fixture",
    method: "Real Tier 2 engine (baseline planner) against vulnerable/fixed twin fixture apps with identical routes/seeds (mock fetcher, no network), plus Tier 1 pure-function pairs. Ground truth pre-registered in lib/benchmark.js BENCHMARK_GROUND_TRUTH.",
    groundTruth: BENCHMARK_GROUND_TRUTH,
    labelledInstances: instances.length + tier1Instances.length,
    pairs: BENCHMARK_GROUND_TRUTH.length + tier1BenchmarkCases().length,
    tier2: { ...tier2Score, requestsVuln: vulnReport.requestsUsed, requestsFixed: fixedReport.requestsUsed },
    tier1: tier1Score,
    totals: allScore.totals,
    byClass: allScore.byClass,
    failures: [...failures, ...tier1Failures],
    unmatchedFindings: {
      vulnerableApp: vulnUnmatched.map((f) => ({ checkId: f.checkId, title: f.title, url: f.url })),
      fixedApp: fixedUnmatched.map((f) => ({ checkId: f.checkId, title: f.title, url: f.url })),
    },
    // Labelled findings for calibration: every ground-truth instance
    // with the triage probability the engine attached (vuln run TP/FN
    // and fixed run FP carry probabilities; TN = no finding, excluded).
    labelledFindings: [
      ...vulnReport.findings.map((f) => ({
        checkId: f.checkId, severity: f.severity, confidence: f.confidence,
        probability: f.triage?.probability ?? null,
        label: BENCHMARK_GROUND_TRUTH.some((gt) => f.checkId === gt.checkId && f.url.includes(gt.match)) ? 1 : 0,
        source: "fixture-vuln",
      })),
      ...fixedReport.findings.map((f) => ({
        checkId: f.checkId, severity: f.severity, confidence: f.confidence,
        probability: f.triage?.probability ?? null, label: 0, source: "fixture-fixed",
      })),
    ],
    limits: "Fixture twins are labelled by construction and share route shapes with the checks; this measures detection behaviour per class, not field precision. Stored XSS (Phase 3B) is now a true positive via canary submit + listing re-fetch; DOM XSS is a Tier 1 static-analysis candidate pair.",
  };
}

// ---------- Juice Shop harness ----------
// Scope decider for the LOCAL benchmark target only: allows exactly
// the Juice Shop origin started by the operator, denies everything
// else (including other localhost ports and denylisted paths).
export function benchmarkScopeDecider(origin) {
  const allowed = new URL(origin);
  return (rawUrl) => {
    let url;
    try { url = new URL(rawUrl); } catch {
      return { allowed: false, reasons: ["invalid URL"], host: null, path: null };
    }
    const host = url.hostname.toLowerCase();
    const reasons = [];
    if (url.origin !== allowed.origin)
      reasons.push(`Benchmark harness allows only ${allowed.origin}; ${url.origin} denied.`);
    if (url.username || url.password) reasons.push("embedded credentials denied");
    const seg = url.pathname.toLowerCase().split("/").filter(Boolean);
    if (seg.some((s) => ["logout", "delete", "destroy"].includes(s)))
      reasons.push("denylisted state-changing path");
    return reasons.length
      ? { allowed: false, reasons, host, path: url.pathname }
      : { allowed: true, reasons: [`Local benchmark target ${allowed.origin} (operator-started Juice Shop).`], host, path: url.pathname };
  };
}

// Pre-registered Juice Shop ground truth for checks our engine can
// plausibly detect with safe GET probes. Registered from public
// challenge knowledge BEFORE running (directory listing /ftp, open
// redirect /redirect, product-search SQLi/XSS reflection, verbose
// errors). Authenticated challenges (IDOR basket, login SQLi POST)
// are out of engine scope and listed as not-tested, not FN.
export const JUICE_GROUND_TRUTH = [
  { class: "dirlist", checkId: "tier2.dirlist", match: "/ftp", note: "Juice Shop /ftp directory listing (Confidential Document challenge family)" },
  { class: "open-redirect", checkId: "tier2.open-redirect", match: "/redirect?", note: "/redirect?to= allowlist-bypass family; arbitrary canary host gets HTTP 406 (allowlist works), bypass needs a crafted allowlisted-host URL our generic canary does not attempt — FN published" },
  { class: "sqli", checkId: "tier2.sqli.differential", match: "/rest/products/search", note: "product search SQLi (GET q param)" },
  { class: "xss-reflected", checkId: "tier2.xss.reflected", match: "/rest/products/search", note: "DOM XSS in Angular UI (#/search?q=); server response does not reflect canary unescaped in HTML (quote breaks SQL first) — FN for server-side canary; Phase 3B DOM static analysis makes this class candidate-detectable from fetched bundles (dom.xss.candidate); Phase 4A runner --dom-exec (real Chrome on hunter machine) makes it execution-testable, not yet re-run against Juice Shop (no browser in benchmark environment)" },
  { class: "exposed-file", checkId: "tier2.exposed-file", match: "/.env", note: "expected clean: Juice Shop does not expose .env (negative control)" , expect: "clean"},
  { class: "idor", checkId: "tier2.idor.differential", match: "/rest/basket", note: "basket IDOR needs registered accounts + POST login; not tested by GET-only engine", expect: "not-tested" },
];

export async function runJuiceBenchmark(origin = "http://127.0.0.1:3001") {
  const seeds = [
    "/rest/products/search?q=apple",
    "/redirect?to=/",
    "/ftp/",
    "/",
  ].map((path) => ({ url: `${origin}${path}`, source: "juice-benchmark" }));
  // Benchmark-only fetcher: the production defaultFetcher SSRF-blocks
  // private IPs (correctly). This fetcher refuses anything outside
  // the exact benchmark origin, mirroring the harness scope decider.
  const juiceFetcher = async (url, { headers, method = "GET", body } = {}) => {
    if (new URL(url).origin !== new URL(origin).origin)
      throw new Error("benchmark fetcher: origin not allowed");
    const res = await fetch(url, { method, body, redirect: "manual",
      headers: { "user-agent": "BugFinderCreed/0.3 benchmark (local Juice Shop)", ...(headers || {}) },
      signal: AbortSignal.timeout(10_000) });
    const { buf } = await readBodyCapped(res, 512 * 1024);
    return { status: res.status, headers: res.headers, body: buf.toString("utf8"),
      size: buf.length, contentType: res.headers.get("content-type") || "" };
  };
  const report = await runTier2(`${origin}/`, {
    fetcher: juiceFetcher,
    scopeDecider: benchmarkScopeDecider(origin),
    scopeInfo: { kind: "local-benchmark", origin },
    planner: "baseline",
    limits: { minIntervalMs: 50 },
    limitCeilings: { maxRequests: 200, maxDurationMs: 180_000, maxCrawlPages: 10 },
    seeds,
    checks: { corsDeep: true },
    corsUrl: `${origin}/rest/products/search?q=apple`,
  });
  const results = JUICE_GROUND_TRUTH.map((gt) => {
    const hit = report.findings.some((f) => f.checkId === gt.checkId && f.url.includes(gt.match));
    const verdict = gt.expect === "not-tested" ? "not-tested"
      : gt.expect === "clean" ? (hit ? "FP" : "TN")
      : hit ? "TP" : "FN";
    return { ...gt, detected: hit, verdict };
  });
  return {
    kind: "juice-shop-local",
    origin,
    method: "Real Tier 2 engine against operator-started local OWASP Juice Shop; harness scope decider allows only that origin. Seeds pre-registered from public challenge knowledge.",
    groundTruth: results,
    counts: {
      tp: results.filter((r) => r.verdict === "TP").length,
      fn: results.filter((r) => r.verdict === "FN").length,
      fp: results.filter((r) => r.verdict === "FP").length,
      tn: results.filter((r) => r.verdict === "TN").length,
      notTested: results.filter((r) => r.verdict === "not-tested").length,
    },
    findings: report.findings.map((f) => ({
      checkId: f.checkId, title: f.title, severity: f.severity,
      confidence: f.confidence, url: f.url.replace(origin, ""),
      probability: f.triage?.probability ?? null,
    })),
    requestsUsed: report.requestsUsed,
    coverage: report.coverage,
    limits: "Single local instance, GET-only safe probes, SPA crawl limits discovery; authenticated/POST challenges not tested. n is tiny — behaviour evidence, not field precision.",
  };
}
