// Phase 7B missing check families (ChatGPT+Claude audit), opt-in,
// verified-host hosted / program-scope runner only. One grouped
// candidate; every family needs its own user-designated endpoint
// (passive SRI/clickjacking/deserialization-shape analysis runs on
// crawl responses / user-supplied samples with zero requests).
//
// Canary safety contract per family:
//  * traversal: only towards a known PUBLIC file shape (robots.txt)
//    or a user-supplied lab marker — never /etc/passwd or any real
//    sensitive file; encoded + null-byte shapes included.
//  * NoSQL/command/LDAP/XPath: operator/error differentials and an
//    echo-marker command canary (timing-free); no extraction.
//  * host-header: .example.invalid canary host; reset probe uses an
//    example.invalid mailbox — no real email is ever triggered.
//  * cache deception: designated authenticated URL + ".css" suffix.
//  * OAuth: redirect_uri canary probe only, redirects never
//    followed, no code exchange; discovery doc read-only.
//  * password reset: sample token analysed in memory, never sent
//    or stored; reuse probe uses a fixed invalid canary token.
//  * mass assignment/BOLA/BFLA: harmless role/isAdmin canary fields;
//    excessive-data exposure reports field NAMES only.
//  * prototype pollution: __proto__ canary key + readback; static
//    sink scan of crawl bundles is candidate-only.
//  * HPP differential; deserialization FORMAT detection only
//    (signatures in samples/cookies — payloads never sent).
//  * sensitive-endpoint rate limit: <=10 harmless invalid attempts
//    against an example.invalid identity, stop on any lockout /
//    429 / CAPTCHA signal.
// Bodies, credential values, token samples and response content
// never enter findings/report — statuses, field names, markers and
// counts only. Total cap MAX_AUDIT7B_REQUESTS.
import { randomBytes, createHash } from "node:crypto";
import { finding } from "./checks.js";
import { analyzeResetToken } from "./auth-hardening.js";
import { analyzeCacheHeaders } from "./cache-checks.js";

export const MAX_AUDIT7B_REQUESTS = 40;
export const AUDIT7B_FAMILIES = [
  "traversal", "injection", "hostHeader", "cacheDeception", "oauth",
  "reset", "massAssignment", "prototype", "hpp", "deserialization",
  "sri", "clickjacking", "sensitiveRateLimit",
];
const PASSIVE = new Set(["deserialization", "sri", "clickjacking"]);
const FIELD_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;

function parseUrl(raw, baseUrl, label, errors) {
  if (typeof raw !== "string" || !raw.trim()) {
    errors.push(`${label} needs a user-designated URL.`);
    return null;
  }
  try {
    const u = new URL(raw.trim(), baseUrl || undefined);
    if (!["http:", "https:"].includes(u.protocol))
      errors.push(`${label} URL must be http(s).`);
    if (u.username || u.password)
      errors.push(`${label} URL must not embed credentials.`);
    u.hash = "";
    return u;
  } catch { errors.push(`${label} URL does not parse.`); return null; }
}
const plainObject = (v) => v && typeof v === "object" && !Array.isArray(v);

// validateAudit7bConfig(input, {baseUrl}) -> {ok, errors, config}
// input: { families?: [...], traversal?: {url,param,marker?},
//   injection?: {url,field?}, hostHeader?: {url,resetUrl?},
//   cacheDeception?: {url}, oauth?: {authorizeUrl,discoveryUrl?},
//   reset?: {tokenSample?,checkUrl?},
//   massAssignment?: {url,method?,body?,unauthUrl?},
//   prototype?: {url,readbackUrl?}, hpp?: {url,param},
//   deserialization?: {samples?: [..]},
//   sensitiveRateLimit?: {url,attempts?,usernameField?,passwordField?} }
// A family runs only when listed in families (default: every family
// with config supplied; passive families default on).
export function validateAudit7bConfig(input, { baseUrl } = {}) {
  const errors = [];
  let raw = input;
  if (typeof raw === "string") {
    try { raw = JSON.parse(raw); }
    catch { return { ok: false, errors: ["Audit 7B config is not valid JSON."], config: null }; }
  }
  if (!plainObject(raw))
    return { ok: false, errors: ["Audit 7B config must be an object of designated endpoints per family."], config: null };
  let families = null;
  if (raw.families !== undefined) {
    if (!Array.isArray(raw.families) || !raw.families.length)
      errors.push("families must be a non-empty array.");
    else {
      families = [];
      for (const f of raw.families) {
        if (!AUDIT7B_FAMILIES.includes(f))
          errors.push(`Unknown audit family "${String(f).slice(0, 40)}" (allowlist: ${AUDIT7B_FAMILIES.join(", ")}).`);
        else if (!families.includes(f)) families.push(f);
      }
    }
  }
  const want = (f) => families ? families.includes(f)
    : PASSIVE.has(f) || raw[f] !== undefined;
  const cfg = { families: [], designatedUrls: [] };
  const addUrl = (u) => { if (u) cfg.designatedUrls.push(u.toString()); };
  const section = (f, build) => {
    if (!want(f)) return;
    if (!PASSIVE.has(f) && !plainObject(raw[f])) {
      if (families) errors.push(`Family "${f}" selected but no designated config supplied.`);
      return;
    }
    const before = errors.length;
    const built = build(raw[f] || {});
    if (built && errors.length === before) {
      cfg[f] = built;
      cfg.families.push(f);
    }
  };

  section("traversal", (s) => {
    const url = parseUrl(s.url, baseUrl, "Traversal", errors);
    const param = typeof s.param === "string" && FIELD_RE.test(s.param) ? s.param : null;
    if (!param) errors.push("Traversal needs a parameter name (param).");
    addUrl(url);
    return url && param ? { url: url.toString(), path: url.pathname, param,
      marker: typeof s.marker === "string" ? s.marker.slice(0, 80) : null,
      plannedRequests: 6 } : null;
  });
  section("injection", (s) => {
    const url = parseUrl(s.url, baseUrl, "Injection", errors);
    const field = s.field === undefined ? "username"
      : (typeof s.field === "string" && FIELD_RE.test(s.field) ? s.field : null);
    if (!field) errors.push("Injection field name is invalid.");
    addUrl(url);
    return url && field ? { url: url.toString(), path: url.pathname, field,
      plannedRequests: 6 } : null;
  });
  section("hostHeader", (s) => {
    const url = parseUrl(s.url, baseUrl, "Host-header", errors);
    const resetUrl = s.resetUrl ? parseUrl(s.resetUrl, baseUrl, "Host-header reset", errors) : null;
    addUrl(url); addUrl(resetUrl);
    return url ? { url: url.toString(), path: url.pathname,
      resetUrl: resetUrl?.toString() || null,
      resetPath: resetUrl?.pathname || null,
      plannedRequests: resetUrl ? 2 : 1 } : null;
  });
  section("cacheDeception", (s) => {
    const url = parseUrl(s.url, baseUrl, "Cache-deception", errors);
    addUrl(url);
    return url ? { url: url.toString(), path: url.pathname, plannedRequests: 2 } : null;
  });
  section("oauth", (s) => {
    const authorizeUrl = parseUrl(s.authorizeUrl, baseUrl, "OAuth authorize", errors);
    const discoveryUrl = s.discoveryUrl
      ? parseUrl(s.discoveryUrl, baseUrl, "OAuth discovery", errors) : null;
    addUrl(authorizeUrl); addUrl(discoveryUrl);
    return authorizeUrl ? { authorizeUrl: authorizeUrl.toString(),
      path: authorizeUrl.pathname,
      discoveryUrl: discoveryUrl?.toString() || null,
      plannedRequests: discoveryUrl ? 2 : 1 } : null;
  });
  section("reset", (s) => {
    const checkUrl = s.checkUrl ? parseUrl(s.checkUrl, baseUrl, "Reset check", errors) : null;
    if (checkUrl && !checkUrl.toString().includes("{token}"))
      errors.push("Reset checkUrl must contain a {token} placeholder (replaced with a fixed invalid canary; your sample is never sent).");
    const tokenSample = typeof s.tokenSample === "string" && s.tokenSample
      ? s.tokenSample.slice(0, 512) : null;
    if (!checkUrl && !tokenSample)
      errors.push("Reset family needs a tokenSample and/or checkUrl.");
    addUrl(checkUrl);
    return { tokenSample, checkUrl: checkUrl?.toString() || null,
      path: checkUrl?.pathname || null,
      plannedRequests: checkUrl ? 2 : 0 };
  });
  section("massAssignment", (s) => {
    const url = parseUrl(s.url, baseUrl, "Mass-assignment", errors);
    const method = ["POST", "PUT", "PATCH"].includes(String(s.method || "POST").toUpperCase())
      ? String(s.method || "POST").toUpperCase() : null;
    if (!method) errors.push("Mass-assignment method must be POST, PUT or PATCH.");
    const body = plainObject(s.body) ? s.body : {};
    if (JSON.stringify(body).length > 4096)
      errors.push("Mass-assignment baseline body too large (<=4KB).");
    const unauthUrl = s.unauthUrl ? parseUrl(s.unauthUrl, baseUrl, "BFLA unauth", errors) : null;
    addUrl(url); addUrl(unauthUrl);
    return url && method ? { url: url.toString(), path: url.pathname, method,
      body, unauthUrl: unauthUrl?.toString() || null,
      plannedRequests: unauthUrl ? 3 : 2 } : null;
  });
  section("prototype", (s) => {
    const url = parseUrl(s.url, baseUrl, "Prototype-pollution", errors);
    const readbackUrl = s.readbackUrl
      ? parseUrl(s.readbackUrl, baseUrl, "Prototype readback", errors) : url;
    addUrl(url); addUrl(readbackUrl);
    return url ? { url: url.toString(), path: url.pathname,
      readbackUrl: readbackUrl.toString(), plannedRequests: 2 } : null;
  });
  section("hpp", (s) => {
    const url = parseUrl(s.url, baseUrl, "HPP", errors);
    const param = typeof s.param === "string" && FIELD_RE.test(s.param) ? s.param : null;
    if (!param) errors.push("HPP needs a parameter name (param).");
    addUrl(url);
    return url && param ? { url: url.toString(), path: url.pathname, param,
      plannedRequests: 2 } : null;
  });
  section("deserialization", (s) => {
    const samples = Array.isArray(s.samples)
      ? s.samples.filter((v) => typeof v === "string").slice(0, 10)
        .map((v) => v.slice(0, 4096)) : [];
    return { samples, plannedRequests: 0 };
  });
  section("sri", () => ({ plannedRequests: 0 }));
  section("clickjacking", () => ({ plannedRequests: 0 }));
  section("sensitiveRateLimit", (s) => {
    const url = parseUrl(s.url, baseUrl, "Sensitive rate-limit", errors);
    let attempts = Number(s.attempts ?? 6);
    if (!Number.isInteger(attempts) || attempts < 3 || attempts > 10)
      errors.push("Sensitive rate-limit attempts must be an integer 3-10.");
    const usernameField = s.usernameField === undefined ? "username"
      : (FIELD_RE.test(s.usernameField || "") ? s.usernameField : null);
    const passwordField = s.passwordField === undefined ? "password"
      : (FIELD_RE.test(s.passwordField || "") ? s.passwordField : null);
    if (!usernameField || !passwordField)
      errors.push("Sensitive rate-limit field names are invalid.");
    addUrl(url);
    return url && usernameField && passwordField
      ? { url: url.toString(), path: url.pathname, attempts,
          usernameField, passwordField, plannedRequests: attempts } : null;
  });

  if (errors.length) return { ok: false, errors, config: null };
  if (!cfg.families.length)
    return { ok: false, errors: ["Audit 7B config selects no runnable family (supply at least one designated endpoint)."], config: null };
  cfg.plannedRequests = cfg.families.reduce(
    (n, f) => n + (cfg[f]?.plannedRequests || 0), 0);
  if (cfg.plannedRequests > MAX_AUDIT7B_REQUESTS)
    return { ok: false, errors: [`Audit 7B planned ${cfg.plannedRequests} requests exceeds the ${MAX_AUDIT7B_REQUESTS}-request cap; select fewer families.`], config: null };
  cfg.designatedUrls = [...new Set(cfg.designatedUrls)];
  return { ok: true, errors: [], config: cfg };
}

// --- pure decisions / analysers (unit-tested directly) ---
export const TRAVERSAL_PAYLOADS = [
  "../robots.txt", "../../robots.txt", "..%2frobots.txt",
  "....//robots.txt", "robots.txt%00.txt",
];
export function traversalDecision({ baselineMarker = false, hits = [] } = {}) {
  if (hits.length && !baselineMarker)
    return { verdict: "probable", reasons: [
      `traversal payload(s) ${hits.join(", ")} returned the known public-file/marker content the benign baseline did not`] };
  if (hits.length)
    return { verdict: "inconclusive", reasons: [
      "marker content also present in the benign baseline; traversal not proven"] };
  return { verdict: "clean", reasons: ["no traversal payload returned marker content"] };
}

const SUCCESS_MARKERS = /"(token|access_token|session|authenticated)"\s*:\s*"(?!null|false)|welcome|logged.?in/i;
const ERROR_SIGNATURES = [
  ["nosql", /mongo|cast ?error|unknown operator|\$ne|bson/i],
  ["ldap", /ldap|invalid dn|search filter/i],
  ["xpath", /xpath|invalid expression|xmlpath/i],
  ["command", /sh:|bash:|command not found/i],
];
export function injectionDecision({ kind, baseline, probe, marker = null }) {
  const body = String(probe?.body || "");
  if (marker && body.includes(marker))
    return { verdict: "probable", reasons: [`echo marker rendered by ${kind} probe (timing-free command canary)`] };
  const sig = ERROR_SIGNATURES.find(([, re]) => re.test(body) &&
    !re.test(String(baseline?.body || "")));
  if (sig && sig[0] === kind)
    return { verdict: "probable", reasons: [`${kind} error signature appeared only under the operator probe`] };
  if (SUCCESS_MARKERS.test(body) && !SUCCESS_MARKERS.test(String(baseline?.body || "")) &&
      probe.status >= 200 && probe.status < 300)
    return { verdict: "probable", reasons: [`success-shaped response only under the ${kind} operator probe, absent from baseline`] };
  const differs = probe.status < 400 &&
    (probe.status !== baseline.status ||
     Math.abs(body.length - String(baseline?.body || "").length) > 64);
  if (differs)
    return { verdict: "candidate", reasons: [`${kind} probe response differs from baseline (status/length) without success or error proof`] };
  return { verdict: "clean", reasons: [`${kind} probe indistinguishable from baseline`] };
}

export function oauthAnalysis(authorizeUrl) {
  const u = new URL(authorizeUrl);
  const q = u.searchParams;
  return {
    responseType: q.get("response_type"),
    hasState: Boolean(q.get("state")),
    hasPkce: Boolean(q.get("code_challenge")),
    pkceMethod: q.get("code_challenge_method"),
    redirectUri: q.get("redirect_uri"),
    implicit: /(^|\s)(token|id_token)(\s|$)/.test(q.get("response_type") || ""),
  };
}
export function discoveryAnalysis(doc) {
  if (!plainObject(doc)) return { ok: false };
  const methods = Array.isArray(doc.code_challenge_methods_supported)
    ? doc.code_challenge_methods_supported : null;
  return { ok: true,
    pkceMethods: methods,
    pkcePlainOnly: Boolean(methods?.length && !methods.includes("S256")),
    passwordGrant: Array.isArray(doc.grant_types_supported) &&
      doc.grant_types_supported.includes("password"),
    implicitGrant: Array.isArray(doc.response_types_supported) &&
      doc.response_types_supported.some((t) => /\btoken\b/.test(String(t))) };
}

const SENSITIVE_FIELDS = /^(password|passwd|password_?hash|hash|salt|ssn|social|secret|api_?key|private_?key|internal\w*|admin_?notes?|salary|bank\w*|credit_?card|totp|mfa_?secret)$/i;
export function excessiveDataFields(body) {
  let doc;
  try { doc = JSON.parse(String(body || "")); } catch { return []; }
  const found = new Set();
  const walk = (v, depth) => {
    if (depth > 4 || !v || typeof v !== "object") return;
    for (const [k, val] of Object.entries(v)) {
      if (SENSITIVE_FIELDS.test(k)) found.add(k);
      walk(val, depth + 1);
    }
  };
  walk(doc, 0);
  return [...found].sort();
}

export function detectSerializedFormat(value) {
  const v = String(value || "").trim();
  if (!v) return null;
  let bytes = null;
  try { bytes = Buffer.from(v.replace(/-/g, "+").replace(/_/g, "/"), "base64"); }
  catch { /* not base64 */ }
  if (bytes && bytes.length > 4) {
    if (bytes[0] === 0xac && bytes[1] === 0xed) return "java-serialized";
    if (bytes[0] === 0x80 && bytes[1] >= 2 && bytes[1] <= 5) return "python-pickle";
    if (bytes.subarray(0, 9).toString("latin1").startsWith("\x00\x01\x00\x00\x00\xff\xff\xff\xff"))
      return "dotnet-binaryformatter";
  }
  if (/^rO0AB/.test(v)) return "java-serialized";
  if (/^O:\d+:"[^"]+":\d+:\{/.test(v) || /^a:\d+:\{/.test(v)) return "php-serialized";
  if (/^AAEAAAD/.test(v)) return "dotnet-binaryformatter";
  if (/__reduce__|__class__|cos\nsystem/.test(v)) return "python-pickle";
  return null;
}

export function sriAnalysis(body, pageUrl) {
  const page = new URL(pageUrl);
  const scripts = [];
  for (const m of String(body || "").matchAll(/<script\b([^>]*)>/gi)) {
    const attrs = m[1];
    const src = attrs.match(/\bsrc\s*=\s*["']([^"']+)["']/i)?.[1];
    if (!src) continue;
    let u;
    try { u = new URL(src, page); } catch { continue; }
    if (!["http:", "https:"].includes(u.protocol)) continue;
    scripts.push({ host: u.hostname, path: u.pathname,
      thirdParty: u.hostname !== page.hostname,
      integrity: /\bintegrity\s*=/i.test(attrs),
      crossorigin: /\bcrossorigin\b/i.test(attrs) });
  }
  const missing = scripts.filter((s) => s.thirdParty && !s.integrity);
  return { scripts, missing,
    verdict: missing.length ? "candidate" : "clean" };
}

export function frameAncestorsAnalysis(headers) {
  const get = (n) => typeof headers?.get === "function"
    ? headers.get(n) : headers?.[n] ?? null;
  const csp = get("content-security-policy") || "";
  const xfo = get("x-frame-options");
  const fa = csp.match(/frame-ancestors\s+([^;,]+)/i)?.[1]?.trim() || null;
  const tokens = fa ? fa.toLowerCase().split(/\s+/) : [];
  let verdict = "clean", reason = "framing restricted";
  if (tokens.includes("*")) { verdict = "probable"; reason = "frame-ancestors * allows any origin to frame"; }
  else if (tokens.some((t) => t.startsWith("http:") || t === "https:"))
    { verdict = "candidate"; reason = "frame-ancestors allows broad scheme sources"; }
  else if (!fa && xfo && /allow-from/i.test(xfo))
    { verdict = "candidate"; reason = "X-Frame-Options ALLOW-FROM is obsolete/ignored by modern browsers"; }
  else if (!fa && !xfo)
    { verdict = "candidate"; reason = "no frame-ancestors or X-Frame-Options (Tier 1 hdr.frame.missing covers the basic case)"; }
  return { frameAncestors: fa, xFrameOptions: xfo, verdict, reason };
}

export function prototypeSinks(body) {
  const text = String(body || "");
  const sinks = [];
  if (/__proto__\s*[:\]]\s*=|Object\.assign\s*\([^)]*req|merge\s*\([^)]*req|extend\s*\(\s*true/.test(text))
    sinks.push("deep-merge/assign of request-shaped input");
  if (/\[.+\]\s*=\s*.+;?\s*\/\/.*proto/i.test(text)) sinks.push("dynamic-key assignment");
  return sinks;
}

const hashBody = (b) => createHash("sha256")
  .update(String(b || "")).digest("hex").slice(0, 16);
const okRes = (r) => r && !r.error && !r.denied && r.status > 0;
const withParam = (url, param, value) => {
  const u = new URL(url);
  u.searchParams.set(param, value);
  return u.toString();
};

// runAudit7b({config, send, hasAuth, crawlResponses, token})
// send({method,url,headers,body,auth}) auth: "A"|"B"|null.
export async function runAudit7b({ config, send, hasAuth = false,
  crawlResponses = [], token = randomBytes(4).toString("hex") }) {
  const findings = [], negatives = [], coverage = [];
  const families = {};
  let requestsUsed = 0;
  const doSend = async (args) => {
    if (requestsUsed >= MAX_AUDIT7B_REQUESTS) return null;
    requestsUsed++;
    try { return await send(args); }
    catch { return { error: true, status: 0, headers: new Headers(), body: "" }; }
  };
  const record = (family, verdict, detail = {}) => {
    families[family] = { verdict, ...detail };
    if (verdict === "clean")
      negatives.push(`Audit 7B ${family}: clean (${detail.note || "no canary proof observed"}).`);
  };
  const add = (f) => findings.push(finding(f));

  if (config.traversal) {
    const c = config.traversal;
    const markerRe = c.marker ? null : /user-agent\s*:/i;
    const hasMarker = (r) => okRes(r) && (c.marker
      ? String(r.body || "").includes(c.marker)
      : markerRe.test(String(r.body || "")));
    const baseline = await doSend({ method: "GET", auth: hasAuth ? "A" : null,
      url: withParam(c.url, c.param, "bfc-nonexistent-file.txt") });
    const hits = [];
    let errors = okRes(baseline) ? 0 : 1;
    for (const payload of TRAVERSAL_PAYLOADS) {
      const r = await doSend({ method: "GET", auth: hasAuth ? "A" : null,
        url: withParam(c.url, c.param, payload) });
      if (!okRes(r)) { errors++; continue; }
      if (hasMarker(r)) hits.push(payload);
    }
    const d = traversalDecision({ baselineMarker: hasMarker(baseline), hits });
    if (d.verdict === "probable") add({
      checkId: "tier2.traversal.lfi", cwe: "CWE-22", severity: "high",
      confidence: "probable", url: c.url,
      title: `Probable path traversal in parameter "${c.param}"`,
      evidence: `Benign baseline (${c.param}=bfc-nonexistent-file.txt) did not return marker content; traversal payload(s) ${hits.join(", ")} returned ${c.marker ? "the user-supplied lab marker" : "robots.txt-shaped content (User-agent:)"}. Only a known public file shape / lab marker was targeted — no sensitive file was requested or read.`,
      impact: "An attacker may read files outside the intended directory (config, credentials, source).",
      remediation: "Resolve the final path and enforce it stays under an allowlisted base directory; prefer opaque file IDs over user-supplied paths.",
      bountyEligibility: "eligible-if-confirmed" });
    record("traversal", errors && !hits.length && d.verdict === "clean"
      ? "inconclusive" : d.verdict, { path: c.path, param: c.param, hits,
      note: "no traversal payload returned public-file/marker content" });
  }

  if (config.injection) {
    const c = config.injection;
    const marker = `BFC7B${token}`;
    const post = (value) => doSend({ method: "POST", url: c.url,
      auth: hasAuth ? "A" : null,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ [c.field]: value }) });
    const baseline = await post("bfc-canary-value");
    const probes = [
      ["nosql", { $ne: null }, null],
      ["command", `bfc;echo ${marker}`, marker],
      ["command", `$(echo ${marker})`, marker],
      ["ldap", "*)(uid=*", null],
      ["xpath", "' or '1'='1", null],
    ];
    const results = [];
    let errors = okRes(baseline) ? 0 : 1;
    for (const [kind, value, m] of probes) {
      const r = await post(value);
      if (!okRes(r)) { errors++; continue; }
      const d = injectionDecision({ kind, baseline, probe: r, marker: m });
      results.push({ kind, verdict: d.verdict, status: r.status });
      if (d.verdict === "probable" || d.verdict === "candidate") add({
        checkId: `tier2.injection.${kind}`,
        cwe: kind === "command" ? "CWE-78" : kind === "ldap" ? "CWE-90"
          : kind === "xpath" ? "CWE-643" : "CWE-943",
        severity: d.verdict === "probable" ? "high" : "medium",
        confidence: d.verdict, url: c.url,
        title: `${d.verdict === "probable" ? "Probable" : "Candidate"} ${kind} injection in field "${c.field}"`,
        evidence: `Designated endpoint ${c.path}: ${d.reasons.join("; ")} (probe HTTP ${r.status}, baseline HTTP ${baseline?.status || 0}). Operator/echo canaries only — no data extracted, no timing payload.`,
        impact: kind === "command"
          ? "Attacker-controlled input may reach a shell command."
          : "Attacker-controlled input may alter the query/filter logic (auth bypass / data exposure shape).",
        remediation: "Use parameterised queries/filters, reject operator objects where strings are expected, and never build shell/LDAP/XPath strings from input.",
        bountyEligibility: "eligible-if-confirmed" });
    }
    const worst = results.some((r) => r.verdict === "probable") ? "probable"
      : results.some((r) => r.verdict === "candidate") ? "candidate"
      : errors ? "inconclusive" : "clean";
    record("injection", worst, { path: c.path, field: c.field, probes: results,
      note: "operator/echo canaries indistinguishable from baseline" });
  }

  if (config.hostHeader) {
    const c = config.hostHeader;
    const canaryHost = `bfc-host-${token}.example.invalid`;
    const headers = { "x-forwarded-host": canaryHost };
    const r = await doSend({ method: "GET", url: c.url, headers,
      auth: hasAuth ? "A" : null });
    let verdict = okRes(r) ? "clean" : "inconclusive";
    const reflected = okRes(r) &&
      (String(r.body || "").includes(canaryHost) ||
       String(r.headers?.get?.("location") || "").includes(canaryHost));
    if (reflected) {
      verdict = "probable";
      add({ checkId: "tier2.host-header.reflection", cwe: "CWE-644",
        severity: "medium", confidence: "probable", url: c.url,
        title: "Host-header canary reflected in response links/redirect",
        evidence: `GET ${c.path} with X-Forwarded-Host: ${canaryHost} reflected the canary host in the response (HTTP ${r.status}). Password-reset/cache-poisoning link poisoning shape; canary is an .example.invalid host.`,
        impact: "Attacker-supplied host can poison generated links (reset emails, redirects, cached pages).",
        remediation: "Build absolute URLs from a configured canonical host; ignore/strip X-Forwarded-Host unless from a trusted proxy.",
        bountyEligibility: "eligible-if-confirmed" });
    }
    let resetReflected = false;
    if (c.resetUrl) {
      const rr = await doSend({ method: "POST", url: c.resetUrl,
        headers: { ...headers, "content-type": "application/json" },
        auth: null,
        body: JSON.stringify({ email: "bfc-canary@example.invalid" }) });
      resetReflected = okRes(rr) && String(rr.body || "").includes(canaryHost);
      if (resetReflected) {
        verdict = "probable";
        add({ checkId: "tier2.host-header.reset-link", cwe: "CWE-644",
          severity: "high", confidence: "probable", url: c.resetUrl,
          title: "Password-reset link shape uses attacker-supplied host",
          evidence: `POST ${c.resetPath} for an example.invalid mailbox with X-Forwarded-Host: ${canaryHost} produced a reset-link-shaped response containing the canary host. No real mailbox was targeted and no email was sent to a real address.`,
          impact: "Victim reset emails could carry attacker-domain links, leaking reset tokens.",
          remediation: "Generate reset links from the configured canonical origin only; validate Host against an allowlist.",
          bountyEligibility: "eligible-if-confirmed" });
      }
    }
    record("hostHeader", verdict, { path: c.path, reflected, resetReflected,
      note: "canary host not reflected" });
  }

  if (config.cacheDeception) {
    const c = config.cacheDeception;
    const base = await doSend({ method: "GET", url: c.url,
      auth: hasAuth ? "A" : null });
    const cssUrl = (() => { const u = new URL(c.url);
      u.pathname = `${u.pathname.replace(/\/$/, "")}.css`; return u.toString(); })();
    const css = await doSend({ method: "GET", url: cssUrl,
      auth: hasAuth ? "A" : null });
    let verdict = "inconclusive";
    if (okRes(base) && okRes(css)) {
      const same = hashBody(base.body) === hashBody(css.body) &&
        String(base.body || "").length > 0;
      const analysis = analyzeCacheHeaders(css.headers,
        { authenticatedLooking: hasAuth });
      if (css.status === 200 && same && analysis.sharedCacheable) {
        verdict = "probable";
        add({ checkId: "tier2.cache.deception", cwe: "CWE-525",
          severity: "high", confidence: "probable", url: cssUrl,
          title: "Probable web cache deception (.css path confusion)",
          evidence: `Authenticated GET ${c.path} and GET ${c.path}.css returned identical bodies (hash match, content not recorded); the .css response is shared-cacheable (Cache-Control: ${analysis.cacheControl}). A CDN caching by extension may store the authenticated page for other users.`,
          impact: "Authenticated page content could be cached under a static-looking URL and served to unauthenticated users.",
          remediation: "Cache only by explicit route allowlist, send private/no-store on authenticated responses, and 404 unknown suffixes on dynamic routes.",
          bountyEligibility: "eligible-if-confirmed" });
      } else if (css.status === 200 && same) {
        verdict = "candidate";
        add({ checkId: "tier2.cache.deception", cwe: "CWE-525",
          severity: "medium", confidence: "candidate", url: cssUrl,
          title: "Cache-deception path confusion accepted (caching unproven)",
          evidence: `GET ${c.path}.css returned the same body as ${c.path} (hash match) but is not shared-cacheable (Cache-Control: ${analysis.cacheControl || "absent"}); deception needs a cache that stores it.`,
          impact: "If a CDN caches .css URLs regardless of headers, authenticated content could leak.",
          remediation: "404 unknown suffixes on dynamic routes; private/no-store on authenticated responses.",
          bountyEligibility: "eligible-if-confirmed" });
      } else verdict = "clean";
    }
    record("cacheDeception", verdict, { path: c.path,
      note: ".css confusion did not return the authenticated body cacheably" });
  }

  if (config.oauth) {
    const c = config.oauth;
    const analysis = oauthAnalysis(c.authorizeUrl);
    const issues = [];
    if (!analysis.hasState) issues.push("no state parameter (login CSRF shape)");
    if (!analysis.hasPkce) issues.push("no PKCE code_challenge");
    if (analysis.pkceMethod === "plain") issues.push("PKCE method plain");
    if (analysis.implicit) issues.push(`implicit response_type "${analysis.responseType}"`);
    const probe = new URL(c.authorizeUrl);
    probe.searchParams.set("redirect_uri",
      `https://bfc-oauth-${token}.example.invalid/cb`);
    const r = await doSend({ method: "GET", url: probe.toString(), auth: null });
    const location = r?.headers?.get?.("location") || r?.location || "";
    const openRedirect = location.includes(`bfc-oauth-${token}.example.invalid`);
    if (openRedirect) add({
      checkId: "tier2.oauth.redirect-uri", cwe: "CWE-601", severity: "high",
      confidence: "probable", url: c.authorizeUrl,
      title: "OAuth redirect_uri accepts attacker canary host",
      evidence: `Authorize probe with redirect_uri on a canary .example.invalid host redirected there (HTTP ${r.status}); redirect was not followed and no code exchange was attempted.`,
      impact: "Authorization codes/tokens could be delivered to an attacker site.",
      remediation: "Exact-match redirect_uri against a registered allowlist; no wildcards or prefix matching.",
      bountyEligibility: "eligible-if-confirmed" });
    if (issues.length) add({
      checkId: "tier2.oauth.hardening", cwe: "CWE-352", severity: "medium",
      confidence: "candidate", url: c.authorizeUrl,
      title: "OAuth authorize request hardening gaps",
      evidence: `Designated authorize URL analysis: ${issues.join("; ")}. Candidate: server-side enforcement was not proven by this shape analysis.`,
      impact: "Missing state/PKCE enables login CSRF and code interception shapes.",
      remediation: "Require state (or nonce), PKCE S256 for all clients, and disable implicit flow.",
      bountyEligibility: "usually-out-of-scope" });
    let discovery = null;
    if (c.discoveryUrl) {
      const dr = await doSend({ method: "GET", url: c.discoveryUrl, auth: null });
      try { discovery = discoveryAnalysis(JSON.parse(String(dr?.body || ""))); }
      catch { discovery = { ok: false }; }
      if (discovery.ok && (discovery.pkcePlainOnly || discovery.passwordGrant))
        add({ checkId: "tier2.oauth.discovery", cwe: "CWE-327",
          severity: "medium", confidence: "candidate", url: c.discoveryUrl,
          title: "OIDC discovery advertises weak grant/PKCE options",
          evidence: `Discovery document: ${discovery.pkcePlainOnly ? "PKCE S256 not advertised (plain only); " : ""}${discovery.passwordGrant ? "password grant advertised" : ""}. Candidate: advertised support is not proof of enabled use.`,
          impact: "Weak flows may be usable by registered clients.",
          remediation: "Advertise/enable only authorization-code + PKCE S256 (and refresh rotation); disable password/implicit grants.",
          bountyEligibility: "usually-out-of-scope" });
    }
    record("oauth", openRedirect ? "probable"
      : issues.length || discovery?.pkcePlainOnly || discovery?.passwordGrant
        ? "candidate" : okRes(r) ? "clean" : "inconclusive",
      { path: c.path, ...analysis, redirectUri: undefined, openRedirect,
        issues, discovery,
        note: "state+PKCE present, canary redirect_uri rejected" });
  }

  if (config.reset) {
    const c = config.reset;
    let verdict = "clean";
    const detail = { path: c.path };
    if (c.tokenSample) {
      const a = analyzeResetToken(c.tokenSample);
      detail.token = { length: a.length, entropyBits: a.entropyBits,
        verdict: a.verdict, reasons: a.reasons, stored: false };
      if (a.verdict === "probable-weak") {
        verdict = "probable";
        add({ checkId: "tier2.reset.token-entropy", cwe: "CWE-337",
          severity: "high", confidence: "probable",
          url: c.checkUrl || "https://example.invalid/reset",
          title: "Password-reset token sample looks predictable",
          evidence: `Sample analysed in memory only (never sent/stored): ${a.reasons.join("; ")}.`,
          impact: "Predictable reset tokens allow account takeover without mailbox access.",
          remediation: "Use >=128-bit CSPRNG tokens, hashed at rest, single-use, short expiry.",
          bountyEligibility: "eligible-if-confirmed" });
      }
    }
    if (c.checkUrl) {
      const url = c.checkUrl.replace("{token}", "bfc-invalid-canary-token");
      const first = await doSend({ method: "GET", url, auth: null });
      const second = await doSend({ method: "GET", url, auth: null });
      const accepted = (r) => okRes(r) && r.status >= 200 && r.status < 300 &&
        SUCCESS_MARKERS.test(String(r.body || ""));
      detail.reuse = { firstStatus: first?.status || 0,
        secondStatus: second?.status || 0 };
      if (accepted(first) && accepted(second)) {
        verdict = "probable";
        add({ checkId: "tier2.reset.token-reuse", cwe: "CWE-640",
          severity: "high", confidence: "probable", url,
          title: "Reset-token check accepts the same canary token repeatedly",
          evidence: `Designated reset check accepted a fixed invalid canary token twice with success-shaped responses (HTTP ${first.status}/${second.status}); reuse/expiry enforcement appears absent. No real token was used.`,
          impact: "Reset links may be reusable or never expire, extending takeover windows.",
          remediation: "Invalidate tokens on first use and after a short expiry; bind to account + purpose.",
          bountyEligibility: "eligible-if-confirmed" });
      } else if (!okRes(first) && !okRes(second)) verdict = "inconclusive";
    }
    record("reset", verdict, { ...detail,
      note: "token sample shows no weak pattern; canary reuse rejected" });
  }

  if (config.massAssignment) {
    const c = config.massAssignment;
    const sendJson = (url, body, auth) => doSend({ method: c.method, url,
      auth, headers: { "content-type": "application/json" },
      body: JSON.stringify(body) });
    const baseline = await sendJson(c.url, c.body, hasAuth ? "A" : null);
    const probeBody = { ...c.body, role: "bfc-canary-admin",
      isAdmin: true, bfc_probe: `bfc7b${token}` };
    const probe = await sendJson(c.url, probeBody, hasAuth ? "A" : null);
    let verdict = okRes(probe) ? "clean" : "inconclusive";
    const reflected = okRes(probe) &&
      (/bfc-canary-admin/.test(String(probe.body || "")) ||
       /"isAdmin"\s*:\s*true/.test(String(probe.body || "")));
    const baselineReflected = /bfc-canary-admin/.test(String(baseline?.body || ""));
    if (reflected && !baselineReflected) {
      verdict = "probable";
      add({ checkId: "tier2.mass-assignment", cwe: "CWE-915",
        severity: "high", confidence: "probable", url: c.url,
        title: "Probable mass assignment (role/isAdmin canary accepted)",
        evidence: `${c.method} ${c.path} with extra role/isAdmin canary fields reflected them in the response (HTTP ${probe.status}); baseline without them did not. Harmless canary values only; whether privilege actually changed needs account-level confirmation.`,
        impact: "Attackers may set privileged fields (role, balance, verified) on create/update.",
        remediation: "Allowlist bindable fields per endpoint; never bind request bodies directly to models.",
        bountyEligibility: "eligible-if-confirmed" });
    }
    const excessive = excessiveDataFields(probe?.body);
    if (excessive.length) {
      if (verdict === "clean") verdict = "candidate";
      add({ checkId: "tier2.excessive-data", cwe: "CWE-213",
        severity: "medium", confidence: "candidate", url: c.url,
        title: "Excessive data exposure: sensitive field names in API response",
        evidence: `${c.method} ${c.path} response JSON contains sensitive field name(s): ${excessive.join(", ")} (names only; values never recorded). Candidate: confirm the values are real and not needed by the client.`,
        impact: "Over-returned fields leak secrets/PII to any API consumer.",
        remediation: "Serialise explicit response DTOs; strip hashes, secrets and internal fields.",
        bountyEligibility: "eligible-if-confirmed" });
    }
    let bfla = null;
    if (c.unauthUrl) {
      const r = await doSend({ method: "GET", url: c.unauthUrl, auth: null });
      bfla = { status: r?.status || 0 };
      if (okRes(r) && r.status === 200 && String(r.body || "").length > 2 &&
          !/login|sign.?in|unauthor/i.test(String(r.body || "").slice(0, 500))) {
        verdict = "probable";
        add({ checkId: "tier2.bfla.unauthenticated", cwe: "CWE-862",
          severity: "high", confidence: "probable", url: c.unauthUrl,
          title: "Designated privileged endpoint answers unauthenticated (BFLA shape)",
          evidence: `Unauthenticated GET to the user-designated privileged URL returned HTTP 200 with a non-login body (content not recorded). Confirm the data is genuinely privileged.`,
          impact: "Function-level authorization missing: privileged functions reachable without auth.",
          remediation: "Enforce authentication + role checks server-side on every privileged function.",
          bountyEligibility: "eligible-if-confirmed" });
      }
    }
    record("massAssignment", verdict, { path: c.path, reflected,
      excessiveFields: excessive, bfla,
      note: "role/isAdmin canary not reflected; no sensitive field names" });
  }

  if (config.prototype) {
    const c = config.prototype;
    const key = `bfcPolluted${token}`;
    const post = await doSend({ method: "POST", url: c.url,
      auth: hasAuth ? "A" : null,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ["__proto__"]: { [key]: "bfc7b" },
        constructor: { prototype: { [key]: "bfc7b" } } }) });
    const readback = await doSend({ method: "GET", url: c.readbackUrl,
      auth: hasAuth ? "A" : null });
    const polluted = okRes(readback) &&
      String(readback.body || "").includes(key);
    let verdict = polluted ? "probable"
      : okRes(post) || okRes(readback) ? "clean" : "inconclusive";
    if (polluted) add({
      checkId: "tier2.prototype-pollution", cwe: "CWE-1321",
      severity: "high", confidence: "probable", url: c.url,
      title: "Probable prototype pollution (canary key read back)",
      evidence: `POST ${c.path} with a __proto__ canary key, then readback contained the canary key name. Harmless unique key only; no existing property was overwritten.`,
      impact: "Polluted Object.prototype can alter app-wide defaults (auth flags, config) for all users.",
      remediation: "Reject __proto__/constructor/prototype keys in merges; use Map/null-prototype objects and schema validation.",
      bountyEligibility: "eligible-if-confirmed" });
    const sinks = [...new Set(crawlResponses.flatMap((r) =>
      prototypeSinks(r.body)))];
    if (sinks.length && verdict === "clean") {
      verdict = "candidate";
      add({ checkId: "tier2.prototype-pollution.sink", cwe: "CWE-1321",
        severity: "medium", confidence: "candidate", url: c.url,
        title: "Prototype-pollution sink pattern in crawled bundle",
        evidence: `Static scan of crawl responses found: ${sinks.join("; ")}. Candidate only — server-side reachability unproven.`,
        impact: "Deep-merge of user input is the classic pollution entry point.",
        remediation: "Audit merge/assign call sites; block prototype keys.",
        bountyEligibility: "usually-out-of-scope" });
    }
    record("prototype", verdict, { path: c.path, polluted, sinks,
      note: "canary key not read back; no sink pattern in crawl" });
  }

  if (config.hpp) {
    const c = config.hpp;
    const base = await doSend({ method: "GET", auth: hasAuth ? "A" : null,
      url: withParam(c.url, c.param, "bfc-hpp-a") });
    const dupUrl = (() => { const u = new URL(c.url);
      u.searchParams.append(c.param, "bfc-hpp-a");
      u.searchParams.append(c.param, `bfc-hpp-b${token}`);
      return u.toString(); })();
    const dup = await doSend({ method: "GET", url: dupUrl,
      auth: hasAuth ? "A" : null });
    const secondReflected = okRes(dup) &&
      String(dup.body || "").includes(`bfc-hpp-b${token}`);
    const differs = okRes(base) && okRes(dup) &&
      (base.status !== dup.status ||
       Math.abs(String(base.body || "").length - String(dup.body || "").length) > 64);
    let verdict = "inconclusive";
    if (okRes(dup)) verdict = secondReflected || differs ? "candidate" : "clean";
    if (verdict === "candidate") add({
      checkId: "tier2.hpp", cwe: "CWE-235", severity: "low",
      confidence: "candidate", url: c.url,
      title: `HTTP parameter pollution differential on "${c.param}"`,
      evidence: `Duplicate ${c.param} parameters: ${secondReflected ? "second value reflected" : "response differed from single-parameter baseline"} (HTTP ${dup.status} vs ${base?.status || 0}). Candidate: HPP impact depends on downstream parsing disagreement (WAF vs app).`,
      impact: "Parser disagreement can bypass filters or alter logic that reads a different occurrence.",
      remediation: "Reject duplicate parameters or define one canonical occurrence everywhere (edge + app).",
      bountyEligibility: "usually-out-of-scope" });
    record("hpp", verdict, { path: c.path, param: c.param, secondReflected,
      note: "duplicate parameter handled identically to baseline" });
  }

  if (config.deserialization) {
    const formats = new Set();
    for (const s of config.deserialization.samples) {
      const f = detectSerializedFormat(s);
      if (f) formats.add(f);
    }
    for (const r of crawlResponses) {
      const cookie = r.headers?.get?.("set-cookie") || "";
      for (const part of cookie.split(/,(?=[^;]+=)/)) {
        const value = part.split("=")[1]?.split(";")[0] || "";
        let decoded = value;
        try { decoded = decodeURIComponent(value); } catch { /* keep */ }
        const f = detectSerializedFormat(decoded);
        if (f) formats.add(f);
      }
    }
    const list = [...formats].sort();
    if (list.length) add({
      checkId: "tier2.deserialization.format", cwe: "CWE-502",
      severity: "medium", confidence: "candidate",
      url: crawlResponses[0]?.url || "https://example.invalid/",
      title: `Serialized-object format observed (${list.join(", ")})`,
      evidence: `Format signature(s) ${list.join(", ")} detected in user-supplied sample(s)/crawl cookies (values never recorded, no payload sent). Candidate: presence of native serialization in client-controlled data is the precondition, not proof of unsafe deserialization.`,
      impact: "Unsafe deserialization of client data can lead to RCE/object injection.",
      remediation: "Use signed JSON with schema validation; never deserialize native formats from clients.",
      bountyEligibility: "eligible-if-confirmed" });
    record("deserialization", list.length ? "candidate" : "clean",
      { formats: list, note: "no native serialization signature in samples/cookies" });
  }

  if (config.sri) {
    const missing = [];
    let scripts = 0;
    for (const r of crawlResponses) {
      const a = sriAnalysis(r.body, r.url);
      scripts += a.scripts.length;
      for (const m of a.missing)
        if (!missing.some((x) => x.host === m.host && x.path === m.path))
          missing.push(m);
    }
    if (missing.length) add({
      checkId: "tier2.sri.missing", cwe: "CWE-353", severity: "low",
      confidence: "candidate",
      url: crawlResponses[0]?.url || "https://example.invalid/",
      title: "Third-party scripts without Subresource Integrity",
      evidence: `${missing.length} third-party script(s) in crawled pages lack integrity attributes: ${missing.slice(0, 5).map((m) => `${m.host}${m.path}`).join(", ")}. Passive Tier-1-style analysis of crawl responses; no extra requests.`,
      impact: "A compromised CDN/script host can inject arbitrary JS into the page.",
      remediation: "Add integrity + crossorigin to third-party script/link tags, or self-host.",
      bountyEligibility: "usually-out-of-scope" });
    record("sri", missing.length ? "candidate" : "clean",
      { scripts, missing: missing.map((m) => `${m.host}${m.path}`),
        note: "no third-party script without SRI in crawl" });
  }

  if (config.clickjacking) {
    let worst = "clean";
    const pages = [];
    for (const r of crawlResponses.slice(0, 10)) {
      const a = frameAncestorsAnalysis(r.headers);
      pages.push({ path: new URL(r.url).pathname, ...a });
      if (a.verdict === "probable") worst = "probable";
      else if (a.verdict === "candidate" && worst === "clean") worst = "candidate";
    }
    const bad = pages.filter((p) => p.verdict !== "clean");
    if (bad.length) add({
      checkId: "tier2.clickjacking.frame-ancestors", cwe: "CWE-1021",
      severity: worst === "probable" ? "medium" : "low",
      confidence: worst === "probable" ? "probable" : "candidate",
      url: crawlResponses[0]?.url || "https://example.invalid/",
      title: "Clickjacking frame-ancestors evaluation gaps",
      evidence: bad.slice(0, 5).map((p) =>
        `${p.path}: ${p.reason}`).join("; ") +
        ". Lab frame test page: /lab/frame-test. Basic missing-header case is Tier 1 hdr.frame.missing.",
      impact: "Pages can be framed by attacker origins for clickjacking.",
      remediation: "CSP frame-ancestors 'self' (or 'none'); drop obsolete ALLOW-FROM.",
      bountyEligibility: "usually-out-of-scope" });
    record("clickjacking", crawlResponses.length ? worst : "inconclusive",
      { pages, note: "framing restricted on crawled pages" });
  }

  if (config.sensitiveRateLimit) {
    const c = config.sensitiveRateLimit;
    let attemptsMade = 0, throttled = false, stopSignal = null, errors = 0;
    for (let i = 0; i < c.attempts; i++) {
      const r = await doSend({ method: "POST", url: c.url, auth: null,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          [c.usernameField]: "bfc-canary@example.invalid",
          [c.passwordField]: "bfc-invalid-canary-password" }) });
      if (!r) break;
      attemptsMade++;
      if (!okRes(r)) { errors++; continue; }
      const body = String(r.body || "");
      if (r.status === 429 || r.headers?.get?.("retry-after") ||
          /too many|rate.?limit|locked|lockout|captcha|try again later/i.test(body)) {
        throttled = true;
        stopSignal = `HTTP ${r.status} throttle/lockout signal`;
        break; // stop immediately on any protective signal
      }
    }
    let verdict;
    if (throttled) verdict = "clean";
    else if (attemptsMade >= 3 && errors === 0) {
      verdict = "candidate";
      add({ checkId: "tier2.rate-limit.sensitive", cwe: "CWE-307",
        severity: "medium", confidence: "candidate", url: c.url,
        title: "No rate-limit signal on sensitive endpoint",
        evidence: `${attemptsMade} harmless invalid attempts (example.invalid identity) to designated ${c.path} produced no 429/Retry-After/lockout/CAPTCHA signal. Candidate: throttling may trigger at higher volume or per real account — not probed further by design (cap ${c.attempts}).`,
        impact: "Credential stuffing / reset abuse may proceed unthrottled.",
        remediation: "Per-account + per-IP throttling with progressive delay/lockout and alerting on sensitive endpoints.",
        bountyEligibility: "eligible-if-confirmed" });
    } else verdict = "inconclusive";
    record("sensitiveRateLimit", verdict,
      { path: c.path, attemptsMade, throttled, stopSignal,
        note: `throttle signal observed (${stopSignal})` });
  }

  const verdicts = Object.values(families).map((f) => f.verdict);
  const outcome = findings.some((f) =>
      ["confirmed", "probable"].includes(f.confidence)) ? "finding"
    : findings.length ? "finding"
    : verdicts.includes("inconclusive") ? "inconclusive" : "clean";
  coverage.push(`Audit 7B (opt-in, Phase 7B): families ${config.families.join(", ")}; ` +
    `${requestsUsed}/${MAX_AUDIT7B_REQUESTS} request(s) to user-designated endpoints only ` +
    `(passive families used crawl responses/samples, zero requests). Canary safety: ` +
    `traversal targeted a public-file shape/lab marker only, reset/host probes used ` +
    `example.invalid identities, OAuth redirects never followed, rate-limit probe ` +
    `capped and stops on lockout signals. Verdicts: ` +
    Object.entries(families).map(([k, v]) => `${k}=${v.verdict}`).join(", ") + ".");
  return { outcome, findings, negatives, coverage, requestsUsed,
    advanced: { enabled: true, families: config.families,
      verdicts: families, requestsUsed,
      requestCap: MAX_AUDIT7B_REQUESTS,
      plannedRequests: config.plannedRequests,
      outcome, valuesStored: false } };
}

// Candidate builder for tier2.js (keeps engine edits minimal).
export function buildAudit7bCandidate({ opts, startUrl, coverage, advanced,
  index }) {
  if (!opts.audit7b || typeof opts.audit7b !== "object") {
    coverage.push("Audit 7B check not run: no designated family endpoints supplied " +
      "(hosted: Phase 7B fields in Advanced; runner: --audit7b-* flags).");
    advanced.checks.audit7b = false;
    advanced.audit7b = { enabled: false, reason: "no-endpoint-supplied",
      valuesStored: false };
    return null;
  }
  const validated = validateAudit7bConfig(opts.audit7b,
    { baseUrl: startUrl.toString() });
  if (!validated.ok) {
    coverage.push(`Audit 7B check not run: config invalid — ${validated.errors.join(" ")}`);
    advanced.checks.audit7b = false;
    advanced.audit7b = { enabled: false, reason: "invalid-config",
      errors: validated.errors, valuesStored: false };
    return null;
  }
  return { type: "audit7b", url: startUrl.toString(),
    config: validated.config, path: startUrl.pathname, index,
    signals: { families: validated.config.families.length,
      plannedRequests: validated.config.plannedRequests } };
}
