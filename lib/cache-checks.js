// Phase 6B web-cache poisoning checks (opt-in, verified/runner only).
//
// One user-designated URL. For each classic unkeyed header
// (X-Forwarded-Host, X-Original-URL, X-Rewrite-URL, Forwarded) we send
// a harmless canary value (an .example.invalid host / a /bfc-cache-*
// path — never a real host, never script) together with a UNIQUE
// cache-buster query parameter (bfc_cb=<random>) that is unique per
// header test. The poison request and its verify request share that
// one buster, so the only cache key that can possibly be poisoned is
// the buster-isolated key nobody else will ever request — real users
// are not served our canary. Caveat, documented in the report: a
// cache that ignores the query string entirely would not be isolated
// by the buster, which is exactly why the canary is harmless, the
// check is opt-in behind the verified-host/program-scope gate, and
// the verdict is "probable", never confirmed.
//
// Sequence (<=10 requests): baseline (own buster, Account A auth) ->
// per header: poison (canary header + unique buster, Account A auth)
// -> only if the canary reflected: verify (same buster, NO header,
// NO auth). Canary still present for the unauthenticated verify =
// probable cache poisoning. Reflected but not cached = candidate
// unkeyed-header reflection. Cache headers (Cache-Control / Vary /
// Age / X-Cache / CF-Cache-Status / Set-Cookie) are analysed for
// authenticated-looking pages served cacheable by shared caches.
//
// Response bodies, cookie values and auth values never enter
// findings/coverage/report — header names, statuses, directive
// names and the harmless canary marker only.
import { randomBytes } from "node:crypto";
import { finding } from "./checks.js";

export const MAX_CACHE_REQUESTS = 10;
export const CACHE_BUSTER_PARAM = "bfc_cb";
export const UNKEYED_HEADERS = [
  { name: "x-forwarded-host",
    value: (token) => `bfc-cache-${token}.example.invalid` },
  { name: "x-original-url",
    value: (token) => `/bfc-cache-${token}` },
  { name: "x-rewrite-url",
    value: (token) => `/bfc-cache-${token}` },
  { name: "forwarded",
    value: (token) => `host=bfc-cache-${token}.example.invalid;proto=https` },
];
const HEADER_NAMES = new Set(UNKEYED_HEADERS.map((h) => h.name));

// validateCacheConfig(input, { baseUrl }) -> { ok, errors, config }
// input: { url, authenticated?, headers? } — headers optionally
// restricts which unkeyed headers to probe (allowlist only).
export function validateCacheConfig(input, { baseUrl } = {}) {
  const errors = [];
  let raw = input;
  if (typeof raw === "string") {
    try { raw = JSON.parse(raw); }
    catch { return { ok: false, errors: ["Cache config is not valid JSON."], config: null }; }
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw))
    return { ok: false, errors: ["Cache config must be an object {url, authenticated?}."], config: null };

  let url = null;
  if (typeof raw.url !== "string" || !raw.url.trim())
    errors.push("Cache check needs a user-designated URL (url).");
  else {
    try {
      url = new URL(raw.url.trim(), baseUrl || undefined);
      if (!["http:", "https:"].includes(url.protocol))
        errors.push("Cache URL must be http(s).");
      if (url.username || url.password)
        errors.push("Cache URL must not embed credentials.");
      url.hash = "";
    } catch { errors.push("Cache URL does not parse."); }
  }

  let headers = UNKEYED_HEADERS.map((h) => h.name);
  if (raw.headers !== undefined) {
    if (!Array.isArray(raw.headers) || !raw.headers.length)
      errors.push("Cache headers must be a non-empty array of header names.");
    else {
      headers = [];
      for (const h of raw.headers) {
        const name = String(h).toLowerCase();
        if (!HEADER_NAMES.has(name))
          errors.push(`Cache header "${String(h).slice(0, 40)}" is not in the unkeyed-header allowlist (${[...HEADER_NAMES].join(", ")}).`);
        else if (!headers.includes(name)) headers.push(name);
      }
    }
  }

  if (errors.length) return { ok: false, errors, config: null };
  return {
    ok: true, errors: [],
    config: {
      url: url.toString(),
      path: url.pathname,
      authenticated: raw.authenticated === true,
      headers,
      // baseline + poison/verify pair per header (worst case)
      plannedRequests: Math.min(MAX_CACHE_REQUESTS, 1 + headers.length * 2),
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

// Pure cache-header analysis. authenticatedLooking is decided by the
// caller (config flag, Account A auth, or a Set-Cookie observed).
export function analyzeCacheHeaders(headers, { authenticatedLooking = false } = {}) {
  const get = headerGetter(headers);
  const cacheControl = get("cache-control") || "";
  const directives = {};
  for (const part of cacheControl.split(",")) {
    const [k, v] = part.trim().toLowerCase().split("=");
    if (k) directives[k] = v === undefined ? true : v.replace(/^"|"$/g, "");
  }
  const vary = (get("vary") || "").split(",").map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const age = Number(get("age")) || 0;
  const xCache = get("x-cache") || null;
  const cfCacheStatus = get("cf-cache-status") || null;
  const setCookie = Boolean(get("set-cookie"));
  const maxAge = Number(directives["max-age"]) || 0;
  const sMaxAge = Number(directives["s-maxage"]) || 0;
  const sharedCacheable = !directives["no-store"] && !directives["private"] &&
    !directives["no-cache"] &&
    (Boolean(directives.public) || sMaxAge > 0 || maxAge > 0);
  const heuristicRisk = authenticatedLooking && !cacheControl;
  const storedLikely = age > 0 || /hit/i.test(xCache || "") ||
    /^(hit|revalidated)$/i.test(cfCacheStatus || "");
  return {
    cacheControl: cacheControl || null,
    directives: Object.keys(directives).sort(),
    vary, age, xCache, cfCacheStatus, setCookie,
    maxAge, sMaxAge, sharedCacheable, heuristicRisk, storedLikely,
    authenticatedLooking: Boolean(authenticatedLooking || setCookie),
    varyCoversAuth: vary.includes("*") || vary.includes("cookie") ||
      vary.includes("authorization"),
  };
}

export function cacheHeaderVerdict(analysis) {
  if (analysis.authenticatedLooking && analysis.sharedCacheable)
    return { verdict: "probable", reasons: [
      "authenticated-looking response is shared-cacheable " +
      `(Cache-Control: ${analysis.cacheControl}) with no private/no-store`] };
  if (analysis.heuristicRisk)
    return { verdict: "candidate", reasons: [
      "authenticated-looking response has no Cache-Control at all; " +
      "heuristic caching by shared caches is possible"] };
  return { verdict: "clean", reasons: [
    analysis.authenticatedLooking
      ? "authenticated-looking response is not shared-cacheable"
      : "response does not look authenticated"] };
}

// Per-header verdict from the poison/verify pair.
export function cachePoisonDecision({ reflected = false, cached = false,
  verifyStatus = 0 } = {}) {
  if (reflected && cached)
    return { verdict: "probable", reasons: [
      "canary reflected in the poison response and still served to a " +
      "later unauthenticated request without the header, under the " +
      "same unique cache-buster key"] };
  if (reflected)
    return { verdict: "candidate", reasons: [
      "canary reflected from the unkeyed header, but the verify " +
      `request (HTTP ${verifyStatus || "error"}) did not serve it back; ` +
      "reflection without proven caching"] };
  return { verdict: "clean", reasons: ["canary not reflected"] };
}

function reflectionIn(res, marker) {
  if (!res || res.error || res.denied) return false;
  if (String(res.body || "").includes(marker)) return true;
  const get = headerGetter(res.headers);
  if ((get("location") || "").includes(marker)) return true;
  let found = false;
  try {
    res.headers?.forEach?.((value) => { if (String(value).includes(marker)) found = true; });
  } catch { /* mock headers without forEach */ }
  return found;
}

const withBuster = (urlStr, buster) => {
  const u = new URL(urlStr);
  u.searchParams.set(CACHE_BUSTER_PARAM, buster);
  return u.toString();
};

// runCacheChecks({ config, send, hasAuth, token? })
// send({ url, headers, auth }) -> response-like {status, headers,
// body, error?, denied?}. auth=true asks the caller to attach
// Account A headers; the verify request is deliberately unauth.
export async function runCacheChecks({ config, send, hasAuth = false,
  token = randomBytes(4).toString("hex") }) {
  const findings = [];
  const negatives = [];
  const coverage = [];
  let requestsUsed = 0;
  const doSend = async (args) => {
    if (requestsUsed >= MAX_CACHE_REQUESTS) return null;
    requestsUsed++;
    try { return await send(args); }
    catch { return { error: true, status: 0, headers: new Headers(), body: "" }; }
  };

  const baseline = await doSend({
    url: withBuster(config.url, `${token}-base`), headers: {}, auth: hasAuth,
  });
  const baselineOk = baseline && !baseline.error && !baseline.denied &&
    baseline.status > 0;
  const analysis = analyzeCacheHeaders(baseline?.headers, {
    authenticatedLooking: config.authenticated || hasAuth,
  });
  const headerVerdict = cacheHeaderVerdict(analysis);
  if (baselineOk && headerVerdict.verdict === "probable") {
    findings.push(finding({
      checkId: "tier2.cache.authenticated-cached",
      title: "Authenticated-looking response is shared-cacheable",
      cwe: "CWE-525", severity: "medium", confidence: "probable",
      url: config.url,
      evidence: `GET ${config.path} (unique ${CACHE_BUSTER_PARAM} cache-buster) ` +
        `returned Cache-Control: ${analysis.cacheControl}` +
        `${analysis.setCookie ? " with a Set-Cookie" : ""}` +
        `${hasAuth || config.authenticated ? " on an authenticated request" : ""}; ` +
        `Vary: ${analysis.vary.join(", ") || "(absent)"}. A shared cache ` +
        `(CDN/reverse proxy) may store this response and serve it to ` +
        `other users. Response body/cookie values are not recorded.`,
      impact: "One user's authenticated page/data could be served to another user from a shared cache.",
      remediation: "Send Cache-Control: private, no-store on authenticated responses; Vary: Cookie, Authorization where caching is intended.",
      bountyEligibility: "eligible-if-confirmed",
    }));
  } else if (baselineOk && headerVerdict.verdict === "candidate") {
    findings.push(finding({
      checkId: "tier2.cache.authenticated-cached",
      title: "Authenticated-looking response has no Cache-Control",
      cwe: "CWE-525", severity: "low", confidence: "candidate",
      url: config.url,
      evidence: `GET ${config.path} (unique ${CACHE_BUSTER_PARAM} cache-buster) ` +
        `returned no Cache-Control header on an authenticated-looking ` +
        `response; heuristic shared caching is possible but unproven.`,
      impact: "Heuristically cached authenticated content could leak across users.",
      remediation: "Send explicit Cache-Control: private, no-store on authenticated responses.",
      bountyEligibility: "usually-out-of-scope",
    }));
  }

  const headerResults = [];
  let anyReflected = false;
  let anyCached = false;
  let errors = baselineOk ? 0 : 1;
  for (const spec of UNKEYED_HEADERS.filter((h) => config.headers.includes(h.name))) {
    const marker = `bfc-cache-${token}-${spec.name.replace(/[^a-z]/g, "")}`;
    const buster = `${token}-${spec.name.replace(/[^a-z]/g, "")}`;
    const url = withBuster(config.url, buster);
    const poison = await doSend({
      url, headers: { [spec.name]: spec.value(marker.replace("bfc-cache-", "")) },
      auth: hasAuth,
    });
    if (!poison || poison.error || poison.denied || !poison.status) {
      errors++;
      headerResults.push({ name: spec.name, reflected: false, cached: false,
        verdict: "inconclusive", poisonStatus: poison?.status || 0,
        verifyStatus: null });
      continue;
    }
    const reflected = reflectionIn(poison, marker);
    let cached = false;
    let verifyStatus = null;
    if (reflected) {
      anyReflected = true;
      const verify = await doSend({ url, headers: {}, auth: false });
      verifyStatus = verify?.status || 0;
      if (!verify || verify.error || verify.denied) errors++;
      else cached = reflectionIn(verify, marker);
      if (cached) anyCached = true;
    }
    const decision = cachePoisonDecision({ reflected, cached, verifyStatus });
    headerResults.push({ name: spec.name, reflected, cached,
      verdict: decision.verdict, poisonStatus: poison.status, verifyStatus });
    if (decision.verdict === "probable") {
      findings.push(finding({
        checkId: "tier2.cache.poisoning",
        title: `Probable web cache poisoning via unkeyed ${spec.name} header`,
        cwe: "CWE-444", severity: "high", confidence: "probable",
        url: config.url,
        evidence: `GET ${config.path} with ${spec.name}: <harmless canary ` +
          `${marker}.example.invalid-shaped value> and a unique ` +
          `${CACHE_BUSTER_PARAM} cache-buster reflected the canary ` +
          `(HTTP ${poison.status}); a later unauthenticated request to ` +
          `the same buster-isolated cache key WITHOUT the header still ` +
          `served the canary (HTTP ${verifyStatus}). Only our unique ` +
          `cache key was affected — no real user was served the canary. ` +
          `Verdict is probable: a cache ignoring the query string ` +
          `would not be buster-isolated, and origin reflection alone ` +
          `cannot be fully separated from cache storage here.`,
        impact: "An attacker could poison a shared cache entry so subsequent visitors receive attacker-controlled host/path content (phishing, stored XSS shape, redirect).",
        remediation: "Do not reflect X-Forwarded-Host/X-Original-URL/X-Rewrite-URL/Forwarded into responses, or include them in the cache key / Vary; strip these headers at the edge unless trusted.",
        bountyEligibility: "eligible-if-confirmed",
      }));
    } else if (decision.verdict === "candidate") {
      findings.push(finding({
        checkId: "tier2.cache.unkeyed-header",
        title: `Unkeyed ${spec.name} header reflected (caching unproven)`,
        cwe: "CWE-444", severity: "medium", confidence: "candidate",
        url: config.url,
        evidence: `GET ${config.path} with a harmless canary in ` +
          `${spec.name} (unique ${CACHE_BUSTER_PARAM} cache-buster) ` +
          `reflected the canary (HTTP ${poison.status}), but the ` +
          `unauthenticated verify request without the header did not ` +
          `serve it back (HTTP ${verifyStatus || "error"}). Reflection ` +
          `from an unkeyed header is the poisoning precondition; ` +
          `storage in a shared cache was not proven.`,
        impact: "If any shared cache in front of this host stores the reflected response under a key other users share, it becomes cache poisoning.",
        remediation: "Ignore/strip X-Forwarded-Host, X-Original-URL, X-Rewrite-URL and Forwarded at the edge, or key/Vary the cache on them.",
        bountyEligibility: "eligible-if-confirmed",
      }));
    }
  }

  const tested = headerResults.filter((h) => h.verdict !== "inconclusive").length;
  let outcome;
  if (findings.length) outcome = "finding";
  else if (!baselineOk || (tested === 0 && errors > 0)) outcome = "inconclusive";
  else {
    outcome = "clean";
    negatives.push(`Cache poisoning at ${config.path}: no unkeyed-header ` +
      `canary (${config.headers.join(", ")}) was reflected and cached ` +
      `under its unique cache-buster key; authenticated-looking ` +
      `responses are not shared-cacheable (clean).`);
  }
  coverage.push(`Cache checks (opt-in, Phase 6B): ${requestsUsed}/${MAX_CACHE_REQUESTS} ` +
    `request(s) to designated ${config.path}; every probe carried a ` +
    `unique ${CACHE_BUSTER_PARAM} cache-buster per header test so only ` +
    `our isolated cache key could be affected (a cache ignoring the ` +
    `query string would not be isolated — canary values are harmless ` +
    `.example.invalid hosts / /bfc-cache-* paths). Poison requests ` +
    `${hasAuth ? "carried Account A auth" : "were unauthenticated"}; ` +
    `verify requests were unauthenticated without the header. ` +
    `Reflected: ${headerResults.filter((h) => h.reflected).map((h) => h.name).join(", ") || "none"}; ` +
    `cached: ${headerResults.filter((h) => h.cached).map((h) => h.name).join(", ") || "none"}.`);

  return {
    outcome, findings, negatives, coverage, requestsUsed,
    advanced: {
      enabled: true, path: config.path, requestsUsed,
      requestCap: MAX_CACHE_REQUESTS,
      verdict: anyCached ? "probable-poisoning"
        : anyReflected ? "unkeyed-reflection"
        : outcome === "clean" ? "clean" : "inconclusive",
      headers: headerResults,
      cache: {
        cacheControl: analysis.cacheControl, vary: analysis.vary,
        age: analysis.age, xCache: analysis.xCache,
        cfCacheStatus: analysis.cfCacheStatus,
        setCookie: analysis.setCookie,
        authenticatedLooking: analysis.authenticatedLooking,
        sharedCacheable: analysis.sharedCacheable,
        varyCoversAuth: analysis.varyCoversAuth,
        headerVerdict: headerVerdict.verdict,
      },
      cacheBusterIsolation: true,
      valuesStored: false,
    },
  };
}
