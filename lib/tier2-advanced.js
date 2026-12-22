// Tier 2 executors (split from tier2.js for deploy size): every check
// executor, created per-run with the engine context (request choke-
// point, budgets, scope decider, auth, stats, advanced report state).
// Behaviour unchanged — pure move. Each executor returns
// 'finding' | 'clean' | 'inconclusive' | 'skipped'.
import { createHash, randomBytes } from "node:crypto";
import { finding, truncate } from "./checks.js";
import { authHeaderNames } from "./auth-headers.js";
import {
  summarizeResponse, bodySimilarity, idorDecision,
} from "./idor.js";
import {
  GRAPHQL_INTROSPECTION_QUERY, graphqlDecision,
  corsOriginVariants, corsDeepDecision, rateLimitDecision,
} from "./api-checks.js";
import { domXssFindings } from "./dom-xss.js";
import {
  cookieScopeFindings, logoutDecision, analyzeResetToken, resetTokenFinding,
} from "./auth-hardening.js";
import {
  MASS_ASSIGNMENT_FIELD, typeConfusionDecision,
  massAssignmentDecision, methodTamperingDecision,
} from "./api-fuzz.js";
import { runAuthFlow, parseHtmlForms } from "./auth-flow.js";
import { runWorkflow } from "./workflow.js";
import { runRace, raceFinding } from "./race.js";
import { runGraphqlDeep } from "./graphql-deep.js";
import {
  runUploadChecks, runSstiProbe, runXxeChecks,
} from "./upload-checks.js";
import { runCacheChecks } from "./cache-checks.js";
import { runWsChecks } from "./ws-checks.js";
import { createAuthExecutors } from "./auth-exec.js";
import { createAudit7bExecutors } from "./audit7b-exec.js";
import {
  xssPayload, xssReflection, sqliDecision, openRedirectDecision,
  exposedFileDecision, sqlErrorSignature, sleep,
} from "./tier2-core.js";

export function createExecutors(ctx) {
  const {
    opts, limits, scopeDecider, identificationHeaders, fetcher, deadline,
    host, startUrl, authA, authB, authFlowAccounts,
    wantStoredXssPost, wantAuthHardening, wantLogoutCheck,
    wantMassAssignmentPost, state, findings, negatives, coverage,
    addTrace, pushFinding, request, withParam, crawlResponses,
    discoveredForms, advanced, stats, shared, canaryUrl, seedUrls, idorPairs,
  } = ctx;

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
    if (shared.exposedBaseline === undefined) {
      const baselinePath = `/bfc-nonexistent-${randomBytes(6).toString("hex")}`;
      shared.exposedBaseline = await request(new URL(baselinePath, startUrl).toString());
      addTrace({ action: "exposed-baseline", target: "(random-path soft-404 baseline)",
        outcome: shared.exposedBaseline && !shared.exposedBaseline.denied && !shared.exposedBaseline.error ? "done" : "skipped",
        reasons: ["soft-404 baseline for exposed-file comparison"] });
    }
    const res = await request(c.url, { followRedirects: false });
    if (!res || res.denied || res.error) return "skipped";
    stats.exposed.tested++;
    const decision = exposedFileDecision(c.spec, res,
      shared.exposedBaseline && !shared.exposedBaseline.denied && !shared.exposedBaseline.error ? shared.exposedBaseline : null);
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
  // authFlowExecuted lives on shared (read by planner loop)
  async function execAuthFlow(c) {
    shared.authFlowExecuted = true;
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
    shared.jars = result.jarsByLabel || {}; // Phase 7A stateful crawl (memory-only)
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

  // Phase 5C GraphQL deep: read-only __typename probe shapes
  // (batching/suggestions/depth/alias/GET-mutation/APQ) plus one
  // designated sensitive-field read as Account A vs unauthenticated.
  // No real mutation is ever sent; sensitive values are inspected
  // for presence only and never recorded. Every probe goes through
  // the scope/budget choke-point; redirects never followed.
  async function execGraphqlDeep(c) {
    const config = c.config;
    if (config.plannedRequests > limits.maxGraphqlDeepRequests ||
        state.requests + config.plannedRequests > limits.maxRequests ||
        Date.now() > deadline ||
        state.consecutiveErrors >= limits.maxConsecutiveErrors) {
      coverage.push(`GraphQL deep check not run: planned ${config.plannedRequests} probe request(s) ` +
        `do not fit the remaining request/time budget (${state.requests}/${limits.maxRequests} used); ` +
        `zero GraphQL deep requests were sent.`);
      advanced.graphqlDeep = { enabled: false, reason: "budget",
        path: config.path, valuesStored: false };
      return "skipped";
    }
    const send = async (probe) => {
      const headers = probe.auth === "a" ? { ...authA } : {};
      if (probe.method === "GET") {
        const u = new URL(config.url);
        u.searchParams.set("query", probe.query);
        return await request(u.toString(),
          { headers, followRedirects: false });
      }
      return await request(config.url, {
        method: "POST", followRedirects: false,
        headers: { ...headers, "content-type": "application/json" },
        body: JSON.stringify(probe.body),
      });
    };
    const result = await runGraphqlDeep({
      config, send, hasAuth: Object.keys(authA).length > 0 });
    stats.graphqlDeep.tested++;
    advanced.graphqlDeep = result.advanced;
    for (const f of result.findings) pushFinding(f);
    negatives.push(...result.negatives);
    coverage.push(...result.coverage);
    if (result.outcome === "clean") stats.graphqlDeep.clean++;
    return result.outcome;
  }

  // Phase 6A upload canaries: ONE user-designated multipart endpoint,
  // <=4 harmless marker files (plain text, double-extension and
  // null-byte filename shapes, SVG script-shaped comment). No code
  // is ever uploaded. Designated endpoint/listing get the exact-URL
  // denylist exception; served-back URLs the target returned go
  // through normal scope checks. Account A auth rides along.
  async function execUpload(c) {
    const config = c.config;
    if (config.plannedRequests > limits.maxUploadRequests ||
        state.requests + config.plannedRequests > limits.maxRequests ||
        Date.now() > deadline ||
        state.consecutiveErrors >= limits.maxConsecutiveErrors) {
      coverage.push(`Upload canary check not run: planned ${config.plannedRequests} request(s) ` +
        `do not fit the remaining request/time budget (${state.requests}/${limits.maxRequests} used); ` +
        `zero upload requests were sent.`);
      advanced.upload = { enabled: false, reason: "budget",
        path: config.path, contentStored: false };
      return "skipped";
    }
    const send = ({ method, url, headers, body, kind }) => request(url, {
      method, body, followRedirects: false,
      headers: { ...authA, ...(headers || {}) },
      scopeException: kind === "upload"
        ? { exactUrl: config.url }
        : kind === "listing" && config.listingUrl
          ? { exactUrl: config.listingUrl } : null,
    });
    const result = await runUploadChecks({ config, send });
    stats.upload.tested++;
    advanced.upload = result.advanced;
    for (const f of result.findings) pushFinding(f);
    negatives.push(...result.negatives);
    coverage.push(...result.coverage);
    if (result.outcome === "clean") stats.upload.clean++;
    return result.outcome;
  }

  // Phase 6A SSTI arithmetic canaries on one parameter (designated
  // or discovered): {{7*7}}/${7*7}/#{7*7} marker-wrapped, plus a
  // {{7*'7'}} distinction probe after a double-brace hit. No object
  // access or code execution is attempted.
  async function execSsti(c) {
    const send = (url) => request(url,
      { headers: { ...authA }, followRedirects: false });
    const result = await runSstiProbe({ url: c.url, param: c.param, send });
    stats.ssti.tested++;
    advanced.ssti.push(result.advanced);
    for (const f of result.findings) pushFinding(f);
    negatives.push(...result.negatives);
    coverage.push(...result.coverage);
    if (result.outcome === "clean") stats.ssti.clean++;
    return result.outcome;
  }

  // Phase 6A XXE canaries: ONE user-designated XML endpoint, <=2
  // POSTs — a single internal entity expanding to a marker, and
  // (only when a canary is configured) one external entity pointing
  // at our signed canary URL. No billion-laughs, no file://, no
  // internal address. Designated endpoint gets the exact-URL
  // denylist exception; every other scope rule still applies.
  async function execXxe(c) {
    const config = c.config;
    const decision = scopeDecider(config.url);
    const denylistOnly = !decision.allowed && decision.reasons.length === 1 &&
      /denylisted/.test(decision.reasons[0]);
    if (!decision.allowed && !denylistOnly) {
      state.scopeDenials++;
      coverage.push(`XXE canary check not run: designated endpoint ${config.path} ` +
        `denied by the scope gate (${decision.reasons.join(" ")}); zero XXE requests sent.`);
      advanced.checks.xxe = false;
      advanced.xxe = { enabled: false, reason: "scope-denied",
        path: config.path, bodiesStored: false };
      return "skipped";
    }
    if (config.plannedRequests > limits.maxXxeRequests ||
        state.requests + config.plannedRequests > limits.maxRequests ||
        Date.now() > deadline ||
        state.consecutiveErrors >= limits.maxConsecutiveErrors) {
      coverage.push(`XXE canary check not run: planned ${config.plannedRequests} request(s) ` +
        `do not fit the remaining request/time budget (${state.requests}/${limits.maxRequests} used); ` +
        `zero XXE requests were sent.`);
      advanced.xxe = { enabled: false, reason: "budget",
        path: config.path, bodiesStored: false };
      return "skipped";
    }
    let externalCanary = null;
    if (config.externalCanary && opts.canary &&
        typeof opts.canary.create === "function") {
      try {
        const created = await opts.canary.create();
        const delayMs = typeof opts.canaryPollDelayMs === "number"
          ? opts.canaryPollDelayMs : 2000;
        externalCanary = { url: created.url, poll: async () => {
          let status = { hit: false };
          for (let attempt = 0; attempt < 3; attempt++) {
            if (delayMs > 0) await sleep(delayMs);
            try { status = await created.poll(); }
            catch { status = { hit: false }; }
            if (status?.hit) break;
          }
          return status;
        } };
      } catch { externalCanary = null; }
    }
    const send = ({ method, url, headers, body }) => request(url, {
      method, body, followRedirects: false,
      headers: { ...authA, ...(headers || {}) },
      scopeException: { exactUrl: config.url },
    });
    const result = await runXxeChecks({ config, send, externalCanary });
    stats.xxe.tested++;
    advanced.xxe = result.advanced;
    for (const f of result.findings) pushFinding(f);
    negatives.push(...result.negatives);
    coverage.push(...result.coverage);
    if (result.outcome === "clean") stats.xxe.clean++;
    return result.outcome;
  }

  // Phase 6B cache poisoning: ONE user-designated URL, unkeyed-header
  // canaries each under a unique bfc_cb cache-buster so only our
  // isolated cache key can be affected. Poison carries Account A
  // auth; verify is unauthenticated without the header. Designated
  // URL gets the exact-URL denylist exception (buster variants of
  // the same designated URL included via scopeException exactUrls
  // built from the run's busters — see send wrapper: the exception
  // is applied per-request URL, and runCacheChecks only ever
  // requests config.url + bfc_cb).
  async function execCache(c) {
    const config = c.config;
    if (config.plannedRequests > limits.maxCacheRequests ||
        state.requests + config.plannedRequests > limits.maxRequests ||
        Date.now() > deadline ||
        state.consecutiveErrors >= limits.maxConsecutiveErrors) {
      coverage.push(`Cache check not run: planned ${config.plannedRequests} request(s) ` +
        `do not fit the remaining request/time budget (${state.requests}/${limits.maxRequests} used); ` +
        `zero cache requests were sent.`);
      advanced.cache = { enabled: false, reason: "budget",
        path: config.path, valuesStored: false };
      return "skipped";
    }
    const send = ({ url, headers, auth }) => request(url, {
      followRedirects: false,
      headers: { ...(auth ? authA : {}), ...(headers || {}) },
      scopeException: { exactUrls: [url] },
    });
    const result = await runCacheChecks({
      config, send, hasAuth: Object.keys(authA).length > 0 });
    stats.cache.tested++;
    advanced.cache = result.advanced;
    for (const f of result.findings) pushFinding(f);
    negatives.push(...result.negatives);
    coverage.push(...result.coverage);
    if (result.outcome === "clean") stats.cache.clean++;
    return result.outcome;
  }

  // Phase 6B WebSocket: ONE user-designated endpoint. Hosted mode is
  // handshake-probe only through the scope choke-point (serverless
  // fetch cannot complete an upgrade or exchange frames — stated in
  // coverage/report). Runner injects opts.wsHandshake (raw Upgrade
  // probe with Origin/auth control) + opts.wsConnect (native
  // WebSocket echo); those bypass request(), so budget/spacing are
  // accounted here and scope is pre-checked with the exact-URL
  // denylist exception, any other denial = zero WS probes.
  async function execWebsocket(c) {
    const config = c.config;
    const decision = scopeDecider(config.httpUrl);
    const denylistOnly = !decision.allowed && decision.reasons.length === 1 &&
      /denylisted/.test(decision.reasons[0]);
    if (!decision.allowed && !denylistOnly) {
      state.scopeDenials++;
      coverage.push(`WebSocket check not run: designated endpoint ${config.path} ` +
        `denied by the scope gate (${decision.reasons.join(" ")}); zero WebSocket probes sent.`);
      advanced.checks.websocket = false;
      advanced.websocket = { enabled: false, reason: "scope-denied",
        path: config.path, valuesStored: false };
      return "skipped";
    }
    if (config.plannedRequests > limits.maxWsRequests ||
        state.requests + config.plannedRequests > limits.maxRequests ||
        Date.now() > deadline ||
        state.consecutiveErrors >= limits.maxConsecutiveErrors) {
      coverage.push(`WebSocket check not run: planned ${config.plannedRequests} probe(s) ` +
        `do not fit the remaining request/time budget (${state.requests}/${limits.maxRequests} used); ` +
        `zero WebSocket probes were sent.`);
      advanced.websocket = { enabled: false, reason: "budget",
        path: config.path, valuesStored: false };
      return "skipped";
    }
    const hasAuth = Object.keys(authA).length > 0;
    const handshake = async ({ origin, auth }) => {
      const headers = {
        ...(auth ? authA : {}),
        origin,
        connection: "Upgrade",
        upgrade: "websocket",
        "sec-websocket-key": randomBytes(16).toString("base64"),
        "sec-websocket-version": "13",
      };
      if (typeof opts.wsHandshake === "function") {
        const wait = state.lastAt + limits.minIntervalMs - Date.now();
        if (wait > 0) await sleep(wait);
        state.lastAt = Date.now();
        state.requests++;
        return opts.wsHandshake({ url: config.httpUrl, headers, origin, auth });
      }
      return request(config.httpUrl, {
        followRedirects: false, headers,
        scopeException: { exactUrl: config.httpUrl },
      });
    };
    const connect = typeof opts.wsConnect === "function"
      ? async ({ url, message }) => {
          const wait = state.lastAt + limits.minIntervalMs - Date.now();
          if (wait > 0) await sleep(wait);
          state.lastAt = Date.now();
          state.requests++;
          return opts.wsConnect({ url, message });
        }
      : null;
    const result = await runWsChecks({ config, handshake, connect, hasAuth });
    stats.websocket.tested++;
    advanced.websocket = result.advanced;
    for (const f of result.findings) pushFinding(f);
    negatives.push(...result.negatives);
    coverage.push(...result.coverage);
    if (result.outcome === "clean") stats.websocket.clean++;
    return result.outcome;
  }

  return { authFlow: execAuthFlow, ...createAuthExecutors(ctx), ...createAudit7bExecutors(ctx), workflow: execWorkflow, race: execRace, graphqlDeep: execGraphqlDeep, xss: execXss, sqli: execSqli, redirect: execRedirect, exposed: execExposed,
    idor: execIdor, graphql: execGraphql, corsDeep: execCorsDeep, rateLimit: execRateLimit,
    storedXss: execStoredXss, domXss: execDomXss, authHardening: execAuthHardening,
    apiFuzz: execApiFuzz, blindSsrf: execBlindSsrf,
    upload: execUpload, ssti: execSsti, xxe: execXxe,
    cache: execCache, websocket: execWebsocket };
}
