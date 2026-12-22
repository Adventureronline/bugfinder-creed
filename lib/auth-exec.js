// Phase 7A executors (split from tier2-advanced.js for deploy size):
// stateful auth crawl + authorization matrix, created per-run with
// the engine context. Identities: unauth + A/B (auth-flow cookie jar
// preferred, supplied headers fallback); values memory-only.
import {
  runStatefulCrawl, runAuthzMatrix, discoverObjectEndpoints,
} from "./auth-crawl.js";
import { extractLinksAndForms, isCrawlableUrl } from "./tier2-core.js";

export function createAuthExecutors(ctx) {
  const { limits, host, startUrl, authA, authB, request, crawlResponses,
    advanced, stats, shared, seedUrls, idorPairs, pushFinding,
    negatives, coverage } = ctx;
  // Phase 7A identities: unauth + A/B (auth-flow jar preferred,
  // supplied headers fallback). Values memory-only.
  function identities() {
    const jars = shared.jars || {};
    return {
      unauth: {},
      A: jars.A ? { jar: jars.A } : { headers: authA },
      B: jars.B ? { jar: jars.B } : { headers: authB },
    };
  }
  const hasAuth = () => {
    const i = identities();
    return Boolean(i.A.jar || Object.keys(i.A.headers || {}).length ||
      i.B.jar || Object.keys(i.B.headers || {}).length);
  };
  async function execAuthCrawl() {
    if (!hasAuth()) {
      coverage.push("Auth crawl not run: no authenticated identity (enable auth flow with test accounts, or supply Account A/B headers). Unauthenticated crawl already ran as the base crawl.");
      advanced.authCrawl = { enabled: false, reason: "no-authenticated-identity" };
      advanced.checks.authCrawl = false;
      return "inconclusive";
    }
    const ids = identities();
    const seeds = [...new Set([startUrl.toString(), ...(seedUrls || []),
      ...crawlResponses.map((r) => r.url)])].slice(0, 12);
    const result = await runStatefulCrawl({
      request, seedUrls: seeds, host,
      identities: [{ label: "unauth" }, { label: "A", ...ids.A }, { label: "B", ...ids.B }],
      extractLinks: extractLinksAndForms, isCrawlable: isCrawlableUrl,
      maxPagesPerIdentity: limits.maxAuthCrawlPages,
    });
    stats.authCrawl.tested++;
    advanced.authCrawl = { enabled: true, profiles: result.profiles,
      onlyAuthenticated: result.onlyAuthenticated,
      onlyUnauthenticated: result.onlyUnauthenticated,
      sessionExpired: result.sessionExpired };
    coverage.push(...result.coverage);
    if (result.onlyAuthenticated.length)
      coverage.push(`Auth crawl profile diff: ${result.onlyAuthenticated.length} route(s) reachable authenticated but not unauthenticated (${result.onlyAuthenticated.slice(0, 10).join(", ")}); ` +
        `${result.onlyUnauthenticated.length} route(s) unauthenticated-only. Logout links were never followed.`);
    if (result.outcome === "clean") stats.authCrawl.clean++;
    return result.outcome;
  }
  async function execAuthzMatrix() {
    if (!hasAuth()) {
      coverage.push("Authorization matrix not run: no authenticated identity (enable auth flow with test accounts, or supply Account A/B headers).");
      advanced.authzMatrix = { enabled: false, reason: "no-authenticated-identity" };
      advanced.checks.authzMatrix = false;
      return "inconclusive";
    }
    const endpoints = [];
    for (const pair of idorPairs || []) {
      endpoints.push({ url: pair.aUrl, owner: "A", source: "idor-pair" });
      endpoints.push({ url: pair.bUrl, owner: "B", source: "idor-pair" });
    }
    const discovered = discoverObjectEndpoints(
      [...(seedUrls || []), ...crawlResponses.map((r) => r.url)],
      limits.maxAuthzEndpoints);
    for (const d of discovered)
      if (!endpoints.some((e) => new URL(e.url).pathname === new URL(d.url).pathname))
        endpoints.push(d);
    if (!endpoints.length) {
      coverage.push("Authorization matrix not run: no object endpoints (supply IDOR object pairs or seed object URLs).");
      advanced.authzMatrix = { enabled: false, reason: "no-object-endpoints" };
      advanced.checks.authzMatrix = false;
      return "inconclusive";
    }
    const result = await runAuthzMatrix({
      request, endpoints: endpoints.slice(0, limits.maxAuthzEndpoints),
      identities: identities(),
    });
    stats.authzMatrix.tested += result.rows.length;
    advanced.authzMatrix = { enabled: true, rows: result.rows };
    for (const f of result.findings) pushFinding(f);
    negatives.push(...result.negatives);
    coverage.push(...result.coverage);
    if (result.outcome === "clean") stats.authzMatrix.clean += result.rows.length;
    return result.outcome;
  }
  return { authCrawl: execAuthCrawl, authzMatrix: execAuthzMatrix };
}
