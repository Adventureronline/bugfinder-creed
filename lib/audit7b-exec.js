// Phase 7B executor (separate module for deploy size): one grouped
// candidate, user-designated endpoints per family. Scope is
// re-checked per request at the engine choke-point; the exact-URL
// denylist exception applies ONLY to designated URLs (same
// origin+pathname, query may carry canaries). Any other denial =
// that request is not fetched. Account A auth rides designated
// probes except deliberately unauthenticated ones (OAuth probe,
// reset canary, BFLA, sensitive rate-limit).
import { runAudit7b, MAX_AUDIT7B_REQUESTS } from "./audit7b.js";

export function createAudit7bExecutors(ctx) {
  const { limits, state, deadline, authA, authB, request,
    crawlResponses, advanced, stats, pushFinding, negatives,
    coverage } = ctx;

  async function execAudit7b(c) {
    const config = c.config;
    if (config.plannedRequests > MAX_AUDIT7B_REQUESTS ||
        config.plannedRequests > (limits.maxAudit7bRequests ?? MAX_AUDIT7B_REQUESTS) ||
        state.requests + config.plannedRequests > limits.maxRequests ||
        Date.now() > deadline ||
        state.consecutiveErrors >= limits.maxConsecutiveErrors) {
      coverage.push(`Audit 7B check not run: planned ${config.plannedRequests} request(s) ` +
        `do not fit the remaining request/time budget (${state.requests}/${limits.maxRequests} used); ` +
        `zero audit requests were sent.`);
      advanced.audit7b = { enabled: false, reason: "budget",
        families: config.families, valuesStored: false };
      return "skipped";
    }
    const designated = new Set(config.designatedUrls.map((u) => {
      const x = new URL(u);
      return `${x.origin}${x.pathname}`;
    }));
    const send = ({ method = "GET", url, headers, body, auth }) => {
      let exception = null;
      try {
        const u = new URL(url);
        // Cache-deception .css variant of a designated URL included.
        const base = `${u.origin}${u.pathname.replace(/\.css$/, "")}`;
        if (designated.has(`${u.origin}${u.pathname}`) || designated.has(base))
          exception = { exactUrls: [url] };
      } catch { /* scope gate will deny */ }
      return request(url, {
        method, body, followRedirects: false,
        headers: { ...(auth === "A" ? authA : auth === "B" ? authB : {}),
          ...(headers || {}) },
        scopeException: exception,
      });
    };
    const result = await runAudit7b({
      config, send, hasAuth: Object.keys(authA).length > 0,
      crawlResponses });
    stats.audit7b.tested++;
    advanced.audit7b = result.advanced;
    for (const f of result.findings) pushFinding(f);
    negatives.push(...result.negatives);
    coverage.push(...result.coverage);
    if (result.outcome === "clean") stats.audit7b.clean++;
    return result.outcome;
  }

  return { audit7b: execAudit7b };
}
