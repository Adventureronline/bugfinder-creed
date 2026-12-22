// API checks (Phase 2B): GraphQL introspection, CORS deep-probe and
// rate-limit presence — pure decision helpers; the Tier 2 engine owns
// fetching through its scope/budget choke-point.

// Minimal read-only introspection query. This is the ONE documented
// exception to Tier 2's GET-only rule: a POST whose body is this fixed
// query (no mutations, no user data). Verified-host / program-scope
// gate still applies, 1 request cap.
export const GRAPHQL_INTROSPECTION_QUERY =
  "query { __schema { queryType { name } mutationType { name } types { name } } }";
export const MAX_GRAPHQL_REQUESTS = 1;

export function graphqlDecision({ status, body }) {
  if (status === 401 || status === 403)
    return { verdict: "clean", reasons: [`introspection request denied with HTTP ${status}`] };
  let parsed = null;
  try { parsed = JSON.parse(String(body || "")); } catch { /* not JSON */ }
  const schema = parsed?.data?.__schema;
  if (status === 200 && schema && Array.isArray(schema.types)) {
    const typeCount = schema.types.length;
    const queryType = schema.queryType?.name || "unknown";
    return { verdict: "confirmed", typeCount, reasons: [
      `introspection query returned the schema: ${typeCount} type(s), query root "${queryType}"` +
      `${schema.mutationType?.name ? `, mutation root "${schema.mutationType.name}"` : ""}. ` +
      `Type names only were inspected; no data query was sent.`] };
  }
  const errors = Array.isArray(parsed?.errors)
    ? parsed.errors.map((e) => String(e?.message || "")).join(" ") : "";
  if (/introspection/i.test(errors))
    return { verdict: "clean", reasons: ["server explicitly rejects introspection queries"] };
  if (status === 404)
    return { verdict: "clean", reasons: ["no GraphQL endpoint at the probed path (HTTP 404)"] };
  return { verdict: "inconclusive", reasons: [
    `HTTP ${status} without a schema in the response${errors ? ` (GraphQL error present)` : ""} — endpoint may need auth or a different path`] };
}

// ---- CORS deep-probe ----
export const MAX_CORS_DEEP_REQUESTS = 4;

// Origin variants an attacker controls. Suffix trick: a host that
// merely *ends with* the target name (allowlist regex bug class).
export function corsOriginVariants(targetUrl) {
  const url = new URL(targetUrl);
  const host = url.hostname.toLowerCase();
  const variants = [
    { kind: "evil-origin", origin: "https://evil.example" },
    { kind: "null-origin", origin: "null" },
    { kind: "suffix-trick", origin: `https://${host}.evil.example` },
  ];
  if (url.protocol === "https:")
    variants.push({ kind: "http-downgrade", origin: `http://${host}` });
  return variants.slice(0, MAX_CORS_DEEP_REQUESTS);
}

// results: [{ kind, origin, status, acao, acac }]
export function corsDeepDecision(results) {
  const issues = [];
  for (const r of results || []) {
    const reflected = r.acao && r.acao === r.origin;
    const credentialed = String(r.acac || "").toLowerCase() === "true";
    if (reflected && credentialed)
      issues.push({ kind: r.kind, origin: r.origin, severity: "high", confidence: "confirmed",
        reason: `Origin "${r.origin}" reflected in Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true` });
    else if (reflected && r.kind !== "http-downgrade")
      issues.push({ kind: r.kind, origin: r.origin, severity: "medium", confidence: "probable",
        reason: `Origin "${r.origin}" reflected in Access-Control-Allow-Origin (no credentials header — impact limited to non-credentialed reads)` });
    else if (r.acao === "*" && credentialed)
      issues.push({ kind: r.kind, origin: r.origin, severity: "low", confidence: "probable",
        reason: "Access-Control-Allow-Origin: * combined with Allow-Credentials: true (browsers reject this combo; still a misconfiguration signal)" });
  }
  return { verdict: issues.length ? "finding" : "clean", issues };
}

// ---- rate-limit presence (opt-in only, default off) ----
export const MAX_RATE_LIMIT_REQUESTS = 20;

// statuses: [{ status, retryAfter }] in order sent.
export function rateLimitDecision(results) {
  const list = results || [];
  const limited = list.find((r) => r.status === 429);
  if (limited)
    return { verdict: "clean", reasons: [
      `rate limiting observed: HTTP 429 after ${list.indexOf(limited) + 1} request(s)` +
      `${limited.retryAfter ? ` with Retry-After: ${limited.retryAfter}` : ""}`] };
  const serverError = list.find((r) => r.status >= 500);
  if (serverError)
    return { verdict: "inconclusive", reasons: [
      `stopped after HTTP ${serverError.status} at request ${list.indexOf(serverError) + 1}; ` +
      `no 429 seen before the server error — presence of rate limiting not established`] };
  if (list.length < MAX_RATE_LIMIT_REQUESTS)
    return { verdict: "inconclusive", reasons: [
      `only ${list.length} request(s) sent (budget/stop) with no 429 — not enough to judge`] };
  return { verdict: "probable", reasons: [
    `${list.length} rapid GETs to a harmless path produced no HTTP 429 / Retry-After. ` +
    `Note: engine spacing (>=200ms) caps this probe at ~5 req/s, so limits with higher thresholds would not trigger.`] };
}
