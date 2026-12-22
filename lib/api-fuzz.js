// API schema fuzzing decisions (Phase 3B): safe, bounded probes
// derived from the user's own OpenAPI spec (or seed URLs).
//  * type confusion: string where the schema declares integer/number/
//    boolean — a 5xx is the finding (unhandled input), a clean 4xx is
//    correct validation, a 200 is inconclusive (may be coercion).
//  * mass assignment: ONE harmless extra field (bfc_probe:true) on a
//    user-designated endpoint, POST only with explicit opt-in; echo of
//    the field in the response is the signal. No privileged field
//    (isAdmin/role/…) is ever sent.
//  * method tampering: OPTIONS/HEAD only — we never send PUT/DELETE/
//    TRACE; an Allow header advertising them is the signal.
// Total fuzz requests are capped by the engine (<=10).

export const MAX_API_FUZZ_REQUESTS = 10;
export const MASS_ASSIGNMENT_FIELD = "bfc_probe";

export function typeConfusionDecision({ param, declaredType, status, body }) {
  if (status >= 500)
    return { verdict: "probable", reasons: [
      `parameter "${param}" declared ${declaredType} in the schema returned HTTP ${status} for a non-${declaredType} string value; unhandled type confusion (validation missing before use)`] };
  if ([400, 404, 422].includes(status))
    return { verdict: "clean", reasons: [
      `parameter "${param}" (${declaredType}) rejected a wrong-type value with HTTP ${status}`] };
  if (status === 200)
    return { verdict: "inconclusive", reasons: [
      `parameter "${param}" (${declaredType}) accepted a wrong-type value with HTTP 200; may be safe coercion or silent mis-parsing — verify manually`] };
  return { verdict: "inconclusive", reasons: [`parameter "${param}" wrong-type probe returned HTTP ${status}`] };
}

export function massAssignmentDecision({ status, body }) {
  const text = String(body || "");
  if (status >= 200 && status < 300 && new RegExp(`"${MASS_ASSIGNMENT_FIELD}"\\s*:\\s*true`).test(text))
    return { verdict: "probable", reasons: [
      `designated endpoint echoed the harmless extra field "${MASS_ASSIGNMENT_FIELD}": true in its HTTP ${status} response; request fields appear to be bound wholesale (mass assignment surface). No privileged field was sent.`] };
  if (status >= 200 && status < 300)
    return { verdict: "clean", reasons: [
      `designated endpoint returned HTTP ${status} without echoing "${MASS_ASSIGNMENT_FIELD}"; unknown fields appear stripped/ignored`] };
  if ([400, 422].includes(status))
    return { verdict: "clean", reasons: [`designated endpoint rejected the extra field with HTTP ${status}`] };
  return { verdict: "inconclusive", reasons: [`mass-assignment probe returned HTTP ${status}`] };
}

const DANGEROUS_METHODS = ["PUT", "DELETE", "PATCH", "TRACE", "CONNECT"];
export function methodTamperingDecision({ allowHeader, optionsStatus, headStatus }) {
  const allow = String(allowHeader || "").toUpperCase().split(/[,\s]+/).filter(Boolean);
  const dangerous = allow.filter((m) => DANGEROUS_METHODS.includes(m));
  if (dangerous.includes("TRACE"))
    return { verdict: "probable", severity: "medium", reasons: [
      `OPTIONS Allow advertises TRACE (${allow.join(", ")}); TRACE enables cross-site tracing (XST) where not stripped by intermediaries. TRACE itself was not sent.`] };
  if (dangerous.length)
    return { verdict: "probable", severity: "low", reasons: [
      `OPTIONS Allow advertises state-changing method(s) ${dangerous.join(", ")} on a read endpoint (${allow.join(", ")}); verify each enforces auth/ownership. Those methods were not sent.`] };
  return { verdict: "clean", reasons: [
    `OPTIONS (HTTP ${optionsStatus}) Allow: ${allow.join(", ") || "(none advertised)"}; HEAD HTTP ${headStatus}; no dangerous methods advertised`] };
}

// Build the bounded fuzz plan from OpenAPI operations metadata
// (lib/openapi.js parseOpenApi().operations) and/or seed URLs.
// Returns probe descriptors; the engine executes them through the
// scope/budget choke-point. Mass-assignment is included only when
// the user designated an endpoint AND opted into the POST.
export function buildApiFuzzPlan({ operations = [], seedUrls = [], massAssignmentUrl = null, massAssignmentPost = false } = {}) {
  const plan = [];
  for (const op of operations) {
    if (op.method !== "get") continue;
    for (const p of op.params || []) {
      if (["integer", "number", "boolean"].includes(p.type) && (p.in === "query" || p.in === "path")) {
        plan.push({ kind: "type-confusion", url: op.url, param: p.name,
          paramIn: p.in, declaredType: p.type, path: op.pathTemplate });
        break; // one typed param per operation keeps the cap meaningful
      }
    }
  }
  const methodTargets = [];
  for (const op of operations) if (op.method === "get") methodTargets.push(op.url);
  for (const u of seedUrls) methodTargets.push(u);
  for (const url of [...new Set(methodTargets)].slice(0, 3))
    plan.push({ kind: "method-tampering", url, path: safePath(url) });
  if (massAssignmentUrl && massAssignmentPost)
    plan.push({ kind: "mass-assignment", url: massAssignmentUrl, path: safePath(massAssignmentUrl) });
  return plan.slice(0, MAX_API_FUZZ_REQUESTS);
}

function safePath(url) {
  try { return new URL(url).pathname; } catch { return "/"; }
}
