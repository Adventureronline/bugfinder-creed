// Phase 5C GraphQL deep checks (opt-in, verified/runner only).
//
// Beyond the Phase 2B introspection probe, this exercises the GraphQL
// abuse shapes that survive introspection being off:
//   * batching        — one POST carrying an array of 5 harmless
//                       __typename queries; all executing means one
//                       HTTP request multiplies into many operations
//                       (rate-limit / cost-limit bypass risk).
//   * field suggestions — a misspelled field; "Did you mean …?"
//                       errors leak schema field names even with
//                       introspection disabled.
//   * depth           — 10 nested inline fragments around __typename;
//                       accepted = no depth/complexity limit observed
//                       at this depth (probable, never a DoS proof).
//   * alias amplification — 50 aliases of __typename in one query;
//                       accepted = no alias/complexity cap observed.
//   * GET mutation    — `mutation { __typename }` via GET query
//                       param. __typename is harmless and exists on
//                       every composite type; NO real mutation field
//                       is ever named or executed. Data returned =
//                       mutations are reachable over GET (CSRF shape).
//   * APQ probing     — persisted-query extension with a zero hash
//                       and no query text; "PersistedQueryNotFound"
//                       reveals APQ support. Note only, not a finding
//                       (persisted queries are a legitimate feature).
//   * authz field     — a user-designated sensitive field path
//                       (e.g. "me.email") queried as Account A and
//                       unauthenticated; data for the unauthenticated
//                       request = probable broken field authorization.
//                       The returned VALUE is never recorded — only
//                       presence/type. Designate a field that should
//                       require auth; a public field will (correctly
//                       per your designation) flag, so choose carefully.
//
// Safety contract:
//  * Explicit opt-in + verified-host / program-scope gate as always;
//    the endpoint is user-designated or detected, scope-checked by
//    the engine before the candidate is even queued.
//  * Hard cap: <=12 GraphQL requests total for the whole check
//    (planned shape is 7-9). Batch/depth/alias sizes are fixed at
//    the documented probe sizes and cannot be raised by config.
//  * Every query is read-only and harmless (__typename, one
//    misspelling, fragments/aliases of __typename, the designated
//    sensitive field read). No real mutation is ever sent.
//  * Response bodies and sensitive-field values never enter
//    findings/coverage/report — probe kind, status, counts, verdict
//    and (for suggestions) the suggested field NAMES only.
import { finding, truncate } from "./checks.js";

export const MAX_GRAPHQL_DEEP_REQUESTS = 12;
export const GRAPHQL_BATCH_SIZE = 5;
export const GRAPHQL_DEPTH = 10;
export const GRAPHQL_ALIAS_COUNT = 50;
const FIELD_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const MAX_SENSITIVE_SEGMENTS = 6;

// validateGraphqlDeepConfig(input, { baseUrl })
// input: { url?, sensitiveField? } — url may be omitted when the
// engine supplies a detected/default endpoint.
export function validateGraphqlDeepConfig(input, { baseUrl } = {}) {
  const errors = [];
  let raw = input;
  if (raw === true) raw = {};
  if (typeof raw === "string") {
    try { raw = JSON.parse(raw); }
    catch { return { ok: false, errors: ["GraphQL deep config is not valid JSON."], config: null }; }
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw))
    return { ok: false, errors: ["GraphQL deep config must be an object {url?, sensitiveField?}."], config: null };

  let url = null;
  if (raw.url !== undefined && raw.url !== null && raw.url !== "") {
    if (typeof raw.url !== "string") errors.push("GraphQL deep url must be a string.");
    else {
      try {
        url = new URL(raw.url.trim(), baseUrl || undefined);
        if (!["http:", "https:"].includes(url.protocol))
          errors.push("GraphQL deep url must be http(s).");
        if (url.username || url.password)
          errors.push("GraphQL deep url must not embed credentials.");
        url.hash = "";
      } catch { errors.push("GraphQL deep url does not parse."); }
    }
  }

  let sensitiveField = null;
  if (raw.sensitiveField !== undefined && raw.sensitiveField !== null &&
      raw.sensitiveField !== "") {
    const text = String(raw.sensitiveField).trim();
    const segments = text.split(".");
    if (segments.length > MAX_SENSITIVE_SEGMENTS ||
        segments.some((s) => !FIELD_NAME.test(s)))
      errors.push(`GraphQL sensitiveField must be a dotted field path of GraphQL names ` +
        `(e.g. "me.email", max ${MAX_SENSITIVE_SEGMENTS} segments, no arguments/fragments).`);
    else if (segments.some((s) => ["__schema", "__type", "__typename"].includes(s)))
      errors.push("GraphQL sensitiveField must name an application field, not an introspection meta-field.");
    else sensitiveField = segments.join(".");
  }

  if (errors.length) return { ok: false, errors, config: null };
  const plannedRequests = 7 + (sensitiveField ? 2 : 0);
  return {
    ok: true, errors: [],
    config: {
      url: url ? url.toString() : null,
      path: url ? url.pathname : null,
      sensitiveField,
      batchSize: GRAPHQL_BATCH_SIZE,
      depth: GRAPHQL_DEPTH,
      aliasCount: GRAPHQL_ALIAS_COUNT,
      plannedRequests,
    },
  };
}

// ---- probe query builders (all read-only, harmless) ----
export const GRAPHQL_BASELINE_QUERY = "query { __typename }";
export const GRAPHQL_SUGGESTION_QUERY = "query { __typenmae }"; // misspelling on purpose

export function graphqlBatchBody(size = GRAPHQL_BATCH_SIZE) {
  return Array.from({ length: size }, () => ({ query: GRAPHQL_BASELINE_QUERY }));
}
export function graphqlDepthQuery(depth = GRAPHQL_DEPTH) {
  let inner = "__typename";
  for (let i = 0; i < depth; i++) inner = `... on Query { ${inner} }`;
  return `query { ${inner} }`;
}
export function graphqlAliasQuery(count = GRAPHQL_ALIAS_COUNT) {
  const aliases = Array.from({ length: count }, (_, i) => `a${i}: __typename`);
  return `query { ${aliases.join(" ")} }`;
}
export const GRAPHQL_GET_MUTATION_QUERY = "mutation { __typename }";
export function graphqlApqBody() {
  return { extensions: { persistedQuery: { version: 1, sha256Hash: "0".repeat(64) } } };
}
export function graphqlSensitiveQuery(sensitiveField) {
  const segments = String(sensitiveField).split(".");
  let inner = segments[segments.length - 1];
  for (let i = segments.length - 2; i >= 0; i--)
    inner = `${segments[i]} { ${inner} }`;
  return `query { ${inner} }`;
}

// Ordered probe plan. auth: "a" = Account A headers ride along (so an
// auth-gated endpoint still answers), "none" = deliberately
// unauthenticated (the authz comparison). Total <= cap by construction.
export function buildGraphqlDeepProbes(config) {
  const probes = [
    { kind: "baseline", method: "POST", auth: "a",
      body: { query: GRAPHQL_BASELINE_QUERY } },
    { kind: "batching", method: "POST", auth: "a",
      body: graphqlBatchBody(config.batchSize) },
    { kind: "field-suggestions", method: "POST", auth: "a",
      body: { query: GRAPHQL_SUGGESTION_QUERY } },
    { kind: "depth", method: "POST", auth: "a",
      body: { query: graphqlDepthQuery(config.depth) } },
    { kind: "alias-amplification", method: "POST", auth: "a",
      body: { query: graphqlAliasQuery(config.aliasCount) } },
    { kind: "get-mutation", method: "GET", auth: "a",
      query: GRAPHQL_GET_MUTATION_QUERY },
    { kind: "apq", method: "POST", auth: "a", body: graphqlApqBody() },
  ];
  if (config.sensitiveField) {
    const query = graphqlSensitiveQuery(config.sensitiveField);
    probes.push({ kind: "authz-authenticated", method: "POST", auth: "a",
      body: { query } });
    probes.push({ kind: "authz-unauthenticated", method: "POST", auth: "none",
      body: { query } });
  }
  return probes.slice(0, MAX_GRAPHQL_DEEP_REQUESTS);
}

function parseJson(body) {
  try { return JSON.parse(String(body || "")); } catch { return null; }
}
function errorMessages(parsed) {
  const list = Array.isArray(parsed) ? parsed.flatMap((p) => p?.errors || [])
    : (parsed?.errors || []);
  return list.map((e) => String(e?.message || "")).filter(Boolean);
}
function dataTypename(parsed) {
  const t = parsed?.data?.__typename;
  return typeof t === "string" && t ? t : null;
}

// Pure per-probe decisions: { verdict: finding|clean|inconclusive|note,
// reasons, detail } — detail carries counts/names only, never bodies.
export function graphqlDeepDecision(kind, { status, body } = {}, config = {}) {
  const parsed = parseJson(body);
  const errors = errorMessages(parsed);
  const errorText = errors.join(" ");
  const denied = status === 401 || status === 403;
  switch (kind) {
    case "baseline": {
      if (status === 200 && dataTypename(parsed))
        return { verdict: "clean", detail: { typename: dataTypename(parsed) },
          reasons: [`endpoint answers __typename ("${dataTypename(parsed)}")`] };
      if (status === 404)
        return { verdict: "inconclusive", detail: {},
          reasons: ["no GraphQL endpoint at the probed path (HTTP 404)"] };
      return { verdict: "inconclusive", detail: {},
        reasons: [`HTTP ${status} without __typename data — endpoint may need auth or a different path`] };
    }
    case "batching": {
      const size = config.batchSize || GRAPHQL_BATCH_SIZE;
      if (Array.isArray(parsed)) {
        const executed = parsed.filter((p) => dataTypename(p)).length;
        if (executed === size)
          return { verdict: "finding", detail: { executed, batchSize: size },
            reasons: [`all ${size} batched operations executed from ONE HTTP request`] };
        if (executed > 0)
          return { verdict: "inconclusive", detail: { executed, batchSize: size },
            reasons: [`${executed}/${size} batched operations executed — partial batching behaviour`] };
        return { verdict: "clean", detail: { executed: 0, batchSize: size },
          reasons: ["batched array returned no executed operations"] };
      }
      if (denied || /batch/i.test(errorText) || status === 400)
        return { verdict: "clean", detail: { executed: 0, batchSize: size },
          reasons: [`batch array rejected (HTTP ${status}${/batch/i.test(errorText) ? ", batching named in error" : ""})`] };
      return { verdict: "inconclusive", detail: { batchSize: size },
        reasons: [`HTTP ${status} with a non-array response to a batch array`] };
    }
    case "field-suggestions": {
      const suggestions = [...errorText.matchAll(/Did you mean\s+"([^"]+)"/g)]
        .map((m) => m[1]).slice(0, 5);
      if (suggestions.length)
        return { verdict: "finding", detail: { suggestions },
          reasons: [`misspelled field error leaks schema suggestions: ${suggestions.map((s) => `"${s}"`).join(", ")}`] };
      if (errors.length || denied || status === 400)
        return { verdict: "clean", detail: { suggestions: [] },
          reasons: ["misspelled field rejected without \"Did you mean\" suggestions"] };
      return { verdict: "inconclusive", detail: { suggestions: [] },
        reasons: [`HTTP ${status} without a validation error for a misspelled field`] };
    }
    case "depth": {
      const depth = config.depth || GRAPHQL_DEPTH;
      if (status === 200 && dataTypename(parsed))
        return { verdict: "finding", detail: { depth },
          reasons: [`depth-${depth} nested-fragment query accepted and executed`] };
      if (errors.length || denied || status === 400)
        return { verdict: "clean", detail: { depth },
          reasons: [`depth-${depth} query rejected (HTTP ${status}${/depth|complex/i.test(errorText) ? ", depth/complexity named in error" : ""})`] };
      return { verdict: "inconclusive", detail: { depth },
        reasons: [`HTTP ${status} without data or a validation error for the depth probe`] };
    }
    case "alias-amplification": {
      const count = config.aliasCount || GRAPHQL_ALIAS_COUNT;
      const data = parsed?.data;
      const executed = data && typeof data === "object"
        ? Object.keys(data).filter((k) => /^a\d+$/.test(k)).length : 0;
      if (status === 200 && executed === count)
        return { verdict: "finding", detail: { executed, aliasCount: count },
          reasons: [`all ${count} aliases of __typename executed in one query`] };
      if (executed > 0)
        return { verdict: "inconclusive", detail: { executed, aliasCount: count },
          reasons: [`${executed}/${count} aliases executed — partial alias behaviour`] };
      if (errors.length || denied || status === 400)
        return { verdict: "clean", detail: { executed: 0, aliasCount: count },
          reasons: [`${count}-alias query rejected (HTTP ${status}${/alias|complex/i.test(errorText) ? ", alias/complexity named in error" : ""})`] };
      return { verdict: "inconclusive", detail: { aliasCount: count },
        reasons: [`HTTP ${status} without alias data or a validation error`] };
    }
    case "get-mutation": {
      if (status === 200 && dataTypename(parsed))
        return { verdict: "finding", detail: { typename: dataTypename(parsed) },
          reasons: ["mutation root executed over GET (harmless __typename only; no real mutation was sent)"] };
      if (status === 405 || denied || /mutation.*(post|get)|method/i.test(errorText) || errors.length)
        return { verdict: "clean", detail: {},
          reasons: [`mutation over GET refused (HTTP ${status})`] };
      return { verdict: "inconclusive", detail: {},
        reasons: [`HTTP ${status} without mutation data or an explicit refusal`] };
    }
    case "apq": {
      const codes = (Array.isArray(parsed) ? parsed : [parsed])
        .flatMap((p) => p?.errors || [])
        .map((e) => String(e?.extensions?.code || ""));
      if (/PersistedQueryNotFound/i.test(errorText) || codes.includes("PERSISTED_QUERY_NOT_FOUND"))
        return { verdict: "note", detail: { apq: "supported" },
          reasons: ["automatic persisted queries (APQ) appear supported (PersistedQueryNotFound for an unknown hash) — legitimate feature, noted for attack-surface completeness; hash-registration behaviour was not probed"] };
      if (errors.length || denied || status === 400)
        return { verdict: "note", detail: { apq: "not-observed" },
          reasons: ["no APQ PersistedQueryNotFound response to a hash-only request (persisted queries not observed)"] };
      return { verdict: "inconclusive", detail: { apq: "unknown" },
        reasons: [`HTTP ${status} to a hash-only persisted-query request without a recognisable APQ response`] };
    }
    default:
      return { verdict: "inconclusive", detail: {}, reasons: [`unknown probe kind ${kind}`] };
  }
}

// Authz field decision from the pair. Values are inspected for
// presence/type ONLY and never copied into the result.
export function graphqlAuthzDecision({ sensitiveField, authenticated, unauthenticated, hasAuth }) {
  const valueAt = (res) => {
    const parsed = parseJson(res?.body);
    let cur = parsed?.data;
    for (const seg of String(sensitiveField).split(".")) {
      if (!cur || typeof cur !== "object") return undefined;
      cur = cur[seg];
    }
    return cur;
  };
  const unauthValue = valueAt(unauthenticated);
  const unauthHasData = unauthValue !== undefined && unauthValue !== null &&
    !(typeof unauthValue === "string" && unauthValue === "");
  const detail = {
    sensitiveField,
    authenticatedStatus: authenticated?.status ?? null,
    unauthenticatedStatus: unauthenticated?.status ?? null,
    unauthenticatedData: unauthHasData,
    valueType: unauthHasData ? (Array.isArray(unauthValue) ? "array" : typeof unauthValue) : null,
    valueStored: false,
  };
  if (unauthHasData)
    return { verdict: "finding", detail,
      reasons: [`designated sensitive field "${sensitiveField}" returned ${detail.valueType} data ` +
        `to an UNAUTHENTICATED request (HTTP ${unauthenticated.status}); the value itself was not recorded. ` +
        `If this field is intentionally public, disregard — you designated it as sensitive.`] };
  if (!hasAuth)
    return { verdict: "inconclusive", detail,
      reasons: [`no Account A auth supplied, so the authenticated/unauthenticated comparison for "${sensitiveField}" could not be made (unauthenticated request returned no data)`] };
  const authValue = valueAt(authenticated);
  const authHasData = authValue !== undefined && authValue !== null;
  if (authHasData)
    return { verdict: "clean", detail,
      reasons: [`"${sensitiveField}" returned data authenticated (HTTP ${authenticated.status}) and none unauthenticated (HTTP ${unauthenticated.status})`] };
  return { verdict: "inconclusive", detail,
    reasons: [`"${sensitiveField}" returned no data either authenticated (HTTP ${authenticated?.status}) or unauthenticated (HTTP ${unauthenticated?.status}) — field may need arguments, a different account, or may not exist`] };
}

const FINDING_SHAPES = {
  "batching": {
    checkId: "tier2.graphql.batching", cwe: "CWE-770",
    title: "GraphQL batching enabled (array of operations in one request)",
    severity: "medium", confidence: "confirmed",
    impact: "One HTTP request multiplies into many operations, bypassing per-request rate limits and amplifying credential-stuffing / enumeration / cost attacks.",
    remediation: "Disable array batching in production, or count every batched operation against rate/cost limits and cap batch size.",
    bountyEligibility: "usually-out-of-scope",
  },
  "field-suggestions": {
    checkId: "tier2.graphql.field-suggestions", cwe: "CWE-200",
    title: "GraphQL field suggestions leak schema names",
    severity: "low", confidence: "confirmed",
    impact: "Attackers can enumerate valid field/type names from \"Did you mean\" errors even with introspection disabled, easing targeted authorization attacks.",
    remediation: "Disable field suggestions in production (e.g. validation rule / suggestion masking) and return generic validation errors.",
    bountyEligibility: "usually-out-of-scope",
  },
  "depth": {
    checkId: "tier2.graphql.depth-limit", cwe: "CWE-770",
    title: "No GraphQL depth limit observed (depth-10 query accepted)",
    severity: "medium", confidence: "probable",
    impact: "Deeply nested queries can force exponential resolver work (resource exhaustion) if no depth/complexity limit exists at higher depths.",
    remediation: "Enforce a maximum query depth and a complexity/cost budget per operation; reject over-budget queries before execution.",
    bountyEligibility: "usually-out-of-scope",
  },
  "alias-amplification": {
    checkId: "tier2.graphql.alias-amplification", cwe: "CWE-770",
    title: "No GraphQL alias limit observed (50 aliases accepted)",
    severity: "medium", confidence: "probable",
    impact: "Alias amplification multiplies resolver work per request (one field resolved dozens of times), bypassing per-request cost controls.",
    remediation: "Cap aliases per operation and charge every alias against the complexity/cost budget.",
    bountyEligibility: "usually-out-of-scope",
  },
  "get-mutation": {
    checkId: "tier2.graphql.get-mutation", cwe: "CWE-352",
    title: "GraphQL mutations reachable over GET",
    severity: "medium", confidence: "confirmed",
    impact: "State-changing mutations over GET are CSRF-able by a plain cross-site link/img and may be cached/logged with their variables.",
    remediation: "Accept mutations over POST only (with CSRF protection); GET must be limited to read-only queries.",
    bountyEligibility: "eligible-if-confirmed",
  },
  "authz": {
    checkId: "tier2.graphql.authz-field", cwe: "CWE-862",
    title: "GraphQL sensitive field returns data unauthenticated",
    severity: "high", confidence: "probable",
    impact: "Field-level authorization is missing on a designated sensitive field; anyone can read it without an account.",
    remediation: "Enforce authentication/authorization per field (or per type) server-side; do not rely on the client hiding fields.",
    bountyEligibility: "eligible-if-confirmed",
  },
};

// Run the probe plan through the caller's send(probe) ->
// { status, body, error?, denied? }. The engine owns scope/budget/
// spacing/auth; this function owns ordering, decisions and findings.
// Stops early if send returns null (budget exhausted).
export async function runGraphqlDeep({ config, send, hasAuth = false } = {}) {
  const probes = buildGraphqlDeepProbes(config);
  const results = [];
  const findings = [];
  const negatives = [];
  const coverage = [];
  let requestsUsed = 0;
  let authRes = null, unauthRes = null;
  let baselineOk = false;

  for (const probe of probes) {
    const res = await send(probe);
    if (res === null || res === undefined) {
      coverage.push(`GraphQL deep: stopped before the ${probe.kind} probe (request/time budget); remaining probes not run.`);
      break;
    }
    if (res.denied) {
      results.push({ kind: probe.kind, status: 0, verdict: "skipped",
        detail: {}, reasons: ["denied by the scope gate; not fetched"] });
      continue;
    }
    requestsUsed++;
    if (probe.kind === "authz-authenticated") { authRes = res; continue; }
    if (probe.kind === "authz-unauthenticated") { unauthRes = res; continue; }
    const decision = graphqlDeepDecision(probe.kind, res, config);
    if (probe.kind === "baseline") baselineOk = decision.verdict === "clean";
    results.push({ kind: probe.kind, status: res.status || 0,
      verdict: decision.verdict, detail: decision.detail, reasons: decision.reasons });
    const shape = FINDING_SHAPES[probe.kind];
    if (decision.verdict === "finding" && shape) {
      findings.push(finding({
        checkId: shape.checkId, title: shape.title, cwe: shape.cwe,
        severity: shape.severity, confidence: shape.confidence,
        url: config.url ? config.url.split("?")[0] : undefined,
        evidence: `${probe.method} ${truncate(config.path || "/graphql", 160)} — ${decision.reasons.join("; ")}. ` +
          `Probe was read-only/harmless (__typename shapes only; no real mutation, no data extraction).`,
        impact: shape.impact, remediation: shape.remediation,
        bountyEligibility: shape.bountyEligibility,
      }));
    } else if (decision.verdict === "clean" && probe.kind !== "baseline") {
      negatives.push(`GraphQL ${probe.kind} on ${config.path}: ${decision.reasons.join("; ")} (clean).`);
    } else if (decision.verdict === "note") {
      coverage.push(`GraphQL APQ on ${config.path}: ${decision.reasons.join("; ")}.`);
    } else if (decision.verdict === "inconclusive") {
      coverage.push(`GraphQL ${probe.kind} on ${config.path} inconclusive: ${decision.reasons.join("; ")}.`);
    }
  }

  // Authz pair verdict (both requests already counted above).
  if (config.sensitiveField && (authRes || unauthRes)) {
    const decision = graphqlAuthzDecision({
      sensitiveField: config.sensitiveField,
      authenticated: authRes, unauthenticated: unauthRes, hasAuth });
    results.push({ kind: "authz", status: unauthRes?.status || 0,
      verdict: decision.verdict, detail: decision.detail, reasons: decision.reasons });
    if (decision.verdict === "finding") {
      const shape = FINDING_SHAPES.authz;
      findings.push(finding({
        checkId: shape.checkId, title: shape.title, cwe: shape.cwe,
        severity: shape.severity, confidence: shape.confidence,
        url: config.url ? config.url.split("?")[0] : undefined,
        evidence: `POST ${truncate(config.path || "/graphql", 160)} — ${decision.reasons.join("; ")}`,
        impact: shape.impact, remediation: shape.remediation,
        bountyEligibility: shape.bountyEligibility,
      }));
    } else if (decision.verdict === "clean") {
      negatives.push(`GraphQL authz field on ${config.path}: ${decision.reasons.join("; ")} (clean).`);
    } else {
      coverage.push(`GraphQL authz field on ${config.path} inconclusive: ${decision.reasons.join("; ")}.`);
    }
  } else if (config.sensitiveField) {
    coverage.push(`GraphQL authz field "${config.sensitiveField}" not tested (budget/scope stop before the pair ran).`);
  }

  const executed = results.filter((r) => r.verdict !== "skipped");
  const outcome = findings.length ? "finding"
    : (!baselineOk && !executed.some((r) => r.verdict === "clean")) ? "inconclusive"
    : executed.some((r) => r.verdict === "inconclusive") &&
      !executed.some((r) => r.verdict === "clean") ? "inconclusive"
    : "clean";
  return {
    outcome, findings, negatives, coverage, requestsUsed,
    advanced: {
      enabled: true,
      path: config.path,
      sensitiveField: config.sensitiveField,
      batchSize: config.batchSize, depth: config.depth,
      aliasCount: config.aliasCount,
      plannedRequests: config.plannedRequests,
      requestsUsed,
      requestCap: MAX_GRAPHQL_DEEP_REQUESTS,
      authenticated: Boolean(hasAuth),
      probes: results,
      valuesStored: false,
    },
  };
}
