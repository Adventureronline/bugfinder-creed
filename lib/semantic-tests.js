// Phase 7C schema-aware semantic test generation: field NAMES and types
// from an OpenAPI spec or GraphQL schema imply targeted probes a generic
// fuzzer would not prioritise (role/is_admin -> mass assignment,
// user_id/owner -> IDOR, url/callback -> SSRF canary shape, ...).
// Output is a PLAN with rationale. Execution is opt-in and delegated to
// existing check executors by category; anything without an executor is
// labelled plan-only — this module never sends a request itself.

export const SEMANTIC_RULES = [
  { category: "mass-assignment", re: /^(is_?admin|admin|role|roles|permission|permissions|privilege|is_?staff|is_?superuser|account_?type|tier|plan)$/i,
    probe: "Submit the field with a privileged value from a low-privilege test account; re-read the object and check whether the value stuck.",
    executor: "audit7b:mass-assignment" },
  { category: "idor", re: /^(user_?id|owner_?id|account_?id|tenant_?id|org(anization)?_?id|customer_?id|member_?id)$/i,
    probe: "Read the object as account B (and unauthenticated); probable IDOR only if B receives A's object and unauthenticated does not.",
    executor: "idor-differential" },
  { category: "ssrf-canary", re: /^(url|uri|callback|webhook|redirect_?url|return_?url|image_?url|fetch_?url|endpoint|host)$/i,
    probe: "Supply the signed blind-SSRF canary URL as the value; a canary hit confirms server-side fetch. Never supply internal/metadata addresses.",
    executor: "blind-ssrf-canary" },
  { category: "password-reset", re: /^(email|reset_?token|otp|verification_?code)$/i,
    probe: "Check reset-token entropy/reuse and whether reset links honour a poisoned Host header (designated reset endpoint only).",
    executor: "audit7b:reset" },
  { category: "price-tamper", re: /^(price|amount|total|quantity|qty|discount|coupon|balance|credits?)$/i,
    probe: "Tamper the value inside a designated workflow (negative/zero/fractional); server must recompute from its own catalogue.",
    executor: "workflow:price-tamper" },
  { category: "path-traversal", re: /^(file|filename|path|filepath|document|attachment|template|page|include)$/i,
    probe: "Traversal shape toward a public-file canary only (e.g. ../robots.txt); never system files.",
    executor: "audit7b:traversal" },
  { category: "open-redirect", re: /^(next|return|continue|dest|destination|goto|target)$/i,
    probe: "External canary destination; confirmed only if Location leaves the origin.",
    executor: "open-redirect" },
  { category: "ssti-xss-reflection", re: /^(name|title|comment|message|search|query|q|input|text|description)$/i,
    probe: "Harmless canary reflection + SSTI arithmetic shape ({{7*7}} -> 49) on designated parameters.",
    executor: "xss-reflected/ssti" },
];

function fieldsFromOpenApi(spec) {
  const out = [];
  const walkProps = (schema, where, depth = 0) => {
    if (!schema || typeof schema !== "object" || depth > 4) return;
    for (const [name, sub] of Object.entries(schema.properties || {})) {
      out.push({ field: name, type: sub?.type || "unknown", location: where });
      walkProps(sub, where, depth + 1);
    }
    if (schema.items) walkProps(schema.items, where, depth + 1);
    for (const key of ["allOf", "anyOf", "oneOf"])
      for (const s of schema[key] || []) walkProps(s, where, depth + 1);
  };
  for (const [path, item] of Object.entries(spec?.paths || {})) {
    for (const [method, op] of Object.entries(item || {})) {
      if (!op || typeof op !== "object") continue;
      const where = `${method.toUpperCase()} ${path}`;
      for (const p of [...(item.parameters || []), ...(op.parameters || [])])
        if (p?.name) out.push({ field: p.name, type: p.schema?.type || "unknown", location: `${where} (${p.in || "query"})` });
      const body = op.requestBody?.content?.["application/json"]?.schema;
      if (body) walkProps(body, `${where} (body)`);
      for (const resp of Object.values(op.responses || {}))
        walkProps(resp?.content?.["application/json"]?.schema, `${where} (response)`);
    }
  }
  for (const [name, schema] of Object.entries(spec?.components?.schemas || {}))
    walkProps(schema, `components.schemas.${name}`);
  return out;
}

function fieldsFromGraphql(schema) {
  const out = [];
  if (typeof schema === "string") {
    // SDL: `fieldName(arg: Type): Type` and `fieldName: Type` lines.
    for (const m of schema.matchAll(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:\s*[\[A-Za-z_!]/gm)) {
      out.push({ field: m[1], type: "graphql-field", location: "GraphQL SDL" });
      for (const arg of (m[2] || "").split(","))
        { const a = arg.trim().match(/^([A-Za-z_][A-Za-z0-9_]*)\s*:/);
          if (a) out.push({ field: a[1], type: "graphql-arg", location: `GraphQL arg of ${m[1]}` }); }
    }
    for (const m of schema.matchAll(/input\s+\w+\s*\{([^}]*)\}/gs))
      for (const f of m[1].matchAll(/([A-Za-z_][A-Za-z0-9_]*)\s*:/g))
        out.push({ field: f[1], type: "graphql-input", location: "GraphQL input" });
  } else if (schema && typeof schema === "object") {
    // Introspection-ish: { types: [{ name, fields: [{name,args}], inputFields }] }
    for (const t of schema.types || schema.__schema?.types || []) {
      for (const f of t.fields || []) {
        out.push({ field: f.name, type: "graphql-field", location: `GraphQL ${t.name}` });
        for (const a of f.args || []) out.push({ field: a.name, type: "graphql-arg", location: `GraphQL ${t.name}.${f.name} arg` });
      }
      for (const f of t.inputFields || [])
        out.push({ field: f.name, type: "graphql-input", location: `GraphQL input ${t.name}` });
    }
  }
  return out;
}

export function generateSemanticPlan({ openApi = null, graphqlSchema = null, maxTests = 40 } = {}) {
  let spec = openApi;
  if (typeof spec === "string") { try { spec = JSON.parse(spec); } catch { spec = null; } }
  const fields = [...(spec ? fieldsFromOpenApi(spec) : []),
    ...(graphqlSchema ? fieldsFromGraphql(graphqlSchema) : [])];
  const tests = [], seen = new Set();
  for (const f of fields) {
    const rule = SEMANTIC_RULES.find((r) => r.re.test(f.field));
    if (!rule) continue;
    const key = `${rule.category}|${f.field.toLowerCase()}|${f.location}`;
    if (seen.has(key)) continue;
    seen.add(key);
    tests.push({
      id: `semantic-${tests.length + 1}`, field: f.field, type: f.type,
      location: f.location, category: rule.category, probe: rule.probe,
      rationale: `Field name "${f.field}" (${f.type}) at ${f.location} matches the ${rule.category} semantic pattern.`,
      execution: rule.executor ? `existing-check:${rule.executor}` : "plan-only",
      safety: "Designated endpoint + test accounts only; harmless canary values; scope gate applies per request.",
    });
    if (tests.length >= maxTests) break;
  }
  return { tests, fieldsScanned: fields.length,
    note: "Plan only until execution is opted in; categories map to existing opt-in checks, the semantic layer sends no requests itself." };
}

// Opt-in execution: caller supplies executors by category (wired to the
// existing checks). Missing executor or execute=false => plan-only label,
// zero calls. Executor results are recorded verbatim (verdict strings).
export async function executeSemanticPlan(plan, { execute = false, executors = {} } = {}) {
  const results = [];
  for (const t of plan?.tests || []) {
    if (!execute) { results.push({ id: t.id, status: "plan-only", reason: "execution not opted in" }); continue; }
    const fn = executors[t.category];
    if (!fn) { results.push({ id: t.id, status: "plan-only", reason: `no executor wired for ${t.category}` }); continue; }
    try { results.push({ id: t.id, status: "executed", verdict: String(await fn(t)).slice(0, 200) }); }
    catch { results.push({ id: t.id, status: "inconclusive", reason: "executor error" }); }
  }
  return { results, executed: results.filter((r) => r.status === "executed").length };
}
