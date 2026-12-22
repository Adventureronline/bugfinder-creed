// Lab GraphQL-deep twins (Phase 5C): fake GraphQL endpoints, no real
// data, no real mutations exist on either twin.
//
// VULNERABLE (/lab/graphql-deep): batching executes, misspelled fields
// get "Did you mean" suggestions, depth-10 fragments and 50 aliases
// execute, the mutation root answers over GET, APQ hash-only requests
// get PersistedQueryNotFound, and the designated sensitive fields
// (labSecret, me.email) return fake data unauthenticated.
//
// FIXED (/lab/graphql-deep-safe): batch arrays rejected, validation
// errors carry no suggestions, depth/alias limits enforced, mutations
// over GET refused (405), no APQ, sensitive fields require the
// x-lab-user test header (401 unauthenticated).
import { LAB_HEADERS } from "./lab.js";

const JSON_HEADERS = { ...LAB_HEADERS, "content-type": "application/json" };
const json = (obj, status = 200) =>
  Response.json(obj, { status, headers: JSON_HEADERS });
const gqlError = (message, status = 400, extensions) =>
  json({ errors: [{ message, ...(extensions ? { extensions } : {}) }] }, status);

function sensitiveData(query) {
  if (/\blabSecret\b/.test(query)) return { labSecret: "lab-secret-value" };
  if (/\bme\b/.test(query) && /\bemail\b/.test(query))
    return { me: { email: "alice@lab.example" } };
  if (/\bme\b/.test(query)) return { me: { __typename: "LabUser" } };
  return null;
}

function executeOne(query, { safe, authed }) {
  const q = String(query || "");
  // Sensitive-field authz shape first (me.email / labSecret).
  const sensitive = sensitiveData(q);
  if (sensitive) {
    if (safe && !authed)
      return { status: 401, body: { errors: [{ message: "Unauthorized (lab fixture)." }] } };
    return { status: 200, body: { data: sensitive } };
  }
  // Misspelled field: suggestion leakage on the vulnerable twin only.
  if (/__typenmae|__typenam\b/.test(q)) {
    return safe
      ? { status: 400, body: { errors: [{ message: "Cannot query field on type \"Query\" (lab fixture)." }] } }
      : { status: 400, body: { errors: [{ message: "Cannot query field \"__typenmae\" on type \"Query\". Did you mean \"__typename\"? (lab fixture)" }] } };
  }
  // Depth: nested inline fragments.
  const fragments = (q.match(/\.\.\.\s*on\s+Query/g) || []).length;
  if (fragments >= 5) {
    if (safe)
      return { status: 400, body: { errors: [{ message: "Query depth limit exceeded (lab fixture)." }] } };
    return { status: 200, body: { data: { __typename: "Query" } } };
  }
  // Alias amplification.
  const aliases = [...q.matchAll(/\b(a\d+)\s*:\s*__typename/g)].map((m) => m[1]);
  if (aliases.length > 1) {
    if (safe && aliases.length > 10)
      return { status: 400, body: { errors: [{ message: "Alias limit exceeded (lab fixture)." }] } };
    const data = {};
    for (const a of aliases) data[a] = "Query";
    return { status: 200, body: { data } };
  }
  if (q.includes("__schema"))
    return { status: 200, body: { data: { __schema: {
      queryType: { name: "Query" }, mutationType: { name: "Mutation" },
      types: [{ name: "Query" }, { name: "Mutation" }, { name: "LabUser" }],
    } } } };
  if (q.includes("__typename"))
    return { status: 200, body: { data: { __typename: "Query" } } };
  return { status: 400, body: { errors: [{ message: "Cannot query field on type \"Query\" (lab fixture)." }] } };
}

export async function handleLabGraphqlDeep(req, { safe = false } = {}) {
  const authed = Boolean(req.headers.get("x-lab-user") ||
    req.headers.get("authorization"));
  const url = new URL(req.url);

  if (req.method === "GET") {
    const query = url.searchParams.get("query") || "";
    if (/^\s*mutation\b/.test(query)) {
      if (safe) return gqlError("Mutations must use POST (lab fixture).", 405);
      // Vulnerable: mutation root executes over GET. __typename only —
      // no real mutation exists on this fixture.
      return json({ data: { __typename: "Mutation" } });
    }
    const r = executeOne(query, { safe, authed });
    return json(r.body, r.status);
  }

  let payload;
  try { payload = await req.json(); }
  catch { return gqlError("Invalid JSON body (lab fixture)."); }

  // Batching: array of operations.
  if (Array.isArray(payload)) {
    if (safe) return gqlError("Batching is disabled (lab fixture).");
    return json(payload.map((op) => executeOne(op?.query, { safe, authed }).body));
  }
  // APQ: hash-only persisted-query request, no query text.
  if (!payload?.query && payload?.extensions?.persistedQuery) {
    if (safe) return gqlError("Persisted queries are not supported (lab fixture).");
    return gqlError("PersistedQueryNotFound (lab fixture).", 200,
      { code: "PERSISTED_QUERY_NOT_FOUND" });
  }
  const r = executeOne(payload?.query, { safe, authed });
  return json(r.body, r.status);
}
