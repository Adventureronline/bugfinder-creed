// OpenAPI import (Phase 2B): JSON specs only (YAML is a documented
// limit — convert first, e.g. `npx js-yaml spec.yaml > spec.json`).
// Extracts GET operations as crawl seeds: path parameters get their
// example/default or a harmless placeholder ("1", or a zero UUID for
// uuid-formatted params), query parameters likewise. Non-GET operations
// are counted, never seeded. Pure + browser-safe.
import { stripSensitiveParams } from "./har.js";

export const OPENAPI_MAX_SEEDS = 50;

function sampleValue(schema = {}, param = {}) {
  if (param.example !== undefined) return String(param.example);
  if (Array.isArray(param.examples) && param.examples[0]?.value !== undefined)
    return String(param.examples[0].value);
  if (schema.example !== undefined) return String(schema.example);
  if (schema.default !== undefined) return String(schema.default);
  if (Array.isArray(schema.enum) && schema.enum.length) return String(schema.enum[0]);
  if (schema.format === "uuid") return "00000000-0000-4000-8000-000000000000";
  if (schema.type === "integer" || schema.type === "number") return "1";
  if (schema.type === "boolean") return "true";
  return "1";
}

// parseOpenApi(input, { baseUrl?, host?, maxSeeds? })
// -> { ok, error?, seeds, headerNames, stats, title? }
export function parseOpenApi(input, { baseUrl = null, host = null, maxSeeds = OPENAPI_MAX_SEEDS } = {}) {
  let spec = input;
  if (typeof input === "string") {
    try { spec = JSON.parse(input); }
    catch {
      return { ok: false, seeds: [], operations: [], headerNames: [], stats: {},
        error: "OpenAPI file is not valid JSON. Only JSON specs are supported (YAML is a known limit — convert to JSON first)." };
    }
  }
  if (!spec || typeof spec !== "object" || !spec.paths || typeof spec.paths !== "object")
    return { ok: false, error: "Not an OpenAPI spec: paths object missing.", seeds: [], operations: [], headerNames: [], stats: {} };

  // Base URL: explicit baseUrl wins; else servers[0].url resolved
  // against baseUrl; relative server URLs need a baseUrl to resolve.
  let base = null;
  const serverUrl = spec.servers?.[0]?.url || spec.basePath || null;
  try {
    if (serverUrl && /^https?:\/\//i.test(serverUrl)) base = new URL(serverUrl);
    else if (baseUrl) base = new URL(serverUrl || "/", baseUrl);
    else if (serverUrl) base = null;
  } catch { base = null; }
  if (!base)
    return { ok: false, seeds: [], operations: [], headerNames: [], stats: {},
      error: "OpenAPI spec has no absolute servers[0].url; supply a base URL (the Tier 2 target) to resolve relative paths." };

  const headerNames = new Set();
  for (const scheme of Object.values(spec.components?.securitySchemes || {})) {
    if (scheme?.type === "apiKey" && scheme.name) headerNames.add(String(scheme.name).toLowerCase());
    if (scheme?.type === "http") headerNames.add("authorization");
  }

  const cap = Math.min(maxSeeds, OPENAPI_MAX_SEEDS);
  const seeds = [];
  const operations = []; // Phase 3B: schema metadata for API fuzzing
  const seen = new Set();
  const stats = {
    paths: Object.keys(spec.paths).length, getKept: 0, nonGetDropped: 0,
    offHostDropped: 0, invalidDropped: 0, sensitiveParamsStripped: 0,
    duplicatesDropped: 0, truncated: false,
  };
  for (const [pathTemplate, item] of Object.entries(spec.paths)) {
    if (!item || typeof item !== "object") continue;
    for (const [method, op] of Object.entries(item)) {
      if (!["get", "post", "put", "patch", "delete", "head", "options"].includes(method)) continue;
      if (method !== "get") { stats.nonGetDropped++; continue; }
      const params = [...(item.parameters || []), ...(op?.parameters || [])];
      let path = pathTemplate;
      const query = new URLSearchParams();
      const paramNames = [];
      for (const p of params) {
        if (!p || typeof p.name !== "string") continue;
        const value = sampleValue(p.schema || {}, p);
        if (p.in === "path") {
          path = path.replace(`{${p.name}}`, encodeURIComponent(value));
          paramNames.push(p.name);
        } else if (p.in === "query") {
          query.set(p.name, value);
          paramNames.push(p.name);
        } else if (p.in === "header") {
          headerNames.add(p.name.toLowerCase()); // name only, never a value
        }
      }
      // Any unsubstituted {param} gets a placeholder rather than a
      // literal brace URL the server would 404 on.
      path = path.replace(/\{[^}]+\}/g, "1");
      let url;
      try {
        url = new URL(path.replace(/^\//, ""), base.toString().replace(/\/?$/, "/"));
      } catch { stats.invalidDropped++; continue; }
      for (const [k, v] of query) url.searchParams.set(k, v);
      if (host && url.hostname.toLowerCase().replace(/\.$/, "") !== String(host).toLowerCase()) {
        stats.offHostDropped++; continue;
      }
      const { url: clean, stripped } = stripSensitiveParams(url.toString());
      stats.sensitiveParamsStripped += stripped;
      if (seen.has(clean)) { stats.duplicatesDropped++; continue; }
      seen.add(clean);
      if (seeds.length >= cap) { stats.truncated = true; continue; }
      seeds.push({ url: clean, params: paramNames, source: "openapi" });
      stats.getKept++;
      operations.push({
        method: "get", pathTemplate, url: clean,
        params: params.filter((p) => p && typeof p.name === "string")
          .map((p) => ({ name: p.name, in: p.in || "query",
            type: p.schema?.type || null, format: p.schema?.format || null })),
      });
    }
  }
  return {
    ok: true, seeds, operations, headerNames: [...headerNames].sort(), stats,
    title: spec.info?.title ? String(spec.info.title).slice(0, 120) : null,
  };
}
