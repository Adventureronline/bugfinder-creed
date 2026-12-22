// Phase 2A deeper Tier-1 recon: pure analysis over already-fetched data
// (HTML, same-host JS bundles, response headers/cookies, DNS answers).
// Nothing here performs I/O — lib/scan.js owns every fetch through the
// SSRF policy choke-point, and DNS answers come from DoH. Confidence is
// derived by code from evidence, same contract as lib/checks.js.
import { finding, sanitizeObservedUrl, truncate } from "./checks.js";

// ---------------------------------------------------------------- JS intel

// Normalise a template-literal / concatenated URL into an observed route
// shape: ${expr} and {id}-style placeholders become :param so the route
// pattern is inventoried without inventing a concrete value.
export function normalizeRoute(raw) {
  let s = String(raw || "").trim();
  s = s.replace(/\$\{[^}]*\}/g, ":param").replace(/\{[A-Za-z0-9_]+\}/g, ":param");
  s = sanitizeObservedUrl(s.replace(/&amp;/g, "&")).split("?")[0];
  return s;
}

const STATIC_ASSET = /\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|mp4|webm)$/i;

function addRoute(set, raw) {
  const clean = normalizeRoute(raw);
  if (clean.length < 2 || clean.length > 220) return;
  if (/\s/.test(clean)) return;
  if (STATIC_ASSET.test(clean)) return;
  if (!clean.startsWith("/") && !/^https?:\/\//i.test(clean)) return;
  set.add(clean);
}

// Extract intel from one JS bundle's text. Endpoints/routes are observed
// references only — never probed in Tier 1.
export function extractJsIntel(text, scriptUrl = "") {
  const body = String(text || "");
  const endpoints = new Set(), routes = new Set();

  // fetch()/axios()/XHR call sites, incl. template literals.
  for (const m of body.matchAll(/(?:fetch|axios(?:\.(?:get|post|put|delete|patch|request))?|\.open|\$\.(?:get|post|ajax))\s*\(\s*(?:["'][A-Z]+["']\s*,\s*)?["'`]([^"'`\s]{2,220})["'`]/gi))
    addRoute(endpoints, m[1]);
  // url:/endpoint:/baseURL: config values and API-like quoted paths.
  for (const m of body.matchAll(/(?:url|endpoint|baseURL|apiUrl|apiBase)\s*:\s*["'`]([^"'`\s]{2,220})["'`]/gi))
    addRoute(endpoints, m[1]);
  for (const m of body.matchAll(/["'`](\/(?:[A-Za-z0-9._~-]+\/){0,4}(?:api|youtubei|graphql|rest|rpc|ajax|oauth2?|auth|token|v\d+)(?:\/[A-Za-z0-9._~%/${}-]*)?)["'`?]/gi))
    addRoute(endpoints, m[1]);
  // Absolute URLs with API-like paths (host kept for cross-host inventory).
  for (const m of body.matchAll(/https?:\/\/[A-Za-z0-9.-]+(?::\d+)?(\/[A-Za-z0-9._~%/-]{1,180})/gi)) {
    if (/(?:^|\/)(?:api|graphql|rest|rpc|ajax|oauth2?|auth|token|v\d+)(?:\/|$)/i.test(m[1])) addRoute(endpoints, m[0]);
  }
  // Client-side routes: router config path:"/x", route definitions, <Route>.
  for (const m of body.matchAll(/(?:path|route|href|to)\s*:\s*["'`](\/[A-Za-z0-9._~%/:*-]{1,160})["'`]/gi))
    addRoute(routes, m[1]);

  // Source map reference (last one wins, as in browsers).
  const mapRefs = [...body.matchAll(/\/\/[#@]\s*sourceMappingURL=(\S+)/g)].map((m) => m[1]);
  const sourceMap = mapRefs.length ? mapRefs[mapRefs.length - 1] : null;

  // Webpack / bundler signals + chunk file names.
  const bundler = /__webpack_require__|webpackChunk|webpackJsonp/.test(body) ? "webpack"
    : /__vite__|import\.meta\.hot/.test(body) ? "vite"
    : /parcelRequire/.test(body) ? "parcel" : null;
  const chunks = [...new Set([...body.matchAll(/["'`]([A-Za-z0-9._~-]*?(?:chunk|vendors?|runtime|main|app)[A-Za-z0-9._~-]*\.(?:js|mjs))["'`]/gi)].map((m) => m[1]))].slice(0, 20);

  // Hardcoded hostnames referenced by the bundle.
  const hostnames = [...new Set([...body.matchAll(/https?:\/\/([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::\d+)?/gi)].map((m) => m[1].toLowerCase()))]
    .filter((h) => !/^(?:www\.)?(?:w3\.org|schema\.org|example\.(?:com|org|net))$/.test(h)).slice(0, 30);

  // Feature flags / debug leftovers (names only, values not stored).
  const featureFlags = [...new Set([
    ...[...body.matchAll(/(?:feature[_-]?flags?|flags|experiments?)\s*[:=]\s*\{([^}]{0,400})\}/gi)]
      .flatMap((m) => [...m[1].matchAll(/["']?([A-Za-z][A-Za-z0-9_-]{2,48})["']?\s*:/g)].map((x) => x[1])),
    ...[...body.matchAll(/(?:isEnabled|flagEnabled|useFeature|variation)\s*\(\s*["']([A-Za-z0-9_-]{2,64})["']/g)].map((m) => m[1]),
  ])].slice(0, 30);
  const debugSignals = [];
  if (/\bdebugger\s*;/.test(body)) debugSignals.push("debugger statement");
  const consoleCount = (body.match(/console\.(?:log|debug|warn|error)\s*\(/g) || []).length;
  if (consoleCount >= 5) debugSignals.push(`${consoleCount} console.* calls`);
  if (/__DEBUG__|DEBUG_MODE|isDebug\s*[:=]\s*true/i.test(body)) debugSignals.push("debug flag literal");
  const todoCount = (body.match(/\b(?:TODO|FIXME|HACK|XXX)\b/g) || []).length;
  if (todoCount) debugSignals.push(`${todoCount} TODO/FIXME marker(s)`);

  return {
    scriptUrl, bytes: body.length,
    endpoints: [...endpoints].slice(0, 60), routes: [...routes].slice(0, 40),
    sourceMap, bundler, chunks, hostnames, featureFlags, debugSignals,
  };
}

// Findings from JS intel. Source-map fetchability is decided by the caller
// (HEAD/range check through the policy choke-point); intel alone is a lead.
export function jsIntelFindings(intel, { sourceMapStatus = null } = {}) {
  const findings = [];
  if (intel.sourceMap && !intel.sourceMap.startsWith("data:")) {
    if (sourceMapStatus === 200) {
      findings.push(finding({
        checkId: "js.sourcemap.exposed", title: "JavaScript source map is publicly fetchable",
        cwe: "CWE-540", severity: "low", confidence: "candidate", url: intel.scriptUrl,
        evidence: `Bundle references sourceMappingURL=${truncate(intel.sourceMap, 120)} and a HEAD/range check returned HTTP 200 (map body not downloaded). Source maps can expose original source, comments, internal paths and sometimes secrets.`,
        impact: "Attackers can reconstruct readable source, speeding up vulnerability discovery.",
        remediation: "Do not deploy .map files publicly, or restrict them to authenticated/internal access.",
        references: [], bountyEligibility: "needs-validation",
      }));
    }
  }
  if (intel.debugSignals.length) {
    findings.push(finding({
      checkId: "js.debug-leftovers", title: "Debug leftovers in production JavaScript bundle",
      cwe: "CWE-489", severity: "info", confidence: "informational", url: intel.scriptUrl,
      evidence: `Observed in ${truncate(intel.scriptUrl, 120)}: ${intel.debugSignals.join("; ")}.`,
      impact: "Debug output can leak internal state/routes and signals an unhardened build.",
      remediation: "Strip console/debug statements and TODO markers from production builds.",
      references: [],
    }));
  }
  return findings;
}

// ------------------------------------------------------- subdomain takeover

// Curated CNAME targets for services where a dangling record can be claimed
// by a third party. DNS-only signal: a match + dangling target is a
// candidate to verify manually, never proof of takeover.
export const TAKEOVER_SERVICES = [
  { service: "GitHub Pages", suffixes: [".github.io"] },
  { service: "Heroku", suffixes: [".herokuapp.com", ".herokudns.com"] },
  { service: "AWS S3", suffixes: [".s3.amazonaws.com", ".s3-website-", ".s3-website."] },
  { service: "Azure", suffixes: [".azurewebsites.net", ".cloudapp.azure.com", ".azurefd.net", ".trafficmanager.net", ".blob.core.windows.net"] },
  { service: "Shopify", suffixes: [".myshopify.com"] },
  { service: "Fastly", suffixes: [".fastly.net"] },
  { service: "Netlify", suffixes: [".netlify.app", ".netlify.com"] },
  { service: "Vercel", suffixes: [".vercel.app", ".now.sh"] },
  { service: "Ghost", suffixes: [".ghost.io"] },
  { service: "Surge", suffixes: [".surge.sh"] },
  { service: "Bitbucket", suffixes: [".bitbucket.io"] },
  { service: "Read the Docs", suffixes: [".readthedocs.io"] },
  { service: "Zendesk", suffixes: [".zendesk.com"] },
  { service: "Freshdesk", suffixes: [".freshdesk.com"] },
  { service: "Help Scout", suffixes: [".helpscoutdocs.com"] },
  { service: "Tumblr", suffixes: [".tumblr.com"] },
  { service: "WordPress.com", suffixes: [".wordpress.com"] },
  { service: "Pantheon", suffixes: [".pantheonsite.io"] },
  { service: "Fly.io", suffixes: [".fly.dev"] },
  { service: "Render", suffixes: [".onrender.com"] },
];

export function takeoverServiceFor(cnameTarget) {
  const t = String(cnameTarget || "").toLowerCase().replace(/\.$/, "");
  if (!t) return null;
  for (const { service, suffixes } of TAKEOVER_SERVICES)
    if (suffixes.some((s) => t.endsWith(s) || t.includes(s))) return service;
  return null;
}

// dangling: target resolves to nothing (NXDOMAIN or no A/AAAA answers).
// Returns a candidate finding or null. Live targets produce no finding.
export function takeoverFinding({ subdomain, cname, dangling }) {
  const service = takeoverServiceFor(cname);
  if (!service || !dangling) return null;
  return finding({
    checkId: "dns.subdomain-takeover.candidate",
    title: `Possible dangling subdomain takeover candidate: ${subdomain} → ${service}`,
    cwe: "CWE-350", severity: "medium", confidence: "candidate",
    url: `https://${subdomain}`,
    evidence: `DNS-only signal: ${subdomain} CNAME → ${String(cname).replace(/\.$/, "")} (${service}), and the target does not resolve (NXDOMAIN / no A/AAAA via DoH). No HTTP request was sent to the discovered host. Verify manually: the service may still reserve the name, or DNS may be mid-change.`,
    impact: "If the service name is claimable, an attacker could serve content on this subdomain (phishing, cookie scope, trust abuse).",
    remediation: "Remove the dangling DNS record, or re-claim/point it at a resource you control.",
    references: ["https://github.com/EdOverflow/can-i-take-over-xyz"],
    bountyEligibility: "needs-validation",
  });
}

// --------------------------------------------------------------------- WAF

const WAF_SIGNATURES = [
  { name: "Cloudflare", kind: "CDN/WAF", test: (h, c) => h["cf-ray"] ? `cf-ray: ${truncate(h["cf-ray"], 40)}` : /cloudflare/i.test(h.server || "") ? `server: ${h.server}` : c.some((x) => /^__cf_bm|cf_clearance/.test(x)) ? "Cloudflare bot-management cookie" : null },
  { name: "Akamai", kind: "CDN/WAF", test: (h, c) => h["x-akamai-transformed"] ? "x-akamai-transformed header" : /akamaighost|akamai/i.test(h.server || "") ? `server: ${h.server}` : c.some((x) => /^ak_bmsc|bm_sz/.test(x)) ? "Akamai bot-manager cookie" : null },
  { name: "Fastly", kind: "CDN", test: (h) => h["x-served-by"] && /cache-/.test(h["x-served-by"]) ? `x-served-by: ${truncate(h["x-served-by"], 60)}` : /fastly/i.test(h["x-cache"] || "") ? `x-cache: ${h["x-cache"]}` : null },
  { name: "AWS CloudFront", kind: "CDN", test: (h, c) => h["x-amz-cf-id"] ? "x-amz-cf-id header" : /cloudfront/i.test(h.via || "") ? `via: ${truncate(h.via, 60)}` : c.some((x) => /^aws-waf-token/.test(x)) ? "AWS WAF token cookie" : null },
  { name: "AWS WAF / ALB", kind: "WAF", test: (h, c) => c.some((x) => /^aws-waf-token/.test(x)) ? "aws-waf-token cookie" : /awselb/i.test(h.server || "") ? `server: ${h.server}` : null },
  { name: "Imperva / Incapsula", kind: "WAF", test: (h, c) => h["x-iinfo"] ? "x-iinfo header" : c.some((x) => /^incap_ses|visid_incap/.test(x)) ? "Incapsula cookie" : null },
  { name: "Sucuri", kind: "WAF", test: (h) => h["x-sucuri-id"] ? `x-sucuri-id: ${truncate(h["x-sucuri-id"], 40)}` : /sucuri/i.test(h.server || "") ? `server: ${h.server}` : null },
  { name: "Vercel", kind: "CDN/platform", test: (h) => h["x-vercel-id"] ? `x-vercel-id: ${truncate(h["x-vercel-id"], 60)}` : /vercel/i.test(h.server || "") ? `server: ${h.server}` : null },
  { name: "Netlify", kind: "CDN/platform", test: (h) => h["x-nf-request-id"] ? "x-nf-request-id header" : /netlify/i.test(h.server || "") ? `server: ${h.server}` : null },
];

// headers: plain object of lower-cased name -> value; cookieNames: string[].
export function detectWaf(headers = {}, cookieNames = []) {
  const h = {};
  for (const [k, v] of Object.entries(headers)) h[k.toLowerCase()] = String(v);
  const out = [];
  for (const sig of WAF_SIGNATURES) {
    try {
      const evidence = sig.test(h, cookieNames);
      if (evidence) out.push({ name: sig.name, kind: sig.kind, evidence, confidence: "probable" });
    } catch {}
  }
  return out;
}

// -------------------------------------------------------------------- DKIM

export const DKIM_SELECTORS = ["google", "default", "selector1", "selector2", "k1", "k2", "mail", "dkim", "s1", "s2", "mx", "smtp"];

// Parse one DKIM TXT value: key type, revoked (empty p=), RSA key-size
// estimate from the base64 SubjectPublicKeyInfo length. Estimate only:
// DER overhead varies, so report the nearest standard size with the raw
// decoded length as evidence.
export function parseDkimRecord(txt) {
  const s = String(txt || "");
  if (!/(?:^|;)\s*v=DKIM1/i.test(s) && !/(?:^|;)\s*[kp]=/i.test(s)) return null;
  const tags = {};
  for (const part of s.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim();
  }
  const keyType = (tags.k || "rsa").toLowerCase();
  const p = (tags.p || "").replace(/\s+/g, "");
  if (!p) return { keyType, revoked: true, keyBits: null, publicKeyBytes: 0 };
  let bytes = 0;
  try { bytes = Buffer.from(p, "base64").length; } catch { bytes = Math.floor((p.length * 3) / 4); }
  // RSA SPKI DER ≈ modulus bytes + ~38 bytes overhead (1024→~162, 2048→~294, 4096→~550).
  const keyBits = keyType !== "rsa" ? null
    : bytes >= 480 ? 4096 : bytes >= 230 ? 2048 : bytes >= 120 ? 1024 : 512;
  return { keyType, revoked: false, keyBits, publicKeyBytes: bytes };
}

export function dkimFindings(domain, selectors) {
  const findings = [], negatives = [];
  const found = selectors.filter((s) => s.record && !s.record.revoked);
  const revoked = selectors.filter((s) => s.record?.revoked);
  for (const s of found) {
    if (s.record.keyBits && s.record.keyBits < 2048) {
      findings.push(finding({
        checkId: "dns.dkim.weak-key", title: `DKIM selector "${s.selector}" uses a ${s.record.keyBits}-bit RSA key`,
        cwe: "CWE-326", severity: "low", confidence: "informational", url: `https://${domain}`,
        evidence: `${s.selector}._domainkey.${domain} publishes an RSA public key of ~${s.record.publicKeyBytes} DER bytes (estimated ${s.record.keyBits}-bit). Keys under 2048-bit are factorable with modest resources.`,
        impact: "Forged DKIM signatures become feasible, weakening email authentication.",
        remediation: "Rotate to a 2048-bit (or Ed25519) DKIM key.",
        references: [],
      }));
    }
  }
  if (found.length) negatives.push(`DKIM selector(s) found: ${found.map((s) => `${s.selector} (${s.record.keyType}${s.record.keyBits ? ` ~${s.record.keyBits}-bit` : ""})`).join(", ")}`);
  else findings.push(finding({
    checkId: "dns.dkim.not-found", title: "No DKIM selector found among common names",
    cwe: "CWE-290", severity: "info", confidence: "informational", url: `https://${domain}`,
    evidence: `Probed ${selectors.length} common selectors (${selectors.map((s) => s.selector).join(", ")}) via DoH TXT; none published a DKIM key. A custom selector may exist — this is not proof DKIM is absent.`,
    impact: "If DKIM is truly absent, spoofed mail is harder for receivers to detect.",
    remediation: "Publish DKIM signing for outbound mail and align with DMARC.",
    references: [],
  }));
  if (revoked.length) negatives.push(`Revoked DKIM selector(s) (empty p=): ${revoked.map((s) => s.selector).join(", ")}`);
  return { findings, negatives };
}

// ----------------------------------------------------------------- GraphQL

// Passive fingerprint only: references/markers in served HTML/JS.
// No introspection query in Tier 1 (verified-only, Phase 2B).
export function detectGraphql(texts) {
  const body = (Array.isArray(texts) ? texts : [texts]).join("\n");
  const signals = [];
  const endpoints = [...new Set([...body.matchAll(/["'`](\/(?:[A-Za-z0-9._~-]+\/)*graphql(?:\/[A-Za-z0-9._~-]*)?)["'`?]/gi)].map((m) => m[1]))].slice(0, 10);
  if (endpoints.length) signals.push(`GraphQL endpoint reference(s): ${endpoints.join(", ")}`);
  if (/graphiql/i.test(body)) signals.push("GraphiQL marker in page/bundle");
  if (/graphql-playground|apollo-server-landing|Apollo Sandbox/i.test(body)) signals.push("GraphQL playground/sandbox marker");
  if (/@apollo\/client|ApolloClient|apollo-link/i.test(body)) signals.push("Apollo Client fingerprint");
  if (/\burql\b|createClient\s*\(\s*\{[^}]*url\s*:[^}]*graphql/i.test(body)) signals.push("urql fingerprint");
  if (/relay-runtime|RelayEnvironment|graphql`/.test(body)) signals.push("Relay fingerprint");
  if (/__schema|IntrospectionQuery/.test(body)) signals.push("Introspection query text in bundle (client-side reference only; not executed)");
  return { detected: signals.length > 0, endpoints, signals };
}

export function graphqlFinding(gql, url) {
  if (!gql.detected) return null;
  return finding({
    checkId: "api.graphql.detected", title: "GraphQL API surface detected (passive fingerprint)",
    cwe: "CWE-200", severity: "info", confidence: "informational", url,
    evidence: `${gql.signals.join("; ")}. No GraphQL query was sent in Tier 1; introspection/authorization behaviour was not tested.`,
    impact: "GraphQL endpoints concentrate data access; field-level authorization and introspection settings decide the real risk.",
    remediation: "Disable introspection/playground in production unless needed; enforce per-field authorization and query cost limits.",
    references: ["https://owasp.org/www-project-api-security/"],
  });
}
