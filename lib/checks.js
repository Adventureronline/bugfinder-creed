// Deterministic Tier-1 checks over one fetched response.
// Confidence is derived by code from evidence; nothing here invents findings.
// Classes: confirmed | probable | candidate | informational
import { createHash } from "node:crypto";

export function finding({ checkId, title, cwe, severity, confidence, url, evidence, impact, remediation, references = [], bountyEligibility = "usually-out-of-scope", extra = {} }) {
  const fingerprint = createHash("sha256").update(`${checkId}|${url}|${evidence.slice(0, 200)}`).digest("hex").slice(0, 16);
  // ID derives from the fingerprint, not shared mutable state, so concurrent
  // scans on one serverless instance can never collide or renumber findings.
  return { id: `F-${fingerprint.slice(0, 8)}`, checkId, title, cwe, severity, confidence, url, evidence, impact, remediation, references, bountyEligibility, fingerprint, status: "open", ...extra };
}
export function resetSeq() { /* kept for call-site compatibility; IDs are stateless now */ }

const OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/";

export function checkHeaders(headers, url, isHttps) {
  const findings = [], negatives = [];
  const h = (n) => headers.get(n);
  const add = (cond, f, negLabel) => (cond ? findings.push(f) : negatives.push(negLabel));

  if (isHttps) {
    const hsts = h("strict-transport-security");
    add(!hsts, finding({ checkId: "hdr.hsts.missing", title: "Strict-Transport-Security header missing", cwe: "CWE-319", severity: "low", confidence: "informational", url, evidence: "Response has no Strict-Transport-Security header.", impact: "First-visit / downgrade attacks can force plaintext HTTP.", remediation: "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains", references: [OWASP_HEADERS] }), "HSTS present");
    if (hsts) {
      const m = hsts.match(/max-age=(\d+)/i);
      if (m && Number(m[1]) < 15552000) findings.push(finding({ checkId: "hdr.hsts.short", title: "HSTS max-age under 180 days", cwe: "CWE-319", severity: "info", confidence: "informational", url, evidence: `Strict-Transport-Security: ${hsts}`, impact: "Short HSTS window weakens downgrade protection.", remediation: "Raise max-age to at least 31536000.", references: [OWASP_HEADERS] }));
    }
  }
  const csp = h("content-security-policy");
  add(!csp, finding({ checkId: "hdr.csp.missing", title: "Content-Security-Policy header missing", cwe: "CWE-693", severity: "low", confidence: "informational", url, evidence: "Response has no Content-Security-Policy header.", impact: "No browser-enforced mitigation layer against XSS / injection.", remediation: "Deploy a CSP, starting report-only: default-src 'self'; object-src 'none'; base-uri 'self'", references: [OWASP_HEADERS] }), "CSP present");
  if (csp) {
    if (/unsafe-inline/i.test(csp) && /script-src|default-src/i.test(csp))
      findings.push(finding({ checkId: "hdr.csp.unsafe-inline", title: "CSP allows 'unsafe-inline' scripts", cwe: "CWE-693", severity: "medium", confidence: "probable", url, evidence: `Content-Security-Policy: ${csp.slice(0, 300)}`, impact: "Inline script execution is allowed, largely negating CSP XSS protection.", remediation: "Move to nonce/hash-based script-src and drop 'unsafe-inline'.", references: [OWASP_HEADERS] }));
    if (/(^|;)\s*(default-src|script-src)\s+[^;]*\*/.test(csp))
      findings.push(finding({ checkId: "hdr.csp.wildcard", title: "CSP script source uses wildcard", cwe: "CWE-693", severity: "medium", confidence: "probable", url, evidence: `Content-Security-Policy: ${csp.slice(0, 300)}`, impact: "Scripts may load from any origin.", remediation: "Enumerate exact script origins.", references: [OWASP_HEADERS] }));
  }
  add((h("x-content-type-options") || "").toLowerCase() !== "nosniff",
    finding({ checkId: "hdr.xcto.missing", title: "X-Content-Type-Options: nosniff missing", cwe: "CWE-430", severity: "info", confidence: "informational", url, evidence: `X-Content-Type-Options: ${h("x-content-type-options") || "(absent)"}`, impact: "Browsers may MIME-sniff responses into executable types.", remediation: "Add X-Content-Type-Options: nosniff", references: [OWASP_HEADERS] }), "X-Content-Type-Options nosniff");
  const frame = h("x-frame-options"), frameAncestors = csp && /frame-ancestors/i.test(csp);
  add(!frame && !frameAncestors,
    finding({ checkId: "hdr.frame.missing", title: "No clickjacking protection (X-Frame-Options / CSP frame-ancestors)", cwe: "CWE-1021", severity: "low", confidence: "informational", url, evidence: "Neither X-Frame-Options nor CSP frame-ancestors present.", impact: "Page can be framed by other origins (clickjacking).", remediation: "Add CSP frame-ancestors 'self' (or X-Frame-Options: SAMEORIGIN).", references: [OWASP_HEADERS] }), "Framing protection present");
  add(!h("referrer-policy"),
    finding({ checkId: "hdr.referrer.missing", title: "Referrer-Policy header missing", cwe: "CWE-200", severity: "info", confidence: "informational", url, evidence: "Response has no Referrer-Policy header.", impact: "Full URLs may leak to third parties via Referer.", remediation: "Add Referrer-Policy: strict-origin-when-cross-origin", references: [OWASP_HEADERS] }), "Referrer-Policy present");
  add(!h("permissions-policy"),
    finding({ checkId: "hdr.permissions.missing", title: "Permissions-Policy header missing", cwe: "CWE-693", severity: "info", confidence: "informational", url, evidence: "Response has no Permissions-Policy header.", impact: "Powerful browser features are not restricted for this origin/embeds.", remediation: "Add a restrictive Permissions-Policy (camera=(), microphone=(), geolocation=()).", references: [OWASP_HEADERS] }), "Permissions-Policy present");
  const server = h("server"), powered = h("x-powered-by");
  if (server && /\d/.test(server)) findings.push(finding({ checkId: "hdr.server.version", title: "Server header discloses version", cwe: "CWE-200", severity: "info", confidence: "informational", url, evidence: `Server: ${server}`, impact: "Version disclosure helps attackers target known CVEs (candidate signal only).", remediation: "Strip version tokens from Server header.", references: [] }));
  if (powered) findings.push(finding({ checkId: "hdr.poweredby", title: "X-Powered-By header discloses stack", cwe: "CWE-200", severity: "info", confidence: "informational", url, evidence: `X-Powered-By: ${powered}`, impact: "Stack disclosure aids targeted attacks.", remediation: "Remove X-Powered-By.", references: [] }));
  return { findings, negatives };
}

export function checkCookies(setCookies, url, isHttps) {
  const findings = [], negatives = [];
  for (const raw of setCookies) {
    const name = raw.split("=")[0].trim();
    const lower = raw.toLowerCase();
    const looksSession = /sess|auth|token|login|sid/i.test(name);
    const sev = looksSession ? "medium" : "low";
    if (isHttps && !/;\s*secure/.test(lower))
      findings.push(finding({ checkId: "cookie.secure.missing", title: `Cookie "${name}" missing Secure flag`, cwe: "CWE-614", severity: sev, confidence: "probable", url, evidence: `Set-Cookie: ${name}=… (flags: ${raw.split(";").slice(1).join(";").trim() || "none"})`, impact: "Cookie may be sent over plaintext HTTP and intercepted.", remediation: "Set Secure on all cookies served over HTTPS.", references: ["https://owasp.org/www-community/controls/SecureCookieAttribute"] }));
    if (looksSession && !/;\s*httponly/.test(lower))
      findings.push(finding({ checkId: "cookie.httponly.missing", title: `Session-like cookie "${name}" missing HttpOnly`, cwe: "CWE-1004", severity: "medium", confidence: "probable", url, evidence: `Set-Cookie: ${name}=… without HttpOnly`, impact: "JavaScript (e.g. via XSS) can read the session cookie.", remediation: "Set HttpOnly on session/auth cookies.", references: ["https://owasp.org/www-community/HttpOnly"] }));
    if (!/;\s*samesite/.test(lower))
      findings.push(finding({ checkId: "cookie.samesite.missing", title: `Cookie "${name}" missing SameSite`, cwe: "CWE-352", severity: "low", confidence: "informational", url, evidence: `Set-Cookie: ${name}=… without SameSite`, impact: "Cookie rides cross-site requests (CSRF surface; modern browsers default Lax).", remediation: "Set SameSite=Lax or Strict where compatible.", references: [] }));
  }
  if (setCookies.length && !findings.length) negatives.push("All cookies carry Secure/HttpOnly/SameSite as applicable");
  if (!setCookies.length) negatives.push("No cookies set on this response");
  return { findings, negatives };
}

export function checkCors(corsHeaders, url) {
  const findings = [], negatives = [];
  const acao = corsHeaders.get("access-control-allow-origin");
  const acac = (corsHeaders.get("access-control-allow-credentials") || "").toLowerCase() === "true";
  if (acao === "https://bugfinder-creed-probe.example" && acac)
    findings.push(finding({ checkId: "cors.reflected-credentials", title: "CORS reflects arbitrary Origin with credentials", cwe: "CWE-942", severity: "high", confidence: "confirmed", url, evidence: `Probe Origin https://bugfinder-creed-probe.example was reflected: Access-Control-Allow-Origin: ${acao}, Access-Control-Allow-Credentials: true`, impact: "Any website can make credentialed cross-origin requests and read responses.", remediation: "Allowlist exact trusted origins; never reflect arbitrary Origin with credentials.", references: ["https://portswigger.net/web-security/cors"], bountyEligibility: "potentially-eligible" }));
  else if (acao === "https://bugfinder-creed-probe.example")
    findings.push(finding({ checkId: "cors.reflected", title: "CORS reflects arbitrary Origin", cwe: "CWE-942", severity: "medium", confidence: "confirmed", url, evidence: `Probe Origin reflected: Access-Control-Allow-Origin: ${acao} (no credentials flag)`, impact: "Any website can read cross-origin responses (non-credentialed).", remediation: "Allowlist exact trusted origins.", references: ["https://portswigger.net/web-security/cors"], bountyEligibility: "potentially-eligible" }));
  else if (acao === "*" && acac)
    findings.push(finding({ checkId: "cors.wildcard-credentials", title: "CORS wildcard origin with credentials flag", cwe: "CWE-942", severity: "medium", confidence: "probable", url, evidence: "Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true (browsers reject this combo, but it signals misconfiguration).", impact: "Misconfiguration; may become exploitable if origin handling changes.", remediation: "Use an explicit origin allowlist with credentials.", references: [] }));
  else negatives.push("CORS does not reflect arbitrary origins");
  return { findings, negatives };
}

// Own fingerprint signatures (no Wappalyzer data — closed licence).
const TECH_SIGNATURES = [
  { name: "WordPress", test: (h, b) => /wp-content|wp-includes/i.test(b) || /wordpress/i.test(h.get("x-generator") || ""), evidence: "wp-content/wp-includes paths in HTML" },
  { name: "Next.js", test: (h, b) => h.get("x-powered-by")?.includes("Next.js") || b.includes("/_next/static/"), evidence: "/_next/static/ assets or X-Powered-By" },
  { name: "React", test: (h, b) => /data-reactroot|react(-dom)?(\.production)?(\.min)?\.js/i.test(b), evidence: "React markers/scripts in HTML" },
  { name: "Angular", test: (h, b) => /ng-version=|angular(\.min)?\.js/i.test(b), evidence: "ng-version attribute / angular.js" },
  { name: "Vue.js", test: (h, b) => /vue(\.runtime)?(\.global)?(\.prod)?(\.min)?\.js|data-v-[0-9a-f]{8}/i.test(b), evidence: "Vue script / scoped-style attributes" },
  { name: "jQuery", test: (h, b) => /jquery[-.]/i.test(b), evidence: "jquery script reference" },
  { name: "Bootstrap", test: (h, b) => /bootstrap(\.min)?\.(css|js)/i.test(b), evidence: "bootstrap css/js reference" },
  { name: "Cloudflare", test: (h) => !!h.get("cf-ray") || /cloudflare/i.test(h.get("server") || ""), evidence: "cf-ray / Server: cloudflare" },
  { name: "nginx", test: (h) => /nginx/i.test(h.get("server") || ""), evidence: "Server header" },
  { name: "Apache", test: (h) => /apache/i.test(h.get("server") || ""), evidence: "Server header" },
  { name: "PHP", test: (h, b) => /php/i.test(h.get("x-powered-by") || "") || /\.php(\?|"|')/i.test(b), evidence: "X-Powered-By / .php links" },
  { name: "Drupal", test: (h, b) => /drupal/i.test(h.get("x-generator") || "") || b.includes("/sites/default/files/"), evidence: "Drupal paths/generator" },
  { name: "Shopify", test: (h, b) => !!h.get("x-shopid") || b.includes("cdn.shopify.com"), evidence: "Shopify headers/CDN" },
];
export function fingerprint(headers, body) {
  const tech = [];
  for (const sig of TECH_SIGNATURES) {
    try { if (sig.test(headers, body)) tech.push({ name: sig.name, evidence: sig.evidence, confidence: "probable" }); } catch {}
  }
  const gen = body.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i);
  if (gen) tech.push({ name: gen[1].trim(), evidence: "meta generator tag", confidence: "probable" });
  return tech;
}

// JS library version extraction (retire.js-style, own patterns). Version observed
// is only a Candidate for CVE matching — never proof of exploitability.
const LIB_PATTERNS = [
  { pkg: "jquery", eco: "npm", re: /jquery[-/](\d+\.\d+\.\d+)/i },
  { pkg: "angular", eco: "npm", re: /ng-version=["'](\d+\.\d+\.\d+)["']/i },
  { pkg: "bootstrap", eco: "npm", re: /bootstrap[-/](\d+\.\d+\.\d+)/i },
  { pkg: "lodash", eco: "npm", re: /lodash[-/](\d+\.\d+\.\d+)/i },
  { pkg: "moment", eco: "npm", re: /moment[-/](\d+\.\d+\.\d+)/i },
  { pkg: "react", eco: "npm", re: /react[-/](\d+\.\d+\.\d+)/i },
  { pkg: "vue", eco: "npm", re: /vue[-/](\d+\.\d+\.\d+)/i },
];
export function detectJsLibraries(body) {
  const libs = [];
  for (const { pkg, eco, re } of LIB_PATTERNS) {
    const m = body.match(re);
    if (m) libs.push({ package: pkg, ecosystem: eco, version: m[1], evidence: m[0].slice(0, 80) });
  }
  return libs;
}

const SECRET_PATTERNS = [
  { name: "AWS access key ID pattern", re: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: "Google API key pattern", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: "Private key block", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { name: "Slack token pattern", re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  { name: "GitHub token pattern", re: /\bgh[pousr]_[0-9A-Za-z]{36,}\b/g },
  { name: "Stripe live secret key pattern", re: /\bsk_live_[0-9A-Za-z]{16,}\b/g },
];
export function checkSecrets(body, url) {
  const findings = [], negatives = [];
  for (const { name, re } of SECRET_PATTERNS) {
    const matches = body.match(re);
    if (matches?.length) {
      const masked = matches[0].slice(0, 4) + "…" + matches[0].slice(-2) + ` (${matches[0].length} chars, ${matches.length} occurrence${matches.length > 1 ? "s" : ""})`;
      findings.push(finding({ checkId: "secret.pattern", title: `Possible secret exposed in page source: ${name}`, cwe: "CWE-798", severity: "high", confidence: "probable", url, evidence: `Pattern match (masked, never validated against provider): ${masked}`, impact: "If genuine, anyone can extract and abuse this credential.", remediation: "Revoke/rotate the credential, remove from client code, move calls server-side.", references: [], bountyEligibility: "potentially-eligible" }));
    }
  }
  if (!findings.length) negatives.push("No known secret patterns in served HTML");
  return { findings, negatives };
}

export function checkMixedContent(body, url, isHttps) {
  const findings = [], negatives = [];
  if (isHttps) {
    const httpAssets = [...body.matchAll(/(?:src|href)=["']http:\/\/[^"']+["']/gi)].map((m) => m[0].slice(0, 100));
    if (httpAssets.length)
      findings.push(finding({ checkId: "mixed-content", title: "Mixed content: HTTP assets on HTTPS page", cwe: "CWE-319", severity: "low", confidence: "probable", url, evidence: `${httpAssets.length} http:// asset reference(s), e.g. ${httpAssets[0]}`, impact: "Plaintext subresources can be tampered with in transit.", remediation: "Serve all assets over HTTPS.", references: [] }));
    else negatives.push("No mixed-content HTTP assets");
  }
  return { findings, negatives };
}

export function extractSurface(body, baseUrl) {
  const scripts = [...body.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map((m) => m[1]).slice(0, 50);
  const endpoints = [...new Set([...body.matchAll(/["'`](\/(?:api|v\d|graphql|rest)\/[^"'`\s]{0,120})["'`]/gi)].map((m) => m[1]))].slice(0, 50);
  const forms = [...body.matchAll(/<form[^>]*>/gi)].length;
  return { scripts, endpoints, formCount: forms };
}

export function maskEvidence(s) { return String(s).slice(0, 500); }
