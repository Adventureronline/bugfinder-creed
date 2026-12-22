// Deterministic Tier-1 checks over one fetched response.
// Confidence is derived by code from evidence; nothing here invents findings.
// Classes: confirmed | probable | candidate | informational
import { createHash } from "node:crypto";
import { registrableDomain } from "./policy.js";
import { cvssForFinding } from "./cvss.js";

// Truncate for display/evidence. A cut value must always end with "…" so a
// reader never mistakes a partial header/DNS value for the complete one
// (e.g. a CAA record cut before its closing quote).
export function truncate(value, max = 240) {
  const s = String(value ?? "");
  return s.length > max ? `${s.slice(0, max)}…` : s;
}

export function finding({ checkId, title, cwe, severity, confidence, url, evidence, impact, remediation, references = [], bountyEligibility = "usually-out-of-scope", extra = {} }) {
  const fingerprint = createHash("sha256").update(`${checkId}|${url}|${evidence.slice(0, 200)}`).digest("hex").slice(0, 16);
  // ID derives from the fingerprint, not shared mutable state, so concurrent
  // scans on one serverless instance can never collide or renumber findings.
  // Phase 2C: per-checkId default CVSS v3.1 vector/score/rationale.
  // It describes typical impact if genuine; severity/confidence above
  // remain the evidence-derived verdict and are never changed by CVSS.
  return { id: `F-${fingerprint.slice(0, 8)}`, checkId, title, cwe, severity, confidence, url, evidence, impact, remediation, references, bountyEligibility, fingerprint, status: "open", cvss: cvssForFinding({ checkId }), ...extra };
}
export function resetSeq() { /* kept for call-site compatibility; IDs are stateless now */ }

const OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/";

// Parse a CSP into directive -> lower-cased source tokens. Real policies
// (e.g. YouTube's) combine 'unsafe-inline' with a nonce + 'strict-dynamic';
// under CSP3 the nonce/hash makes browsers IGNORE 'unsafe-inline', and
// 'strict-dynamic' makes them ignore host allowlists. Flagging those as
// medium findings is a false positive, so checks must parse, not regex.
const CSP_DIRECTIVES = ["default-src","script-src","style-src","img-src","connect-src","font-src","object-src","media-src","frame-src","child-src","worker-src","manifest-src","prefetch-src","base-uri","form-action","frame-ancestors","navigate-to","report-uri","report-to","require-trusted-types-for","trusted-types","upgrade-insecure-requests","block-all-mixed-content","sandbox","script-src-elem","script-src-attr","style-src-elem","style-src-attr"];
// Multiple CSP response headers are joined by the Headers API with ", "
// (e.g. YouTube sends two policies). A comma followed by a known directive
// name is therefore a policy boundary, not part of the previous directive —
// splitting only on ";" miscounts directives and drops/merges policies.
function parseCspDetailed(csp) {
  const directives = {};
  const boundary = new RegExp(`,\\s*(?=(?:${CSP_DIRECTIVES.join("|")})(?:\\s|;|$))`, "gi");
  const policies = String(csp || "").split(boundary).filter((p) => p.trim());
  let directiveCount = 0;
  for (const policy of policies) {
    for (const part of policy.split(";")) {
      const tokens = part.trim().split(/\s+/).filter(Boolean);
      if (!tokens.length) continue;
      directiveCount++;
      const name = tokens[0].toLowerCase();
      const values = tokens.slice(1).map((t) => t.toLowerCase());
      // Browsers enforce every policy (intersection); union the tokens so
      // checks see all constraints, and count every directive entry.
      directives[name] = [...new Set([...(directives[name] || []), ...values])];
    }
  }
  return { directives, directiveCount, policyCount: policies.length };
}
export function parseCsp(csp) {
  return parseCspDetailed(csp).directives;
}
export function cspScriptPolicy(csp) {
  const { directives: d, directiveCount, policyCount } = parseCspDetailed(csp);
  const tokens = d["script-src"] || d["default-src"] || [];
  return {
    directives: d, tokens, directiveCount, policyCount,
    hasUnsafeInline: tokens.includes("'unsafe-inline'"),
    hasUnsafeEval: tokens.includes("'unsafe-eval'"),
    hasNonceOrHash: tokens.some((t) => /^'(nonce-|sha256-|sha384-|sha512-)/.test(t)),
    hasStrictDynamic: tokens.includes("'strict-dynamic'"),
    hasWildcard: tokens.includes("*"),
    trustedTypes: Boolean(d["require-trusted-types-for"] || d["trusted-types"]),
  };
}

// Sensitive browser features a Permissions-Policy can actually restrict.
// A header that only sets client-hints (ch-ua-*) etc. restricts nothing
// sensitive and must not be reported as a protective header.
const SENSITIVE_FEATURES = ["camera","microphone","geolocation","payment","usb","serial","bluetooth","midi","display-capture","publickey-credentials-get","clipboard-read","clipboard-write","xr-spatial-tracking","fullscreen","autoplay","encrypted-media","picture-in-picture","screen-wake-lock","web-share","hid","idle-detection","local-fonts","window-management"];
export function restrictedSensitiveFeatures(policy) {
  const restricted = [];
  for (const part of String(policy || "").split(",")) {
    const m = part.trim().match(/^([a-z][a-z0-9-]*)\s*=\s*(.*)$/i);
    if (!m) continue;
    const feature = m[1].toLowerCase(), allowlist = m[2].trim();
    // "*" allows everyone (no restriction); "()", "(self)", explicit
    // origins and legacy 'none'/'self' all restrict.
    if (SENSITIVE_FEATURES.includes(feature) && allowlist !== "*" && allowlist !== "(*)")
      restricted.push(feature);
  }
  return [...new Set(restricted)];
}

export function checkHeaders(headers, url, isHttps) {
  const findings = [], negatives = [];
  const h = (n) => headers.get(n);
  const add = (cond, f, negLabel) => (cond ? findings.push(f) : negatives.push(negLabel));

  if (isHttps) {
    const hsts = h("strict-transport-security");
    add(!hsts, finding({ checkId: "hdr.hsts.missing", title: "Strict-Transport-Security header missing", cwe: "CWE-319", severity: "low", confidence: "informational", url, evidence: "Response has no Strict-Transport-Security header.", impact: "First-visit / downgrade attacks can force plaintext HTTP.", remediation: "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains", references: [OWASP_HEADERS] }), `HSTS present (${hsts})`);
    if (hsts) {
      const m = hsts.match(/max-age=(\d+)/i);
      if (m && Number(m[1]) < 15552000) findings.push(finding({ checkId: "hdr.hsts.short", title: "HSTS max-age under 180 days", cwe: "CWE-319", severity: "info", confidence: "informational", url, evidence: `Strict-Transport-Security: ${hsts}`, impact: "Short HSTS window weakens downgrade protection.", remediation: "Raise max-age to at least 31536000.", references: [OWASP_HEADERS] }));
    }
  }
  const csp = h("content-security-policy");
  const cspPol = csp ? cspScriptPolicy(csp) : null;
  add(!csp, finding({ checkId: "hdr.csp.missing", title: "Content-Security-Policy header missing", cwe: "CWE-693", severity: "low", confidence: "informational", url, evidence: "Response has no Content-Security-Policy header.", impact: "No browser-enforced mitigation layer against XSS / injection.", remediation: "Deploy a CSP, starting report-only: default-src 'self'; object-src 'none'; base-uri 'self'", references: [OWASP_HEADERS] }),
    csp ? `CSP present (${cspPol.directiveCount} directives${cspPol.policyCount > 1 ? ` across ${cspPol.policyCount} policies` : ""}${cspPol.hasNonceOrHash ? ", nonce/hash script-src" : ""}${cspPol.hasStrictDynamic ? ", 'strict-dynamic'" : ""}${cspPol.trustedTypes ? ", Trusted Types required" : ""})` : "CSP present");
  if (csp) {
    const scriptEvidence = `script policy tokens: ${truncate(cspPol.tokens.join(" ") || "(none)", 300)}${cspPol.trustedTypes ? " · require-trusted-types-for present" : ""}`;
    if (cspPol.hasUnsafeInline && cspPol.hasNonceOrHash) {
      // CSP3: a nonce/hash source makes modern browsers ignore
      // 'unsafe-inline' (it remains only as a legacy-browser fallback).
      findings.push(finding({ checkId: "hdr.csp.unsafe-inline-ignored", title: "CSP 'unsafe-inline' present but ignored (nonce/hash script-src)", cwe: "CWE-693", severity: "info", confidence: "informational", url, evidence: `${scriptEvidence}. With a nonce/hash${cspPol.hasStrictDynamic ? " and 'strict-dynamic'" : ""} in script-src, modern browsers ignore 'unsafe-inline'; it only affects legacy browsers without CSP3 support.`, impact: "No inline-script allowance in modern browsers; legacy fallback only.", remediation: "Optional hardening: drop 'unsafe-inline' once legacy-browser support is no longer needed.", references: [OWASP_HEADERS] }));
    } else if (cspPol.hasUnsafeInline) {
      findings.push(finding({ checkId: "hdr.csp.unsafe-inline", title: "CSP allows 'unsafe-inline' scripts", cwe: "CWE-693", severity: "medium", confidence: "probable", url, evidence: scriptEvidence, impact: "Inline script execution is allowed, largely negating CSP XSS protection.", remediation: "Move to nonce/hash-based script-src (ideally with 'strict-dynamic') and drop 'unsafe-inline'.", references: [OWASP_HEADERS] }));
    }
    if (cspPol.hasUnsafeEval)
      findings.push(finding({ checkId: "hdr.csp.unsafe-eval", title: "CSP allows 'unsafe-eval'", cwe: "CWE-693", severity: "low", confidence: "informational", url, evidence: scriptEvidence, impact: "eval()/Function() string-to-code execution is permitted, weakening XSS defence-in-depth (some frameworks require it).", remediation: "Remove 'unsafe-eval' if the app does not need runtime code generation.", references: [OWASP_HEADERS] }));
    if (cspPol.hasWildcard && !cspPol.hasStrictDynamic)
      findings.push(finding({ checkId: "hdr.csp.wildcard", title: "CSP script source uses wildcard", cwe: "CWE-693", severity: "medium", confidence: "probable", url, evidence: scriptEvidence, impact: "Scripts may load from any origin.", remediation: "Enumerate exact script origins, or use nonce + 'strict-dynamic'.", references: [OWASP_HEADERS] }));
  }
  add((h("x-content-type-options") || "").toLowerCase() !== "nosniff",
    finding({ checkId: "hdr.xcto.missing", title: "X-Content-Type-Options: nosniff missing", cwe: "CWE-430", severity: "info", confidence: "informational", url, evidence: `X-Content-Type-Options: ${h("x-content-type-options") || "(absent)"}`, impact: "Browsers may MIME-sniff responses into executable types.", remediation: "Add X-Content-Type-Options: nosniff", references: [OWASP_HEADERS] }), "X-Content-Type-Options: nosniff");
  const frame = h("x-frame-options"), frameAncestors = csp && /frame-ancestors/i.test(csp);
  add(!frame && !frameAncestors,
    finding({ checkId: "hdr.frame.missing", title: "No clickjacking protection (X-Frame-Options / CSP frame-ancestors)", cwe: "CWE-1021", severity: "low", confidence: "informational", url, evidence: "Neither X-Frame-Options nor CSP frame-ancestors present.", impact: "Page can be framed by other origins (clickjacking).", remediation: "Add CSP frame-ancestors 'self' (or X-Frame-Options: SAMEORIGIN).", references: [OWASP_HEADERS] }), `Framing protection present (${frame ? `X-Frame-Options: ${frame}` : "CSP frame-ancestors"})`);
  add(!h("referrer-policy"),
    finding({ checkId: "hdr.referrer.missing", title: "Referrer-Policy header missing", cwe: "CWE-200", severity: "info", confidence: "informational", url, evidence: "Response has no Referrer-Policy header.", impact: "Full URLs may leak to third parties via Referer.", remediation: "Add Referrer-Policy: strict-origin-when-cross-origin", references: [OWASP_HEADERS] }), `Referrer-Policy present (${h("referrer-policy")})`);
  const pp = h("permissions-policy");
  const ppRestricted = pp ? restrictedSensitiveFeatures(pp) : [];
  add(!pp,
    finding({ checkId: "hdr.permissions.missing", title: "Permissions-Policy header missing", cwe: "CWE-693", severity: "info", confidence: "informational", url, evidence: "Response has no Permissions-Policy header.", impact: "Powerful browser features are not restricted for this origin/embeds.", remediation: "Add a restrictive Permissions-Policy (camera=(), microphone=(), geolocation=()).", references: [OWASP_HEADERS] }),
    ppRestricted.length
      ? `Permissions-Policy restricts sensitive features: ${ppRestricted.join(", ")} (${truncate(pp, 120)})`
      : `Permissions-Policy present but restricts no sensitive features (camera/microphone/geolocation/payment etc. not restricted) — not counted as a protective header (${truncate(pp, 120)})`);
  const server = h("server"), powered = h("x-powered-by");
  // Version-shaped token only: a bare hostname with digits
  // (mw-web.eqiad.main-5b6b5d4c67, Phase 3A FP hunt on Wikipedia)
  // is not version disclosure.
  if (server && /(?:\/\d+(?:\.\d+)+|\b\d+\.\d+\.\d+\b)/.test(server)) findings.push(finding({ checkId: "hdr.server.version", title: "Server header discloses version", cwe: "CWE-200", severity: "info", confidence: "informational", url, evidence: `Server: ${server}`, impact: "Version disclosure helps attackers target known CVEs (candidate signal only).", remediation: "Strip version tokens from Server header.", references: [] }));
  if (powered) findings.push(finding({ checkId: "hdr.poweredby", title: "X-Powered-By header discloses stack", cwe: "CWE-200", severity: "info", confidence: "informational", url, evidence: `X-Powered-By: ${powered}`, impact: "Stack disclosure aids targeted attacks.", remediation: "Remove X-Powered-By.", references: [] }));
  return { findings, negatives };
}


// Order certificate SANs so the ones covering the scanned host come first
// (exact match, then a wildcard covering it), then the rest in served order.
// Slicing the raw list first can hide the scanned hostname entirely on
// multi-SAN certs (e.g. Google's), making coverage unverifiable.
export function orderTlsSans(sans, host) {
  const h = String(host || "").toLowerCase().replace(/\.$/, "");
  const list = [...new Set((sans || []).map((x) => String(x).trim()).filter(Boolean))];
  const covers = (san) => {
    const name = san.toLowerCase().replace(/\.$/, "");
    if (name === h) return 0;
    if (name.startsWith("*.")) {
      const parent = name.slice(2);
      // Wildcard covers exactly one label: *.youtube.com covers
      // www.youtube.com but not youtube.com or a.b.youtube.com.
      if (h.endsWith(`.${parent}`) && h.slice(0, -(parent.length + 1)).split(".").length === 1) return 1;
    }
    return 2;
  };
  return list
    .map((san, i) => ({ san, rank: covers(san), i }))
    .sort((a, b) => a.rank - b.rank || a.i - b.i)
    .map((x) => x.san);
}
export function sanMatchesHost(sans, host) {
  const ordered = orderTlsSans(sans, host);
  if (!ordered.length) return false;
  const h = String(host || "").toLowerCase();
  const first = ordered[0].toLowerCase();
  return first === h || (first.startsWith("*.") && h.endsWith(first.slice(1)) && h.slice(0, -first.length + 1).split(".").length === 1);
}

// Security-relevant response headers actually observed, values truncated.
// Evidence depth: a report should show what IS there, not only what's missing.
const INVENTORY_HEADERS = ["strict-transport-security", "content-security-policy", "content-security-policy-report-only", "x-content-type-options", "x-frame-options", "referrer-policy", "permissions-policy", "cross-origin-opener-policy", "cross-origin-embedder-policy", "cross-origin-resource-policy", "server", "x-powered-by", "via", "cf-ray", "x-served-by", "x-vercel-id", "x-amz-cf-id", "x-cache", "content-type", "cache-control", "set-cookie"];
export function headerInventory(headers) {
  const out = [];
  for (const name of INVENTORY_HEADERS) {
    if (name === "set-cookie") continue; // inventoried separately, values masked
    const value = headers.get(name);
    if (value) out.push({ name, value: truncate(value, 240), truncated: String(value).length > 240 });
  }
  return out;
}

// Cookie names + flags only; values are never stored, only their length.
export function cookieInventory(setCookies) {
  return (setCookies || []).map((raw) => {
    const [pair, ...attrs] = String(raw).split(";");
    const eq = pair.indexOf("=");
    const name = (eq === -1 ? pair : pair.slice(0, eq)).trim();
    const valueLength = eq === -1 ? 0 : pair.slice(eq + 1).trim().length;
    const flags = { secure: false, httpOnly: false, sameSite: null, path: null, domain: null, maxAge: null, expires: null, partitioned: false };
    for (const attr of attrs) {
      const [k, ...rest] = attr.trim().split("=");
      const key = k.trim().toLowerCase(), val = rest.join("=").trim();
      if (key === "secure") flags.secure = true;
      else if (key === "httponly") flags.httpOnly = true;
      else if (key === "samesite") flags.sameSite = val || null;
      else if (key === "path") flags.path = val || null;
      else if (key === "domain") flags.domain = val || null;
      else if (key === "max-age") flags.maxAge = val || null;
      else if (key === "expires") flags.expires = val || null;
      else if (key === "partitioned") flags.partitioned = true;
    }
    return { name, valueLength, ...flags };
  });
}

// Shape raw DoH answers into a displayable DNS inventory (pure; testable).
export function dnsInventory(records = {}) {
  const clean = (arr, cap = 20) => [...new Set((arr || []).map((x) => String(x).trim()).filter(Boolean))].slice(0, cap);
  // Search the FULL TXT list for SPF/DMARC before capping for display:
  // verification-heavy domains publish 20+ TXT records and the SPF
  // record often sorts after them (Phase 3A FP hunt: github.com,
  // microsoft.com, netflix.com all false-flagged "No SPF record").
  const allTxt = clean(records.TXT, 500);
  const txt = allTxt.slice(0, 20);
  const dmarc = clean(records.DMARC, 5);
  return {
    a: clean(records.A), aaaa: clean(records.AAAA), ns: clean(records.NS),
    mx: clean(records.MX), txt, txtTotal: allTxt.length, caa: clean(records.CAA),
    spf: allTxt.find((t) => t.toLowerCase().startsWith("v=spf1")) || null,
    dmarc: dmarc.find((t) => t.toLowerCase().startsWith("v=dmarc1")) || null,
    dmarcRecords: dmarc,
  };
}

// Parse RFC 9116 security.txt fields (contact/expires/...), values as served.
export function parseSecurityTxt(body) {
  const fields = { contact: [], expires: null, encryption: [], policy: null, acknowledgments: null, preferredLanguages: null, canonical: [] };
  for (const line of String(body || "").split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Za-z-]+)\s*:\s*(.+?)\s*$/);
    if (!m || line.trim().startsWith("#")) continue;
    const key = m[1].toLowerCase(), val = m[2].slice(0, 300);
    if (key === "contact") fields.contact.push(val);
    else if (key === "expires") fields.expires = val;
    else if (key === "encryption") fields.encryption.push(val);
    else if (key === "policy") fields.policy = val;
    else if (key === "acknowledgments") fields.acknowledgments = val;
    else if (key === "preferred-languages") fields.preferredLanguages = val;
    else if (key === "canonical") fields.canonical.push(val);
  }
  return fields.contact.length ? fields : null;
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
// test() returns an evidence string when matched, false otherwise, so the
// report shows the exact signal (header value / marker) that fired.
const bodyMatch = (b, re, label) => { const m = b.match(re); return m ? `${label}: "${m[0].slice(0, 80)}"` : false; };
const headerMatch = (h, name, re, label) => { const v = h.get(name); return v && re.test(v) ? `${label || name}: ${v.slice(0, 80)}` : false; };
const cookieMatch = (h, re, label) => { const v = h.get("set-cookie") || ""; const m = v.match(re); return m ? `${label}: cookie "${m[0].slice(0, 60)}"` : false; };

const TECH_SIGNATURES = [
  // Google / YouTube stack
  { name: "YouTube (Innertube)", test: (h, b) => bodyMatch(b, /ytInitialData|INNERTUBE_API_KEY|youtubei\/v1|ytcfg\.set/i, "YouTube client markers in HTML") },
  { name: "Google Web Server (gws)", test: (h) => headerMatch(h, "server", /^(gws|Google Frontend|ESF|sffe)/i, "Server") },
  { name: "Polymer / Web Components", test: (h, b) => bodyMatch(b, /polymer|webcomponents(-lite|-loader)?|custom-elements/i, "Polymer/webcomponents references") },
  { name: "Google Tag Manager", test: (h, b) => bodyMatch(b, /googletagmanager\.com\/gtm\.js|GTM-[A-Z0-9]{4,}/i, "GTM loader/container ID") },
  { name: "Google Analytics", test: (h, b) => bodyMatch(b, /google-analytics\.com|googletagmanager\.com\/gtag\/js|gtag\(|G-[A-Z0-9]{8,}/i, "GA/gtag references") },
  { name: "reCAPTCHA", test: (h, b) => bodyMatch(b, /google\.com\/recaptcha|g-recaptcha|recaptcha\/api\.js/i, "reCAPTCHA loader") },
  { name: "Google Fonts", test: (h, b) => bodyMatch(b, /fonts\.googleapis\.com|fonts\.gstatic\.com/i, "Google Fonts hosts") },
  { name: "Google Sign-In / One Tap", test: (h, b) => bodyMatch(b, /accounts\.google\.com\/gsi|g_id_onload/i, "Google Identity Services") },
  // CDN / edge / hosting
  { name: "Cloudflare", test: (h) => headerMatch(h, "cf-ray", /.+/, "cf-ray") || headerMatch(h, "server", /cloudflare/i, "Server") },
  { name: "CloudFront", test: (h, b) => headerMatch(h, "x-amz-cf-id", /.+/, "x-amz-cf-id") || headerMatch(h, "via", /cloudfront/i, "Via") || bodyMatch(b, /\.cloudfront\.net/i, "cloudfront.net assets") },
  { name: "Akamai", test: (h) => headerMatch(h, "server", /AkamaiGHost/i, "Server") || headerMatch(h, "x-akamai-transformed", /.+/, "x-akamai-transformed") || headerMatch(h, "x-cache", /akamai/i, "x-cache") },
  { name: "Fastly", test: (h) => headerMatch(h, "x-served-by", /cache-/i, "x-served-by") || headerMatch(h, "via", /varnish|fastly/i, "Via") || headerMatch(h, "x-fastly-request-id", /.+/, "x-fastly-request-id") },
  { name: "Vercel", test: (h) => headerMatch(h, "x-vercel-id", /.+/, "x-vercel-id") || headerMatch(h, "server", /vercel/i, "Server") },
  { name: "Netlify", test: (h) => headerMatch(h, "x-nf-request-id", /.+/, "x-nf-request-id") || headerMatch(h, "server", /netlify/i, "Server") },
  { name: "GitHub Pages", test: (h) => headerMatch(h, "server", /GitHub\.com/i, "Server") || headerMatch(h, "x-github-request-id", /.+/, "x-github-request-id") },
  { name: "Envoy", test: (h) => headerMatch(h, "server", /envoy/i, "Server") || headerMatch(h, "x-envoy-upstream-service-time", /.+/, "x-envoy-upstream-service-time") },
  { name: "LiteSpeed", test: (h) => headerMatch(h, "server", /litespeed/i, "Server") },
  { name: "nginx", test: (h) => headerMatch(h, "server", /nginx/i, "Server") },
  { name: "Apache", test: (h) => headerMatch(h, "server", /apache/i, "Server") },
  { name: "Microsoft IIS", test: (h) => headerMatch(h, "server", /Microsoft-IIS/i, "Server") },
  // CMS / site builders
  { name: "WordPress", test: (h, b) => bodyMatch(b, /wp-content|wp-includes/i, "WordPress paths") || headerMatch(h, "x-generator", /wordpress/i, "x-generator") || headerMatch(h, "link", /wp-json/i, "Link header (wp-json)") },
  { name: "Drupal", test: (h, b) => headerMatch(h, "x-generator", /drupal/i, "x-generator") || bodyMatch(b, /\/sites\/default\/files\//i, "Drupal file paths") },
  { name: "Shopify", test: (h, b) => headerMatch(h, "x-shopid", /.+/, "x-shopid") || bodyMatch(b, /cdn\.shopify\.com|Shopify\.theme/i, "Shopify CDN/theme") },
  { name: "Squarespace", test: (h, b) => bodyMatch(b, /static1\.squarespace\.com|squarespace\.com\/universal/i, "Squarespace assets") },
  { name: "Wix", test: (h, b) => bodyMatch(b, /static\.wixstatic\.com|wix\.com\/|X-Wix-/i, "Wix assets") || headerMatch(h, "x-wix-request-id", /.+/, "x-wix-request-id") },
  { name: "Webflow", test: (h, b) => bodyMatch(b, /assets(-global)?\.website-files\.com|data-wf-page|webflow/i, "Webflow assets/attributes") },
  // Frameworks / runtimes
  { name: "Next.js", test: (h, b) => headerMatch(h, "x-powered-by", /Next\.js/i, "X-Powered-By") || bodyMatch(b, /\/_next\/static\//i, "Next.js static assets") },
  { name: "React", test: (h, b) => bodyMatch(b, /data-reactroot|react(-dom)?(\.production)?(\.min)?\.js|__REACT/i, "React markers/scripts") },
  { name: "Angular", test: (h, b) => bodyMatch(b, /ng-version=|angular(\.min)?\.js/i, "Angular markers") },
  { name: "Vue.js", test: (h, b) => bodyMatch(b, /vue(\.runtime)?(\.global)?(\.prod)?(\.min)?\.js|data-v-[0-9a-f]{8}/i, "Vue script/scoped styles") },
  { name: "Svelte", test: (h, b) => bodyMatch(b, /svelte-[0-9a-z]{6}|_app\/immutable\//i, "Svelte/SvelteKit markers") },
  { name: "jQuery", test: (h, b) => bodyMatch(b, /jquery[-.]/i, "jQuery script reference") },
  { name: "Bootstrap", test: (h, b) => bodyMatch(b, /bootstrap(\.min)?\.(css|js)/i, "Bootstrap css/js") },
  { name: "Laravel", test: (h, b) => cookieMatch(h, /laravel_session/i, "Laravel") || bodyMatch(b, /laravel/i, "Laravel references") },
  { name: "Django", test: (h, b) => cookieMatch(h, /csrftoken|sessionid/i, "Django-style") || bodyMatch(b, /csrfmiddlewaretoken/i, "Django CSRF field") },
  { name: "Ruby on Rails", test: (h, b) => headerMatch(h, "x-runtime", /.+/, "x-runtime") || bodyMatch(b, /csrf-param|authenticity_token|data-turbo/i, "Rails CSRF/Turbo markers") },
  { name: "Express", test: (h) => headerMatch(h, "x-powered-by", /express/i, "X-Powered-By") || cookieMatch(h, /connect\.sid/i, "Express") },
  { name: "ASP.NET", test: (h, b) => headerMatch(h, "x-aspnet-version", /.+/, "x-aspnet-version") || headerMatch(h, "x-powered-by", /ASP\.NET/i, "X-Powered-By") || bodyMatch(b, /__VIEWSTATE|__RequestVerificationToken/i, "ASP.NET view-state/token") },
  { name: "PHP", test: (h, b) => headerMatch(h, "x-powered-by", /php/i, "X-Powered-By") || cookieMatch(h, /PHPSESSID/i, "PHP") || bodyMatch(b, /\.php(\?|"|')/i, ".php links") },
  // Common third-party services (observed in page source)
  { name: "Stripe.js", test: (h, b) => bodyMatch(b, /js\.stripe\.com/i, "Stripe.js loader") },
  { name: "hCaptcha", test: (h, b) => bodyMatch(b, /hcaptcha\.com\/1\/api\.js|h-captcha/i, "hCaptcha loader") },
  { name: "Cloudflare Turnstile", test: (h, b) => bodyMatch(b, /challenges\.cloudflare\.com\/turnstile|cf-turnstile/i, "Turnstile loader") },
  { name: "Sentry", test: (h, b) => bodyMatch(b, /browser\.sentry-cdn\.com|Sentry\.init/i, "Sentry SDK") },
  { name: "Intercom", test: (h, b) => bodyMatch(b, /widget\.intercom\.io|intercomSettings/i, "Intercom widget") },
  { name: "Hotjar", test: (h, b) => bodyMatch(b, /static\.hotjar\.com|hotjar/i, "Hotjar references") },
];
export function fingerprint(headers, body) {
  const tech = [], seen = new Set();
  for (const sig of TECH_SIGNATURES) {
    try {
      const evidence = sig.test(headers, body);
      if (evidence && !seen.has(sig.name)) { seen.add(sig.name); tech.push({ name: sig.name, evidence: typeof evidence === "string" ? evidence : sig.name, confidence: "probable" }); }
    } catch {}
  }
  const gen = body.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i);
  if (gen && !seen.has(gen[1].trim())) tech.push({ name: gen[1].trim(), evidence: "meta generator tag", confidence: "probable" });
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

// Secret-pattern detection is context-aware. Some patterns are public by
// design in client code — notably Google API keys embedded in web clients
// (YouTube's INNERTUBE_API_KEY, Firebase web config, Maps JS key). Those are
// identified by their surrounding key-name context and reported as
// informational "verify API restrictions", never as high/revoke. Genuinely
// dangerous credentials (private keys, AWS secret context, Stripe live
// secret, GitHub/Slack tokens) stay high. Values are masked, never validated.
const CLIENT_KEY_CONTEXT = /(innertube_api_key|youtube_api_key|google_api_key|maps_api_key|firebase|api[_-]?key|apikey|client[_-]?key|web[_-]?api[_-]?key)/i;
const DANGEROUS_KEY_CONTEXT = /(secret|private|service[_-]?account|server[_-]?key|admin[_-]?key|master[_-]?key)/i;

function secretContext(body, index) {
  const before = body.slice(Math.max(0, index - 160), index);
  // Nearest key-name assignment preceding the value, e.g. "INNERTUBE_API_KEY":"AIza…
  const assignments = [...before.matchAll(/([A-Za-z0-9_.-]{2,64})["']?\s*[:=]\s*["']?$/g)];
  const keyName = assignments.length ? assignments[assignments.length - 1][1] : null;
  return { keyName, window: before.slice(-120) };
}

const SECRET_PATTERNS = [
  { name: "AWS access key ID pattern", re: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: "AWS secret access key (named context)", re: /aws_secret_access_key["']?\s*[:=]\s*["']([A-Za-z0-9/+=]{40})["']/gi, group: 1 },
  { name: "Google API key pattern", re: /\bAIza[0-9A-Za-z_-]{35}\b/g, googleClientAware: true },
  { name: "Private key block", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { name: "Slack token pattern", re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  { name: "GitHub token pattern", re: /\bgh[pousr]_[0-9A-Za-z]{36,}\b/g },
  { name: "Stripe live secret key pattern", re: /\bsk_live_[0-9A-Za-z]{16,}\b/g },
];
export function checkSecrets(body, url) {
  const findings = [], negatives = [];
  for (const { name, re, group, googleClientAware } of SECRET_PATTERNS) {
    const matches = [...body.matchAll(re)];
    if (!matches.length) continue;
    const values = matches.map((m) => (group ? m[group] : m[0]));
    const distinct = new Set(values).size;
    const first = values[0];
    const masked = first.slice(0, 4) + "…" + first.slice(-2) + ` (${first.length} chars, ${matches.length} occurrence${matches.length > 1 ? "s" : ""}${distinct > 1 ? `, ${distinct} distinct values` : ""})`;
    const contexts = matches.map((m) => secretContext(body, m.index + (group ? m[0].indexOf(m[group]) : 0)));
    const keyNames = [...new Set(contexts.map((c) => c.keyName).filter(Boolean))].slice(0, 4);
    const contextNote = keyNames.length ? ` Surrounding key name(s): ${keyNames.join(", ")}.` : "";

    if (googleClientAware) {
      const dangerous = contexts.some((c) => DANGEROUS_KEY_CONTEXT.test(c.keyName || "") || DANGEROUS_KEY_CONTEXT.test(c.window));
      const clientContext = contexts.some((c) => CLIENT_KEY_CONTEXT.test(c.keyName || "") || CLIENT_KEY_CONTEXT.test(c.window));
      // Public-by-design client key: named client context, or the same key
      // repeated across the page config (a leaked server key is not pasted
      // 18 times into client bootstrap data).
      if (!dangerous && (clientContext || matches.length >= 3)) {
        findings.push(finding({ checkId: "secret.google-client-key", title: "Public client API key pattern (Google) — verify API restrictions", cwe: "CWE-798", severity: "info", confidence: "informational", url, evidence: `Google API key pattern in client configuration context (masked, never validated against provider): ${masked}.${contextNote} Google web-client keys (e.g. YouTube Innertube, Firebase web config, Maps JS) are public by design; risk depends entirely on the key's API/referrer restrictions, which cannot be observed passively.`, impact: "If the key is unrestricted, third parties could consume its quota / call enabled APIs from other referrers. This is not evidence of a leaked server credential.", remediation: "In Google Cloud Console, restrict the key to the required APIs and HTTP referrers. No revocation needed for a properly restricted client key.", references: ["https://cloud.google.com/docs/authentication/api-keys"] }));
        continue;
      }
    }
    findings.push(finding({ checkId: "secret.pattern", title: `Possible secret exposed in page source: ${name}`, cwe: "CWE-798", severity: "high", confidence: "probable", url, evidence: `Pattern match (masked, never validated against provider): ${masked}.${contextNote}`, impact: "If genuine, anyone can extract and abuse this credential.", remediation: "Revoke/rotate the credential, remove from client code, move calls server-side.", references: [], bountyEligibility: "potentially-eligible" }));
  }
  if (!findings.length) negatives.push("No known secret patterns in served HTML");
  else if (!findings.some((f) => f.severity === "high")) negatives.push("No high-risk secret patterns in served HTML (client-key patterns only, see findings)");
  return { findings, negatives };
}

export function checkMixedContent(body, url, isHttps) {
  const findings = [], negatives = [];
  if (isHttps) {
    // Subresources only: an <a href="http://..."> navigation link is
    // not mixed content (Phase 3A FP hunt: BBC/Netflix/SBI anchor
    // links false-flagged). Count src= on any tag plus href= on
    // resource tags (link) and form actions.
    const httpAssets = [
      ...body.matchAll(/<(?:script|img|iframe|video|audio|source|embed|object|input)[^>]+src=["']http:\/\/[^"']+["']/gi),
      ...body.matchAll(/<link[^>]+href=["']http:\/\/[^"']+["']/gi),
      ...body.matchAll(/<form[^>]+action=["']http:\/\/[^"']+["']/gi),
    ].map((m) => m[0].slice(0, 100));
    if (httpAssets.length)
      findings.push(finding({ checkId: "mixed-content", title: "Mixed content: HTTP assets on HTTPS page", cwe: "CWE-319", severity: "low", confidence: "probable", url, evidence: `${httpAssets.length} http:// asset reference(s), e.g. ${httpAssets[0]}`, impact: "Plaintext subresources can be tampered with in transit.", remediation: "Serve all assets over HTTPS.", references: [] }));
    else negatives.push("No mixed-content HTTP assets");
  }
  return { findings, negatives };
}

// Phase 7B Tier 1: third-party <script>/<link rel=stylesheet>
// without Subresource Integrity. Passive, zero extra requests.
// Informational/candidate-grade: many CDNs serve versioned assets
// where SRI is impractical; absence is a hardening gap, not proof
// of compromise. Same-host assets never flagged.
export function checkSri(body, url) {
  const findings = [], negatives = [];
  let page;
  try { page = new URL(url); } catch { return { findings, negatives }; }
  const missing = [];
  let thirdParty = 0;
  const scan = (re, urlAttr) => {
    for (const m of String(body || "").matchAll(re)) {
      const attrs = m[1];
      const src = attrs.match(new RegExp(`\\b${urlAttr}\\s*=\\s*["']([^"']+)["']`, "i"))?.[1];
      if (!src) continue;
      let u;
      try { u = new URL(src, page); } catch { continue; }
      if (!["http:", "https:"].includes(u.protocol)) continue;
      if (u.hostname === page.hostname) continue;
      thirdParty++;
      if (!/\bintegrity\s*=/i.test(attrs))
        missing.push(`${u.hostname}${u.pathname}`);
    }
  };
  scan(/<script\b([^>]*)>/gi, "src");
  scan(/<link\b([^>]*\brel\s*=\s*["'][^"']*stylesheet[^"']*["'][^>]*)>/gi, "href");
  const uniq = [...new Set(missing)];
  if (uniq.length)
    findings.push(finding({ checkId: "sri.missing",
      title: "Third-party scripts/styles without Subresource Integrity",
      cwe: "CWE-353", severity: "low", confidence: "informational", url,
      evidence: `${uniq.length} third-party asset(s) lack integrity attributes: ${uniq.slice(0, 5).join(", ")}`,
      impact: "A compromised CDN/script host can inject arbitrary JS/CSS into the page.",
      remediation: "Add integrity + crossorigin to third-party script/link tags, or self-host.",
      references: ["https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity"] }));
  else if (thirdParty) negatives.push("Third-party assets carry SRI integrity attributes");
  return { findings, negatives };
}

// Observed-only surface extraction from served HTML. No extra requests:
// endpoints/hosts/paths are inventoried, never probed in Tier 1. Query-string
// credential values are redacted before anything is stored or shown.
export function sanitizeObservedUrl(u) {
  return String(u)
    .replace(/([?&](?:key|api[_-]?key|token|access_token|auth|password|secret|sig|signature)=)[^&#"'\s]+/gi, "$1…")
    .slice(0, 220);
}
const API_SEGMENT = /(?:^|\/)(?:api|youtubei|graphql|rest|rpc|ajax|oauth2?|auth|token|v\d+)(?:\/|$)/i;

export function extractSurface(body, baseUrl) {
  let base = null;
  try { base = new URL(baseUrl); } catch {}
  const scripts = [...new Set([...body.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map((m) => sanitizeObservedUrl(m[1])))].slice(0, 50);

  const endpointSet = new Set();
  const addEndpoint = (raw) => {
    if (!raw) return;
    if (/\$\{|\{\{|\s/.test(raw)) return; // template placeholders are not observed endpoints
    const clean = sanitizeObservedUrl(raw.replace(/&amp;/g, "&")).split("?")[0];
    if (clean.length < 2 || clean.length > 220) return;
    // Static assets are not API endpoints (e.g. a payments integrator.js
    // referenced under an API-like path).
    if (/\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf)$/i.test(clean)) return;
    endpointSet.add(clean);
  };
  // Quoted API-like paths anywhere in HTML/JS config (covers /youtubei/v1/…).
  for (const m of body.matchAll(/["'`](\/(?:[A-Za-z0-9._~-]+\/){0,4}(?:api|youtubei|graphql|rest|rpc|ajax|oauth2?|auth|token|v\d+)(?:\/[A-Za-z0-9._~%/-]*)?)["'`?]/gi)) addEndpoint(m[1]);
  // fetch()/axios()/XHR URL literals, relative or absolute.
  for (const m of body.matchAll(/(?:fetch|axios(?:\.(?:get|post|put|delete|patch))?|\.open)\s*\(\s*(?:["'][A-Z]+["']\s*,\s*)?["'`]([^"'`\s]{2,220})["'`]/gi)) {
    const u = m[1];
    if (u.startsWith("/") || /^https?:\/\//i.test(u)) addEndpoint(u);
  }
  // Absolute same-host API URLs and url-template config values.
  for (const m of body.matchAll(/https?:\/\/[A-Za-z0-9.-]+(?::\d+)?(\/[A-Za-z0-9._~%/-]{1,180})/gi)) {
    if (API_SEGMENT.test(m[1])) {
      try {
        const u = new URL(m[0]);
        addEndpoint(base && u.host === base.host ? u.pathname : `${u.origin}${u.pathname}`);
      } catch {}
    }
  }
  const endpoints = [...endpointSet].slice(0, 60);

  // Third-party / external host inventory from resource references.
  const hostCounts = new Map();
  const resourceRe = /<(?:script|link|img|iframe|source|video|audio|embed|track)[^>]+(?:src|href)=["']([^"']+)["']/gi;
  for (const m of body.matchAll(resourceRe)) {
    const raw = m[1].replace(/&amp;/g, "&");
    try {
      const u = new URL(raw.startsWith("//") ? `https:${raw}` : raw, base || undefined);
      if (!/^https?:$/.test(u.protocol)) continue;
      const kind = !base ? "third-party"
        : u.hostname === base.hostname ? "same-host"
        : registrableDomain(u.hostname) === registrableDomain(base.hostname) ? "same-site (first-party)"
        : "third-party";
      const key = `${u.host}|${kind}`;
      hostCounts.set(key, (hostCounts.get(key) || 0) + 1);
    } catch {}
  }
  const externalHosts = [...hostCounts.entries()]
    .map(([key, count]) => { const [host, kind] = key.split("|"); return { host, kind, count }; })
    .sort((a, b) => b.count - a.count || a.host.localeCompare(b.host))
    .slice(0, 40);

  // Internal path samples from anchor hrefs (page routes, not assets).
  const allInternalPaths = [...new Set(
    [...body.matchAll(/<a[^>]+href=["'](\/[^"'#\s]{0,160})["']/gi)]
      .map((m) => sanitizeObservedUrl(m[1].split("?")[0]))
      .filter((p) => p.length > 1 && !/\.(?:css|js|png|jpe?g|gif|svg|ico|woff2?|map)$/i.test(p))
  )];
  const internalPaths = allInternalPaths.slice(0, 40);
  const internalPathTotal = allInternalPaths.length;

  const forms = [...body.matchAll(/<form[^>]*>/gi)].length;
  const formActions = [...new Set([...body.matchAll(/<form[^>]+action=["']([^"']+)["']/gi)].map((m) => sanitizeObservedUrl(m[1])))].slice(0, 20);
  return { scripts, endpoints, externalHosts, internalPaths, internalPathTotal, formCount: forms, formActions };
}

export function maskEvidence(s) { return String(s).slice(0, 500); }
