// CVSS v3.1 base-score calculator (Phase 2C).
//
// Implements the FIRST CVSS v3.1 base equations exactly, including the
// Appendix-A round-up (5-decimal precision). A CVSS score here is a
// per-checkId DEFAULT vector with a written rationale: it describes the
// typical impact IF the finding is genuine. It never changes the
// finding's severity or confidence, which stay code-derived from
// evidence, and for library-CVE candidates the advisory's own CVSS (when
// published) supersedes this placeholder.

const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC = { L: 0.77, H: 0.44 };
const PR_U = { N: 0.85, L: 0.62, H: 0.27 };
const PR_C = { N: 0.85, L: 0.68, H: 0.5 };
const UI = { N: 0.85, R: 0.62 };
const CIA = { N: 0, L: 0.22, H: 0.56 };

export const CVSS_VECTOR_RE =
  /^CVSS:3\.1\/AV:[NALP]\/AC:[LH]\/PR:[NLH]\/UI:[NR]\/S:[UC]\/C:[NLH]\/I:[NLH]\/A:[NLH]$/;

export function parseCvssVector(vector) {
  if (typeof vector !== "string" || !CVSS_VECTOR_RE.test(vector.trim()))
    throw new Error(`Invalid CVSS v3.1 base vector: ${vector}`);
  const parts = {};
  for (const segment of vector.trim().split("/").slice(1)) {
    const [key, value] = segment.split(":");
    parts[key] = value;
  }
  return parts; // { AV, AC, PR, UI, S, C, I, A }
}

// FIRST round_up: smallest 1-decimal value >= input, computed at
// 5-decimal precision so float noise cannot bump a score.
export function cvssRoundUp(input) {
  const intInput = Math.round(input * 100000);
  if (intInput % 10000 === 0) return intInput / 100000;
  return (Math.floor(intInput / 10000) + 1) / 10;
}

export function severityBand(score) {
  if (score <= 0) return "None";
  if (score < 4) return "Low";
  if (score < 7) return "Medium";
  if (score < 9) return "High";
  return "Critical";
}

export function cvssBaseScore(vector) {
  const m = parseCvssVector(vector);
  const scopeChanged = m.S === "C";
  const pr = (scopeChanged ? PR_C : PR_U)[m.PR];
  const iscBase = 1 - (1 - CIA[m.C]) * (1 - CIA[m.I]) * (1 - CIA[m.A]);
  const isc = scopeChanged ? Math.min(iscBase, 0.915) : iscBase;
  const impact = scopeChanged
    ? 7.52 * (isc - 0.029) - 3.25 * Math.pow(Math.max(isc - 0.02, 0), 15)
    : 6.42 * isc;
  if (impact <= 0) return { vector: vector.trim(), score: 0, severityBand: "None" };
  const exploitability = 8.22 * AV[m.AV] * AC[m.AC] * pr * UI[m.UI];
  const raw = scopeChanged
    ? Math.min(1.08 * (impact + exploitability), 10)
    : Math.min(impact + exploitability, 10);
  const score = cvssRoundUp(raw);
  return { vector: vector.trim(), score, severityBand: severityBand(score) };
}

// Default vectors per checkId. Rationale states the assumptions so a
// reader can disagree with the vector without doubting the arithmetic.
// Hygiene-only checks score 0.0 on purpose: a missing header is
// defence-in-depth, not a directly exploitable impact.
const V = (vector, rationale) => ({ vector: `CVSS:3.1/${vector}`, rationale });
const NONE_HYGIENE = V("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
  "Hygiene/defence-in-depth signal with no direct exploitable impact by itself; scored 0.0 rather than inflating it.");

export const CVSS_DEFAULTS = {
  "hdr.hsts.missing": V("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    "Downgrade/MITM needs a network position and a victim visit; partial read/modify of that session."),
  "hdr.hsts.short": V("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    "Same downgrade window as missing HSTS, only shorter."),
  "hdr.csp.missing": V("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    "No CSP removes an XSS mitigation layer; still requires a separate injection sink and victim interaction."),
  "hdr.csp.unsafe-inline": V("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "Inline scripts allowed: if an XSS sink exists it executes in the victim's browser context (scope change)."),
  "hdr.csp.unsafe-inline-ignored": NONE_HYGIENE,
  "hdr.csp.unsafe-eval": V("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    "eval() permitted weakens XSS defence; needs an injection sink plus victim interaction."),
  "hdr.csp.wildcard": V("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    "Wildcard script sources widen where injected script may load from; sink + victim still required."),
  "hdr.xcto.missing": NONE_HYGIENE,
  "hdr.frame.missing": V("AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    "Clickjacking: victim must visit the framing page and click; integrity impact only."),
  "hdr.referrer.missing": NONE_HYGIENE,
  "hdr.permissions.missing": NONE_HYGIENE,
  "hdr.server.version": NONE_HYGIENE,
  "hdr.poweredby": NONE_HYGIENE,
  "cookie.secure.missing": V("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "Session cookie can leak over plaintext HTTP to a network-position attacker; full session confidentiality loss if captured."),
  "cookie.httponly.missing": V("AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
    "Script-readable session cookie: exploitable once any XSS exists, with victim interaction."),
  "cookie.samesite.missing": V("AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    "Cross-site request riding (CSRF surface); modern browsers default to Lax, so impact is partial integrity."),
  "cors.reflected-credentials": V("AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
    "Any site can make credentialed requests as the victim and read/write responses; victim visit required."),
  "cors.reflected": V("AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
    "Any site can read cross-origin responses (non-credentialed); victim visit required."),
  "cors.wildcard-credentials": V("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    "Browsers reject wildcard+credentials, so this is a misconfiguration signal, not a working exploit."),
  "secret.pattern": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "If the masked pattern is a genuine credential, anyone can extract it from page source and abuse its scope; availability depends on the credential, so not scored."),
  "secret.google-client-key": NONE_HYGIENE,
  "mixed-content": V("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    "Plaintext subresources can be tampered with by a network attacker; victim visit required."),
  "transport.http": V("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "All traffic readable/modifiable in transit by a network-position attacker."),
  "tls.invalid": V("AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
    "Broken certificate validation trains click-through and enables MITM; attacker position + victim interaction required."),
  "tls.expiring": NONE_HYGIENE,
  "tls.old-protocol": V("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "Deprecated TLS version with known weaknesses; exploitation is complex and partial."),
  "dns.spf.missing": V("AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "Easier email spoofing of the domain; impact lands on recipients (scope change), needs victim interaction."),
  "dns.dmarc.missing": V("AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "No receiver policy for spoofed mail; impact lands on recipients, needs victim interaction."),
  "dns.dmarc.none": V("AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "Monitor-only DMARC does not quarantine spoofed mail; same recipient-side impact."),
  "dns.caa.missing": NONE_HYGIENE,
  "dns.dkim.not-found": V("AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "No DKIM found at common selectors weakens mail authentication; recipient-side spoofing impact."),
  "dns.dkim.weak-key": V("AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "Short DKIM key is factorable with effort, enabling signed spoofed mail; recipient-side impact."),
  "dns.subdomain-takeover.candidate": V("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "If the dangling target is claimable, an attacker serves content on a trusted subdomain (phishing/cookie scope); candidate until manually verified."),
  "disclosure.securitytxt.missing": NONE_HYGIENE,
  "domain.new": NONE_HYGIENE,
  "lib.vulnerable-version": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "Placeholder for a version-string CVE match only; the advisory's own CVSS supersedes this, and backports may already be patched."),
  "js.sourcemap.exposed": V("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "Fetchable source map discloses original source/comments to anyone; confidentiality only."),
  "js.debug-leftovers": V("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "Debug/console leftovers may leak internal detail; partial confidentiality, complex to turn into impact."),
  "api.graphql.detected": NONE_HYGIENE,
  "tier2.xss.reflected": V("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "Reflected XSS canary proven unescaped; script would run in the victim's browser on the target origin (scope change)."),
  "tier2.sqli.differential": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "Differential responses suggest injectable SQL; if exploitable, database read/write. Probable, not extracted — availability not scored."),
  "tier2.open-redirect": V("AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    "Attacker-chosen redirect from a trusted URL; phishing integrity impact, victim click required."),
  "tier2.exposed-file": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "Sensitive file served to anyone (signature-proven, contents never stored); confidentiality impact depends on contents."),
  "tier2.dirlist": V("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "Directory listing discloses file inventory (backups/configs may follow); partial confidentiality."),
  "tier2.verbose-error": V("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "Stack traces disclose versions/paths/query structure; partial confidentiality aiding further attacks."),
  "tier2.idor.differential": V("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "A low-privilege test account read another account's object; full confidentiality of that object class."),
  "tier2.graphql.introspection": V("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "Schema enumeration (types/fields/mutations) aids targeted authorization attacks; partial confidentiality."),
  "tier2.graphql.batching": V("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
    "Array batching proven (5 operations executed from one HTTP request); per-request rate/cost limits are bypassable, partial availability impact."),
  "tier2.graphql.field-suggestions": V("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "\"Did you mean\" suggestions proven to leak schema field names despite introspection posture; partial confidentiality aiding targeted attacks."),
  "tier2.graphql.depth-limit": V("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
    "Depth-10 nested query accepted with no depth/complexity rejection observed; deeper nesting may force exponential resolver work. Probable — no exhaustion was attempted."),
  "tier2.graphql.alias-amplification": V("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
    "50 aliases executed in one query with no alias/complexity cap observed; resolver work multiplies per request, partial availability impact."),
  "tier2.graphql.get-mutation": V("AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    "Mutation root proven reachable over GET (harmless __typename only); real mutations over GET are CSRF-able via a plain cross-site link, integrity impact with victim interaction."),
  "tier2.graphql.authz-field": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "User-designated sensitive field proven to return data unauthenticated (value never recorded); full confidentiality of that field for anyone, no account needed."),
  "tier2.cors.deep": V("AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
    "Deep probe confirmed attacker-origin reflection; credentialed cross-origin read/write as the victim."),
  "tier2.rate-limit.absent": V("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
    "No throttling observed on a sensitive path; enables credential stuffing/scraping pressure, partial availability."),
  "tier2.xss.stored": V("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "Stored XSS canary proven unescaped on re-fetch; script would run for every viewer in the target origin (scope change)."),
  "dom.xss.candidate": V("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "Static DOM source->sink flow; if reachable, script runs in the victim's browser on the target origin. Candidate until verified in a browser."),
  "tier2.dom.xss.confirmed": V("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "Canary hook actually executed in headless Chrome on the target origin (runner-side proof); victim interaction is opening the crafted URL."),
  "tier2.dom.xss.probable": V("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "Canary marker reached the DOM through an HTML sink in a real browser but handler execution was not observed (CSP/sanitizer may block it); same vector, confidence carries the uncertainty."),
  "auth.cookie.domain-scope": V("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    "Parent-domain session cookie: a sibling subdomain can fixate/leak it; needs a hostile subdomain plus victim interaction."),
  "auth.cookie.path-scope": NONE_HYGIENE,
  "auth.logout.not-invalidated": V("AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
    "Session remains valid after logout; anyone holding the token (shared device, leaked cookie) keeps full session access."),
  "auth.reset-token.weak-pattern": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "Predictable reset-token pattern in the sample; if the generator is that weak, account takeover without mailbox access."),
  "tier2.api.type-confusion": V("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
    "Wrong-type input crashes the handler (5xx); partial availability / error-oracle impact unless it reaches deeper logic."),
  "tier2.api.mass-assignment": V("AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
    "Unknown fields bound wholesale (harmless probe field echoed); privileged-field impact depends on the model, hence partial C/I."),
  "tier2.api.method-tampering": V("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "Dangerous methods advertised on a read endpoint (OPTIONS Allow); exploitation depends on per-method auth, complex."),
  "auth.csrf.login-missing": V("AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    "Login CSRF: victim browser forced into an attacker-controlled account; integrity impact, victim visit required."),
  "auth.csrf.state-changing-form": V("AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    "State-changing form without anti-CSRF token (candidate; SameSite posture in evidence decides practical reachability); forged action integrity impact."),
  "auth.csrf.token-weak": V("AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
    "Weak/predictable CSRF token pattern in one sample; exploitation needs token derivation plus victim interaction."),
  "auth.session.fixation": V("AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
    "Session id unchanged across login; an attacker who plants the id can ride the authenticated session (full account C/I) once the victim logs in."),
  "auth.session.long-lived": V("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "Long session lifetime widens the stolen-token window; capture still needs a separate leak/theft step."),
  "auth.session.cookie-flags": V("AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
    "Post-login session cookie flag gaps (HttpOnly/Secure/SameSite) ease theft or riding of the authenticated session."),
  "tier2.ssrf.blind": V("AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
    "Server fetched an attacker-supplied URL (canary hit proven); internal-service reach depends on egress controls (scope change)."),
  "workflow.step-skip": V("AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
    "Final workflow step proven reachable in a fresh session without prior steps; completion/approval integrity is fully bypassable by a low-privilege user."),
  "workflow.step-replay": V("AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
    "Consumed step (coupon/token shape) proven accepted twice in one session; repeated-benefit integrity impact depends on what the step grants."),
  "workflow.price-tamper": V("AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
    "Tampered client price/quantity proven accepted through the flow; order/payment integrity is attacker-controlled."),
  "workflow.order-inversion": V("AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
    "Final step proven to succeed before the penultimate step; workflow ordering guarantees (pay/verify before confirm) do not hold."),
  "tier2.race.condition": V("AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N",
    "Parallel identical requests proven to succeed beyond the stated single-use/limit ceiling (CWE-362); timing complexity is high, but a won race grants the resource repeatedly (integrity)."),
  "tier2.upload.dangerous-extension": V("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    "Dangerous filename shapes (double extension/null-byte) accepted and served inline with harmless marker content (CWE-434); on stacks routing by inner extension this is the unrestricted-upload path to RCE, hence full C/I/A if genuine."),
  "tier2.upload.svg-inline": V("AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
    "Uploaded SVG served inline from the trusted origin (CWE-434 stored-XSS shape); script in a real SVG executes in a victim's browser on direct view (scope change, victim interaction)."),
  "tier2.upload.content-sniffing": V("AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
    "Uploaded plain-text canary served as HTML/executable type inline (CWE-434 content-type confusion); stored-XSS precursor needing a victim view."),
  "tier2.upload.predictable-path": V("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "Uploads keep client-chosen predictable names (CWE-434); other users' files are guessable/enumerable, partial confidentiality."),
  "tier2.upload.directory-listing": V("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "Upload directory autoindex lists every stored file (CWE-548); inventory disclosure of other users' uploads."),
  "tier2.ssti.canary": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "Template arithmetic in user input proven evaluated (CWE-1336); SSTI commonly escalates to RCE/data disclosure via template object access, hence full C/I/A if genuine."),
  "tier2.xxe.entity-expansion": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L",
    "Internal XML entity proven expanded (CWE-611, DTD processing enabled); file disclosure/SSRF reachability unproven, availability via expansion shapes."),
  "tier2.xxe.external-entity": V("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:L",
    "External XML entity proven to fetch an attacker URL (canary hit, CWE-611); internal-service/file reach depends on parser egress (scope change)."),
  "tier2.cache.poisoning": V("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:H/A:N",
    "Unkeyed-header canary proven reflected and served from cache to a later unauthenticated request under an isolated cache key (CWE-444); poisoning a shared entry affects other users (scope change, victim visit)."),
  "tier2.cache.unkeyed-header": V("AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "Unkeyed header reflected but cache storage unproven (CWE-444 precondition); exploitation needs a shared cache storing it under a shared key."),
  "tier2.cache.authenticated-cached": V("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "Authenticated-looking response shared-cacheable or without Cache-Control (CWE-525); cross-user disclosure needs a shared cache to store and re-serve it."),
  "tier2.ws.cswsh": V("AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
    "Cross-origin WebSocket handshake carrying victim auth accepted (CWE-352 CSWSH); a malicious site can read/write the authenticated socket in the victim browser (scope change)."),
  "tier2.ws.origin-validation": V("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "WebSocket handshake accepts cross-origin connections (CWE-1385); authenticated CSWSH reachability unproven without auth in the probe."),
  "tier2.ws.unauthenticated": V("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "Auth-expected WebSocket endpoint accepts unauthenticated handshakes (CWE-862); realtime data/action reach depends on socket handlers."),
  "tier2.ws.echo": V("AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "Arbitrary unauthenticated message echoed verbatim (CWE-79 shape); broadcast/rendering to other clients unproven, hence candidate-grade complexity."),
  "tier2.traversal.lfi": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "Traversal payload proven to return public-file/marker content outside the intended path (CWE-22); sensitive-file reach unproven by design, full confidentiality if genuine."),
  "tier2.injection.nosql": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "NoSQL operator differential/success shape (CWE-943); query-logic bypass can expose/modify data."),
  "tier2.injection.command": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "Echo marker proven rendered by command canary (CWE-78); shell reach commonly means full compromise."),
  "tier2.injection.ldap": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    "LDAP filter error differential (CWE-90); directory query manipulation/auth bypass shape."),
  "tier2.injection.xpath": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    "XPath error differential (CWE-643); XML query manipulation/data exposure shape."),
  "tier2.host-header.reflection": V("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:H/A:N",
    "Attacker host reflected into generated links (CWE-644); poisoned links affect victims (scope change)."),
  "tier2.host-header.reset-link": V("AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
    "Reset link built from attacker host (CWE-644); token leakage to attacker domain enables takeover."),
  "tier2.cache.deception": V("AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N",
    "Authenticated body served cacheably under static suffix (CWE-525); shared cache may serve it to others."),
  "tier2.oauth.redirect-uri": V("AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
    "Canary redirect_uri accepted (CWE-601); codes/tokens deliverable to attacker site with victim interaction."),
  "tier2.oauth.hardening": V("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    "Missing state/PKCE or implicit flow shape (CWE-352); server enforcement unproven, candidate-grade."),
  "tier2.oauth.discovery": V("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "Discovery advertises plain PKCE/password grant (CWE-327); advertised support is not proof of use."),
  "tier2.reset.token-entropy": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "Reset token sample predictable (CWE-337); guessing enables account takeover."),
  "tier2.reset.token-reuse": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "Reset check accepts canary repeatedly (CWE-640); reuse/no-expiry extends takeover window."),
  "tier2.mass-assignment": V("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    "Role/isAdmin canary reflected on bind (CWE-915); privilege-field setting by low-privilege user."),
  "tier2.excessive-data": V("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "Sensitive field names in API response (CWE-213); values unrecorded, candidate until confirmed real."),
  "tier2.bfla.unauthenticated": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "Designated privileged endpoint answers unauthenticated (CWE-862); function-level authorization missing."),
  "tier2.prototype-pollution": V("AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:H/A:L",
    "Canary __proto__ key read back (CWE-1321); prototype pollution alters app-wide defaults (scope change)."),
  "tier2.prototype-pollution.sink": V("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "Static deep-merge sink pattern (CWE-1321); reachability unproven, candidate-grade."),
  "tier2.hpp": V("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    "Duplicate-parameter differential (CWE-235); impact needs parser disagreement downstream."),
  "tier2.deserialization.format": V("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "Native serialization signature in client data (CWE-502 precondition); unsafe sink unproven."),
  "tier2.sri.missing": V("AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:H/A:N",
    "Third-party script without SRI (CWE-353); CDN compromise injects JS into victim pages."),
  "tier2.clickjacking.frame-ancestors": V("AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N",
    "Frame-ancestors wildcard/broad or obsolete ALLOW-FROM (CWE-1021); victim click required."),
  "tier2.rate-limit.sensitive": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "No throttle signal within capped invalid attempts (CWE-307); credential stuffing shape, candidate."),
  "tier2.authz.horizontal": V("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "Authorization matrix proved cross-account owner-like object read (CWE-639); authenticated attacker reads other users' objects."),
  "tier2.authz.vertical": V("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "Authorization matrix proved unauthenticated owner-like read or admin-shaped reachability (CWE-862); missing authorization on object/function."),
};

// CVSS for one finding: { vector, score, severityBand, rationale }.
// Unknown checkIds (e.g. nuclei.<template>) get a conservative generic
// vector, clearly labelled — never a silent severity copy.
export function cvssForFinding(finding) {
  const checkId = finding?.checkId || "";
  const known = CVSS_DEFAULTS[checkId];
  if (known) return { ...cvssBaseScore(known.vector), rationale: known.rationale };
  const generic = checkId.startsWith("nuclei.")
    ? V("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Curated Nuclei candidate: template-specific impact is not scored here; generic partial-confidentiality placeholder until manually verified.")
    : V("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "No per-check CVSS default for this rule yet; conservative generic vector (complex, victim interaction, partial confidentiality).");
  return { ...cvssBaseScore(generic.vector), rationale: generic.rationale };
}

export function attachCvss(findings) {
  return (findings || []).map((f) => (f.cvss ? f : { ...f, cvss: cvssForFinding(f) }));
}
