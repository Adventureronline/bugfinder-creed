import { test } from "node:test";
import assert from "node:assert/strict";
import { validateTargetUrl, isPrivateIp, registrableDomain } from "../lib/policy.js";
import { checkHeaders, checkCookies, checkCors, checkSecrets, fingerprint, detectJsLibraries, extractSurface, parseCsp, cspScriptPolicy, headerInventory, cookieInventory, dnsInventory, parseSecurityTxt, truncate, orderTlsSans, sanMatchesHost, restrictedSensitiveFeatures } from "../lib/checks.js";
import { diffFindings, buildScanDiff } from "../lib/diff.js";
import { toSarif } from "../lib/sarif.js";
import { isValidScanId } from "../lib/store.js";
import { decideScope, validateVerifyHost, isSensitiveHost } from "../lib/scope.js";
import { generateToken, hashToken, tokenMatchesHash, extractTokenCandidates, effectiveStatus, pendingExpiresAt, verifiedExpiresAt, PENDING_TTL_MS, VERIFIED_TTL_MS } from "../lib/verify.js";

const H = (obj) => new Headers(obj);

test("SSRF: private/reserved IPs blocked", () => {
  for (const ip of ["127.0.0.1","10.0.0.5","172.16.1.1","192.168.1.1","169.254.169.254","0.0.0.0","::1","fe80::1","fd00:ec2::254","::ffff:127.0.0.1","224.0.0.1"])
    assert.equal(isPrivateIp(ip), true, ip);
  for (const ip of ["8.8.8.8","1.1.1.1","2606:4700:4700::1111"]) assert.equal(isPrivateIp(ip), false, ip);
});

test("URL policy: credentials, schemes, ports, internal hosts rejected", () => {
  for (const bad of ["https://user:pass@example.com","ftp://example.com","https://example.com:8080","https://localhost","https://foo.local","https://127.0.0.1","https://2130706433","https://metadata.google.internal"])
    assert.equal(validateTargetUrl(bad).ok, false, bad);
  assert.equal(validateTargetUrl("example.com").ok, true);
  assert.equal(validateTargetUrl("https://sub.example.co.uk/path?q=1#frag").ok, true);
});

test("registrable domain", () => {
  assert.equal(registrableDomain("www.example.com"), "example.com");
  assert.equal(registrableDomain("a.b.example.co.uk"), "example.co.uk");
});

test("headers: hardened response yields no findings", () => {
  const { findings } = checkHeaders(H({
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
    "x-content-type-options": "nosniff", "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=()",
  }), "https://example.com", true);
  assert.equal(findings.length, 0);
});

test("headers: bare response flags HSTS/CSP/framing", () => {
  const { findings } = checkHeaders(H({}), "https://example.com", true);
  const ids = findings.map((f) => f.checkId);
  assert.ok(ids.includes("hdr.hsts.missing") && ids.includes("hdr.csp.missing") && ids.includes("hdr.frame.missing"));
  assert.ok(findings.every((f) => f.confidence === "informational"));
});

test("CSP unsafe-inline is probable, not confirmed", () => {
  const { findings } = checkHeaders(H({ "content-security-policy": "script-src 'unsafe-inline'" }), "https://example.com", true);
  const f = findings.find((x) => x.checkId === "hdr.csp.unsafe-inline");
  assert.equal(f.confidence, "probable");
});

test("cookies: session cookie without flags flagged; hardened cookie clean", () => {
  const bad = checkCookies(["sessionid=abc; Path=/"], "https://example.com", true);
  assert.ok(bad.findings.length >= 2);
  const good = checkCookies(["sessionid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"], "https://example.com", true);
  assert.equal(good.findings.length, 0);
});

test("CORS: reflected origin + credentials is confirmed high", () => {
  const { findings } = checkCors(H({ "access-control-allow-origin": "https://bugfinder-creed-probe.example", "access-control-allow-credentials": "true" }), "https://example.com");
  assert.equal(findings[0].confidence, "confirmed");
  assert.equal(findings[0].severity, "high");
  const clean = checkCors(H({}), "https://example.com");
  assert.equal(clean.findings.length, 0);
});

test("secrets: pattern masked, never raw", () => {
  const { findings } = checkSecrets('key = "AKIAIOSFODNN7EXAMPLE"', "https://example.com");
  assert.equal(findings.length, 1);
  assert.ok(!findings[0].evidence.includes("IOSFODNN7EXAMPLE"));
});

test("fingerprint + library version detection", () => {
  const body = '<script src="/jquery-3.4.1.min.js"></script><div id="__next"></div><link href="/_next/static/x.css">';
  const tech = fingerprint(H({ "x-powered-by": "Next.js" }), body).map((t) => t.name);
  assert.ok(tech.includes("Next.js") && tech.includes("jQuery"));
  const libs = detectJsLibraries(body);
  assert.deepEqual(libs[0], { package: "jquery", ecosystem: "npm", version: "3.4.1", evidence: "jquery-3.4.1" });
});

test("finding fingerprints are stable", async () => {
  const { finding } = await import("../lib/checks.js");
  const a = finding({ checkId: "x", title: "t", cwe: "CWE-1", severity: "low", confidence: "probable", url: "https://e.com", evidence: "ev", impact: "i", remediation: "r" });
  const b = finding({ checkId: "x", title: "t", cwe: "CWE-1", severity: "low", confidence: "probable", url: "https://e.com", evidence: "ev", impact: "i", remediation: "r" });
  assert.equal(a.fingerprint, b.fingerprint);
});

test("finding IDs are stateless (concurrent scans cannot collide)", async () => {
  const { finding } = await import("../lib/checks.js");
  const mk = (ev) => finding({ checkId: "x", title: "t", cwe: "CWE-1", severity: "low", confidence: "probable", url: "https://e.com", evidence: ev, impact: "i", remediation: "r" });
  assert.equal(mk("ev").id, mk("ev").id);
  assert.notEqual(mk("ev").id, mk("other").id);
});

test("body reader caps at the byte budget instead of downloading all", async () => {
  const { readBodyCapped } = await import("../lib/scan.js");
  const big = new Response(new Uint8Array(5_000_000).fill(97));
  const { buf, truncated } = await readBodyCapped(big, 2_000_000);
  assert.equal(buf.length, 2_000_000);
  assert.equal(truncated, true);
  const small = await readBodyCapped(new Response("hello"), 2_000_000);
  assert.equal(small.buf.toString(), "hello");
  assert.equal(small.truncated, false);
});

const GOOGLE_KEY = "AIza" + "A".repeat(35);

test("secrets: YouTube Innertube client key downgraded to informational", () => {
  const body = `ytcfg.set({"INNERTUBE_API_KEY":"${GOOGLE_KEY}","INNERTUBE_CONTEXT":{}}); var k="${GOOGLE_KEY}";`;
  const { findings } = checkSecrets(body, "https://www.youtube.com/");
  assert.equal(findings.length, 1);
  assert.equal(findings[0].checkId, "secret.google-client-key");
  assert.equal(findings[0].severity, "info");
  assert.equal(findings[0].confidence, "informational");
  assert.ok(findings[0].evidence.includes("INNERTUBE_API_KEY"));
  assert.ok(!findings[0].evidence.includes(GOOGLE_KEY));
  assert.ok(!/revoke/i.test(findings[0].remediation.split(".")[0]));
});

test("secrets: repeated Google key without context is client-key informational; secret context stays high", () => {
  const repeated = checkSecrets(Array(5).fill(`"${GOOGLE_KEY}"`).join(","), "https://example.com");
  assert.equal(repeated.findings[0].severity, "info");
  const secretCtx = checkSecrets(`{"server_secret_key":"${GOOGLE_KEY}"}`, "https://example.com");
  assert.equal(secretCtx.findings[0].severity, "high");
  const single = checkSecrets(`"${GOOGLE_KEY}"`, "https://example.com");
  assert.equal(single.findings[0].severity, "high");
});

test("secrets: genuinely dangerous patterns stay high", () => {
  const body = `-----BEGIN PRIVATE KEY----- sk_live_${"a".repeat(24)} ghp_${"b".repeat(36)} aws_secret_access_key = "${"c".repeat(40)}"`;
  const { findings } = checkSecrets(body, "https://example.com");
  assert.ok(findings.length >= 4);
  assert.ok(findings.every((f) => f.severity === "high" && f.confidence === "probable"));
});

test("CSP: nonce + strict-dynamic makes unsafe-inline informational, unsafe-eval separate low", () => {
  const csp = "script-src 'unsafe-inline' 'unsafe-eval' 'nonce-abc123' 'strict-dynamic' https:; object-src 'none'; require-trusted-types-for 'script'";
  const { findings, negatives } = checkHeaders(H({ "content-security-policy": csp }), "https://www.youtube.com/", true);
  const ignored = findings.find((f) => f.checkId === "hdr.csp.unsafe-inline-ignored");
  assert.ok(ignored && ignored.severity === "info" && ignored.confidence === "informational");
  assert.ok(!findings.some((f) => f.checkId === "hdr.csp.unsafe-inline"));
  const evalF = findings.find((f) => f.checkId === "hdr.csp.unsafe-eval");
  assert.ok(evalF && evalF.severity === "low");
  assert.ok(negatives.some((n) => n.includes("strict-dynamic") && n.includes("Trusted Types")));
});

test("CSP: true unsafe-inline (no nonce/hash/strict-dynamic) stays medium probable", () => {
  const { findings } = checkHeaders(H({ "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'" }), "https://example.com", true);
  const f = findings.find((x) => x.checkId === "hdr.csp.unsafe-inline");
  assert.ok(f && f.severity === "medium" && f.confidence === "probable");
  assert.deepEqual(parseCsp("script-src 'self' https:; object-src 'none'")["object-src"], ["'none'"]);
});

test("fingerprint: YouTube/Google stack detected with evidence", () => {
  const body = `<script>var ytInitialData={}; ytcfg.set({"INNERTUBE_API_KEY":"x"});</script>
    <script src="https://www.googletagmanager.com/gtm.js?id=GTM-ABC123"></script>
    <link href="https://fonts.googleapis.com/css2?family=Roboto">
    <div class="g-recaptcha"></div><script src="https://www.google.com/recaptcha/api.js"></script>`;
  const tech = fingerprint(H({ server: "gws" }), body);
  const names = tech.map((t) => t.name);
  for (const expected of ["YouTube (Innertube)", "Google Web Server (gws)", "Google Tag Manager", "Google Fonts", "reCAPTCHA"])
    assert.ok(names.includes(expected), expected);
  assert.ok(tech.every((t) => t.evidence && t.evidence.length > 3));
});

test("fingerprint: CDN/hosting/framework signatures", () => {
  const cases = [
    [H({ "x-amz-cf-id": "abc", via: "1.1 x.cloudfront.net" }), "", "CloudFront"],
    [H({ server: "AkamaiGHost" }), "", "Akamai"],
    [H({ "x-served-by": "cache-iad1" }), "", "Fastly"],
    [H({ "x-vercel-id": "iad1::x" }), "", "Vercel"],
    [H({ "x-nf-request-id": "x" }), "", "Netlify"],
    [H({ server: "GitHub.com" }), "", "GitHub Pages"],
    [H({ server: "Microsoft-IIS/10.0" }), "<input name=__VIEWSTATE>", "ASP.NET"],
    [H({ "x-powered-by": "Express" }), "", "Express"],
    [H({}), '<a href="https://static.wixstatic.com/x.js">', "Wix"],
    [H({}), '<div data-wf-page="1">', "Webflow"],
  ];
  for (const [headers, body, expected] of cases)
    assert.ok(fingerprint(headers, body).map((t) => t.name).includes(expected), expected);
});

test("surface: youtubei endpoints, external hosts, internal paths, key redaction", () => {
  const body = `
    <script src="https://www.youtube.com/s/player/abc/base.js"></script>
    <script src="https://i.ytimg.com/vi/x/hq.jpg"></script>
    <img src="https://i.ytimg.com/vi/y/hq.jpg">
    <script>fetch("/youtubei/v1/search?key=${GOOGLE_KEY}"); axios.post("https://www.youtube.com/youtubei/v1/browse");
    var u="/api/v1/videos"; var g="/graphql";</script>
    <a href="/watch?v=abc">w</a><a href="/feed/subscriptions">s</a><a href="/watch?v=def">w2</a>
    <form action="/results"></form>`;
  const s = extractSurface(body, "https://www.youtube.com/");
  assert.ok(s.endpoints.some((e) => e.startsWith("/youtubei/v1/search")), JSON.stringify(s.endpoints));
  assert.ok(s.endpoints.some((e) => e.includes("/youtubei/v1/browse")));
  assert.ok(s.endpoints.includes("/api/v1/videos") && s.endpoints.includes("/graphql"));
  assert.ok(!JSON.stringify(s).includes(GOOGLE_KEY), "key value must be redacted");
  const ytimg = s.externalHosts.find((h) => h.host === "i.ytimg.com");
  assert.ok(ytimg && ytimg.kind === "third-party" && ytimg.count === 2);
  assert.ok(s.internalPaths.includes("/watch") && s.internalPaths.includes("/feed/subscriptions"));
  assert.equal(s.formCount, 1);
  assert.deepEqual(s.formActions, ["/results"]);
});

test("inventories: headers, cookies (masked), DNS shaping, security.txt parsing", () => {
  const inv = headerInventory(H({ server: "gws", "strict-transport-security": "max-age=31536000", "x-custom": "ignored" }));
  assert.deepEqual(inv.map((h) => h.name), ["strict-transport-security", "server"]);
  const cookies = cookieInventory(["SID=supersecretvalue; Domain=.youtube.com; Path=/; Secure; HttpOnly; SameSite=None", "PREF=abc; Path=/"]);
  assert.equal(cookies[0].name, "SID");
  assert.equal(cookies[0].valueLength, "supersecretvalue".length);
  assert.ok(cookies[0].secure && cookies[0].httpOnly && cookies[0].sameSite === "None" && cookies[0].domain === ".youtube.com");
  assert.ok(!JSON.stringify(cookies).includes("supersecretvalue"));
  const dns = dnsInventory({ A: ["1.2.3.4", "1.2.3.4"], TXT: ["v=spf1 include:_spf.google.com ~all", "google-site-verification=x"], DMARC: ["v=DMARC1; p=reject;"], CAA: ['0 issue "pki.goog"'], MX: ["10 smtp.google.com."] });
  assert.deepEqual(dns.a, ["1.2.3.4"]);
  assert.ok(dns.spf.startsWith("v=spf1") && dns.dmarc.includes("p=reject") && dns.caa.length === 1);
  const st = parseSecurityTxt("Contact: mailto:security@example.com\nExpires: 2027-01-01T00:00:00.000Z\nPolicy: https://example.com/policy\n");
  assert.deepEqual(st.contact, ["mailto:security@example.com"]);
  assert.equal(st.expires, "2027-01-01T00:00:00.000Z");
  assert.equal(parseSecurityTxt("no fields here"), null);
});

test("TLS SANs: scanned-host matches first, wildcard rules, showing X of Y basis", () => {
  const sans = ["*.google.com", "google.com", "*.youtube.com", "youtube.com", "www.youtube.com", "a.b.youtube.com"];
  const ordered = orderTlsSans(sans, "www.youtube.com");
  assert.equal(ordered[0], "www.youtube.com");
  assert.equal(ordered[1], "*.youtube.com");
  assert.deepEqual(ordered.slice(2), ["*.google.com", "google.com", "youtube.com", "a.b.youtube.com"]);
  assert.equal(sanMatchesHost(sans, "www.youtube.com"), true);
  assert.equal(sanMatchesHost(["*.youtube.com"], "youtube.com"), false); // wildcard does not cover apex
  assert.equal(sanMatchesHost(["*.youtube.com"], "a.b.youtube.com"), false); // nor two labels
  assert.equal(sanMatchesHost(["*.google.com"], "www.youtube.com"), false);
  assert.equal(orderTlsSans(sans, "youtube.com")[0], "youtube.com");
});

test("CSP: comma-merged dual policies counted across both headers", () => {
  // Headers API joins two CSP headers with ", " (YouTube-style).
  const merged = "require-trusted-types-for 'script'; base-uri 'self'; object-src 'none', script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline'; report-uri https://csp.withgoogle.com/csp/youtube_main/strict";
  const pol = cspScriptPolicy(merged);
  assert.equal(pol.policyCount, 2);
  assert.equal(pol.directiveCount, 5);
  assert.deepEqual(Object.keys(pol.directives).sort(), ["base-uri", "object-src", "report-uri", "require-trusted-types-for", "script-src"]);
  assert.ok(pol.hasNonceOrHash && pol.hasStrictDynamic && pol.trustedTypes);
  const { findings, negatives } = checkHeaders(H({ "content-security-policy": merged }), "https://www.youtube.com/", true);
  assert.ok(negatives.some((n) => n.includes("5 directives across 2 policies")), negatives.join(" | "));
  assert.ok(!findings.some((f) => f.checkId === "hdr.csp.unsafe-inline"));
  // Single policy unchanged.
  assert.equal(cspScriptPolicy("default-src 'self'; object-src 'none'").directiveCount, 2);
  assert.equal(cspScriptPolicy("default-src 'self'; object-src 'none'").policyCount, 1);
});

test("truncation always ends with ellipsis (header/DNS values)", () => {
  assert.equal(truncate("short", 240), "short");
  const caa = '0 issue "pki.goog" ' + "x".repeat(300);
  const cut = truncate(caa, 160);
  assert.ok(cut.endsWith("…") && cut.length === 161);
  const inv = headerInventory(H({ "content-security-policy": "script-src " + "'self' ".repeat(100) }));
  assert.ok(inv[0].value.endsWith("…") && inv[0].truncated === true);
  const short = headerInventory(H({ server: "gws" }));
  assert.equal(short[0].value, "gws");
  assert.equal(short[0].truncated, false);
});

test("CT subdomains: apex excluded from list and count", async () => {
  const { ctSubdomainNames } = await import("../lib/scan.js");
  const names = ctSubdomainNames(
    ["youtube.com", "www.youtube.com", "*.music.youtube.com", "music.youtube.com", "evil-youtube.com", "youtube.com.evil.com", "WWW.YouTube.COM."],
    "youtube.com");
  assert.deepEqual(names, ["music.youtube.com", "www.youtube.com"]);
});

test("surface: same registrable domain is same-site, not third-party", () => {
  const body = `
    <script src="https://www.youtube.com/s/base.js"></script>
    <script src="https://m.youtube.com/s/mobile.js"></script>
    <img src="https://i.ytimg.com/vi/x.jpg">
    <link href="https://fonts.googleapis.com/css2">`;
  const s = extractSurface(body, "https://www.youtube.com/");
  const byHost = Object.fromEntries(s.externalHosts.map((h) => [h.host, h.kind]));
  assert.equal(byHost["www.youtube.com"], "same-host");
  assert.equal(byHost["m.youtube.com"], "same-site (first-party)");
  assert.equal(byHost["i.ytimg.com"], "third-party");
  assert.equal(byHost["fonts.googleapis.com"], "third-party");
  // ccSLD registrable domains too.
  const uk = extractSurface('<script src="https://cdn.example.co.uk/a.js"></script><script src="https://other.co.uk/b.js"></script>', "https://www.example.co.uk/");
  const ukKinds = Object.fromEntries(uk.externalHosts.map((h) => [h.host, h.kind]));
  assert.equal(ukKinds["cdn.example.co.uk"], "same-site (first-party)");
  assert.equal(ukKinds["other.co.uk"], "third-party");
});

test("surface: static assets are not API endpoints", () => {
  const body = `<script>
    fetch("https://payments.youtube.com/payments/v4/js/integrator.js");
    fetch("/api/v1/checkout.css");
    fetch("/youtubei/v1/browse");
    var u = "https://www.youtube.com/api/v1/videos";
    var v = "/graphql";
  </script>`;
  const s = extractSurface(body, "https://www.youtube.com/");
  assert.ok(!s.endpoints.some((e) => /\.js$|\.css$/.test(e)), JSON.stringify(s.endpoints));
  assert.ok(!s.endpoints.some((e) => e.includes("integrator")));
  assert.ok(s.endpoints.includes("/youtubei/v1/browse") && s.endpoints.includes("/graphql"));
});

test("Permissions-Policy: client-hints-only is not protective; sensitive restrictions named", () => {
  assert.deepEqual(restrictedSensitiveFeatures("ch-ua-arch=(), ch-ua-model=()"), []);
  assert.deepEqual(restrictedSensitiveFeatures("camera=(), microphone=(self), geolocation=*, payment=()"), ["camera", "microphone", "payment"]);
  const hintsOnly = checkHeaders(H({ "permissions-policy": "ch-ua-arch=(), ch-ua-bitness=(), ch-ua-full-version-list=()" }), "https://www.youtube.com/", true);
  assert.ok(hintsOnly.negatives.some((n) => n.includes("restricts no sensitive features") && n.includes("not counted as a protective header")), hintsOnly.negatives.join(" | "));
  assert.ok(!hintsOnly.negatives.some((n) => n.startsWith("Permissions-Policy present (")));
  const protective = checkHeaders(H({ "permissions-policy": "camera=(), microphone=(), geolocation=()" }), "https://example.com", true);
  assert.ok(protective.negatives.some((n) => n.includes("restricts sensitive features: camera, microphone, geolocation")));
});

test("surface: internal path total vs shown", () => {
  const links = Array.from({ length: 55 }, (_, i) => `<a href="/p${i}">x</a>`).join("");
  const s = extractSurface(links + '<a href="/p0">dup</a>', "https://example.com/");
  assert.equal(s.internalPathTotal, 55);
  assert.equal(s.internalPaths.length, 40);
  const small = extractSurface('<a href="/a">a</a><a href="/b">b</a>', "https://example.com/");
  assert.equal(small.internalPathTotal, 2);
  assert.equal(small.internalPaths.length, 2);
});

// --- Slice 2: diff, SARIF, scan-id validation ---
const F = (fp, severity = "low", confidence = "informational", checkId = "hdr.x", title = `Finding ${fp}`) =>
  ({ id: `F-${fp}`, fingerprint: fp, checkId, title, severity, confidence, cwe: "CWE-693", url: "https://example.com/", evidence: "ev", impact: "imp", remediation: "fix", bountyEligibility: "usually-out-of-scope" });

test("diff: new / fixed / still-open / changed by fingerprint", () => {
  const prev = [F("a"), F("b"), F("c", "medium", "probable")];
  const curr = [F("a"), F("c", "high", "probable"), F("d")];
  const d = diffFindings(prev, curr);
  assert.deepEqual(d.counts, { new: 1, fixed: 1, stillOpen: 1, changed: 1 });
  assert.equal(d.new[0].fingerprint, "d");
  assert.equal(d.fixed[0].fingerprint, "b");
  assert.equal(d.stillOpen[0].fingerprint, "a");
  assert.equal(d.changed[0].previousSeverity, "medium");
  assert.equal(d.changed[0].severity, "high");
});

test("diff: confidence-only change counts as changed, not still-open", () => {
  const d = diffFindings([F("a", "low", "informational")], [F("a", "low", "probable")]);
  assert.deepEqual(d.counts, { new: 0, fixed: 0, stillOpen: 0, changed: 1 });
});

test("diff: empty and first-scan cases", () => {
  assert.deepEqual(diffFindings([], []).counts, { new: 0, fixed: 0, stillOpen: 0, changed: 0 });
  assert.equal(diffFindings(null, [F("a")]).counts.new, 1);
  assert.equal(buildScanDiff(null, { findings: [F("a")] }), null);
  const d = buildScanDiff(
    { id: "prev", startedAt: "2026-12-01T00:00:00Z", findings: [F("a")], target: { host: "example.com" } },
    { findings: [], target: { host: "example.com" } });
  assert.equal(d.counts.fixed, 1);
  assert.match(d.note, /not observed/);
});

test("SARIF: structure, rules deduped by checkId, level mapping", () => {
  const report = {
    id: "abc123", tier: 1, rulesetVersion: "tier1-0.2.0", startedAt: "2026-12-22T00:00:00Z",
    target: { finalUrl: "https://example.com/" },
    findings: [
      F("a", "critical", "confirmed", "tls.invalid"),
      F("b", "high", "probable", "tls.invalid"),
      F("c", "medium", "candidate", "lib.vulnerable-version"),
      F("d", "low", "informational", "hdr.hsts.missing"),
      F("e", "info", "informational", "dns.caa.missing"),
    ],
  };
  const sarif = toSarif(report);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs.length, 1);
  const run = sarif.runs[0];
  assert.equal(run.tool.driver.name, "BugFinder Creed");
  assert.equal(run.tool.driver.rules.length, 4);
  assert.equal(run.results.length, 5);
  assert.deepEqual(run.results.map((r) => r.level), ["error", "error", "warning", "note", "note"]);
  const rule = run.tool.driver.rules.find((r) => r.id === "tls.invalid");
  assert.equal(rule.helpUri, "https://cwe.mitre.org/data/definitions/693.html");
  assert.ok(rule.properties.tags.includes("CWE-693"));
  const res = run.results[2];
  assert.equal(res.partialFingerprints["bugfinder-creed/fingerprint"], "c");
  assert.equal(res.locations[0].physicalLocation.artifactLocation.uri, "https://example.com/");
  assert.equal(res.properties.confidence, "candidate");
  assert.equal(toSarif({ findings: [], target: {} }).runs[0].results.length, 0);
});

test("scan id validation: new 24-hex and old 8-hex accepted, junk rejected", () => {
  assert.equal(isValidScanId("0123456789abcdef01234567"), true);
  assert.equal(isValidScanId("8f1d80b5"), true);
  for (const bad of ["", "xyz", "../etc/passwd", "ABCDEF0123456789ABCDEF01", "a".repeat(65), null, undefined, 42])
    assert.equal(isValidScanId(bad), false, String(bad));
});

// ---- slice 3: ownership verification + scope gate ----
const NOW = Date.parse("2026-12-22T00:00:00Z");
const VERIFIED = { host: "example.com", status: "verified", expiresAt: new Date(NOW + VERIFIED_TTL_MS).toISOString() };

test("scope: verified exact host allowed", () => {
  const d = decideScope("https://example.com/app/page", VERIFIED, NOW);
  assert.equal(d.allowed, true);
  assert.equal(d.host, "example.com");
});

test("scope: unverified / pending / revoked denied with reasons", () => {
  assert.equal(decideScope("https://example.com/", null, NOW).allowed, false);
  const pending = decideScope("https://example.com/", { ...VERIFIED, status: "pending" }, NOW);
  assert.equal(pending.allowed, false);
  assert.ok(pending.reasons.some((r) => r.includes("not verified")));
  const revoked = decideScope("https://example.com/", { ...VERIFIED, status: "revoked" }, NOW);
  assert.equal(revoked.allowed, false);
  assert.ok(revoked.reasons.some((r) => r.includes("revoked")));
});

test("scope: expired verification denied", () => {
  const d = decideScope("https://example.com/", { ...VERIFIED, expiresAt: new Date(NOW - 1000).toISOString() }, NOW);
  assert.equal(d.allowed, false);
  assert.ok(d.reasons.some((r) => r.includes("expired")));
});

test("scope: subdomain and parent mismatch denied (exact host only)", () => {
  for (const url of ["https://sub.example.com/", "https://www.example.com/"]) {
    const d = decideScope(url, VERIFIED, NOW);
    assert.equal(d.allowed, false, url);
    assert.ok(d.reasons.some((r) => r.includes("exact host")), url);
  }
  const parent = decideScope("https://example.com/", { ...VERIFIED, host: "sub.example.com" }, NOW);
  assert.equal(parent.allowed, false);
});

test("scope: sensitive TLDs denied even when verified", () => {
  for (const host of ["agency.gov", "base.mil", "dept.gov.in", "registry.nic.in", "uni.edu"]) {
    assert.equal(isSensitiveHost(host), true, host);
    const d = decideScope(`https://${host}/`, { host, status: "verified", expiresAt: VERIFIED.expiresAt }, NOW);
    assert.equal(d.allowed, false, host);
    assert.ok(d.reasons.some((r) => r.includes("Sensitive TLD")), host);
  }
  assert.equal(isSensitiveHost("example.com"), false);
  assert.equal(isSensitiveHost("gov.example.com"), false);
});

test("scope: private IP, bad scheme, bad port, credentials denied", () => {
  assert.equal(decideScope("https://127.0.0.1/", VERIFIED, NOW).allowed, false);
  assert.equal(decideScope("https://169.254.169.254/latest/meta-data", VERIFIED, NOW).allowed, false);
  assert.equal(decideScope("ftp://example.com/", VERIFIED, NOW).allowed, false);
  assert.equal(decideScope("https://example.com:8080/", VERIFIED, NOW).allowed, false);
  assert.equal(decideScope("https://user:pass@example.com/", VERIFIED, NOW).allowed, false);
  assert.equal(decideScope("not a url at all ::", VERIFIED, NOW).allowed, false);
});

test("scope: denylisted state-changing paths denied on verified host", () => {
  for (const p of ["/logout", "/account/sign-out", "/admin/delete", "/items/42/delete/confirm", "/destroy"]) {
    const d = decideScope(`https://example.com${p}`, VERIFIED, NOW);
    assert.equal(d.allowed, false, p);
    assert.ok(d.reasons.some((r) => r.includes("denylisted")), p);
  }
  assert.equal(decideScope("https://example.com/deleted-items", VERIFIED, NOW).allowed, true);
});

test("verify host validation: bare public hostname only", () => {
  assert.deepEqual(validateVerifyHost("Example.COM."), { ok: true, host: "example.com" });
  assert.equal(validateVerifyHost("sub.example.co.uk").ok, true);
  for (const bad of ["https://example.com", "example.com/path", "example.com:443", "user@example.com",
                     "127.0.0.1", "8.8.8.8", "localhost", "foo.local", "example", "-bad.com",
                     "bad..com", "exa mple.com", "", null, "agency.gov", "uni.edu", "dept.gov.in"])
    assert.equal(validateVerifyHost(bad).ok, false, String(bad));
});

test("verify token: 48 hex, hashed at rest, constant-time match, extraction", () => {
  const token = generateToken();
  assert.match(token, /^[a-f0-9]{48}$/);
  assert.notEqual(generateToken(), token);
  const hash = hashToken(token);
  assert.match(hash, /^[a-f0-9]{64}$/);
  assert.ok(!hash.includes(token));
  assert.equal(tokenMatchesHash(token, hash), true);
  assert.equal(tokenMatchesHash(generateToken(), hash), false);
  assert.equal(tokenMatchesHash(token, "zz"), false);
  assert.deepEqual(extractTokenCandidates(`line\nbfc-verify=${token}\nother`), [token]);
  assert.deepEqual(extractTokenCandidates("nothing here"), []);
});

test("verify expiry: pending 24h, verified 30d, effective status flips", () => {
  assert.equal(pendingExpiresAt(NOW).getTime() - NOW, PENDING_TTL_MS);
  assert.equal(verifiedExpiresAt(NOW).getTime() - NOW, VERIFIED_TTL_MS);
  const pending = { status: "pending", expires_at: pendingExpiresAt(NOW).toISOString() };
  assert.equal(effectiveStatus(pending, NOW), "pending");
  assert.equal(effectiveStatus(pending, NOW + PENDING_TTL_MS + 1), "expired");
  const verified = { status: "verified", expires_at: verifiedExpiresAt(NOW).toISOString() };
  assert.equal(effectiveStatus(verified, NOW + VERIFIED_TTL_MS - 1), "verified");
  assert.equal(effectiveStatus(verified, NOW + VERIFIED_TTL_MS + 1), "expired");
  assert.equal(effectiveStatus({ status: "revoked", expires_at: verified.expires_at }, NOW), "revoked");
});
