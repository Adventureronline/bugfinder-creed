import { test } from "node:test";
import assert from "node:assert/strict";
import { validateTargetUrl, isPrivateIp, registrableDomain } from "../lib/policy.js";
import { checkHeaders, checkCookies, checkCors, checkSecrets, fingerprint, detectJsLibraries } from "../lib/checks.js";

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
