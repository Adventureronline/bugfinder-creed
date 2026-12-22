// Auth hardening checks (Phase 3B): pure decision helpers.
//  * session-cookie scope (Domain broader than the host, Path=/)
//  * logout invalidation verdict (engine does the requests; the
//    denylist exception for the one user-supplied logout URL lives in
//    lib/tier2.js and is documented there)
//  * password-reset token pattern analysis on a user-supplied SAMPLE
//    token — the token value is never returned, stored or logged;
//    only length/entropy/verdict leave this module.
import { finding, truncate } from "./checks.js";
import { registrableDomain } from "./policy.js";
import { cookieInventory } from "./checks.js";

const SESSION_LIKE = /sess|auth|token|login|sid|jwt/i;

// setCookies: raw Set-Cookie strings observed on the verified host.
export function cookieScopeFindings(setCookies, host, url) {
  const findings = [];
  const negatives = [];
  const registrable = registrableDomain(host);
  for (const c of cookieInventory(setCookies || [])) {
    if (!SESSION_LIKE.test(c.name)) continue;
    const domain = c.domain ? c.domain.toLowerCase().replace(/^\./, "") : null;
    if (domain && domain !== host) {
      const broader = host.endsWith(`.${domain}`) || domain === registrable;
      if (broader)
        findings.push(finding({
          checkId: "auth.cookie.domain-scope",
          title: `Session cookie "${c.name}" scoped to parent domain ${domain}`,
          cwe: "CWE-565", severity: "low", confidence: "probable", url,
          evidence: `Set-Cookie ${c.name}=… carries Domain=${domain} while the host is ${host}: every subdomain of ${domain} receives (and can set) this session cookie.`,
          impact: "A compromised or attacker-controlled subdomain can fixate or leak the session cookie for the parent application.",
          remediation: "Drop the Domain attribute (host-only cookie) unless cross-subdomain SSO genuinely requires it; if it does, harden every subdomain.",
          bountyEligibility: "usually-out-of-scope",
        }));
    }
    if (c.path === "/" || c.path === null)
      findings.push(finding({
        checkId: "auth.cookie.path-scope",
        title: `Session cookie "${c.name}" scoped to Path=/`,
        cwe: "CWE-565", severity: "info", confidence: "informational", url,
        evidence: `Set-Cookie ${c.name}=… ${c.path === "/" ? "carries Path=/" : "has no Path attribute (defaults broadly)"}: the cookie is sent to every path on the host, including any less-trusted app mounted alongside.`,
        impact: "Widens which endpoints receive the session cookie; matters most when multiple apps share a host.",
        remediation: "Scope session cookies to the application's base path where feasible.",
        bountyEligibility: "usually-out-of-scope",
      }));
  }
  if ((setCookies || []).length && !findings.length)
    negatives.push("Session cookie scope: no parent-domain or root-path session cookies observed.");
  return { findings, negatives };
}

// before/after: { status, hash } of the protected URL fetched with the
// test account's auth before and after the logout request.
export function logoutDecision({ before, after }) {
  if (!before || !after)
    return { verdict: "inconclusive", reasons: ["protected-URL fetch missing before or after logout"] };
  if (before.status !== 200)
    return { verdict: "inconclusive", reasons: [
      `protected URL returned HTTP ${before.status} before logout; cannot tell whether the session was valid`] };
  if ([401, 403].includes(after.status))
    return { verdict: "clean", reasons: [`after logout the protected URL returns HTTP ${after.status}; session invalidated server-side`] };
  if ([301, 302, 303, 307, 308].includes(after.status))
    return { verdict: "clean", reasons: [`after logout the protected URL redirects (HTTP ${after.status}), consistent with a login bounce`] };
  if (after.status === 200 && after.hash && before.hash && after.hash === before.hash)
    return { verdict: "probable", reasons: [
      "after logout the protected URL still returns HTTP 200 with a byte-identical body (sha256 match); the session token was not invalidated server-side"] };
  if (after.status === 200)
    return { verdict: "inconclusive", reasons: [
      "after logout the protected URL returns HTTP 200 but the body changed; may be a login page served with 200 — verify manually"] };
  return { verdict: "inconclusive", reasons: [`after logout the protected URL returns HTTP ${after.status}`] };
}

// Estimate entropy of a sample reset token from length + charset, and
// flag predictable shapes. The token itself is NEVER included in the
// result. This is a pattern check on one sample, not a proof about
// the generator.
export function analyzeResetToken(token) {
  const t = typeof token === "string" ? token.trim() : "";
  if (!t) return { ok: false, error: "No sample token supplied." };
  if (t.length > 512) return { ok: false, error: "Sample token too long to analyse." };
  let charset = 0;
  if (/[0-9]/.test(t)) charset += 10;
  if (/[a-f]/.test(t) && /^[0-9a-fA-F]+$/.test(t)) charset = 16;
  else {
    if (/[a-z]/.test(t)) charset += 26;
    if (/[A-Z]/.test(t)) charset += 26;
    if (/[^A-Za-z0-9]/.test(t)) charset += 16;
  }
  const entropyBits = Math.round(t.length * Math.log2(Math.max(charset, 2)));
  const reasons = [];
  let weak = false;
  if (/^\d+$/.test(t)) { weak = true; reasons.push("numeric-only token (brute-forceable space)"); }
  if (t.length < 16) { weak = true; reasons.push(`short token (${t.length} characters)`); }
  if (entropyBits < 64) { weak = true; reasons.push(`estimated entropy ~${entropyBits} bits (< 64)`); }
  // Sequential runs (abcd / 1234 / descending) suggest a counter or
  // time-derived value rather than a CSPRNG.
  let maxRun = 1, run = 1;
  for (let i = 1; i < t.length; i++) {
    if (t.charCodeAt(i) === t.charCodeAt(i - 1) + 1) { run++; maxRun = Math.max(maxRun, run); }
    else run = 1;
  }
  if (maxRun >= 6) { weak = true; reasons.push(`contains a ${maxRun}-character sequential run (counter/time-derived shape)`); }
  if (/^(.)\1{7,}$/.test(t) || new Set(t).size <= 4 && t.length >= 12) {
    weak = true; reasons.push("very low character diversity (repeated pattern)");
  }
  const epochLike = /^\d{10,13}$/.test(t) &&
    Math.abs(Number(t.slice(0, 10)) - Math.floor(Date.now() / 1000)) < 86400 * 365;
  if (epochLike) { weak = true; reasons.push("value resembles a Unix timestamp"); }
  if (!weak)
    reasons.push(`length ${t.length}, estimated entropy ~${entropyBits} bits, no sequential/timestamp pattern in this sample`);
  return {
    ok: true, verdict: weak ? "probable-weak" : "no-weak-pattern",
    length: t.length, entropyBits, reasons,
    note: "One sample token, pattern analysis only; the token value was not stored or reported.",
  };
}

export function resetTokenFinding(analysis, url) {
  if (!analysis?.ok || analysis.verdict !== "probable-weak") return null;
  return finding({
    checkId: "auth.reset-token.weak-pattern",
    title: "Password-reset token sample shows a weak pattern",
    cwe: "CWE-338", severity: "medium", confidence: "probable", url,
    evidence: `Sample token analysed in memory (value never stored): ${analysis.reasons.join("; ")}. ${analysis.note}`,
    impact: "Predictable reset tokens let attackers take over accounts without mailbox access.",
    remediation: "Generate reset tokens with a CSPRNG (>=128 bits), single-use, short expiry, stored hashed server-side.",
    bountyEligibility: "eligible-if-confirmed",
  });
}

export { truncate };
