// Phase 7C OWASP coverage accounting: for OWASP Top 10 (2021) and API
// Security Top 10 (2023), state tested / not-tested / why, derived from
// this run's check outcomes + findings. "Tested" means a mapped check
// actually ran (or a finding exists); an enabled-but-unrun check is
// not-tested with the reason. Historical precision is a placeholder
// from published eval data, labelled as such — never blended in.

const TOP10 = [
  ["A01:2021 Broken Access Control", /idor|authz|bfla|mass-assignment|excessive-data|graphql\.authz|ws\.unauthenticated|traversal|exposed-file|dirlist/],
  ["A02:2021 Cryptographic Failures", /tls\.|transport\.|cookie\.secure|jwt\.|secret\.|mixed-content/],
  ["A03:2021 Injection", /sqli|xss|ssti|xxe|injection\.|prototype-pollution|dom\.xss|upload\.svg/],
  ["A04:2021 Insecure Design", /workflow\.|race\.|rate-limit/],
  ["A05:2021 Security Misconfiguration", /hdr\.|cors|cache\.|clickjacking|sri|deserialization|verbose-error|graphql\.(introspection|batching|depth|alias|field-suggestions|get-mutation)|ws\.|hpp|dns\.|disclosure/],
  ["A06:2021 Vulnerable & Outdated Components", /lib\.vulnerable|sourcemap|js\.debug/],
  ["A07:2021 Identification & Authentication Failures", /auth\.|oauth|reset\.|session|cookie\.(httponly|samesite)/],
  ["A08:2021 Software & Data Integrity Failures", /sri|deserialization|upload\.|prototype-pollution/],
  ["A09:2021 Security Logging & Monitoring Failures", null], // not observable from outside
  ["A10:2021 SSRF", /ssrf|host-header/],
];
const API_TOP10 = [
  ["API1:2023 Broken Object Level Authorization", /idor|authz\.horizontal|graphql\.authz/],
  ["API2:2023 Broken Authentication", /auth\.|oauth|reset\.|jwt\./],
  ["API3:2023 Broken Object Property Level Authorization", /mass-assignment|excessive-data/],
  ["API4:2023 Unrestricted Resource Consumption", /rate-limit|graphql\.(batching|depth|alias)|race\./],
  ["API5:2023 Broken Function Level Authorization", /bfla|authz\.vertical|api\.method-tampering/],
  ["API6:2023 Unrestricted Access to Sensitive Business Flows", /workflow\.|race\./],
  ["API7:2023 SSRF", /ssrf|host-header/],
  ["API8:2023 Security Misconfiguration", /hdr\.|cors|cache\.|graphql\.introspection|verbose-error|api\.type-confusion|hpp/],
  ["API9:2023 Improper Inventory Management", /graphql\.field-suggestions|exposed-file|dirlist|sourcemap/],
  ["API10:2023 Unsafe Consumption of APIs", null], // server-side integrations not observable
];

function account(categories, { findings, ranCheckIds, enabledNote }) {
  return categories.map(([category, re]) => {
    if (!re) return { category, status: "not-tested",
      why: "Not observable from outside the target; requires log/config review with the owner." };
    const hits = findings.filter((f) => re.test(f.checkId || ""));
    const ran = [...ranCheckIds].filter((id) => re.test(id));
    if (hits.length || ran.length)
      return { category, status: "tested",
        why: hits.length ? `${hits.length} finding(s) in this category this run.`
          : `Mapped check(s) ran clean/inconclusive: ${ran.slice(0, 4).join(", ")}.`,
        findings: hits.length };
    return { category, status: "not-tested", why: enabledNote };
  });
}

export function buildOwaspCoverage({ findings = [], coverageLedger = null,
  checksOpt = {}, historicalPrecision = null } = {}) {
  // Ran check ids are approximated from ledger check types + finding ids;
  // the ledger is the run's own account of what executed.
  const ranCheckIds = new Set(findings.map((f) => f.checkId));
  for (const c of coverageLedger?.checks || [])
    if (c.run > 0) ranCheckIds.add(`tier2.${c.type}`);
  const anyOptIn = Object.values(checksOpt || {}).some(Boolean);
  const enabledNote = anyOptIn
    ? "No mapped check ran this run (opt-in off, no designated endpoint, or no surface discovered) — unknown, not clean."
    : "Active checks are opt-in behind ownership verification; none ran this run — unknown, not clean.";
  return {
    top10: account(TOP10, { findings, ranCheckIds, enabledNote }),
    apiTop10: account(API_TOP10, { findings, ranCheckIds, enabledNote }),
    historicalPrecision: historicalPrecision || {
      value: null, basis: "placeholder — see /eval fixture benchmark + FP hunt; per-category field precision is not yet measured and is not claimed.",
    },
    note: "Coverage accounting only: tested ≠ secure, not-tested ≠ vulnerable. No blended score.",
  };
}
