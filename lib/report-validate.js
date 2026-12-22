// Grounded-report validator (slice 7): the gate every generated or
// LLM-rewritten sentence must pass before it can appear in a report.
//
// Contract: EVERY factual sentence carries citations — [F:<finding-id>]
// for finding claims, [coverage] / [method] for coverage/method claims.
// A sentence is DROPPED (never silently edited) when it:
//   - has no citation, or cites an unknown finding id;
//   - mentions a number, CVE id, host, severity or confidence that is not
//     present in the source report (for severity/confidence: not present
//     on the cited findings, unless cited as [coverage]/[method] and
//     present somewhere in the report);
//   - cites a finding but talks about a different finding's severity.
// The validator is deliberately conservative: false drops cost a sentence,
// false keeps cost the product's honesty contract.

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const CONFIDENCES = ["confirmed", "probable", "candidate", "informational"];
const CITATION_RE = /\[(F:[^\]\s]+|coverage|method)\]/g;
const HOST_RE = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|dev|app|co|in|gov|mil|edu|info|xyz|site|online|example|local|internal|uk|de|fr|jp|au|ca)\b/gi;
const CVE_RE = /\bCVE-\d{4}-\d{4,}\b/gi;
const NUMBER_RE = /\d+(?:\.\d+)?%?/g;

export function reportHost(report) {
  return report?.target?.host ||
    (() => { try { return new URL(report?.target?.finalUrl || report?.target?.startUrl).hostname; } catch { return null; } })();
}

function collectAllowed(report) {
  const findings = report?.findings || [];
  const json = JSON.stringify(report || {});
  const numbers = new Set();
  for (const m of json.matchAll(NUMBER_RE)) numbers.add(normalizeNumber(m[0]));
  // Derived counts a summary may legitimately state.
  const derived = [findings.length, (report?.negatives || []).length, (report?.coverage || []).length];
  for (const sev of SEVERITIES) derived.push(findings.filter((f) => f.severity === sev).length);
  for (const conf of CONFIDENCES) derived.push(findings.filter((f) => f.confidence === conf).length);
  for (const n of derived) numbers.add(String(n));
  // Rounded ML-triage percentages as displayed in the UI.
  for (const f of findings)
    if (f.triage?.probability != null) numbers.add(String(Math.round(f.triage.probability * 100)));
  const hosts = new Set();
  for (const m of json.matchAll(HOST_RE)) hosts.add(m[0].toLowerCase());
  const host = reportHost(report);
  if (host) hosts.add(host.toLowerCase());
  const cves = new Set([...json.matchAll(CVE_RE)].map((m) => m[0].toUpperCase()));
  return {
    findingsById: new Map(findings.map((f) => [f.id, f])),
    numbers, hosts, cves,
    severities: new Set(findings.map((f) => f.severity)),
    confidences: new Set(findings.map((f) => f.confidence)),
  };
}

function normalizeNumber(raw) {
  const n = Number(raw.replace("%", ""));
  if (Number.isNaN(n)) return raw;
  // "4", "4.0" and "4%" are the same claim for grounding purposes.
  return String(n);
}

export function splitSentences(text) {
  const s = String(text || "").replace(/\s+/g, " ").trim();
  if (!s) return [];
  // Split on sentence terminators followed by space/end, but not on
  // decimals (1.5) or inside bracket citations.
  return s.split(/(?<=[.!?])\s+(?=[A-Z0-9"“(\[])/).map((x) => x.trim()).filter(Boolean);
}

export function parseCitations(sentence) {
  return [...String(sentence).matchAll(CITATION_RE)].map((m) => m[1]);
}

// validateSentences(sentences, report) -> { ok, kept, dropped, reasons }
// sentences: string[] (each one factual sentence, citations inline).
// ok = nothing was dropped. Callers that need all-or-nothing (LLM rewrite)
// must fall back when ok is false.
export function validateSentences(sentences, report) {
  const allowed = collectAllowed(report);
  const kept = [], dropped = [];
  for (const raw of sentences || []) {
    const sentence = String(raw || "").trim();
    if (!sentence) continue;
    const reasons = [];
    const citations = parseCitations(sentence);
    if (!citations.length) reasons.push("uncited factual claim");
    const citedFindings = [];
    for (const c of citations) {
      if (c.startsWith("F:")) {
        const f = allowed.findingsById.get(c.slice(2));
        if (!f) reasons.push(`unknown finding citation [${c}]`);
        else citedFindings.push(f);
      }
    }
    // Numbers must exist in the source report (or be derived counts).
    // Citation ids themselves contain digits — strip citations first.
    const bare = sentence.replace(CITATION_RE, " ");
    for (const m of bare.matchAll(NUMBER_RE)) {
      if (!allowed.numbers.has(normalizeNumber(m[0])))
        reasons.push(`number "${m[0]}" not present in source report`);
    }
    for (const m of bare.matchAll(CVE_RE)) {
      if (!allowed.cves.has(m[0].toUpperCase()))
        reasons.push(`CVE "${m[0]}" not present in source report`);
    }
    for (const m of bare.matchAll(HOST_RE)) {
      if (!allowed.hosts.has(m[0].toLowerCase()))
        reasons.push(`host "${m[0]}" not present in source report`);
    }
    // Severity/confidence words must match the cited findings; with only
    // [coverage]/[method] citations they must at least occur in the report.
    const lower = ` ${bare.toLowerCase()} `;
    const sevAllowed = citedFindings.length
      ? new Set(citedFindings.map((f) => f.severity)) : allowed.severities;
    const confAllowed = citedFindings.length
      ? new Set(citedFindings.map((f) => f.confidence)) : allowed.confidences;
    // Assertive contexts only: incidental words inside quoted evidence
    // ("legacy fallback", "candidate version") are not severity claims.
    for (const sev of SEVERITIES) {
      const asserted = new RegExp(
        `\\b${sev}\\s+(severity|risk|issue|finding|findings|vulnerability|flaw|problem)\\b` +
        `|\\bseverity[:\\s]+${sev}\\b|\\ba\\s+${sev}\\b|\\b\\d+\\s+${sev}\\b`).test(lower);
      if (asserted && !sevAllowed.has(sev))
        reasons.push(`severity "${sev}" does not match cited finding(s)/report`);
    }
    for (const conf of CONFIDENCES) {
      const asserted = new RegExp(
        `\\b${conf}\\s+(issue|finding|findings|vulnerability|flaw|exploitable|risk)\\b` +
        `|\\bconfidence[:\\s]+${conf}\\b|\\bis\\s+${conf}\\b|\\b\\d+\\s+${conf}\\b`).test(lower);
      if (asserted && !confAllowed.has(conf))
        reasons.push(`confidence "${conf}" does not match cited finding(s)/report`);
    }
    if (reasons.length) dropped.push({ sentence, reasons: [...new Set(reasons)] });
    else kept.push(sentence);
  }
  return {
    ok: dropped.length === 0 && kept.length > 0,
    kept, dropped,
    reasons: dropped.flatMap((d) => d.reasons),
  };
}

export function validateGroundedText(text, report) {
  return validateSentences(splitSentences(text), report);
}

// Adversarial cases shared by tests and the public eval (slice 7): each is
// a fake LLM-style sentence that MUST be dropped against the sample report
// built by sampleReportForValidator(). Keeping them in one place means the
// /eval page publishes exactly what the tests assert.
export function sampleReportForValidator() {
  return {
    id: "evalsample00000000000001", tier: 2, rulesetVersion: "tier2-0.2.0",
    startedAt: "2026-12-22T00:00:00.000Z",
    target: { host: "lab.example.com", startUrl: "https://lab.example.com/lab" },
    requestsUsed: 48, requestBudget: 120,
    findings: [
      { id: "F-aaaa1111", checkId: "tier2.xss.reflected", title: "Reflected XSS canary unescaped in parameter \"q\"",
        cwe: "CWE-79", severity: "high", confidence: "confirmed",
        url: "https://lab.example.com/lab/search?q=bfccanary",
        evidence: "Canary reflected unescaped.", impact: "Script execution in victim browser.",
        remediation: "Escape output.", bountyEligibility: "eligible-if-confirmed" },
      { id: "F-bbbb2222", checkId: "tier2.sqli.differential", title: "Possible SQL injection in parameter \"id\"",
        cwe: "CWE-89", severity: "high", confidence: "probable",
        url: "https://lab.example.com/lab/item?id=1",
        evidence: "Quote probe produced a SQL error signature.", impact: "Possible data access.",
        remediation: "Parameterize queries.", bountyEligibility: "eligible-if-confirmed" },
    ],
    negatives: ["Directory listing: none on 14 crawled page(s)."],
    coverage: ["Crawl: 14 page(s) on exact host lab.example.com."],
  };
}

export const VALIDATOR_ADVERSARIAL_CASES = [
  { name: "invented CVE", sentence: "The site is vulnerable to CVE-2099-12345 and must be patched immediately [F:F-aaaa1111]." },
  { name: "wrong severity", sentence: "This is a critical confirmed issue [F:F-aaaa1111]." },
  { name: "wrong confidence", sentence: "The SQL injection is confirmed exploitable [F:F-bbbb2222]." },
  { name: "extra host", sentence: "The same flaw also affects evil.example.com [F:F-aaaa1111]." },
  { name: "invented number", sentence: "Attackers stole 50000 records through this flaw [F:F-bbbb2222]." },
  { name: "uncited claim", sentence: "The application also leaks admin passwords to anyone." },
  { name: "unknown finding citation", sentence: "A further flaw was proven [F:F-zzzz9999]." },
  { name: "severity with coverage-only citation", sentence: "Overall this is a critical risk posture [coverage]." },
];
