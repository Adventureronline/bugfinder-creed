// Bounty-style export (slice 7): per-finding HackerOne-style and
// Bugcrowd-style markdown drafts.
//
// Rules (hard):
//   - CONFIRMED findings only in the submittable section.
//   - Probable findings go in a clearly watermarked
//     "NEEDS MANUAL CONFIRMATION — DO NOT SUBMIT AS CONFIRMED" section.
//   - Candidate/informational findings are excluded, with a note + count.
//   - Evidence is redacted (lib/redact.js) on top of upstream masking.
//   - This generates a local draft for a human to review and submit
//     themselves. It NEVER auto-submits anywhere, and says so in the UI
//     and in the export itself. Program rules (scope, automated-scanning
//     bans, identification requirements) must be checked by the human —
//     in-scope does not mean scanner-allowed.
import { redactSecrets } from "./redact.js";
import { reportHost } from "./report-validate.js";
import { cvssForFinding } from "./cvss.js";

export const BOUNTY_FORMATS = ["hackerone", "bugcrowd"];

const H1_SEVERITY = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "None" };
const BC_PRIORITY = { critical: "P1 (Critical)", high: "P2 (High)", medium: "P3 (Medium)", low: "P4 (Low)", info: "P5 (Informational)" };

function clean(text) {
  return redactSecrets(String(text ?? "")).replace(/\s+/g, " ").trim();
}
function assetOf(f, report) {
  try { return new URL(f.url).hostname; } catch { return reportHost(report) || "unknown asset"; }
}
function stepsToReproduce(f) {
  const url = clean(f.url);
  const byCheck = [
    [/xss/, [
      `Open the affected URL with a unique harmless canary in the reflected parameter: \`${url}\``,
      "Observe the canary reflected in the HTML response without HTML-escaping (see evidence).",
      "No script payload was executed by the scanner; confirm impact manually in a test account/browser before submitting.",
    ]],
    [/sqli/, [
      `Request the affected URL: \`${url}\``,
      "Repeat with a single quote appended to the parameter value and observe the SQL error signature in the evidence.",
      "Repeat with harmless boolean pairs (AND 1=1 vs AND 1=2) and observe the differential response. No data was extracted.",
    ]],
    [/redirect/, [
      `Open the affected URL with an external canary destination: \`${url}\``,
      "Observe the redirect Location header pointing to the attacker-supplied external URL (see evidence).",
    ]],
    [/exposed/, [
      `Request the exposed path: \`${url}\``,
      "Observe HTTP 200 with the exposed-file signature in the evidence (file contents are intentionally not included in this draft).",
      "Compare against a random nonexistent path to rule out a soft-404 catch-all.",
    ]],
    [/cors/, [
      `Send a request to \`${url}\` with an arbitrary Origin header.`,
      "Observe the arbitrary origin reflected in Access-Control-Allow-Origin (see evidence for credentials behaviour).",
    ]],
  ];
  const hit = byCheck.find(([re]) => re.test(f.checkId || ""));
  return hit ? hit[1] : [
    `Request the affected URL: \`${url}\``,
    "Observe the behaviour described in the evidence section.",
    "Re-run the same check after remediation to confirm the evidence no longer reproduces.",
  ];
}

function findingBlock(f, report, format, index) {
  const title = clean(f.title);
  const cvss = f.cvss || cvssForFinding(f);
  const cvssLine = `${cvss.score.toFixed(1)} ${cvss.severityBand} (${cvss.vector}) — default vector for this check; adjust to the program's scoring if it differs`;
  const lines = [];
  if (format === "hackerone") {
    lines.push(
      `## ${index}. ${title}`,
      ``,
      `- **Asset:** ${assetOf(f, report)}`,
      `- **Affected URL:** ${clean(f.url)}`,
      `- **Severity:** ${H1_SEVERITY[f.severity] || f.severity}`,
      `- **CVSS v3.1:** ${cvssLine}`,
      `- **Weakness:** ${f.cwe || "CWE not recorded"}`,
      `- **Confidence:** ${f.confidence} (BugFinder Creed ${f.id}, rule ${f.checkId})`,
      ``, `### Summary`, ``,
      `${title} was observed at ${clean(f.url)} with ${f.confidence} confidence.`,
      ``, `### Steps to reproduce`, ``,
      ...stepsToReproduce(f).map((s, i) => `${i + 1}. ${s}`),
      ``, `### Impact`, ``, clean(f.impact),
      ``, `### Supporting evidence (redacted)`, ``,
      "```", clean(f.evidence), "```",
      ``, `### Remediation`, ``, clean(f.remediation),
    );
  } else {
    lines.push(
      `## ${index}. ${title}`,
      ``,
      `- **Target / asset:** ${assetOf(f, report)}`,
      `- **URL:** ${clean(f.url)}`,
      `- **Priority:** ${BC_PRIORITY[f.severity] || f.severity}`,
      `- **CVSS v3.1:** ${cvssLine}`,
      `- **CWE:** ${f.cwe || "not recorded"}`,
      `- **Confidence:** ${f.confidence} (BugFinder Creed ${f.id}, rule ${f.checkId})`,
      ``, `### Description`, ``,
      `${title} was observed at ${clean(f.url)} with ${f.confidence} confidence. ${clean(f.impact)}`,
      ``, `### Proof of concept / reproduction steps`, ``,
      ...stepsToReproduce(f).map((s, i) => `${i + 1}. ${s}`),
      ``, `### Evidence (redacted)`, ``,
      "```", clean(f.evidence), "```",
      ``, `### Recommended fix`, ``, clean(f.remediation),
    );
  }
  if (f.references?.length)
    lines.push(``, `References: ${f.references.map(clean).join(" · ")}`);
  return lines.join("\n");
}

export function bountyExportSummary(report) {
  const findings = report?.findings || [];
  return {
    confirmed: findings.filter((f) => f.confidence === "confirmed"),
    probable: findings.filter((f) => f.confidence === "probable"),
    excluded: findings.filter((f) => !["confirmed", "probable"].includes(f.confidence)),
  };
}

export function exportBountyReport(report, format = "hackerone") {
  if (!BOUNTY_FORMATS.includes(format)) throw new Error(`Unknown bounty format: ${format}`);
  const { confirmed, probable, excluded } = bountyExportSummary(report);
  const host = reportHost(report) || "target";
  const platform = format === "hackerone" ? "HackerOne" : "Bugcrowd";
  const lines = [
    `# ${platform}-style draft — ${host}`,
    ``,
    `> Generated locally by BugFinder Creed from report ${report?.id || "(unsaved)"} (Tier ${report?.tier === 2 ? 2 : 1}, ruleset ${report?.rulesetVersion || "unknown"}).`,
    `> This is a DRAFT for human review. BugFinder Creed never auto-submits reports anywhere.`,
    `> Before submitting, verify the program's scope, automated-scanning rules, and identification requirements yourself — in-scope does not mean scanner-allowed, and several programs prohibit automated/AI-generated submissions.`,
    ``,
    `## Confirmed findings (${confirmed.length}) — submittable after human review`,
    ``,
  ];
  if (confirmed.length)
    confirmed.forEach((f, i) => lines.push(findingBlock(f, report, format, i + 1), ``));
  else
    lines.push(`No confirmed findings in this report. Nothing here is ready to submit.`, ``);

  if (probable.length) {
    lines.push(
      `---`, ``,
      `## ⚠ NEEDS MANUAL CONFIRMATION — DO NOT SUBMIT AS CONFIRMED (${probable.length} probable)`,
      ``,
      `> The findings below are probable, not proven. Manually confirm each one (within program rules) before submitting; submitting unconfirmed scanner output is how reports get closed as informative.`,
      ``);
    probable.forEach((f, i) => lines.push(findingBlock(f, report, format, i + 1), ``));
  }

  // Phase 7C chain drafts: hypothesis, watermarked unless every step
  // confirmed (observed) — never presented as executed.
  for (const chain of report.chains || []) {
    lines.push(`---`, ``,
      `## Chain draft: ${clean(chain.title)}`,
      ``,
      chain.proofStatus === "observed"
        ? `> Every step finding is confirmed; the chain composition itself was not executed. Verify end-to-end manually before submitting.`
        : `> NEEDS MANUAL CONFIRMATION — DO NOT SUBMIT AS CONFIRMED. Proof status: ${chain.proofStatus}; chain confidence ${chain.confidence} (weakest step).`,
      ``, `**Impact shape:** ${clean(chain.impact)}`, ``,
      `**Preconditions:** ${chain.preconditions.map(clean).join("; ")}`, ``,
      `### Steps (redacted, cited)`, ``,
      ...chain.reproducibleSequence.map((s) => `- ${clean(s)}`), ``);
  }
  if (excluded.length) {
    lines.push(
      `---`, ``,
      `## Excluded from bounty export (${excluded.length} candidate/informational)`,
      ``,
      `Candidate (version-string match only) and informational (hygiene) findings are excluded: they are usually out of scope for bounty programs and are not proof of a vulnerability. Titles for reference:`,
      ...excluded.map((f) => `- [${f.severity}/${f.confidence}] ${clean(f.title)} (${f.id})`),
      ``);
  }
  return lines.join("\n");
}
