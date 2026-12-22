// Grounded report generator (slice 7).
//
// Every factual sentence is built from the source report and carries
// citations ([F:<id>] / [coverage] / [method]); the whole narrative is run
// through lib/report-validate.js before it is returned, and any sentence
// the validator drops is excluded and listed — never silently kept.
//
// The deterministic template generator always works and needs no key. An
// OPTIONAL LLM rewrite may rephrase ONLY the executive-summary paragraph,
// and only when the operator configures BFC_LLM_API_KEY +
// BFC_LLM_ENDPOINT (OpenAI-compatible chat endpoint) in the server
// environment. The rewrite must pass the same validator with zero drops
// or the template summary is used instead. No key is bundled, defaulted,
// or required; without env config the label says so honestly.
import { validateSentences, splitSentences, reportHost } from "./report-validate.js";
import { redactSecrets } from "./redact.js";

export const REPORT_GEN_VERSION = "grounded-report-0.1.0";
export const LLM_INACTIVE_LABEL =
  "grounded template generator; LLM rewrite inactive (no key configured)";

const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
const CONF_ORDER = ["confirmed", "probable", "candidate", "informational"];

function clean(text) {
  return redactSecrets(String(text ?? "")).replace(/\s+/g, " ").trim();
}
function sentence(text, citations) {
  const t = clean(text).replace(/\.+$/, "");
  return `${t} ${citations.map((c) => `[${c}]`).join(" ")}.`;
}
function targetUrl(report) {
  return report?.target?.finalUrl || report?.target?.startUrl || report?.target?.input || "";
}

function verificationStep(f) {
  const byCheck = [
    [/xss/, "Re-request the cited URL with a fresh unique canary and confirm the canary is HTML-escaped in the response after remediation"],
    [/sqli/, "Re-run the quote and boolean-pair differential on the cited parameter and confirm no SQL error signature and no differential after remediation"],
    [/redirect/, "Re-request the cited URL with an external canary destination and confirm the redirect stays on-site or on the allowlist after remediation"],
    [/exposed/, "Re-request the cited path and confirm it no longer returns the exposed-file signature, then rotate any credentials the file contained"],
    [/cors/, "Re-send the Origin probe and confirm arbitrary origins are no longer reflected with credentials"],
    [/tls/, "Re-check the certificate chain, hostname coverage and expiry after remediation"],
    [/secret/, "Confirm the exposed value was rotated/revoked and no longer appears in served content"],
    [/lib\.vulnerable/, "Confirm the deployed library version is at or past the fixed version in the advisory, accounting for backports"],
  ];
  const hit = byCheck.find(([re]) => re.test(f.checkId || ""));
  return hit ? hit[1]
    : "Re-run the same check against the cited URL and confirm the evidence no longer reproduces after remediation";
}

export function generateGroundedReport(report) {
  const findings = report?.findings || [];
  const host = reportHost(report) || "the target host";
  const tier = report?.tier === 2 ? 2 : 1;
  const sections = [];

  // --- executive summary ---
  const summary = [];
  summary.push(sentence(
    `This Tier ${tier} assessment of ${host} recorded ${findings.length} finding(s) using ${report?.requestsUsed ?? 0} of ${report?.requestBudget ?? 0} budgeted target requests`,
    ["coverage"]));
  const sevParts = SEV_ORDER
    .map((s) => [s, findings.filter((f) => f.severity === s).length])
    .filter(([, n]) => n > 0)
    .map(([s, n]) => `${n} ${s}`);
  if (sevParts.length)
    summary.push(sentence(`By severity the findings are ${sevParts.join(", ")}`, ["coverage"]));
  const confParts = CONF_ORDER
    .map((c) => [c, findings.filter((f) => f.confidence === c).length])
    .filter(([, n]) => n > 0)
    .map(([c, n]) => `${n} ${c}`);
  if (confParts.length)
    summary.push(sentence(`By confidence the findings are ${confParts.join(", ")}`, ["coverage"]));
  const confirmed = findings.filter((f) => f.confidence === "confirmed");
  if (confirmed.length)
    summary.push(sentence(
      `The confirmed findings are ${confirmed.map((f) => `"${clean(f.title)}"`).join("; ")}`,
      confirmed.map((f) => `F:${f.id}`)));
  else
    summary.push(sentence("No finding in this report carries confirmed confidence", ["coverage"]));
  summary.push(sentence(
    "A clean result means no findings from these checks, never that the site is secure",
    ["method"]));
  sections.push({ id: "summary", title: "Executive summary", sentences: summary });

  // --- per-finding sections ---
  for (const f of findings) {
    const cite = [`F:${f.id}`];
    const lines = [
      sentence(
        `What: "${clean(f.title)}" (${f.cwe || "no CWE recorded"}) at ${clean(f.url)} is rated severity ${f.severity} with confidence ${f.confidence}`,
        cite),
      sentence(`Evidence: ${clean(f.evidence)}`, cite),
      sentence(`Impact: ${clean(f.impact)}`, cite),
      sentence(`Remediation: ${clean(f.remediation)}`, cite),
      sentence(`Verification: ${verificationStep(f)}`, cite),
    ];
    if (f.triage?.probability != null)
      lines.push(sentence(
        `ML triage estimates ${Math.round(f.triage.probability * 100)}% likely true positive; triage only reorders within the confidence class and does not change severity or confidence`,
        cite));
    sections.push({ id: `finding-${f.id}`, title: `${f.id} · ${clean(f.title)}`, findingId: f.id, sentences: lines });
  }

  // --- coverage & limits ---
  const coverageLines = [
    ...(report?.coverage || []).map((c) => sentence(clean(c), ["coverage"])),
    ...(report?.negatives || []).map((n) => sentence(`Clean check: ${clean(n)}`, ["coverage"])),
  ];
  if (!coverageLines.length)
    coverageLines.push(sentence("No coverage notes were recorded for this report", ["coverage"]));
  sections.push({ id: "coverage", title: "Coverage & limits", sentences: coverageLines });

  // --- methodology ---
  const method = [
    sentence(tier === 2 && report?.scope?.type === "program"
      ? "Method: Tier 2 active proof checks ran from the self-hosted runner only within the attested program scope, with the scope gate re-checked for every request including redirect hops"
      : tier === 2
      ? "Method: Tier 2 active proof checks ran only on the ownership-verified exact host, with the scope gate re-checked for every request including redirect hops"
      : "Method: Tier 1 passive assessment of the served response plus public-data enrichment, with no crawling or parameter testing",
      ["method"]),
    sentence("Confidence is derived by deterministic code from evidence; no model creates, deletes, or severity-changes findings", ["method"]),
    sentence("Every factual sentence in this narrative carries a finding, coverage, or method citation and passed the grounded-report validator", ["method"]),
  ];
  sections.push({ id: "methodology", title: "Methodology", sentences: method });

  // Validate our own output; drop (and disclose) anything that fails.
  const validation = { kept: 0, dropped: [] };
  for (const section of sections) {
    const v = validateSentences(section.sentences, report);
    validation.kept += v.kept.length;
    validation.dropped.push(...v.dropped.map((d) => ({ section: section.id, ...d })));
    section.sentences = v.kept;
  }

  const out = {
    version: REPORT_GEN_VERSION,
    generator: LLM_INACTIVE_LABEL,
    llm: { status: "inactive", detail: LLM_INACTIVE_LABEL },
    reportId: report?.id || null,
    tier, host, targetUrl: targetUrl(report),
    sections, validation,
  };
  out.markdown = groundedReportMarkdown(out);
  return out;
}

export function groundedReportMarkdown(gen) {
  const lines = [
    `# BugFinder Creed grounded report — ${gen.host}`,
    ``,
    `Generator: ${gen.generator} (${gen.version}). Every factual sentence carries citations.`,
  ];
  for (const section of gen.sections) {
    lines.push(``, `## ${section.title}`, ``, section.sentences.join(" "));
  }
  if (gen.validation?.dropped?.length) {
    lines.push(``, `## Validator drops (${gen.validation.dropped.length})`, ``,
      ...gen.validation.dropped.map((d) => `- [${d.section}] dropped: ${d.reasons.join("; ")}`));
  }
  return lines.join("\n") + "\n";
}

// Optional LLM summary rewrite. Server-side only; env-gated; validator is
// all-or-nothing. fetchFn/env are injectable for tests. NEVER call this
// with a key from client input — env is operator configuration only.
export async function generateReportWithOptionalLlm(report, { env = (typeof process !== "undefined" ? process.env : {}), fetchFn = globalThis.fetch } = {}) {
  const gen = generateGroundedReport(report);
  const apiKey = env.BFC_LLM_API_KEY;
  const endpoint = env.BFC_LLM_ENDPOINT;
  if (!apiKey || !endpoint) return gen; // honest inactive label already set

  const summarySection = gen.sections.find((s) => s.id === "summary");
  const draft = summarySection.sentences.join(" ");
  const url = /\/chat\/completions\/?$/.test(endpoint)
    ? endpoint : `${endpoint.replace(/\/$/, "")}/chat/completions`;
  let content = null;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);
  try {
    const res = await fetchFn(url, {
      method: "POST",
      signal: controller.signal,
      headers: { "content-type": "application/json", authorization: `Bearer ${apiKey}` },
      body: JSON.stringify({
        model: env.BFC_LLM_MODEL || "default",
        temperature: 0,
        messages: [
          { role: "system", content:
            "Rewrite the executive summary for clarity. Keep every citation tag exactly as written. " +
            "Do not add facts, numbers, hosts, severities, confidences, or findings that are not in the draft. " +
            "Every sentence must end with its citation tag(s) before the period, exactly as in the draft." },
          { role: "user", content: draft },
        ],
      }),
    });
    if (!res.ok) throw new Error(`LLM endpoint HTTP ${res.status}`);
    const data = await res.json();
    content = data?.choices?.[0]?.message?.content || null;
    if (!content) throw new Error("LLM response had no content");
  } catch (e) {
    gen.llm = { status: "fallback", detail: `LLM rewrite failed (${e.message}); template summary used` };
    gen.generator = `grounded template generator; ${gen.llm.detail}`;
    gen.markdown = groundedReportMarkdown(gen);
    return gen;
  } finally {
    clearTimeout(timer);
  }
  const v = validateSentences(splitSentences(content), report);
  if (!v.ok) {
    gen.llm = {
      status: "rejected",
      detail: `LLM rewrite rejected by grounded-report validator (${v.reasons.join("; ")}); template summary used`,
      dropped: v.dropped,
    };
    gen.generator = `grounded template generator; ${gen.llm.detail}`;
    gen.markdown = groundedReportMarkdown(gen);
    return gen;
  }
  summarySection.sentences = v.kept;
  gen.llm = { status: "accepted", detail: "LLM summary rewrite passed the grounded-report validator with zero drops" };
  gen.generator = "grounded template generator + validator-approved LLM summary rewrite";
  gen.markdown = groundedReportMarkdown(gen);
  return gen;
}
