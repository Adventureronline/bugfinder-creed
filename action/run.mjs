#!/usr/bin/env node
// BugFinder Creed GitHub Action runner (Phase 3C).
//
// Calls POST /api/v1/scan (Tier 1 passive) with the caller's API key,
// writes a Markdown job summary, and exits 1 when any finding is at
// or above the fail-on severity. Inputs arrive via environment
// variables (set from action inputs in action.yml) so no input is
// ever interpolated into a shell command. Local use:
//   BFC_URL=https://example.com BFC_API_KEY=bfc_live_… node action/run.mjs
// Flags --url/--api-key/--fail-on/--base-url override the env.
import { appendFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
export const DEFAULT_BASE_URL = "https://bugfinder-creed.vercel.app";

export function severityRank(severity) {
  return RANK[String(severity || "").toLowerCase()] || 0;
}

export function meetsThreshold(severity, threshold) {
  const t = String(threshold || "none").toLowerCase();
  if (t === "none") return false;
  return severityRank(t) > 0 && severityRank(severity) >= severityRank(t);
}

export function countBySeverity(findings = []) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
  for (const f of findings || []) {
    const sev = String(f?.severity || "").toLowerCase();
    if (sev in counts) counts[sev] += 1;
    counts.total += 1;
  }
  return counts;
}

export function parseActionConfig(argv = [], env = {}) {
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const m = argv[i].match(/^--(url|api-key|fail-on|base-url)=(.*)$/);
    if (m) flags[m[1]] = m[2];
    else if (/^--(url|api-key|fail-on|base-url)$/.test(argv[i]) && argv[i + 1])
      flags[argv[i].slice(2)] = argv[++i];
  }
  const config = {
    url: flags.url || env.INPUT_URL || env.BFC_URL || "",
    apiKey: flags["api-key"] || env.INPUT_API_KEY || env.BFC_API_KEY || "",
    failOn: String(flags["fail-on"] || env.INPUT_FAIL_ON || env.BFC_FAIL_ON || "high").toLowerCase(),
    baseUrl: String(flags["base-url"] || env.INPUT_BASE_URL || env.BFC_BASE_URL || DEFAULT_BASE_URL).replace(/\/+$/, ""),
  };
  if (!config.url) return { ok: false, error: "Missing url input (the URL to scan)." };
  if (!config.apiKey) return { ok: false, error: "Missing api-key input. Create one at /developers (POST /api/keys) and store it as a repository secret — never commit it." };
  if (config.failOn !== "none" && !SEVERITIES.includes(config.failOn))
    return { ok: false, error: `fail-on must be one of ${SEVERITIES.join(", ")}, none (got "${config.failOn}").` };
  return { ok: true, config };
}

const esc = (s) => String(s ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");

export function buildSummaryMarkdown(report, { url, failOn, baseUrl, failed }) {
  const findings = report?.findings || [];
  const counts = countBySeverity(findings);
  const host = report?.target?.host || url;
  const lines = [
    `## ⚔ BugFinder Creed — Tier 1 scan of ${esc(host)}`,
    "",
    `Target: \`${esc(url)}\` · fail-on: **${esc(failOn)}** · result: **${failed ? "❌ threshold met" : "✅ below threshold"}**`,
    "",
    "| Severity | Count |",
    "|---|---:|",
    ...SEVERITIES.map((s) => `| ${s} | ${counts[s]} |`),
    `| **total** | **${counts.total}** |`,
    "",
  ];
  if (findings.length) {
    lines.push("| Severity | Confidence | Finding |", "|---|---|---|");
    const sorted = [...findings].sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
    for (const f of sorted.slice(0, 25))
      lines.push(`| ${esc(f.severity)} | ${esc(f.confidence)} | ${esc(f.title)} |`);
    if (sorted.length > 25) lines.push("", `_…and ${sorted.length - 25} more finding(s) in the full report._`);
    lines.push("");
  } else {
    lines.push("No findings from these checks. That means “no findings”, never “this site is secure”.", "");
  }
  if (report?.id && report?.persisted)
    lines.push(`Full report (private-by-link): ${baseUrl}/scan/${report.id}`, "");
  lines.push("_Tier 1 passive scan only. Confidence is code-derived from evidence; candidate = version-string match, not proof._");
  return lines.join("\n") + "\n";
}

export function evaluateReport(report, failOn) {
  const findings = report?.findings || [];
  const breaching = findings.filter((f) => meetsThreshold(f.severity, failOn));
  return { failed: breaching.length > 0, breaching, counts: countBySeverity(findings) };
}

// Returns the process exit code. fetchImpl/log/writeSummary/setOutput
// are injectable for tests.
export async function runAction(deps = {}) {
  const env = deps.env || process.env;
  const argv = deps.argv || [];
  const fetchImpl = deps.fetchImpl || fetch;
  const log = deps.log || ((s) => console.log(s));
  const logError = deps.logError || ((s) => console.error(s));
  const parsed = parseActionConfig(argv, env);
  if (!parsed.ok) { logError(`::error::${parsed.error}`); return 2; }
  const { url, apiKey, failOn, baseUrl } = parsed.config;

  let res, data;
  try {
    res = await fetchImpl(`${baseUrl}/api/v1/scan`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${apiKey}` },
      body: JSON.stringify({ url }),
      signal: AbortSignal.timeout(90_000),
    });
    data = await res.json().catch(() => ({}));
  } catch (e) {
    logError(`::error::Could not reach BugFinder Creed API at ${baseUrl} (${e?.name || "Error"}).`);
    return 2;
  }
  if (!res.ok) {
    logError(`::error::BugFinder Creed scan failed (HTTP ${res.status}): ${data?.error || "unknown error"}`);
    return 2;
  }

  const { failed, breaching, counts } = evaluateReport(data, failOn);
  const summary = buildSummaryMarkdown(data, { url, failOn, baseUrl, failed });
  log(summary);
  const summaryPath = deps.summaryPath ?? env.GITHUB_STEP_SUMMARY;
  if (summaryPath) {
    try { await (deps.appendFileImpl || appendFile)(summaryPath, summary); }
    catch { /* summary is best-effort; the exit code is the contract */ }
  }
  const outputPath = deps.outputPath ?? env.GITHUB_OUTPUT;
  if (outputPath) {
    const outputs = [
      `scan-id=${data.id || ""}`,
      `findings-count=${counts.total}`,
      `highest-severity=${SEVERITIES.find((s) => counts[s] > 0) || "none"}`,
      `report-url=${data.id && data.persisted ? `${baseUrl}/scan/${data.id}` : ""}`,
    ].join("\n") + "\n";
    try { await (deps.appendFileImpl || appendFile)(outputPath, outputs); } catch { /* ignore */ }
  }
  if (failed)
    logError(`::error::${breaching.length} finding(s) at or above "${failOn}" severity.`);
  return failed ? 1 : 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = await runAction({ argv: process.argv.slice(2) });
}
