#!/usr/bin/env node
// BugFinder Creed CLI (Phase 3C) — package-ready, not yet published.
//
//   bugfinder-creed scan <url> [--json] [--fail-on high]
//   bugfinder-creed tier2 <url> [--json] [--fail-on high]
//   bugfinder-creed version | help
//
// Auth: BFC_API_KEY env (preferred) or --api-key. Create a key at
// /developers (POST /api/keys). Talks to the hosted developer API by
// default; --base-url / BFC_BASE_URL points at another deployment.
// Exit codes: 0 ok/below threshold, 1 threshold met, 2 usage/API error.
import { pathToFileURL } from "node:url";

export const CLI_VERSION = "0.1.0";
export const DEFAULT_BASE_URL = "https://bugfinder-creed.vercel.app";
export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

export function severityRank(severity) {
  return RANK[String(severity || "").toLowerCase()] || 0;
}

export function meetsThreshold(severity, threshold) {
  const t = String(threshold || "none").toLowerCase();
  if (t === "none") return false;
  return severityRank(t) > 0 && severityRank(severity) >= severityRank(t);
}

export const HELP = `⚔ BugFinder Creed CLI ${CLI_VERSION}

Usage:
  bugfinder-creed scan <url> [--json] [--fail-on <severity>]
  bugfinder-creed tier2 <url> [--json] [--fail-on <severity>] [--planner agent|baseline]
  bugfinder-creed version
  bugfinder-creed help

Options:
  --api-key <key>     API key (default: BFC_API_KEY env). Create one at
                      ${DEFAULT_BASE_URL}/developers — shown once, hash stored.
  --base-url <origin> Deployment origin (default: BFC_BASE_URL env or ${DEFAULT_BASE_URL})
  --fail-on <sev>     Exit 1 if any finding is at/above: critical|high|medium|low|info|none
                      (default: none — report only)
  --json              Print the full report JSON instead of the summary

Notes:
  scan  = Tier 1 passive assessment of any public URL (≤20 target requests).
  tier2 = active checks, ownership-verified exact hosts ONLY — the API key
          authenticates you and meters quota; it never widens scope.
          Verify at /verify first, or run the self-hosted bounty runner
          from the repo for program-scope testing:
            node runner/run.mjs --program programs/<program>.json --target <url>
          (dry-run by default; automation/attestation gates apply.)
  A clean report means "no findings from these checks", never "secure".
  Only test systems you own or are authorized to test.
`;

export function parseCliArgs(argv = [], env = {}) {
  const [command, ...rest] = argv;
  if (!command || command === "help" || command === "--help" || command === "-h")
    return { ok: true, command: "help" };
  if (command === "version" || command === "--version" || command === "-v")
    return { ok: true, command: "version" };
  if (!["scan", "tier2"].includes(command))
    return { ok: false, error: `Unknown command "${command}".\n\n${HELP}` };

  const opts = {
    command, url: null, json: false,
    failOn: "none", planner: undefined,
    apiKey: env.BFC_API_KEY || "",
    baseUrl: String(env.BFC_BASE_URL || DEFAULT_BASE_URL).replace(/\/+$/, ""),
  };
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    const eq = arg.match(/^--(api-key|base-url|fail-on|planner)=(.*)$/);
    if (eq) { opts[{ "api-key": "apiKey", "base-url": "baseUrl", "fail-on": "failOn", planner: "planner" }[eq[1]]] = eq[2]; continue; }
    if (arg === "--json") { opts.json = true; continue; }
    if (["--api-key", "--base-url", "--fail-on", "--planner"].includes(arg)) {
      if (!rest[i + 1]) return { ok: false, error: `Missing value for ${arg}.` };
      opts[{ "--api-key": "apiKey", "--base-url": "baseUrl", "--fail-on": "failOn", "--planner": "planner" }[arg]] = rest[++i];
      continue;
    }
    if (arg.startsWith("--")) return { ok: false, error: `Unknown option "${arg}".\n\n${HELP}` };
    if (opts.url) return { ok: false, error: `Unexpected extra argument "${arg}" — one URL per run (see batch mode in the API docs).` };
    opts.url = arg;
  }
  opts.failOn = String(opts.failOn).toLowerCase();
  opts.baseUrl = String(opts.baseUrl).replace(/\/+$/, "");
  if (!opts.url) return { ok: false, error: `Missing <url>.\n\n${HELP}` };
  if (!/^https?:\/\//i.test(opts.url)) opts.url = `https://${opts.url}`;
  if (opts.failOn !== "none" && !SEVERITIES.includes(opts.failOn))
    return { ok: false, error: `--fail-on must be one of ${SEVERITIES.join(", ")}, none (got "${opts.failOn}").` };
  if (opts.planner !== undefined && !["agent", "baseline"].includes(opts.planner))
    return { ok: false, error: `--planner must be agent or baseline (got "${opts.planner}").` };
  return { ok: true, ...opts };
}

export function formatSummary(report, { baseUrl, tier }) {
  const findings = report?.findings || [];
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) if (f.severity in counts) counts[f.severity] += 1;
  const lines = [
    `⚔ BugFinder Creed ${tier} — ${report?.target?.host || report?.target?.finalUrl || ""}`,
    `Findings: ${findings.length} (critical ${counts.critical} · high ${counts.high} · medium ${counts.medium} · low ${counts.low} · info ${counts.info})`,
  ];
  const sorted = [...findings].sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
  for (const f of sorted.slice(0, 15))
    lines.push(`  [${String(f.severity).toUpperCase()}/${f.confidence}] ${f.title}`);
  if (sorted.length > 15) lines.push(`  …and ${sorted.length - 15} more (use --json for the full report)`);
  if (!findings.length) lines.push("  No findings from these checks — not proof the site is secure.");
  if (report?.id && report?.persisted)
    lines.push(`Report: ${baseUrl}/${tier === "Tier 2" ? "tier2" : "scan"}/${report.id}`);
  return lines.join("\n");
}

// Returns the exit code; fetchImpl/stdout/stderr injectable for tests.
export async function runCli(deps = {}) {
  const env = deps.env || process.env;
  const fetchImpl = deps.fetchImpl || fetch;
  const out = deps.stdout || ((s) => console.log(s));
  const err = deps.stderr || ((s) => console.error(s));
  const parsed = parseCliArgs(deps.argv || [], env);
  if (!parsed.ok) { err(parsed.error); return 2; }
  if (parsed.command === "help") { out(HELP); return 0; }
  if (parsed.command === "version") { out(CLI_VERSION); return 0; }

  if (!parsed.apiKey) {
    err([
      "Missing API key: set BFC_API_KEY or pass --api-key.",
      `Create one at ${parsed.baseUrl}/developers (POST /api/keys) — shown once, only its hash is stored.`,
      ...(parsed.command === "tier2"
        ? ["Tier 2 via the API also requires an ownership-verified host (see /verify).",
           "For bug-bounty program scope, use the self-hosted runner from the repo instead:",
           "  node runner/run.mjs --program programs/<program>.json --target <url>  (dry-run by default)"]
        : []),
    ].join("\n"));
    return 2;
  }

  const path = parsed.command === "tier2" ? "/api/v1/tier2" : "/api/v1/scan";
  const payload = { url: parsed.url, ...(parsed.planner ? { planner: parsed.planner } : {}) };
  let res, data;
  try {
    res = await fetchImpl(`${parsed.baseUrl}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${parsed.apiKey}` },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(150_000),
    });
    data = await res.json().catch(() => ({}));
  } catch (e) {
    err(`Could not reach BugFinder Creed API at ${parsed.baseUrl} (${e?.name || "Error"}).`);
    return 2;
  }
  if (!res.ok) {
    err(`Scan failed (HTTP ${res.status}): ${data?.error || "unknown error"}`);
    for (const reason of data?.reasons || []) err(`  - ${reason}`);
    if (res.status === 401) err(`Create or check your key at ${parsed.baseUrl}/developers`);
    return 2;
  }
  if (parsed.json) out(JSON.stringify(data, null, 2));
  else out(formatSummary(data, { baseUrl: parsed.baseUrl, tier: parsed.command === "tier2" ? "Tier 2" : "Tier 1" }));
  const breaching = (data.findings || []).filter((f) => meetsThreshold(f.severity, parsed.failOn));
  if (breaching.length) {
    err(`${breaching.length} finding(s) at or above "${parsed.failOn}" severity.`);
    return 1;
  }
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = await runCli({ argv: process.argv.slice(2) });
}
