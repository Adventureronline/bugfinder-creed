// Severity ordering shared by the developer API, batch mode and docs.
// The GitHub Action and CLI carry their own copies of this tiny table
// because they ship standalone (action checkout / npm package).
export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

export function severityRank(severity) {
  return RANK[String(severity || "").toLowerCase()] || 0;
}

// "none" is a valid threshold meaning "never fail".
export function isValidThreshold(value) {
  return value === "none" || SEVERITIES.includes(String(value || "").toLowerCase());
}

export function meetsThreshold(severity, threshold) {
  const t = String(threshold || "none").toLowerCase();
  if (t === "none") return false;
  return severityRank(severity) >= severityRank(t) && severityRank(t) > 0;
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

export function highestSeverity(findings = []) {
  let best = null;
  for (const f of findings || [])
    if (severityRank(f?.severity) > severityRank(best)) best = String(f.severity).toLowerCase();
  return best;
}
