// Re-scan diff by finding fingerprint (pure; unit-tested).
// Honesty rule: "fixed" means only "not observed in the newer scan" —
// a passive scan can miss things, so the UI must say exactly that.
const brief = (f) => ({
  fingerprint: f.fingerprint, checkId: f.checkId, title: f.title,
  severity: f.severity, confidence: f.confidence,
});

export function diffFindings(previousFindings, currentFindings) {
  const prev = new Map((previousFindings || []).map((f) => [f.fingerprint, f]));
  const curr = new Map((currentFindings || []).map((f) => [f.fingerprint, f]));
  const added = [], fixed = [], stillOpen = [], changed = [];
  for (const [fp, f] of curr) {
    const p = prev.get(fp);
    if (!p) { added.push(brief(f)); continue; }
    if (p.severity !== f.severity || p.confidence !== f.confidence)
      changed.push({ ...brief(f), previousSeverity: p.severity, previousConfidence: p.confidence });
    else stillOpen.push(brief(f));
  }
  for (const [fp, f] of prev) if (!curr.has(fp)) fixed.push(brief(f));
  return {
    counts: { new: added.length, fixed: fixed.length, stillOpen: stillOpen.length, changed: changed.length },
    new: added, fixed, stillOpen, changed,
  };
}

// diff: null when there is no previous recorded scan for the host.
export function buildScanDiff(previousReport, currentReport) {
  if (!previousReport) return null;
  return {
    previousScanId: previousReport.id || null,
    previousStartedAt: previousReport.startedAt || null,
    host: currentReport?.target?.host || previousReport?.target?.host || null,
    ...diffFindings(previousReport.findings, currentReport?.findings),
    note: "\"Fixed\" means not observed in this scan — a passive scan can miss things, so treat it as 'no longer seen', not proof of remediation.",
  };
}
