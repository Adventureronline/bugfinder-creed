// SARIF 2.1.0 export (pure; unit-tested). One rule per checkId,
// one result per finding. Confidence/severity/bounty tags ride in
// properties — SARIF level alone must not inflate a Candidate.
const LEVELS = { critical: "error", high: "error", medium: "warning", low: "note", info: "note" };

function cweNumber(cwe) {
  const m = /^CWE-(\d+)$/.exec(cwe || "");
  return m ? m[1] : null;
}

export function toSarif(report) {
  const findings = report?.findings || [];
  const rulesById = new Map();
  for (const f of findings) {
    if (rulesById.has(f.checkId)) continue;
    const n = cweNumber(f.cwe);
    rulesById.set(f.checkId, {
      id: f.checkId,
      name: f.checkId.replace(/[^A-Za-z0-9]/g, "_"),
      shortDescription: { text: f.title },
      fullDescription: { text: f.impact || f.title },
      help: { text: f.remediation || "See report evidence." },
      ...(n ? { helpUri: `https://cwe.mitre.org/data/definitions/${n}.html` } : {}),
      properties: {
        tags: ["security", ...(f.cwe ? [f.cwe] : [])],
        ...(f.cwe ? { cwe: f.cwe } : {}),
      },
    });
  }
  const targetUri = report?.target?.finalUrl || report?.target?.normalized || "about:blank";
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "BugFinder Creed",
          informationUri: "https://bugfinder-creed.vercel.app/",
          version: report?.rulesetVersion || "tier1",
          rules: [...rulesById.values()],
        },
      },
      invocations: [{
        executionSuccessful: true,
        ...(report?.startedAt ? { startTimeUtc: report.startedAt } : {}),
        properties: {
          scanId: report?.id || null, tier: report?.tier ?? 1,
          rulesetVersion: report?.rulesetVersion || null,
          target: targetUri,
          note: "Tier 1 passive assessment. Confidence classes: confirmed/probable/candidate/informational — a candidate is a version-string match, not proof of exploitability.",
        },
      }],
      results: findings.map((f) => ({
        ruleId: f.checkId,
        level: LEVELS[f.severity] || "note",
        message: { text: `${f.title} — ${f.evidence || ""}`.trim() },
        locations: [{
          physicalLocation: { artifactLocation: { uri: f.url || targetUri } },
        }],
        partialFingerprints: { "bugfinder-creed/fingerprint": f.fingerprint },
        properties: {
          findingId: f.id, severity: f.severity, confidence: f.confidence,
          cwe: f.cwe || null, bountyEligibility: f.bountyEligibility || null,
          ...(f.kev ? { kev: true } : {}),
          ...(f.epss ? { epss: f.epss } : {}),
        },
      })),
    }],
  };
}
