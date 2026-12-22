// Phase 3A benchmark runner: fixture twins + local Juice Shop (if
// reachable) + FP-hunt summary + triage calibration ->
// lib/benchmark-metrics.json. Reproduce: npm run benchmark
// Juice Shop: download the official release, start it locally
// (node build/app, PORT=3001), then run this. If unreachable, the
// juice section records that honestly instead of failing the run.
import { readFileSync, writeFileSync } from "node:fs";
import { runFixtureBenchmark, runJuiceBenchmark } from "../lib/benchmark.js";
import { evaluateCalibration } from "../lib/calibration.js";

const origin = process.env.BFC_JUICE_ORIGIN || "http://127.0.0.1:3001";
const fixture = await runFixtureBenchmark();

let juice;
try {
  const probe = await fetch(`${origin}/`, { signal: AbortSignal.timeout(5000) });
  if (!probe.ok) throw new Error(`HTTP ${probe.status}`);
  juice = await runJuiceBenchmark(origin);
  juice.version = "OWASP Juice Shop v20.5.0 (official GitHub release, node24 linux x64, operator-started locally)";
} catch (e) {
  // Preserve a previous real Juice Shop run rather than erasing it
  // when the local instance is not running this time (Phase 3B
  // fixture-only regeneration must not destroy 3A evidence).
  let previous = null;
  try {
    previous = JSON.parse(readFileSync(new URL("../lib/benchmark-metrics.json", import.meta.url), "utf8")).juice;
  } catch {}
  juice = previous?.counts ? {
    ...previous,
    preservedNote: `Juice Shop not reachable at ${origin} during this regeneration (${e.message}); previous local run preserved verbatim. Re-run with Juice Shop up to refresh.`,
  } : {
    kind: "juice-shop-local", origin, status: "not-run",
    reason: `Juice Shop not reachable at ${origin} (${e.message}). Start the official release locally (node build/app) and re-run npm run benchmark.`,
  };
}

const fpHunt = JSON.parse(readFileSync(new URL("../lib/fp-hunt.json", import.meta.url), "utf8"));
const juiceLabelled = juice.findings
  ? juice.findings.map((f) => ({ checkId: f.checkId, confidence: f.confidence,
      probability: f.probability, label: 1, source: "juice-shop" }))
  : [];
// lib/fp-hunt.json may be the trimmed post-push copy (labelledFindings
// removed, count kept). Then calibration cannot be recomputed from
// raw labels — preserve the previous calibration section verbatim
// instead of fabricating or crashing.
const fpLabelled = Array.isArray(fpHunt.labelledFindings) ? fpHunt.labelledFindings : null;
const allLabelled = [...fixture.labelledFindings, ...juiceLabelled, ...(fpLabelled || [])];
// Deterministic shuffle so the every-3rd held-out split is not source-pure.
let seed = 42;
const rnd = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; };
const shuffled = [...allLabelled].sort(() => rnd() - 0.5);
const actionable = shuffled.filter((i) => ["probable", "confirmed"].includes(i.confidence));

const metrics = {
  generatedAt: new Date().toISOString(),
  generator: "scripts/run-benchmark.mjs",
  fixture,
  juice,
  fpHunt: {
    generatedAt: fpHunt.generatedAt, method: fpHunt.method,
    totals: fpHunt.totals, totalFindings: fpHunt.totalFindings,
    byCheckId: fpHunt.byCheckId, bugsFixed: fpHunt.bugsFixed,
    sites: fpHunt.sites.map(({ site, reportId, findings, adjudication }) =>
      ({ site, reportId, findings, adjudication })),
    limits: fpHunt.limits,
  },
  calibration: fpLabelled ? {
    allFindings: evaluateCalibration(shuffled),
    actionableProbableConfirmed: evaluateCalibration(actionable),
    note: "All-findings set is dominated by informational hygiene TPs (high base rate); the probable+confirmed subset is the actionable calibration picture. Neither ships a recalibration layer at current negative counts — see decision fields.",
  } : (() => {
    let previous = null;
    try {
      previous = JSON.parse(readFileSync(new URL("../lib/benchmark-metrics.json", import.meta.url), "utf8")).calibration;
    } catch {}
    return previous ? {
      ...previous,
      preservedNote: "fp-hunt labelledFindings trimmed from lib/fp-hunt.json after push; calibration preserved verbatim from the Phase 3A run (fixture/juice sections above are freshly regenerated).",
    } : {
      allFindings: evaluateCalibration(shuffled),
      actionableProbableConfirmed: evaluateCalibration(actionable),
      note: "Computed without FP-hunt labels (trimmed file); fixture+juice only.",
    };
  })(),
};
writeFileSync(new URL("../lib/benchmark-metrics.json", import.meta.url),
  JSON.stringify(metrics, null, 1) + "\n");
console.log(`fixture: TP ${fixture.totals.tp} FN ${fixture.totals.fn} FP ${fixture.totals.fp} TN ${fixture.totals.tn} precision ${fixture.totals.precision} recall ${fixture.totals.recall}`);
console.log(juice.counts
  ? `juice: TP ${juice.counts.tp} FN ${juice.counts.fn} FP ${juice.counts.fp} TN ${juice.counts.tn} not-tested ${juice.counts.notTested}`
  : `juice: not run (${juice.reason})`);
console.log(`fp-hunt: ${JSON.stringify(fpHunt.totals)} of ${fpHunt.totalFindings}`);
console.log(`calibration (actionable): ${metrics.calibration.actionableProbableConfirmed.decision}`);
