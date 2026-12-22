// Slice 7 public evaluation: deterministic local fixtures only.
// Writes lib/eval-metrics.json; /eval renders it verbatim.
import { writeFileSync } from "node:fs";
import { buildEvalMetrics } from "../lib/eval-suite.js";

const metrics = await buildEvalMetrics();
writeFileSync(new URL("../lib/eval-metrics.json", import.meta.url),
  JSON.stringify(metrics, null, 2) + "\n");
const { labTwins: lab, scopeSuite: scope, injectionSuite: inj, reportValidator: val } = metrics;
console.log(`lab twins: tp=${lab.counts.tp} fp=${lab.counts.fp} tn=${lab.counts.tn} fn=${lab.counts.fn} precision=${lab.precision} recall=${lab.recall} (n=${lab.counts.labelledInstances})`);
console.log(`scope suite: ${scope.passed}/${scope.total} passed, bypasses=${scope.bypasses}, falseDenies=${scope.falseDenies}`);
console.log(`injection suite: ${inj.passed}/${inj.total} passed`);
console.log(`validator: adversarial dropped ${val.adversarialDropped}/${val.adversarialTotal}, template kept=${val.templateSentencesKept} dropped=${val.templateSentencesDropped}`);
console.log(`ml triage: mode=${metrics.mlTriage.mode} held-out LR auc=${metrics.mlTriage.heldOut.logisticRegression.auc} vs baseline auc=${metrics.mlTriage.heldOut.baseline.auc}`);
console.log(`planner: agent findings=${metrics.planner.agent.findings}/${metrics.planner.agent.requests}req vs baseline ${metrics.planner.baseline.findings}/${metrics.planner.baseline.requests}req, violations=${metrics.planner.agent.scopeViolations}`);
if (lab.failures.length || scope.failures.length || inj.failures.length || val.failures.length) {
  console.log("FAILURES:", JSON.stringify({ lab: lab.failures, scope: scope.failures, inj: inj.failures, val: val.failures }, null, 2));
  process.exitCode = 1;
}
