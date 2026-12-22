// Slice 6 planner evaluation: agent vs deterministic baseline on seeded
// simulated worlds. Writes lib/planner-metrics.json (gate decision drives
// the default planner). Deterministic: same seed -> same metrics.
import { writeFileSync } from "node:fs";
import { evaluatePlanners } from "../lib/planner-eval.js";

const metrics = await evaluatePlanners();
writeFileSync(new URL("../lib/planner-metrics.json", import.meta.url),
  JSON.stringify(metrics, null, 2) + "\n");
const { baseline: b, agent: a } = metrics;
console.log(`worlds=${metrics.worldCount} planted=${metrics.plantedTotal} clean=${metrics.cleanWorlds}`);
console.log(`baseline: findings=${b.findings} requests=${b.requests} f/10req=${b.findingsPer10Requests} firstConfirmed~${b.meanRequestsToFirstConfirmed} cleanReq=${b.cleanSiteRequests} violations=${b.scopeViolations}`);
console.log(`agent:    findings=${a.findings} requests=${a.requests} f/10req=${a.findingsPer10Requests} firstConfirmed~${a.meanRequestsToFirstConfirmed} cleanReq=${a.cleanSiteRequests} violations=${a.scopeViolations} earlyStops=${a.earlyStops}`);
console.log(`early-stop: ${metrics.earlyStop.correct}/${metrics.earlyStop.sites} correct, missedVsBaseline=${metrics.earlyStop.missedVsBaseline}`);
console.log(`gate: ${metrics.gate.mode}`);
