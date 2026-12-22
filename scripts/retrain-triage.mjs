// Phase 7C: node scripts/retrain-triage.mjs <exported-labels.json>
// Compares deployed vs adjudicated-retrain precision on held-out labels.
// Never overwrites deployed weights.
import { readFileSync } from "node:fs";
import { evaluateRetrain } from "../lib/retrain.js";
const file = process.argv[2];
if (!file) { console.error("Usage: node scripts/retrain-triage.mjs <labels.json> (from GET /api/adjudication)"); process.exit(2); }
console.log(JSON.stringify(evaluateRetrain(JSON.parse(readFileSync(file, "utf8"))), null, 2));
