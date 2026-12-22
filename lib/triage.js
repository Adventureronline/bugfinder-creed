// ML triage integration (slice 5).
//
// Contract, enforced here and unit-tested:
//  * attach `triage: { probability, modelVersion, mode }` to each finding;
//  * ACTIVE mode: reorder findings WITHIN a confidence class by descending
//    probability (severity breaks ties);
//  * SHADOW mode: probability is attached/displayed but ordering is the
//    pre-slice-5 deterministic confidence→severity order, unchanged;
//  * NEVER create, delete, severity-change, confidence-change or promote
//    a finding. Count, ids, severities and confidences are invariant.
//  * Missing/corrupt weights degrade gracefully: findings returned in
//    deterministic order with no triage field.
import { createRequire } from "node:module";
import { extractFeatures, SEVERITY_SCORE, CONFIDENCE_SCORE } from "./ml/features.js";
import { predictLogistic } from "./ml/model.js";

let cachedWeights;
export function loadWeights() {
  if (cachedWeights !== undefined) return cachedWeights;
  try {
    const require = createRequire(import.meta.url);
    const w = require("./ml/weights.json");
    cachedWeights = (w && Array.isArray(w.weights) && w.scaler && w.modelVersion) ? w : null;
  } catch {
    cachedWeights = null;
  }
  return cachedWeights;
}
// Test hook: inject weights (or null) without touching the committed file.
export function _setWeightsForTest(w) { cachedWeights = w; }

export function scoreFinding(finding, weights = loadWeights()) {
  if (!weights) return null;
  try {
    const probability = predictLogistic(weights, extractFeatures(finding));
    return {
      probability: Number(probability.toFixed(4)),
      modelVersion: weights.modelVersion,
      mode: weights.mode === "active" ? "active" : "shadow",
    };
  } catch {
    return null;
  }
}

const confRank = (f) => -(CONFIDENCE_SCORE[f.confidence] ?? 0); // confirmed first
const sevRank = (f) => -(SEVERITY_SCORE[f.severity] ?? 0);     // critical first

export function applyTriage(findings, weights = loadWeights()) {
  const list = [...(findings || [])];
  if (!weights) {
    return list.sort((a, b) => confRank(a) - confRank(b) || sevRank(a) - sevRank(b));
  }
  for (const f of list) {
    const triage = scoreFinding(f, weights);
    if (triage) f.triage = triage;
  }
  const active = weights.mode === "active";
  return list.sort((a, b) =>
    confRank(a) - confRank(b) ||
    (active ? (b.triage?.probability ?? 0) - (a.triage?.probability ?? 0) : 0) ||
    sevRank(a) - sevRank(b));
}

export function triageNote(weights = loadWeights()) {
  if (!weights) return null;
  return weights.mode === "active"
    ? `ML triage (${weights.modelVersion}, active): findings carry a true-positive probability and are reordered within each confidence class only. The model never creates, deletes or severity-changes findings. Metrics and dataset limits: /models.`
    : `ML triage (${weights.modelVersion}, shadow): probabilities are shown for evaluation only and do not change ordering — the model did not beat the deterministic baseline on held-out fixture families. See /models.`;
}
