// Phase 7C retrain comparison: adjudicated labels -> held-out precision
// of the deployed triage model vs a model retrained on the adjudicated
// train split. Honest gates: n < 20, or a single class, means NO
// retrain and no claim — the numbers say so. Deterministic split by
// finding-id hash so reruns are identical. This never overwrites the
// deployed weights; promotion is a human decision after review.
import { createHash } from "node:crypto";
import { extractFeatures } from "./ml/features.js";
import { trainLogistic, predictLogistic } from "./ml/model.js";
import { loadWeights } from "./triage.js";
import { MIN_RETRAIN_LABELS } from "./adjudication.js";

const labelY = (l) => (l.label === "rejected" ? 0 : 1); // confirmed/downgraded = real
function featuresOf(l) {
  if (Array.isArray(l.snapshot?.features)) return l.snapshot.features;
  return extractFeatures(l.snapshot || {});
}
function precisionAt(scores, ys, threshold = 0.5) {
  let tp = 0, fp = 0;
  scores.forEach((s, i) => { if (s >= threshold) { if (ys[i]) tp++; else fp++; } });
  return { precision: tp + fp ? Number((tp / (tp + fp)).toFixed(4)) : null, tp, fp,
    predictedPositive: tp + fp };
}
const isHeldOut = (l) =>
  parseInt(createHash("sha256").update(`${l.reportId}:${l.findingId}`).digest("hex").slice(0, 2), 16) % 10 < 3;

export function evaluateRetrain(dataset, { weights = loadWeights() } = {}) {
  const labels = dataset?.labels || dataset || [];
  const n = labels.length;
  const positives = labels.filter((l) => labelY(l) === 1).length;
  const base = { n, positives, negatives: n - positives, minLabels: MIN_RETRAIN_LABELS };
  if (n < MIN_RETRAIN_LABELS)
    return { ...base, retrained: false,
      verdict: `Only ${n} adjudicated label(s); no retrain attempted and no precision claim made until n >= ${MIN_RETRAIN_LABELS}.` };
  if (!positives || positives === n)
    return { ...base, retrained: false,
      verdict: "Labels are single-class; precision comparison is meaningless. Collect both confirmed and rejected adjudications." };
  const heldOut = labels.filter(isHeldOut), train = labels.filter((l) => !isHeldOut(l));
  if (heldOut.length < 5 || train.length < 10 ||
      !heldOut.some((l) => labelY(l)) || heldOut.every((l) => labelY(l)))
    return { ...base, retrained: false, heldOut: heldOut.length,
      verdict: "Held-out split too small or single-class; no retrain claim." };
  const Xtr = train.map(featuresOf), ytr = train.map(labelY);
  const Xho = heldOut.map(featuresOf), yho = heldOut.map(labelY);
  const before = weights
    ? precisionAt(Xho.map((x) => predictLogistic(weights, x)), yho) : null;
  const model = trainLogistic(Xtr, ytr, { epochs: 400 });
  const after = precisionAt(Xho.map((x) => predictLogistic(model, x)), yho);
  return { ...base, retrained: true, trainN: train.length, heldOutN: heldOut.length,
    split: "deterministic 70/30 by sha256(reportId:findingId)",
    before: before && { modelVersion: weights.modelVersion, ...before },
    after: { modelVersion: "adjudicated-retrain-candidate (not deployed)", ...after },
    verdict: before && after.precision !== null && before.precision !== null
      ? (after.precision > before.precision
        ? "Retrained candidate beats deployed precision on held-out adjudications; human review required before any promotion — weights NOT overwritten."
        : "Retrained candidate does not beat deployed precision on held-out adjudications; keep deployed model.")
      : "Precision undefined on held-out split (no predicted positives); no claim." };
}
