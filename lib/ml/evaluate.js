// Evaluation for ML triage (slice 5). All metrics computed on the
// family-held-out test split; nothing here tunes on test. The baseline is
// the deterministic ordering the product already used before slice 5:
// confidence class first, then severity (lib/scan.js sort), with a
// confidence-only probability mapping for Brier score.
import { SEVERITY_SCORE, CONFIDENCE_SCORE } from "./features.js";

export function baselineScore(instance) {
  return (CONFIDENCE_SCORE[instance.confidence] ?? 0) * 10 + (SEVERITY_SCORE[instance.severity] ?? 0);
}
export const BASELINE_PROBABILITY = { confirmed: 0.9, probable: 0.65, candidate: 0.35, informational: 0.15 };
export const baselineProbability = (instance) => BASELINE_PROBABILITY[instance.confidence] ?? 0.15;

// AUC via Mann–Whitney U with tie handling.
export function auc(scores, labels) {
  const pos = scores.filter((_, i) => labels[i] === 1);
  const neg = scores.filter((_, i) => labels[i] === 0);
  if (!pos.length || !neg.length) return null;
  let wins = 0;
  for (const p of pos) for (const n of neg) wins += p > n ? 1 : p === n ? 0.5 : 0;
  return wins / (pos.length * neg.length);
}

export function precisionAtK(scores, labels, k) {
  const order = scores.map((s, i) => [s, labels[i]]).sort((a, b) => b[0] - a[0]);
  const top = order.slice(0, Math.min(k, order.length));
  return top.filter(([, y]) => y === 1).length / top.length;
}

export function confusionAt(probabilities, labels, threshold = 0.5) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  probabilities.forEach((p, i) => {
    const pred = p >= threshold ? 1 : 0;
    if (pred === 1 && labels[i] === 1) tp++;
    else if (pred === 1) fp++;
    else if (labels[i] === 1) fn++;
    else tn++;
  });
  const precision = tp + fp ? tp / (tp + fp) : 0;
  const recall = tp + fn ? tp / (tp + fn) : 0;
  const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0;
  return { tp, fp, tn, fn, precision, recall, f1 };
}

export const brier = (probabilities, labels) =>
  probabilities.reduce((sum, p, i) => sum + (p - labels[i]) ** 2, 0) / probabilities.length;

const round = (x, digits = 4) => (x === null || x === undefined ? null : Number(x.toFixed(digits)));

// scores: ranking scores; probabilities: calibrated-ish values for
// threshold/Brier metrics (same array for models; baseline passes its
// ordering score + confidence-mapping probabilities separately).
export function evaluateScores({ scores, probabilities, labels }) {
  const c = confusionAt(probabilities, labels, 0.5);
  return {
    auc: round(auc(scores, labels)),
    precisionAt10: round(precisionAtK(scores, labels, 10)),
    precisionAt20: round(precisionAtK(scores, labels, 20)),
    precision: round(c.precision),
    recall: round(c.recall),
    f1: round(c.f1),
    brier: round(brier(probabilities, labels)),
    confusion: { tp: c.tp, fp: c.fp, tn: c.tn, fn: c.fn },
  };
}

// Worst held-out mistakes for the primary model, published on /models:
// highest-probability false positives and lowest-probability false
// negatives, with family so readers can see where it fails.
export function failureExamples(instances, probabilities, limit = 5) {
  const rows = instances.map((x, i) => ({
    family: x.family, checkId: x.checkId, severity: x.severity,
    confidence: x.confidence, label: x.label, hardNegative: !!x.hardNegative,
    probability: round(probabilities[i]),
  }));
  return {
    falsePositives: rows.filter((r) => r.label === 0 && r.probability >= 0.5)
      .sort((a, b) => b.probability - a.probability).slice(0, limit),
    falseNegatives: rows.filter((r) => r.label === 1 && r.probability < 0.5)
      .sort((a, b) => a.probability - b.probability).slice(0, limit),
  };
}
