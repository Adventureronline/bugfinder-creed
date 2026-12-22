// Phase 3A triage calibration: reliability bins + Brier on labelled
// findings (benchmark + FP hunt), Platt recalibration fitted with a
// held-out check. Pure math, unit-tested against known values.
//
// Honesty contract: with small labelled n, bins are published with
// counts and the recalibration only ships if it improves held-out
// Brier; otherwise the layer stays identity and says so.
import { sigmoid } from "./ml/model.js";

export const CALIBRATION_VERSION = "calibration-0.1.0";

// items: [{probability, label: 0|1}]
export function reliabilityBins(items, binCount = 5) {
  const bins = Array.from({ length: binCount }, (_, i) => ({
    range: [Number((i / binCount).toFixed(2)), Number(((i + 1) / binCount).toFixed(2))],
    n: 0, positives: 0, meanPredicted: null, observedRate: null,
  }));
  const sums = new Array(binCount).fill(0);
  for (const { probability, label } of items) {
    if (probability === null || probability === undefined) continue;
    const idx = Math.min(binCount - 1, Math.floor(probability * binCount));
    bins[idx].n++;
    bins[idx].positives += label ? 1 : 0;
    sums[idx] += probability;
  }
  bins.forEach((b, i) => {
    if (b.n) {
      b.meanPredicted = Number((sums[i] / b.n).toFixed(4));
      b.observedRate = Number((b.positives / b.n).toFixed(4));
    }
  });
  return bins;
}

export function brierScore(items) {
  const usable = items.filter((i) => i.probability !== null && i.probability !== undefined);
  if (!usable.length) return null;
  return Number((usable.reduce((s, i) => s + (i.probability - i.label) ** 2, 0) / usable.length).toFixed(4));
}

// Expected calibration error: n-weighted |meanPredicted - observed|.
export function expectedCalibrationError(items, binCount = 5) {
  const bins = reliabilityBins(items, binCount);
  const n = bins.reduce((s, b) => s + b.n, 0);
  if (!n) return null;
  return Number((bins.reduce((s, b) =>
    b.n ? s + (b.n / n) * Math.abs(b.meanPredicted - b.observedRate) : s, 0)).toFixed(4));
}

const logit = (p) => Math.log(Math.min(0.999, Math.max(0.001, p)) /
  (1 - Math.min(0.999, Math.max(0.001, p))));

// Platt scaling: p' = sigmoid(a * logit(p) + b), fitted by gradient
// descent on log-loss with L2 pull toward identity (a=1, b=0) so a
// tiny labelled set cannot produce a wild recalibration.
export function fitPlatt(items, { epochs = 800, lr = 0.05, l2 = 0.02 } = {}) {
  const usable = items.filter((i) => i.probability !== null && i.probability !== undefined);
  let a = 1, b = 0;
  if (usable.length < 10) return { a, b, fitted: false, reason: `only ${usable.length} labelled items (<10); identity kept` };
  const xs = usable.map((i) => logit(i.probability));
  for (let epoch = 0; epoch < epochs; epoch++) {
    let ga = 0, gb = 0;
    for (let i = 0; i < usable.length; i++) {
      const p = sigmoid(a * xs[i] + b);
      const err = p - usable[i].label;
      ga += err * xs[i];
      gb += err;
    }
    ga = ga / usable.length + l2 * (a - 1);
    gb = gb / usable.length + l2 * b;
    a -= lr * ga;
    b -= lr * gb;
  }
  return { a: Number(a.toFixed(4)), b: Number(b.toFixed(4)), fitted: true };
}

export function applyPlatt(probability, { a, b }) {
  if (probability === null || probability === undefined) return probability;
  return Number(sigmoid(a * logit(probability) + b).toFixed(4));
}

// Deterministic split (every 3rd item held out, order as supplied —
// callers interleave sources so the split is not source-pure).
export function evaluateCalibration(items, { binCount = 5 } = {}) {
  const usable = items.filter((i) => i.probability !== null && i.probability !== undefined);
  const train = usable.filter((_, i) => i % 3 !== 2);
  const heldOut = usable.filter((_, i) => i % 3 === 2);
  const platt = fitPlatt(train);
  const recal = (list) => list.map((i) => ({ ...i, probability: applyPlatt(i.probability, platt) }));
  const before = {
    brier: brierScore(usable), ece: expectedCalibrationError(usable, binCount),
    bins: reliabilityBins(usable, binCount),
    heldOutBrier: brierScore(heldOut),
  };
  const afterItems = recal(usable);
  const after = {
    brier: brierScore(afterItems), ece: expectedCalibrationError(afterItems, binCount),
    bins: reliabilityBins(afterItems, binCount),
    heldOutBrier: brierScore(recal(heldOut)),
  };
  // Ship guard: recalibration fitted on a handful of negatives is
  // overfit even if held-out Brier improves (Phase 3A: 34 pos / 4 neg
  // in the probable+confirmed subset compressed all probabilities
  // toward the base rate). Require >=20 of each class.
  const positives = usable.filter((i) => i.label).length;
  const negatives = usable.length - positives;
  const enoughClasses = positives >= 20 && negatives >= 20;
  const ships = platt.fitted && enoughClasses && heldOut.length >= 5 &&
    after.heldOutBrier !== null && before.heldOutBrier !== null &&
    after.heldOutBrier < before.heldOutBrier;
  return {
    version: CALIBRATION_VERSION,
    n: usable.length,
    positives: usable.filter((i) => i.label).length,
    negatives: usable.filter((i) => !i.label).length,
    split: { train: train.length, heldOut: heldOut.length, method: "deterministic every-3rd held out" },
    platt: { ...platt, ships },
    before, after,
    decision: ships
      ? `Platt recalibration ships: held-out Brier ${before.heldOutBrier} -> ${after.heldOutBrier}.`
      : `Recalibration does NOT ship (identity kept): ${!platt.fitted ? platt.reason : !enoughClasses ? `only ${positives} positives / ${negatives} negatives labelled (need >=20 each); Platt fit (a=${platt.a}, b=${platt.b}) would compress probabilities toward the base rate on too few negatives, held-out Brier ${before.heldOutBrier} -> ${after.heldOutBrier} notwithstanding` : `held-out Brier ${before.heldOutBrier} -> ${after.heldOutBrier} is not an improvement`}. Raw probabilities remain as-is; bins above are the honest calibration picture at this n.`,
    limits: "Labelled findings come from the fixture benchmark + FP-hunt adjudication, not a field sample of scanner output; bins with small n are noisy and shown with counts.",
  };
}
