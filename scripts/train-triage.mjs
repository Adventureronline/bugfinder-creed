// Train + evaluate ML triage (slice 5) and write the committed artefacts:
//   lib/ml/weights.json  — deployed logistic-regression weights + mode
//   lib/ml/metrics.json  — held-out metrics published on /models
// Deterministic: fixed seed, no timestamps. Re-running reproduces both
// files byte-for-byte. Nothing is tuned on the held-out families; the
// active/shadow decision rule below was fixed before seeing results:
// LR (the pre-registered primary model) ships ACTIVE only if it beats the
// deterministic baseline on BOTH held-out AUC and precision@20, otherwise
// it ships in SHADOW mode (probability shown, ordering unchanged).
import { writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { generateDataset, splitByFamily, DATASET_SEED, INSTANCES_PER_FAMILY, FAMILY_NAMES } from "../lib/ml/dataset.js";
import { extractFeatures, FEATURE_NAMES } from "../lib/ml/features.js";
import { trainLogistic, predictLogistic, trainMlp, predictMlp } from "../lib/ml/model.js";
import { evaluateScores, baselineScore, baselineProbability, failureExamples } from "../lib/ml/evaluate.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const MODEL_VERSION = "triage-lr-0.1.0";

const dataset = generateDataset();
const { train, test, trainFamilies, testFamilies } = splitByFamily(dataset);
const XTrain = train.map(extractFeatures), yTrain = train.map((x) => x.label);
const XTest = test.map(extractFeatures), yTest = test.map((x) => x.label);

const lr = trainLogistic(XTrain, yTrain);
const mlp = trainMlp(XTrain, yTrain);
const lrProbs = XTest.map((x) => predictLogistic(lr, x));
const mlpProbs = XTest.map((x) => predictMlp(mlp, x));

const metrics = {
  modelVersion: MODEL_VERSION,
  dataset: {
    kind: "fixture-family synthetic evidence signals, labels by construction (paired vulnerable/fixed templates) — NOT field data",
    seed: DATASET_SEED,
    instances: dataset.length,
    instancesPerFamily: INSTANCES_PER_FAMILY,
    families: FAMILY_NAMES,
    positives: dataset.filter((x) => x.label === 1).length,
    negatives: dataset.filter((x) => x.label === 0).length,
    hardNegatives: dataset.filter((x) => x.hardNegative).length,
    sha256: createHash("sha256").update(JSON.stringify(dataset)).digest("hex"),
  },
  split: {
    method: "family-held-out: whole fixture templates in train XOR test (no random-row leakage)",
    trainFamilies, testFamilies,
    trainInstances: train.length, testInstances: test.length,
    testPositives: yTest.filter((y) => y === 1).length,
    testNegatives: yTest.filter((y) => y === 0).length,
  },
  features: FEATURE_NAMES,
  heldOut: {
    logisticRegression: evaluateScores({ scores: lrProbs, probabilities: lrProbs, labels: yTest }),
    mlp: evaluateScores({ scores: mlpProbs, probabilities: mlpProbs, labels: yTest }),
    baseline: evaluateScores({
      scores: test.map(baselineScore),
      probabilities: test.map(baselineProbability),
      labels: yTest,
    }),
  },
  failures: failureExamples(test, lrProbs),
  decisionRule: "Pre-registered: logistic regression (primary model; MLP is comparison only) ships ACTIVE only if held-out AUC and precision@20 both beat the deterministic confidence+severity baseline; otherwise SHADOW (probability displayed, ordering unchanged). No tuning on the held-out families.",
};
const beatsBaseline =
  metrics.heldOut.logisticRegression.auc > metrics.heldOut.baseline.auc &&
  metrics.heldOut.logisticRegression.precisionAt20 > metrics.heldOut.baseline.precisionAt20;
metrics.mode = beatsBaseline ? "active" : "shadow";

const weights = {
  modelVersion: MODEL_VERSION,
  mode: metrics.mode,
  kind: lr.kind,
  featureNames: FEATURE_NAMES,
  weights: lr.weights,
  bias: lr.bias,
  scaler: lr.scaler,
  datasetSha256: metrics.dataset.sha256,
  heldOut: metrics.heldOut.logisticRegression,
  baselineHeldOut: metrics.heldOut.baseline,
};

writeFileSync(join(root, "lib/ml/weights.json"), JSON.stringify(weights, null, 2) + "\n");
writeFileSync(join(root, "lib/ml/metrics.json"), JSON.stringify(metrics, null, 2) + "\n");

console.log(`dataset ${dataset.length} instances, ${FAMILY_NAMES.length} families; train ${train.length} (${trainFamilies.length} families) / test ${test.length} (${testFamilies.length} families: ${testFamilies.join(", ")})`);
for (const [name, m] of Object.entries(metrics.heldOut))
  console.log(`${name.padEnd(20)} AUC ${m.auc}  P@10 ${m.precisionAt10}  P@20 ${m.precisionAt20}  P ${m.precision}  R ${m.recall}  F1 ${m.f1}  Brier ${m.brier}  confusion ${JSON.stringify(m.confusion)}`);
console.log(`mode: ${metrics.mode}`);
