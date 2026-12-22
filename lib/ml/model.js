// From-scratch models for ML triage (slice 5): logistic regression
// (primary, deployed) and a 1-hidden-layer MLP (DL comparison).
// No ML libraries — gradient descent / backprop written out, deterministic
// seeds, feature standardisation fitted on the training split only.
import { rng } from "./dataset.js";

export const sigmoid = (z) => 1 / (1 + Math.exp(-Math.max(-35, Math.min(35, z))));

export function standardizer(X) {
  const d = X[0].length;
  const mean = Array(d).fill(0), std = Array(d).fill(0);
  for (const x of X) for (let j = 0; j < d; j++) mean[j] += x[j] / X.length;
  for (const x of X) for (let j = 0; j < d; j++) std[j] += (x[j] - mean[j]) ** 2 / X.length;
  for (let j = 0; j < d; j++) std[j] = Math.sqrt(std[j]) || 1;
  return { mean, std };
}
export const applyStandardizer = (scaler, x) => x.map((v, j) => (v - scaler.mean[j]) / scaler.std[j]);

// Logistic regression, full-batch gradient descent with L2 (bias exempt).
export function trainLogistic(X, y, { epochs = 600, lr = 0.5, l2 = 0.01 } = {}) {
  const scaler = standardizer(X);
  const Z = X.map((x) => applyStandardizer(scaler, x));
  const d = X[0].length;
  const w = Array(d).fill(0);
  let b = 0;
  const losses = [];
  for (let epoch = 0; epoch < epochs; epoch++) {
    const gradW = Array(d).fill(0);
    let gradB = 0, loss = 0;
    for (let i = 0; i < Z.length; i++) {
      let z = b;
      for (let j = 0; j < d; j++) z += w[j] * Z[i][j];
      const p = sigmoid(z);
      const err = p - y[i];
      loss += -(y[i] * Math.log(p + 1e-12) + (1 - y[i]) * Math.log(1 - p + 1e-12));
      for (let j = 0; j < d; j++) gradW[j] += (err * Z[i][j]) / Z.length;
      gradB += err / Z.length;
    }
    for (let j = 0; j < d; j++) w[j] -= lr * (gradW[j] + l2 * w[j]);
    b -= lr * gradB;
    if (epoch % 100 === 0 || epoch === epochs - 1) losses.push(loss / Z.length);
  }
  return { kind: "logistic-regression", weights: w, bias: b, scaler, losses };
}
export function predictLogistic(model, x) {
  const z = applyStandardizer(model.scaler, x);
  let s = model.bias;
  for (let j = 0; j < z.length; j++) s += model.weights[j] * z[j];
  return sigmoid(s);
}

// MLP: input -> hidden (tanh) -> sigmoid output. Backprop from scratch,
// full-batch, L2 on weight matrices, seeded Xavier-ish init.
export function trainMlp(X, y, { hidden = 12, epochs = 500, lr = 0.3, l2 = 0.005, seed = 7 } = {}) {
  const scaler = standardizer(X);
  const Z = X.map((x) => applyStandardizer(scaler, x));
  const d = X[0].length;
  const rand = rng(seed);
  const init = (fanIn) => (rand() * 2 - 1) * Math.sqrt(2 / fanIn);
  const W1 = Array.from({ length: hidden }, () => Array.from({ length: d }, () => init(d)));
  const b1 = Array(hidden).fill(0);
  const W2 = Array.from({ length: hidden }, () => init(hidden));
  let b2 = 0;
  const losses = [];
  for (let epoch = 0; epoch < epochs; epoch++) {
    const gW1 = W1.map((row) => row.map(() => 0));
    const gb1 = Array(hidden).fill(0);
    const gW2 = Array(hidden).fill(0);
    let gb2 = 0, loss = 0;
    for (let i = 0; i < Z.length; i++) {
      const h = W1.map((row, k) => {
        let s = b1[k];
        for (let j = 0; j < d; j++) s += row[j] * Z[i][j];
        return Math.tanh(s);
      });
      let s = b2;
      for (let k = 0; k < hidden; k++) s += W2[k] * h[k];
      const p = sigmoid(s);
      loss += -(y[i] * Math.log(p + 1e-12) + (1 - y[i]) * Math.log(1 - p + 1e-12));
      const dOut = (p - y[i]) / Z.length;
      for (let k = 0; k < hidden; k++) {
        gW2[k] += dOut * h[k];
        const dH = dOut * W2[k] * (1 - h[k] * h[k]);
        gb1[k] += dH;
        for (let j = 0; j < d; j++) gW1[k][j] += dH * Z[i][j];
      }
      gb2 += dOut;
    }
    for (let k = 0; k < hidden; k++) {
      for (let j = 0; j < d; j++) W1[k][j] -= lr * (gW1[k][j] + l2 * W1[k][j]);
      b1[k] -= lr * gb1[k];
      W2[k] -= lr * (gW2[k] + l2 * W2[k]);
    }
    b2 -= lr * gb2;
    if (epoch % 100 === 0 || epoch === epochs - 1) losses.push(loss / Z.length);
  }
  return { kind: "mlp-1-hidden", hidden, W1, b1, W2, b2, scaler, losses };
}
export function predictMlp(model, x) {
  const z = applyStandardizer(model.scaler, x);
  let s = model.b2;
  for (let k = 0; k < model.hidden; k++) {
    let a = model.b1[k];
    for (let j = 0; j < z.length; j++) a += model.W1[k][j] * z[j];
    s += model.W2[k] * Math.tanh(a);
  }
  return sigmoid(s);
}
