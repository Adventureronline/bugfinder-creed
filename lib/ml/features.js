// Shared feature extraction for ML triage (slice 5).
//
// One extractor serves both sides of the honesty contract:
//  - training instances (lib/ml/dataset.js) carry explicit evidence
//    `signals` sampled from paired vulnerable/fixed fixture families;
//  - live findings derive the same signals from checkId + evidence text.
// The model therefore ranks by evidence shape, not by memorised check ids
// (there is deliberately no checkId one-hot: held-out families are unseen).
//
// The model may ONLY attach a probability and reorder findings within a
// confidence class. It never creates, deletes, severity-changes or
// promotes a finding — that logic lives in lib/triage.js and is tested.

export const SEVERITY_SCORE = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
export const CONFIDENCE_SCORE = { informational: 0, candidate: 1, probable: 2, confirmed: 3 };

export const FEATURE_NAMES = [
  "severityScore",        // info..critical, /4
  "confidenceScore",      // informational..confirmed, /3
  "evidenceStrength",     // primary signal: unescaped chars, signature match, reflection proof…
  "corroboration",        // independent second signal agreeing
  "baselineSimilarity",   // response resembles soft-404 / baseline (FP-leaning)
  "contextRisk",          // session cookie, sensitive param/path, credentials involved
  "repetition",           // occurrences / reflections, normalised
  "contentDiffRatio",     // differential response change (SQLi boolean, baseline diff)
  "publicByDesign",       // public client key, nonce-ignored unsafe-inline, …
  "mitigationSignal",     // backport warning, allowlist, escaping present, …
  "statusAnomaly",        // unexpected status for the check
  "evidenceLength",       // log-normalised evidence text length
  "urlParamPresent",      // finding URL carries a query parameter
  "pathDepth",            // URL path depth, normalised
  "bountyEligible",       // bountyEligibility tag is not usually-out-of-scope
  "kev",                  // CISA KEV flag (library findings)
  "epss",                 // FIRST EPSS probability when present
];

const clamp01 = (x) => Math.min(1, Math.max(0, Number.isFinite(x) ? x : 0));

// Derive evidence signals for a live finding from its check + evidence text.
// Defaults are per-check evidence shapes (what the deterministic check had
// to observe to emit at all); text cues adjust them. Unknown checks get
// neutral mid values so the model mostly falls back to severity/confidence.
export function deriveSignals(finding) {
  const id = finding?.checkId || "";
  const ev = String(finding?.evidence || "").toLowerCase();
  const s = {
    evidenceStrength: 0.5, corroboration: 0.3, baselineSimilarity: 0.2,
    contextRisk: 0.3, repetition: 0.2, contentDiffRatio: 0.2,
    publicByDesign: 0, mitigationSignal: 0, statusAnomaly: 0.3,
  };
  const set = (patch) => Object.assign(s, patch);

  if (id === "tier2.xss.reflected") set({ evidenceStrength: 0.95, corroboration: 0.8, baselineSimilarity: 0.05, contextRisk: 0.7, contentDiffRatio: 0.6 });
  else if (id === "tier2.sqli.differential") set({
    evidenceStrength: ev.includes("sql error signature") ? 0.85 : 0.65,
    corroboration: ev.includes("and 1=1") ? 0.7 : 0.4,
    baselineSimilarity: 0.15, contextRisk: 0.8, contentDiffRatio: 0.7,
  });
  else if (id === "tier2.open-redirect") set({ evidenceStrength: 0.9, corroboration: 0.75, baselineSimilarity: 0.05, contextRisk: 0.6, contentDiffRatio: 0.5 });
  else if (id === "tier2.exposed-file") set({ evidenceStrength: 0.9, corroboration: 0.8, baselineSimilarity: 0.05, contextRisk: 0.9, contentDiffRatio: 0.8 });
  else if (id === "tier2.dirlist") set({ evidenceStrength: 0.75, corroboration: 0.5, contextRisk: 0.5 });
  else if (id === "tier2.verbose-error") set({ evidenceStrength: 0.6, corroboration: 0.4, contextRisk: 0.35 });
  else if (id === "secret.pattern") set({ evidenceStrength: 0.7, corroboration: 0.35, contextRisk: 0.85, repetition: 0.3 });
  else if (id === "secret.google-client-key") set({ evidenceStrength: 0.55, corroboration: 0.3, publicByDesign: 1, contextRisk: 0.25, mitigationSignal: 0.4 });
  else if (id.startsWith("cors.")) set({
    evidenceStrength: id.includes("credentials") && !id.includes("wildcard") ? 0.95 : 0.7,
    corroboration: 0.8, baselineSimilarity: 0.05,
    contextRisk: id.includes("credentials") ? 0.85 : 0.55,
    mitigationSignal: id === "cors.wildcard-credentials" ? 0.6 : 0,
  });
  else if (id === "hdr.csp.unsafe-inline" || id === "hdr.csp.wildcard") set({ evidenceStrength: 0.8, corroboration: 0.6, contextRisk: 0.55 });
  else if (id === "hdr.csp.unsafe-inline-ignored") set({ evidenceStrength: 0.5, publicByDesign: 0.8, mitigationSignal: 0.8, contextRisk: 0.2 });
  else if (id.startsWith("hdr.")) set({ evidenceStrength: 0.75, corroboration: 0.5, contextRisk: 0.3 });
  else if (id.startsWith("cookie.")) set({
    evidenceStrength: 0.8, corroboration: 0.55,
    contextRisk: /session|auth|token/.test(ev) ? 0.8 : 0.4,
  });
  else if (id.startsWith("tls.") || id === "transport.http") set({ evidenceStrength: 0.9, corroboration: 0.85, baselineSimilarity: 0.02, contextRisk: 0.7 });
  else if (id === "lib.vulnerable-version") set({
    evidenceStrength: 0.45, corroboration: finding?.kev ? 0.7 : 0.35,
    mitigationSignal: 0.55, contextRisk: 0.6, // version-string only; backports possible
  });
  else if (id.startsWith("dns.") || id.startsWith("disclosure.") || id.startsWith("domain.")) set({ evidenceStrength: 0.7, corroboration: 0.5, contextRisk: 0.25 });
  else if (id === "mixed-content") set({ evidenceStrength: 0.75, corroboration: 0.5, contextRisk: 0.45 });

  if (/escaped|clean|allowlist/.test(ev)) s.mitigationSignal = Math.max(s.mitigationSignal, 0.5);
  return s;
}

// findingLike: { severity, confidence, checkId?, evidence?, url?,
//                bountyEligibility?, kev?, epss?, signals? }
// Explicit signals (training instances) win over derived ones.
export function extractFeatures(findingLike) {
  const f = findingLike || {};
  const signals = { ...deriveSignals(f), ...(f.signals || {}) };
  let urlParamPresent = 0, pathDepth = 0;
  try {
    const u = new URL(f.url || "https://example.invalid/");
    urlParamPresent = [...u.searchParams.keys()].length ? 1 : 0;
    pathDepth = clamp01(u.pathname.split("/").filter(Boolean).length / 5);
  } catch { /* keep zeros */ }
  const epss = typeof f.epss === "number" ? f.epss : (f.epss?.epss ?? 0);
  const values = {
    severityScore: (SEVERITY_SCORE[f.severity] ?? 0) / 4,
    confidenceScore: (CONFIDENCE_SCORE[f.confidence] ?? 0) / 3,
    evidenceStrength: clamp01(signals.evidenceStrength),
    corroboration: clamp01(signals.corroboration),
    baselineSimilarity: clamp01(signals.baselineSimilarity),
    contextRisk: clamp01(signals.contextRisk),
    repetition: clamp01(signals.repetition),
    contentDiffRatio: clamp01(signals.contentDiffRatio),
    publicByDesign: clamp01(signals.publicByDesign),
    mitigationSignal: clamp01(signals.mitigationSignal),
    statusAnomaly: clamp01(signals.statusAnomaly),
    evidenceLength: clamp01(Math.log1p(String(f.evidence || "").length) / Math.log1p(600)),
    urlParamPresent,
    pathDepth,
    bountyEligible: f.bountyEligibility && f.bountyEligibility !== "usually-out-of-scope" ? 1 : 0,
    kev: f.kev ? 1 : 0,
    epss: clamp01(epss),
  };
  return FEATURE_NAMES.map((name) => values[name]);
}
