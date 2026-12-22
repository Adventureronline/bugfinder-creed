// Fixture-family dataset for ML triage (slice 5).
//
// HONESTY CONTRACT — read before quoting any metric from this file:
//  * Labels are BY CONSTRUCTION. Each family is a paired vulnerable/fixed
//    fixture template (the same idea as the /lab twins): the vulnerable
//    variant is label 1, the fixed/look-alike variant is label 0, and the
//    evidence signals are sampled from the distributions each variant
//    would produce. This is NOT field data from real scans and must never
//    be presented as such.
//  * Hard negatives are first-class: escaped reflections, public client
//    keys, soft-404 pages with signature-ish text, boolean diffs from
//    literal parameter treatment, backported libraries, nonce-ignored
//    'unsafe-inline', wildcard+credentials CORS browsers reject, etc.
//  * The split is BY FAMILY (whole templates held out), never random rows,
//    so the model cannot memorise a template's quirks and leak them into
//    the test set. Held-out metrics measure ranking on unseen fixture
//    families only — a necessary sanity bar, not proof of field accuracy.
//  * Deterministic: same seed -> byte-identical dataset (tested).

export const DATASET_SEED = 20261222;
export const INSTANCES_PER_FAMILY = 48;

// mulberry32 — small deterministic PRNG, seedable, no Math.random anywhere.
export function rng(seed) {
  let a = seed >>> 0;
  return function next() {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// Normal-ish sample in [0,1] around mean with spread, via Irwin–Hall.
function around(rand, mean, spread) {
  const n = (rand() + rand() + rand()) / 3; // ~N(0.5, 0.096)
  return Math.min(1, Math.max(0, mean + (n - 0.5) * 2 * spread));
}
function pick(rand, weighted) {
  let r = rand();
  for (const [value, w] of weighted) { if ((r -= w) <= 0) return value; }
  return weighted[weighted.length - 1][0];
}

// Each family: checkId/severity/confidence shapes for the finding the
// deterministic engine would emit, plus signal distributions per label.
// `hardNegativeShare`: fraction of label-0 instances whose primary evidence
// signal looks strong (the look-alikes that make triage non-trivial).
// `labelNoise`: fraction of instances whose label flips vs their signals
// (WAF error-page reflection, backport, restricted-but-flagged key…) —
// irreducible ambiguity, published rather than hidden.
const FAMILIES = [
  { family: "xss-search-reflection", checkId: "tier2.xss.reflected", tier: 2,
    pos: { severity: [["high", .9], ["medium", .1]], confidence: [["confirmed", .85], ["probable", .15]],
      signals: { evidenceStrength: [.93, .07], corroboration: [.78, .14], baselineSimilarity: [.06, .06], contextRisk: [.68, .18], repetition: [.45, .25], contentDiffRatio: [.55, .2], publicByDesign: [0, .02], mitigationSignal: [.04, .06], statusAnomaly: [.3, .2] } },
    neg: { severity: [["high", .55], ["medium", .45]], confidence: [["confirmed", .3], ["probable", .45], ["candidate", .25]],
      signals: { evidenceStrength: [.38, .2], corroboration: [.35, .18], baselineSimilarity: [.3, .22], contextRisk: [.6, .2], repetition: [.4, .25], contentDiffRatio: [.35, .2], publicByDesign: [0, .02], mitigationSignal: [.72, .18], statusAnomaly: [.35, .2] } },
    hardNegativeShare: .3, labelNoise: .04, url: "https://fixture.invalid/search?q=canary" },
  { family: "xss-attribute-context", checkId: "tier2.xss.reflected", tier: 2,
    pos: { severity: [["high", .8], ["medium", .2]], confidence: [["confirmed", .7], ["probable", .3]],
      signals: { evidenceStrength: [.82, .12], corroboration: [.62, .18], baselineSimilarity: [.1, .08], contextRisk: [.6, .2], repetition: [.3, .2], contentDiffRatio: [.45, .2], publicByDesign: [0, .02], mitigationSignal: [.1, .1], statusAnomaly: [.3, .2] } },
    neg: { severity: [["medium", .6], ["high", .4]], confidence: [["probable", .55], ["candidate", .3], ["confirmed", .15]],
      signals: { evidenceStrength: [.45, .2], corroboration: [.3, .16], baselineSimilarity: [.38, .24], contextRisk: [.55, .2], repetition: [.3, .2], contentDiffRatio: [.3, .18], publicByDesign: [0, .02], mitigationSignal: [.6, .22], statusAnomaly: [.4, .22] } },
    hardNegativeShare: .35, labelNoise: .05, url: "https://fixture.invalid/profile?name=canary" },
  { family: "sqli-error-based", checkId: "tier2.sqli.differential", tier: 2,
    pos: { severity: [["high", .92], ["critical", .08]], confidence: [["probable", .8], ["confirmed", .2]],
      signals: { evidenceStrength: [.87, .1], corroboration: [.66, .18], baselineSimilarity: [.12, .1], contextRisk: [.82, .14], repetition: [.25, .18], contentDiffRatio: [.68, .18], publicByDesign: [0, .02], mitigationSignal: [.05, .07], statusAnomaly: [.55, .24] } },
    neg: { severity: [["high", .6], ["medium", .4]], confidence: [["probable", .6], ["candidate", .4]],
      signals: { evidenceStrength: [.42, .22], corroboration: [.28, .16], baselineSimilarity: [.45, .26], contextRisk: [.75, .18], repetition: [.25, .18], contentDiffRatio: [.32, .2], publicByDesign: [0, .02], mitigationSignal: [.45, .26], statusAnomaly: [.6, .26] } },
    hardNegativeShare: .3, labelNoise: .04, url: "https://fixture.invalid/item?id=1" },
  { family: "sqli-boolean-differential", checkId: "tier2.sqli.differential", tier: 2,
    pos: { severity: [["high", .85], ["medium", .15]], confidence: [["probable", .85], ["candidate", .15]],
      signals: { evidenceStrength: [.68, .16], corroboration: [.72, .16], baselineSimilarity: [.14, .1], contextRisk: [.8, .15], repetition: [.3, .2], contentDiffRatio: [.78, .14], publicByDesign: [0, .02], mitigationSignal: [.06, .08], statusAnomaly: [.25, .18] } },
    neg: { severity: [["high", .5], ["medium", .5]], confidence: [["probable", .5], ["candidate", .5]],
      signals: { evidenceStrength: [.4, .2], corroboration: [.34, .18], baselineSimilarity: [.5, .26], contextRisk: [.72, .18], repetition: [.3, .2], contentDiffRatio: [.42, .24], publicByDesign: [0, .02], mitigationSignal: [.5, .28], statusAnomaly: [.3, .2] } },
    hardNegativeShare: .4, labelNoise: .06, url: "https://fixture.invalid/list?cat=2" },
  { family: "open-redirect-param", checkId: "tier2.open-redirect", tier: 2,
    pos: { severity: [["medium", .8], ["high", .2]], confidence: [["confirmed", .88], ["probable", .12]],
      signals: { evidenceStrength: [.92, .07], corroboration: [.76, .15], baselineSimilarity: [.05, .05], contextRisk: [.6, .2], repetition: [.2, .15], contentDiffRatio: [.5, .2], publicByDesign: [0, .02], mitigationSignal: [.03, .05], statusAnomaly: [.65, .22] } },
    neg: { severity: [["medium", .75], ["low", .25]], confidence: [["confirmed", .35], ["probable", .4], ["candidate", .25]],
      signals: { evidenceStrength: [.4, .22], corroboration: [.32, .18], baselineSimilarity: [.35, .24], contextRisk: [.52, .2], repetition: [.2, .15], contentDiffRatio: [.3, .18], publicByDesign: [.1, .14], mitigationSignal: [.68, .2], statusAnomaly: [.6, .24] } },
    hardNegativeShare: .3, labelNoise: .03, url: "https://fixture.invalid/go?next=/home" },
  { family: "exposed-env-file", checkId: "tier2.exposed-file", tier: 2,
    pos: { severity: [["critical", .85], ["high", .15]], confidence: [["confirmed", .9], ["probable", .1]],
      signals: { evidenceStrength: [.92, .07], corroboration: [.82, .13], baselineSimilarity: [.05, .05], contextRisk: [.92, .08], repetition: [.15, .12], contentDiffRatio: [.82, .13], publicByDesign: [0, .02], mitigationSignal: [.02, .04], statusAnomaly: [.4, .2] } },
    neg: { severity: [["critical", .45], ["high", .55]], confidence: [["confirmed", .3], ["probable", .45], ["candidate", .25]],
      signals: { evidenceStrength: [.45, .24], corroboration: [.3, .18], baselineSimilarity: [.72, .2], contextRisk: [.85, .14], repetition: [.15, .12], contentDiffRatio: [.28, .2], publicByDesign: [.05, .1], mitigationSignal: [.35, .26], statusAnomaly: [.45, .22] } },
    hardNegativeShare: .35, labelNoise: .03, url: "https://fixture.invalid/.env" },
  { family: "exposed-git-backup", checkId: "tier2.exposed-file", tier: 2,
    pos: { severity: [["high", .8], ["critical", .2]], confidence: [["confirmed", .85], ["probable", .15]],
      signals: { evidenceStrength: [.88, .09], corroboration: [.74, .16], baselineSimilarity: [.08, .07], contextRisk: [.85, .13], repetition: [.2, .15], contentDiffRatio: [.74, .16], publicByDesign: [0, .02], mitigationSignal: [.04, .06], statusAnomaly: [.4, .2] } },
    neg: { severity: [["high", .6], ["medium", .4]], confidence: [["probable", .5], ["candidate", .3], ["confirmed", .2]],
      signals: { evidenceStrength: [.42, .22], corroboration: [.3, .17], baselineSimilarity: [.66, .22], contextRisk: [.78, .16], repetition: [.2, .15], contentDiffRatio: [.3, .2], publicByDesign: [.08, .12], mitigationSignal: [.4, .27], statusAnomaly: [.45, .22] } },
    hardNegativeShare: .3, labelNoise: .04, url: "https://fixture.invalid/.git/HEAD" },
  { family: "csp-unsafe-inline", checkId: "hdr.csp.unsafe-inline", tier: 1,
    pos: { severity: [["medium", .9], ["low", .1]], confidence: [["probable", .85], ["confirmed", .15]],
      signals: { evidenceStrength: [.82, .12], corroboration: [.6, .18], baselineSimilarity: [.1, .08], contextRisk: [.55, .2], repetition: [.3, .2], contentDiffRatio: [.25, .16], publicByDesign: [.02, .05], mitigationSignal: [.08, .1], statusAnomaly: [.2, .15] } },
    neg: { severity: [["medium", .5], ["info", .5]], confidence: [["probable", .4], ["informational", .6]],
      signals: { evidenceStrength: [.55, .2], corroboration: [.38, .18], baselineSimilarity: [.25, .18], contextRisk: [.42, .2], repetition: [.3, .2], contentDiffRatio: [.2, .14], publicByDesign: [.78, .18], mitigationSignal: [.8, .15], statusAnomaly: [.2, .15] } },
    hardNegativeShare: .25, labelNoise: .03, url: "https://fixture.invalid/" },
  { family: "secret-in-js-bundle", checkId: "secret.pattern", tier: 1,
    pos: { severity: [["high", .9], ["critical", .1]], confidence: [["probable", .85], ["confirmed", .15]],
      signals: { evidenceStrength: [.78, .14], corroboration: [.48, .2], baselineSimilarity: [.12, .1], contextRisk: [.88, .12], repetition: [.35, .24], contentDiffRatio: [.2, .14], publicByDesign: [.03, .06], mitigationSignal: [.05, .08], statusAnomaly: [.2, .15] } },
    neg: { severity: [["high", .45], ["info", .55]], confidence: [["probable", .45], ["informational", .55]],
      signals: { evidenceStrength: [.58, .2], corroboration: [.3, .16], baselineSimilarity: [.3, .2], contextRisk: [.6, .22], repetition: [.55, .26], contentDiffRatio: [.18, .12], publicByDesign: [.85, .15], mitigationSignal: [.5, .26], statusAnomaly: [.2, .15] } },
    hardNegativeShare: .35, labelNoise: .05, url: "https://fixture.invalid/app.js" },
  { family: "cookie-session-flags", checkId: "cookie.httponly.missing", tier: 1,
    pos: { severity: [["medium", .75], ["high", .25]], confidence: [["probable", .9], ["confirmed", .1]],
      signals: { evidenceStrength: [.82, .12], corroboration: [.58, .18], baselineSimilarity: [.08, .07], contextRisk: [.84, .14], repetition: [.4, .24], contentDiffRatio: [.18, .12], publicByDesign: [.02, .05], mitigationSignal: [.06, .08], statusAnomaly: [.25, .16] } },
    neg: { severity: [["medium", .55], ["low", .45]], confidence: [["probable", .55], ["informational", .45]],
      signals: { evidenceStrength: [.62, .18], corroboration: [.36, .18], baselineSimilarity: [.28, .2], contextRisk: [.38, .2], repetition: [.45, .25], contentDiffRatio: [.15, .11], publicByDesign: [.3, .24], mitigationSignal: [.55, .26], statusAnomaly: [.25, .16] } },
    hardNegativeShare: .25, labelNoise: .04, url: "https://fixture.invalid/login" },
  { family: "cors-origin-reflection", checkId: "cors.reflected-credentials", tier: 1,
    pos: { severity: [["high", .85], ["medium", .15]], confidence: [["confirmed", .9], ["probable", .1]],
      signals: { evidenceStrength: [.94, .06], corroboration: [.84, .12], baselineSimilarity: [.04, .04], contextRisk: [.86, .13], repetition: [.2, .15], contentDiffRatio: [.45, .2], publicByDesign: [0, .02], mitigationSignal: [.02, .04], statusAnomaly: [.35, .2] } },
    neg: { severity: [["medium", .7], ["high", .3]], confidence: [["confirmed", .4], ["probable", .6]],
      signals: { evidenceStrength: [.52, .22], corroboration: [.34, .18], baselineSimilarity: [.32, .22], contextRisk: [.55, .22], repetition: [.2, .15], contentDiffRatio: [.28, .18], publicByDesign: [.25, .22], mitigationSignal: [.62, .22], statusAnomaly: [.4, .2] } },
    hardNegativeShare: .3, labelNoise: .03, url: "https://fixture.invalid/api/data" },
  { family: "tls-certificate", checkId: "tls.invalid", tier: 1,
    pos: { severity: [["high", .8], ["medium", .2]], confidence: [["confirmed", .92], ["probable", .08]],
      signals: { evidenceStrength: [.92, .07], corroboration: [.86, .11], baselineSimilarity: [.03, .03], contextRisk: [.72, .18], repetition: [.15, .12], contentDiffRatio: [.3, .18], publicByDesign: [0, .02], mitigationSignal: [.03, .05], statusAnomaly: [.5, .24] } },
    neg: { severity: [["low", .6], ["medium", .4]], confidence: [["confirmed", .55], ["informational", .45]],
      signals: { evidenceStrength: [.6, .2], corroboration: [.42, .2], baselineSimilarity: [.22, .18], contextRisk: [.45, .2], repetition: [.15, .12], contentDiffRatio: [.2, .14], publicByDesign: [.2, .2], mitigationSignal: [.6, .24], statusAnomaly: [.45, .24] } },
    hardNegativeShare: .2, labelNoise: .03, url: "https://fixture.invalid/" },
  { family: "lib-version-cve", checkId: "lib.vulnerable-version", tier: 1,
    pos: { severity: [["high", .55], ["medium", .45]], confidence: [["candidate", .8], ["probable", .2]],
      signals: { evidenceStrength: [.52, .18], corroboration: [.62, .22], baselineSimilarity: [.2, .16], contextRisk: [.66, .2], repetition: [.3, .2], contentDiffRatio: [.15, .11], publicByDesign: [.02, .05], mitigationSignal: [.28, .2], statusAnomaly: [.2, .15] } },
    neg: { severity: [["medium", .6], ["high", .4]], confidence: [["candidate", .85], ["probable", .15]],
      signals: { evidenceStrength: [.48, .18], corroboration: [.36, .2], baselineSimilarity: [.35, .22], contextRisk: [.58, .2], repetition: [.3, .2], contentDiffRatio: [.14, .1], publicByDesign: [.05, .1], mitigationSignal: [.74, .18], statusAnomaly: [.2, .15] } },
    hardNegativeShare: .35, labelNoise: .07, url: "https://fixture.invalid/" },
  { family: "header-hygiene", checkId: "hdr.hsts.missing", tier: 1,
    pos: { severity: [["low", .7], ["medium", .3]], confidence: [["informational", .75], ["probable", .25]],
      signals: { evidenceStrength: [.78, .14], corroboration: [.55, .2], baselineSimilarity: [.12, .1], contextRisk: [.42, .2], repetition: [.35, .22], contentDiffRatio: [.15, .11], publicByDesign: [.03, .06], mitigationSignal: [.1, .12], statusAnomaly: [.2, .15] } },
    neg: { severity: [["low", .65], ["info", .35]], confidence: [["informational", .85], ["probable", .15]],
      signals: { evidenceStrength: [.58, .2], corroboration: [.34, .18], baselineSimilarity: [.4, .24], contextRisk: [.3, .18], repetition: [.35, .22], contentDiffRatio: [.13, .1], publicByDesign: [.35, .26], mitigationSignal: [.62, .24], statusAnomaly: [.25, .16] } },
    hardNegativeShare: .25, labelNoise: .05, url: "https://fixture.invalid/" },
  { family: "dns-email-auth", checkId: "dns.dmarc.missing", tier: 1,
    pos: { severity: [["low", .75], ["medium", .25]], confidence: [["informational", .8], ["probable", .2]],
      signals: { evidenceStrength: [.8, .13], corroboration: [.6, .18], baselineSimilarity: [.1, .09], contextRisk: [.48, .2], repetition: [.25, .18], contentDiffRatio: [.14, .1], publicByDesign: [.02, .05], mitigationSignal: [.08, .1], statusAnomaly: [.2, .15] } },
    neg: { severity: [["low", .6], ["info", .4]], confidence: [["informational", .85], ["candidate", .15]],
      signals: { evidenceStrength: [.55, .2], corroboration: [.33, .17], baselineSimilarity: [.42, .24], contextRisk: [.34, .19], repetition: [.25, .18], contentDiffRatio: [.12, .09], publicByDesign: [.3, .24], mitigationSignal: [.66, .22], statusAnomaly: [.22, .15] } },
    hardNegativeShare: .25, labelNoise: .05, url: "https://fixture.invalid/" },
  { family: "dirlist-verbose-error", checkId: "tier2.dirlist", tier: 2,
    pos: { severity: [["medium", .7], ["low", .3]], confidence: [["probable", .85], ["confirmed", .15]],
      signals: { evidenceStrength: [.8, .13], corroboration: [.56, .19], baselineSimilarity: [.14, .11], contextRisk: [.55, .2], repetition: [.35, .22], contentDiffRatio: [.4, .2], publicByDesign: [.02, .05], mitigationSignal: [.07, .09], statusAnomaly: [.55, .24] } },
    neg: { severity: [["low", .6], ["medium", .4]], confidence: [["probable", .5], ["candidate", .3], ["informational", .2]],
      signals: { evidenceStrength: [.46, .21], corroboration: [.3, .17], baselineSimilarity: [.55, .25], contextRisk: [.4, .2], repetition: [.35, .22], contentDiffRatio: [.26, .18], publicByDesign: [.28, .24], mitigationSignal: [.52, .27], statusAnomaly: [.6, .24] } },
    hardNegativeShare: .3, labelNoise: .05, url: "https://fixture.invalid/files/" },
];

export const FAMILY_NAMES = FAMILIES.map((f) => f.family);

function sampleSignals(rand, spec, familyOffset, hardNegative) {
  const signals = {};
  for (const [name, [mean, spread]] of Object.entries(spec.signals)) {
    let m = mean + (familyOffset[name] || 0);
    if (hardNegative && name === "evidenceStrength") m = Math.max(m, 0.78);
    if (hardNegative && name === "corroboration") m = Math.max(m, 0.55);
    signals[name] = around(rand, Math.min(1, Math.max(0, m)), spread);
  }
  return signals;
}

// Generate the full dataset. Instances are finding-shaped so the shared
// feature extractor (lib/ml/features.js) applies unchanged.
export function generateDataset(seed = DATASET_SEED, perFamily = INSTANCES_PER_FAMILY) {
  const rand = rng(seed);
  const instances = [];
  for (const fam of FAMILIES) {
    // Per-family signal offsets: template quirks the model must not be
    // able to memorise for held-out families (they shift both labels).
    const familyOffset = {};
    for (const name of Object.keys(fam.pos.signals))
      familyOffset[name] = (rand() - 0.5) * 0.14;
    for (let i = 0; i < perFamily; i++) {
      let label = rand() < 0.5 ? 1 : 0;
      const hardNegative = label === 0 && rand() < fam.hardNegativeShare;
      const spec = label === 1 ? fam.pos : fam.neg;
      const signals = sampleSignals(rand, spec, familyOffset, hardNegative);
      // Irreducible ambiguity: a few instances' ground truth disagrees
      // with their evidence shape (backports, WAF reflections, …).
      if (rand() < fam.labelNoise) label = 1 - label;
      instances.push({
        family: fam.family,
        checkId: fam.checkId,
        tier: fam.tier,
        severity: pick(rand, spec.severity),
        confidence: pick(rand, spec.confidence),
        url: fam.url,
        evidence: `${fam.family} fixture evidence ${"x".repeat(20 + Math.floor(rand() * 220))}`,
        bountyEligibility: fam.tier === 2 ? "eligible-if-confirmed" : "usually-out-of-scope",
        signals,
        hardNegative,
        label,
      });
    }
  }
  return instances;
}

// Family-held-out split: whole templates in train XOR test. Deterministic
// shuffle of family names with the dataset seed; ~70/30 by family count.
export function splitByFamily(instances, seed = DATASET_SEED, testShare = 0.3) {
  const rand = rng(seed ^ 0x9e3779b9);
  const families = [...new Set(instances.map((x) => x.family))];
  for (let i = families.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    [families[i], families[j]] = [families[j], families[i]];
  }
  const testCount = Math.max(1, Math.round(families.length * testShare));
  const testFamilies = families.slice(0, testCount).sort();
  const trainFamilies = families.slice(testCount).sort();
  const inTest = new Set(testFamilies);
  return {
    train: instances.filter((x) => !inTest.has(x.family)),
    test: instances.filter((x) => inTest.has(x.family)),
    trainFamilies,
    testFamilies,
  };
}
