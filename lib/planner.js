// Agent planner (slice 6): adaptive check ordering for Tier 2, measured
// against the deterministic baseline planner.
//
// Honest scope of "agent" here: there is NO LLM in the loop. The agent is
// an adaptive policy (expected-value scoring + bandit-style updates from
// check outcomes). An LLM planner is deferred until quota and grounding
// can be guaranteed; when it arrives it will only *propose* order, exactly
// like this policy does, while deterministic policy code (decideScope +
// budgets + the engine choke-point) decides what may actually run.
//
// Safety contract:
//  * The planner receives ONLY structured signals extracted by code
//    (param names, path hints, reflection booleans, form type, tech
//    booleans, previous outcomes). Raw page text is never passed in, so
//    instruction-like text on a page cannot influence decisions — this is
//    asserted by the prompt-injection suite in tests.
//  * Every proposed candidate is scope-filtered with decideScope() before
//    execution, and the engine re-checks every request (incl. redirects)
//    at its single egress choke-point regardless of planner.
//  * Same hard budgets/caps as baseline. The agent may only choose order
//    and stop early; it cannot add check types, payloads or requests.
import { createRequire } from "node:module";
import { decideScope } from "./scope.js";

export const PLANNER_VERSION = "planner-0.1.0";
// Pre-registered early-stop threshold: stop when the best remaining
// candidate's expected findings per request fall below this. Fixed before
// evaluation; not tuned on the eval worlds.
export const EV_STOP_THRESHOLD = 0.01;

// Baseline plan: the slice-4 fixed order, made explicit.
export const BASELINE_ORDER = ["crawl", "authFlow", "authCrawl", "authzMatrix", "workflow", "race", "xss", "sqli", "redirect", "exposed", "idor", "graphql", "graphqlDeep", "corsDeep", "rateLimit", "storedXss", "domXss", "authHardening", "apiFuzz", "blindSsrf", "upload", "ssti", "xxe", "cache", "websocket", "audit7b", "misc"];

// Prior probability that a candidate instance is a true finding, before
// signals. Deliberately conservative; signals move it up/down.
const BASE_PRIOR = { authFlow: 0.35, authCrawl: 0.3, authzMatrix: 0.35, workflow: 0.35, race: 0.3, xss: 0.16, sqli: 0.11, redirect: 0.22, exposed: 0.055, idor: 0.3, graphql: 0.25, graphqlDeep: 0.3, corsDeep: 0.15, rateLimit: 0.2, storedXss: 0.3, domXss: 0.25, authHardening: 0.25, apiFuzz: 0.25, blindSsrf: 0.3, upload: 0.3, ssti: 0.25, xxe: 0.3, cache: 0.3, websocket: 0.3, audit7b: 0.35 };
// Severity weight: expected value counts a critical more than a medium.
const SEVERITY_WEIGHT = { authFlow: 0.8, authCrawl: 0.6, authzMatrix: 1.1, workflow: 1.0, race: 0.9, xss: 1.0, sqli: 1.0, redirect: 0.6, exposed: 1.2, idor: 1.1, graphql: 0.4, graphqlDeep: 0.7, corsDeep: 0.8, rateLimit: 0.3, storedXss: 1.1, domXss: 0.7, authHardening: 0.6, apiFuzz: 0.7, blindSsrf: 1.1, upload: 1.0, ssti: 1.1, xxe: 1.0, cache: 0.9, websocket: 0.9, audit7b: 0.9 };
// Expected request cost per instance (SQLi: baseline+quote, boolean pair
// only sometimes -> ~3).
export const CHECK_COST = { authFlow: 8, authCrawl: 15, authzMatrix: 12, workflow: 12, race: 10, xss: 1, sqli: 3, redirect: 1, exposed: 1, idor: 6, graphql: 1, graphqlDeep: 9, corsDeep: 4, rateLimit: 20, storedXss: 2, domXss: 1, authHardening: 4, apiFuzz: 6, blindSsrf: 3, upload: 9, ssti: 3, xxe: 2, cache: 9, websocket: 4, audit7b: 12 };

const XSS_PARAM_RISK = /^(q|query|search|keyword|term|name|title|comment|text|input|message|author|city|tag|label|desc|description|note|ref|lang|page_title)$/i;
const SQLI_PARAM_RISK = /^(id|item|product|cat|category|page|user|uid|order|oid|pid|article|post|news|record|key|code|num|no|type|sort|filter|year|month)$/i;
const SEARCH_PATH = /(search|find|lookup|results|query)/i;
const ITEM_PATH = /(item|product|article|detail|view|page|post|news|order|catalog)/i;
const REDIRECT_PATH = /(redirect|redir|go|out|exit|link|forward|return|continue|auth|login|sso|oauth)/i;

// Score one candidate from structured signals only.
// candidate: { type, url, param?, path, source?, signals: {...} }
// signals: { reflectedValue, formType, phpPath, wpHint, gitHint,
//            techPhp, techWordpress, numericValue, exposedPath }
// bandit: { typeFactor: {xss: n,...}, paramOutcomes: Map<key, outcome> }
export function scoreCandidate(candidate, bandit = null) {
  const reasons = [];
  let prior = BASE_PRIOR[candidate.type] ?? 0.05;
  const s = candidate.signals || {};
  const param = (candidate.param || "").toLowerCase();
  const path = candidate.path || "";

  if (candidate.type === "xss") {
    if (XSS_PARAM_RISK.test(param)) { prior *= 1.9; reasons.push("param-name:xss-risk"); }
    if (s.reflectedValue) { prior *= 2.4; reasons.push("value-reflected-in-crawl"); }
    if (SEARCH_PATH.test(path)) { prior *= 1.5; reasons.push("path:search-like"); }
    if (s.formType === "get-form") { prior *= 1.25; reasons.push("source:get-form"); }
  } else if (candidate.type === "sqli") {
    if (SQLI_PARAM_RISK.test(param)) { prior *= 1.9; reasons.push("param-name:sqli-risk"); }
    if (s.numericValue) { prior *= 1.5; reasons.push("value:numeric"); }
    if (ITEM_PATH.test(path)) { prior *= 1.45; reasons.push("path:item-like"); }
    if (s.phpPath || s.techPhp) { prior *= 1.35; reasons.push("tech:php"); }
    if (s.formType === "get-form") { prior *= 1.15; reasons.push("source:get-form"); }
  } else if (candidate.type === "redirect") {
    prior *= 1.4; reasons.push("param-name:redirect-named");
    if (REDIRECT_PATH.test(path)) { prior *= 1.5; reasons.push("path:redirect-like"); }
  } else if (candidate.type === "exposed") {
    const p = s.exposedPath || path;
    if (p.includes(".env") || p.includes("credentials")) { prior *= 1.7; reasons.push("path:secret-file"); }
    if (p.includes("wp-config")) {
      if (s.techWordpress || s.wpHint) { prior *= 2.6; reasons.push("tech:wordpress"); }
      else { prior *= 0.35; reasons.push("tech:no-wordpress-signal"); }
    }
    if (p.includes(".git") && s.gitHint) { prior *= 2.2; reasons.push("hint:git-references"); }
    if ((p.includes("config.php") || p.includes("phpinfo")) && !(s.phpPath || s.techPhp)) {
      prior *= 0.45; reasons.push("tech:no-php-signal");
    }
    if (p.includes("/lab/")) reasons.push("path:lab-fixture");
  }

  else if (candidate.type === "authFlow") {
    prior *= 1.5; reasons.push("opt-in-auth-flow-dependency");
    if (s.twoAccounts) { prior *= 1.2; reasons.push("two-test-accounts"); }
    if (s.transferSupplied) { prior *= 1.2; reasons.push("transfer-url-supplied"); }
  } else if (candidate.type === "workflow") {
    prior *= 1.4; reasons.push("user-designated-workflow");
    if (s.postSteps) reasons.push("workflow-has-post-steps");
    if (s.orderInversion) { prior *= 1.1; reasons.push("order-inversion-defined"); }
  } else if (candidate.type === "race") {
    prior *= 1.4; reasons.push("user-designated-race-endpoint");
    if (s.variant === "limit-overrun") reasons.push("limit-overrun-shape");
  } else if (candidate.type === "idor") {
    prior *= 1.3; reasons.push("user-supplied-object-pair");
  } else if (candidate.type === "graphql") {
    if (s.graphqlDetected) { prior *= 1.8; reasons.push("graphql-endpoint-detected"); }
  } else if (candidate.type === "graphqlDeep") {
    prior *= 1.4; reasons.push("opt-in-graphql-deep");
    if (s.graphqlDetected) { prior *= 1.5; reasons.push("graphql-endpoint-detected"); }
    if (s.sensitiveField) { prior *= 1.2; reasons.push("sensitive-field-designated"); }
  } else if (candidate.type === "corsDeep") {
    if (s.corsReflects) { prior *= 1.6; reasons.push("cors-reflection-signal"); }
  } else if (candidate.type === "rateLimit") {
    reasons.push("opt-in-rate-limit-probe");
  } else if (candidate.type === "storedXss") {
    prior *= 1.3; reasons.push(s.userSupplied ? "user-supplied-stored-xss-target" : "discovered-comment-form");
  } else if (candidate.type === "domXss") {
    reasons.push("same-host-bundle-static-analysis");
  } else if (candidate.type === "authHardening") {
    reasons.push("opt-in-auth-hardening");
    if (s.logoutSupplied) { prior *= 1.4; reasons.push("logout-url-supplied"); }
  } else if (candidate.type === "apiFuzz") {
    reasons.push(s.fromOpenApi ? "openapi-schema-derived" : "seed-derived-api-fuzz");
  } else if (candidate.type === "blindSsrf") {
    prior *= 1.4; reasons.push("url-like-param-canary");
  } else if (candidate.type === "upload") {
    prior *= 1.4; reasons.push("user-designated-upload-endpoint");
  } else if (candidate.type === "ssti") {
    prior *= 1.3; reasons.push(s.userSupplied ? "user-designated-ssti-param" : "reflected-param-template-canary");
    if (s.reflectedValue) { prior *= 1.5; reasons.push("value-reflected-in-crawl"); }
  } else if (candidate.type === "xxe") {
    prior *= 1.4; reasons.push("user-designated-xml-endpoint");
    if (s.externalCanary) reasons.push("external-canary-configured");
  } else if (candidate.type === "cache") {
    prior *= 1.4; reasons.push("user-designated-cache-url");
    if (s.authenticated) { prior *= 1.2; reasons.push("authenticated-page-designated"); }
  } else if (candidate.type === "audit7b") {
    prior *= 1.4; reasons.push("user-designated-audit7b-endpoints");
  } else if (candidate.type === "websocket") {
    prior *= 1.4; reasons.push("user-designated-websocket-endpoint");
    if (s.authExpected) reasons.push("auth-expected-endpoint");
  }

  // Bandit-style updates from earlier outcomes in this run.
  if (bandit) {
    const f = bandit.typeFactor?.[candidate.type];
    if (f && f !== 1) {
      prior *= f;
      reasons.push(f > 1 ? "bandit:type-succeeded" : "bandit:type-clean-so-far");
    }
    const sibling = candidate.paramKey ? bandit.paramOutcomes?.get(candidate.paramKey) : null;
    if (sibling === "finding") { prior *= 1.7; reasons.push("bandit:same-param-finding"); }
    else if (sibling === "clean") { prior *= 0.75; reasons.push("bandit:same-param-clean"); }
  }

  prior = Math.min(prior, 0.92);
  const cost = CHECK_COST[candidate.type] ?? 1;
  const expectedValue = (prior * (SEVERITY_WEIGHT[candidate.type] ?? 1)) / cost;
  return { prior: Number(prior.toFixed(4)), cost, expectedValue: Number(expectedValue.toFixed(4)), reasons };
}

export function newBandit() {
  return {
    typeFactor: { authFlow: 1, authCrawl: 1, authzMatrix: 1, workflow: 1, race: 1, xss: 1, sqli: 1, redirect: 1, exposed: 1, idor: 1, graphql: 1, graphqlDeep: 1, corsDeep: 1, rateLimit: 1, storedXss: 1, domXss: 1, authHardening: 1, apiFuzz: 1, blindSsrf: 1, upload: 1, ssti: 1, xxe: 1, cache: 1, websocket: 1, audit7b: 1 },
    paramOutcomes: new Map(),
    outcomes: { finding: 0, clean: 0, inconclusive: 0 },
  };
}

// outcome: 'finding' (confirmed/probable) | 'clean' | 'inconclusive'
export function banditUpdate(bandit, candidate, outcome) {
  if (!bandit || !candidate) return bandit;
  if (outcome === "finding") {
    bandit.typeFactor[candidate.type] = Math.min(3, (bandit.typeFactor[candidate.type] || 1) * 1.6);
    bandit.outcomes.finding++;
  } else if (outcome === "clean") {
    bandit.typeFactor[candidate.type] = Math.max(0.04, (bandit.typeFactor[candidate.type] || 1) * 0.8);
    bandit.outcomes.clean++;
  } else {
    bandit.outcomes.inconclusive++;
  }
  if (candidate.paramKey && outcome !== "inconclusive") {
    const prev = bandit.paramOutcomes.get(candidate.paramKey);
    // A finding on a param sticks; a later clean sibling does not erase it.
    if (prev !== "finding") bandit.paramOutcomes.set(candidate.paramKey, outcome);
  }
  return bandit;
}

// Drop any proposal the scope gate denies. Returns { kept, dropped } with
// reasons — dropped proposals are never executed.
export function filterByScope(candidates, verification, scopeDecider = null) {
  const kept = [], dropped = [];
  for (const c of candidates || []) {
    const decision = scopeDecider ? scopeDecider(c.url) : decideScope(c.url, verification || null);
    if (decision.allowed) kept.push(c);
    else dropped.push({ candidate: c, reasons: decision.reasons });
  }
  return { kept, dropped };
}

// Baseline ordering: fixed check-type order, discovery order within type,
// per-type caps applied. candidates carry a discovery `index`.
export function baselinePlan(candidates, caps) {
  const order = { authFlow: 0, workflow: 1, race: 2, xss: 3, sqli: 4, redirect: 5, exposed: 6, idor: 7, graphql: 8, graphqlDeep: 9, corsDeep: 10, rateLimit: 11, storedXss: 12, domXss: 13, authHardening: 14, apiFuzz: 15, blindSsrf: 16, upload: 17, ssti: 18, xxe: 19, cache: 20, websocket: 21, authCrawl: 22, authzMatrix: 23, audit7b: 24 };
  const counts = {};
  return [...(candidates || [])]
    .sort((a, b) => (order[a.type] - order[b.type]) || ((a.index ?? 0) - (b.index ?? 0)))
    .filter((c) => {
      counts[c.type] = (counts[c.type] || 0) + 1;
      return counts[c.type] <= (caps?.[c.type] ?? Infinity);
    });
}

// Agent next-pick: highest expected value among remaining candidates whose
// per-type cap is not exhausted. Returns null when nothing remains or the
// best EV is below the early-stop threshold (with the reason).
export function agentPick(candidates, bandit, executedCounts, caps, threshold = EV_STOP_THRESHOLD) {
  let best = null;
  for (const c of candidates || []) {
    if ((executedCounts?.[c.type] || 0) >= (caps?.[c.type] ?? Infinity)) continue;
    const scored = scoreCandidate(c, bandit);
    if (!best || scored.expectedValue > best.scored.expectedValue ||
        (scored.expectedValue === best.scored.expectedValue && (c.index ?? 0) < (best.candidate.index ?? 0)))
      best = { candidate: c, scored };
  }
  if (!best) return { pick: null, reason: "no-candidates-or-caps-exhausted", bestEv: 0 };
  if (best.scored.expectedValue < threshold)
    return { pick: null, reason: "expected-value-below-threshold", bestEv: best.scored.expectedValue, best: best.candidate };
  return { pick: best.candidate, scored: best.scored, reason: "highest-expected-value" };
}

// Default planner is decided by the pre-registered eval gate in
// lib/planner-metrics.json (generated by scripts/eval-planner.mjs).
// Missing/corrupt metrics -> baseline default (fail safe).
let cachedGate;
export function plannerGate() {
  if (cachedGate !== undefined) return cachedGate;
  try {
    const require = createRequire(import.meta.url);
    const m = require("./planner-metrics.json");
    cachedGate = (m && m.gate && typeof m.gate.agentIsDefault === "boolean") ? m.gate : null;
  } catch {
    cachedGate = null;
  }
  return cachedGate;
}
export function _setGateForTest(g) { cachedGate = g; }
export function defaultPlanner() {
  return plannerGate()?.agentIsDefault ? "agent" : "baseline";
}
export function resolvePlanner(requested) {
  if (requested === "agent" || requested === "baseline") return requested;
  return defaultPlanner();
}
