// Phase 5B race-condition checks (opt-in, verified/runner only).
//
// The user designates ONE request (method GET|POST, URL, params) and
// states how many times it may legitimately succeed in total
// (expectedMaxSuccess — e.g. 1 for a single-use coupon redeem, or a
// quantity/limit ceiling for limit-overrun shapes). The engine fires
// N identical requests in ONE parallel burst with a synchronized
// release, counts successes, and flags a probable race (CWE-362)
// when successes exceed the stated limit.
//
// Safety contract:
//  * Explicit opt-in + user-designated endpoint only. Nothing is
//    discovered or guessed; no other URL is touched by this check.
//  * Caps: <=20 requests per burst, <=2 bursts per run, no retry
//    loops. A 5xx storm (>=5 server/network errors in a burst) stops
//    further bursts — the target is struggling, not racing.
//  * Safe test data only: use a test coupon/account you can afford
//    to consume. A successful race check DOES consume the resource
//    multiple times by design.
//  * Parameter VALUES, auth values and response bodies never enter
//    findings/coverage/report — method, path, parameter NAMES,
//    statuses, counts and timing only.
//  * Verdict is "probable", never confirmed: parallel successes
//    beyond the limit are strong evidence, but only the target's
//    own records prove the resource was granted multiple times.
import { finding, truncate } from "./checks.js";

export const MAX_RACE_COUNT = 20;
export const DEFAULT_RACE_COUNT = 10;
export const MAX_RACE_BURSTS = 2;
export const MAX_RACE_REQUESTS = MAX_RACE_COUNT * MAX_RACE_BURSTS;
const MAX_RACE_PARAMS = 20;
// Credential-like parameter names are refused: a race burst must never
// spray passwords/tokens. Coupon/voucher/code params are the point of
// the check and stay allowed (values are never reported).
const CREDENTIAL_PARAM = /(?:pass|pwd|secret|csrf|session|auth|otp|pin|cvv|card|api[_-]?key|access[_-]?token|refresh[_-]?token)/i;
const PARAM_NAME = /^[A-Za-z_][A-Za-z0-9_.\-[\]]{0,63}$/;

// validateRaceConfig(input, { baseUrl }) -> { ok, errors, race }
// input: { url, method?, params?, expectedMaxSuccess, count?,
//          bursts?, variant?, bodyType?, successIncludes?,
//          failureIncludes? }
export function validateRaceConfig(input, { baseUrl } = {}) {
  const errors = [];
  let raw = input;
  if (typeof raw === "string") {
    try { raw = JSON.parse(raw); }
    catch { return { ok: false, errors: ["Race config is not valid JSON."], race: null }; }
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw))
    return { ok: false, errors: ["Race config must be an object {url, method, params, expectedMaxSuccess, count}."], race: null };

  let url = null;
  if (typeof raw.url !== "string" || !raw.url.trim())
    errors.push("Race check needs a user-designated endpoint URL (url).");
  else {
    try {
      url = new URL(raw.url.trim(), baseUrl || undefined);
      if (!["http:", "https:"].includes(url.protocol))
        errors.push("Race endpoint URL must be http(s).");
      if (url.username || url.password)
        errors.push("Race endpoint URL must not embed credentials.");
      url.hash = "";
    } catch { errors.push("Race endpoint URL does not parse."); }
  }

  const method = String(raw.method || "POST").toUpperCase();
  if (!["GET", "POST"].includes(method))
    errors.push("Race method must be GET or POST.");

  const bodyType = raw.bodyType === undefined ? "form" : String(raw.bodyType).toLowerCase();
  if (!["form", "json"].includes(bodyType))
    errors.push('Race bodyType must be "form" or "json".');

  const params = {};
  if (raw.params !== undefined) {
    if (!raw.params || typeof raw.params !== "object" || Array.isArray(raw.params))
      errors.push("Race params must be an object of name -> scalar value.");
    else {
      const entries = Object.entries(raw.params);
      if (entries.length > MAX_RACE_PARAMS)
        errors.push(`Race params cap is ${MAX_RACE_PARAMS}; got ${entries.length}.`);
      for (const [name, value] of entries) {
        if (!PARAM_NAME.test(name)) {
          errors.push(`Race param name "${String(name).slice(0, 40)}" is invalid.`);
          continue;
        }
        if (CREDENTIAL_PARAM.test(name)) {
          errors.push(`Race param "${name}" looks credential-like; a parallel burst must never spray credentials/tokens. Authenticate via Account A headers instead.`);
          continue;
        }
        if (!["string", "number", "boolean"].includes(typeof value)) {
          errors.push(`Race param "${name}" must be a string/number/boolean scalar.`);
          continue;
        }
        const text = String(value);
        if (text.length > 512) {
          errors.push(`Race param "${name}" value is too long (cap 512 chars).`);
          continue;
        }
        params[name] = text;
      }
    }
  }

  const count = raw.count === undefined ? DEFAULT_RACE_COUNT : raw.count;
  if (!Number.isInteger(count) || count < 2 || count > MAX_RACE_COUNT)
    errors.push(`Race count must be an integer 2-${MAX_RACE_COUNT} (default ${DEFAULT_RACE_COUNT}).`);

  const bursts = raw.bursts === undefined ? 1 : raw.bursts;
  if (!Number.isInteger(bursts) || bursts < 1 || bursts > MAX_RACE_BURSTS)
    errors.push(`Race bursts must be an integer 1-${MAX_RACE_BURSTS} (default 1; no retry loops).`);

  const expected = raw.expectedMaxSuccess;
  if (!Number.isInteger(expected) || expected < 0)
    errors.push("Race expectedMaxSuccess is required: state how many times this request may legitimately succeed in total (e.g. 1 for a single-use coupon).");
  else if (Number.isInteger(count) && Number.isInteger(bursts) &&
           expected >= count * bursts)
    errors.push(`Race expectedMaxSuccess (${expected}) must be below the total burst size (${count * bursts}); otherwise an overrun can never be observed.`);

  const variant = raw.variant === undefined ? "single-use" : String(raw.variant);
  if (!["single-use", "limit-overrun"].includes(variant))
    errors.push('Race variant must be "single-use" or "limit-overrun".');

  const marker = (v, label) => {
    if (v === undefined || v === null || v === "") return null;
    if (typeof v !== "string" || v.length > 200) {
      errors.push(`Race ${label} marker must be a string of at most 200 characters.`);
      return null;
    }
    return v;
  };
  const successIncludes = marker(raw.successIncludes, "successIncludes");
  const failureIncludes = marker(raw.failureIncludes, "failureIncludes");

  if (errors.length) return { ok: false, errors, race: null };
  return {
    ok: true, errors: [],
    race: {
      url: url.toString(),
      // Path only (no query values) for reports/plan summaries.
      path: url.pathname,
      method, bodyType, params,
      paramNames: Object.keys(params).sort(),
      expectedMaxSuccess: expected,
      count, bursts, variant, successIncludes, failureIncludes,
    },
  };
}

// Classify one burst response. Explicit markers win; then common JSON
// ok/success/redeemed booleans; then bare 2xx. 5xx/network is a
// server error, never a success or a clean rejection.
export function classifyRaceResponse(res, race = {}) {
  const status = res?.status || 0;
  if (!res || res.error || status === 0 || status >= 500) return "server-error";
  const body = String(res.body || "");
  if (race.failureIncludes && body.includes(race.failureIncludes)) return "failure";
  if (race.successIncludes)
    return body.includes(race.successIncludes) ? "success" : "failure";
  try {
    const data = JSON.parse(body);
    if (data && typeof data === "object") {
      for (const key of ["ok", "success", "redeemed", "accepted"]) {
        if (data[key] === false) return "failure";
        if (data[key] === true) return "success";
      }
      if (typeof data.error === "string" && data.error) return "failure";
    }
  } catch { /* not JSON: fall through to status */ }
  return status >= 200 && status < 300 ? "success" : "failure";
}

// Pure verdict from aggregate counts. Zero successes is inconclusive
// (endpoint rejected everything — already consumed, wrong auth, wrong
// params), never "clean". A 5xx storm is inconclusive too.
export function raceDecision({ successes = 0, failures = 0, serverErrors = 0,
  expectedMaxSuccess = 1 } = {}) {
  if (serverErrors >= 5)
    return { verdict: "inconclusive", reasons: [
      `${serverErrors} server/network errors in the burst (5xx storm); ` +
      `the target was struggling, so no race verdict is drawn and no further burst is fired`] };
  if (successes > expectedMaxSuccess)
    return { verdict: "probable", reasons: [
      `${successes} parallel requests succeeded, exceeding the stated legitimate ` +
      `limit of ${expectedMaxSuccess} (${failures} rejected, ${serverErrors} server errors)`] };
  if (successes === 0)
    return { verdict: "inconclusive", reasons: [
      "no request in the burst succeeded; the resource may already be consumed, " +
      "the auth/params may be wrong, or the endpoint rejected the shape — " +
      "a race cannot be assessed from all-rejections"] };
  return { verdict: "clean", reasons: [
    `${successes} success(es) within the stated limit of ${expectedMaxSuccess}; ` +
    `${failures} parallel request(s) were rejected as expected`] };
}

function percentile(sorted, q) {
  if (!sorted.length) return 0;
  const i = Math.min(sorted.length - 1, Math.floor(q * sorted.length));
  return sorted[i];
}

// Fire one synchronized parallel burst. send(index) must return a
// response-like {status, body, error?}; it is invoked for every index
// only after the release gate opens, so requests start together
// (HTTP/1.1 parallel via the caller's fetcher). Returns per-request
// outcomes plus timing stats. Never retries.
export async function runRaceBurst({ count, send, race = {}, now = () => Date.now() }) {
  let release;
  const gate = new Promise((r) => { release = r; });
  const startedAt = now();
  const tasks = Array.from({ length: count }, (_, index) => (async () => {
    await gate;
    const t0 = now();
    let res;
    try { res = await send(index); }
    catch { res = { error: true, status: 0, body: "" }; }
    const t1 = now();
    return {
      index,
      status: res?.status || 0,
      outcome: classifyRaceResponse(res, race),
      startOffsetMs: t0 - startedAt,
      durationMs: t1 - t0,
    };
  })());
  release();
  const results = await Promise.all(tasks);
  const durations = results.map((r) => r.durationMs).sort((a, b) => a - b);
  const starts = results.map((r) => r.startOffsetMs);
  const statusDistribution = {};
  for (const r of results)
    statusDistribution[r.status] = (statusDistribution[r.status] || 0) + 1;
  return {
    results,
    successes: results.filter((r) => r.outcome === "success").length,
    failures: results.filter((r) => r.outcome === "failure").length,
    serverErrors: results.filter((r) => r.outcome === "server-error").length,
    statusDistribution,
    timing: {
      burstDurationMs: now() - startedAt,
      releaseSpreadMs: Math.max(...starts) - Math.min(...starts),
      minMs: durations[0] ?? 0,
      medianMs: percentile(durations, 0.5),
      maxMs: durations[durations.length - 1] ?? 0,
    },
  };
}

// Run up to `bursts` bursts through the caller's send function,
// aggregating successes against the TOTAL legitimate limit. Stops
// early on a 5xx storm or once the limit is already exceeded (the
// resource is consumed; more bursts only add damage).
export async function runRace({ race, send, now } = {}) {
  const burstSummaries = [];
  let successes = 0, failures = 0, serverErrors = 0, requestsUsed = 0;
  let stoppedReason = null;
  for (let b = 0; b < race.bursts; b++) {
    const burst = await runRaceBurst({ count: race.count, send, race, now });
    requestsUsed += race.count;
    successes += burst.successes;
    failures += burst.failures;
    serverErrors += burst.serverErrors;
    burstSummaries.push({
      burst: b + 1, count: race.count,
      successes: burst.successes, failures: burst.failures,
      serverErrors: burst.serverErrors,
      statusDistribution: burst.statusDistribution,
      timing: burst.timing,
    });
    if (burst.serverErrors >= 5) { stoppedReason = "5xx-storm"; break; }
    if (successes > race.expectedMaxSuccess) { stoppedReason = "limit-exceeded"; break; }
  }
  const decision = raceDecision({
    successes, failures, serverErrors,
    expectedMaxSuccess: race.expectedMaxSuccess,
  });
  return {
    outcome: decision.verdict === "probable" ? "finding"
      : decision.verdict === "clean" ? "clean" : "inconclusive",
    verdict: decision.verdict,
    reasons: decision.reasons,
    successes, failures, serverErrors, requestsUsed,
    burstsRun: burstSummaries.length,
    stoppedReason,
    burstSummaries,
    advanced: {
      enabled: true,
      variant: race.variant,
      method: race.method,
      path: race.path,
      paramNames: race.paramNames,
      countPerBurst: race.count,
      burstsPlanned: race.bursts,
      burstsRun: burstSummaries.length,
      expectedMaxSuccess: race.expectedMaxSuccess,
      successes, failures, serverErrors, requestsUsed,
      verdict: decision.verdict,
      stoppedReason,
      bursts: burstSummaries,
      valuesStored: false,
    },
  };
}

export function raceFinding(race, result) {
  const statuses = Object.entries(
    result.burstSummaries.reduce((acc, b) => {
      for (const [s, n] of Object.entries(b.statusDistribution))
        acc[s] = (acc[s] || 0) + n;
      return acc;
    }, {})).map(([s, n]) => `HTTP ${s}×${n}`).join(", ");
  const timing = result.burstSummaries[0]?.timing;
  return finding({
    checkId: "tier2.race.condition",
    title: race.variant === "limit-overrun"
      ? `Probable race condition: parallel requests overran the stated limit at ${race.path}`
      : `Probable race condition: single-use action succeeded ${result.successes} times in parallel at ${race.path}`,
    cwe: "CWE-362", severity: "high", confidence: "probable",
    // Path only: query/param values never enter the finding.
    url: race.url.split("?")[0],
    evidence: `${race.method} ${truncate(race.path, 160)} fired as ${result.requestsUsed} identical ` +
      `parallel request(s) in ${result.burstsRun} synchronized burst(s) ` +
      `(${race.count}/burst, Account A auth, safe test data designated by the tester): ` +
      `${result.successes} succeeded, exceeding the stated legitimate limit of ` +
      `${race.expectedMaxSuccess}; ${result.failures} rejected, ${result.serverErrors} server errors ` +
      `(${statuses}). Burst timing: release spread ${timing?.releaseSpreadMs ?? "?"}ms, ` +
      `median response ${timing?.medianMs ?? "?"}ms. Parameter values are not recorded. ` +
      `Probable, not confirmed: verify in the target's own records that the resource ` +
      `(coupon/balance/quantity) was actually granted ${result.successes} times.`,
    impact: "Check-then-act without atomicity lets one single-use resource (coupon, voucher, balance, limited stock) be consumed many times by parallel requests.",
    remediation: "Make consumption atomic: single conditional UPDATE/transaction (e.g. UPDATE ... SET used=1 WHERE used=0 and check affected rows), unique constraints, or a lock around check-and-consume; re-test with a fresh test coupon.",
    bountyEligibility: "eligible-if-confirmed",
  });
}
