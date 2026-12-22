// Phase 5A multi-step workflow testing (opt-in, verified/runner only).
//
// The user designates an ordered workflow (cart -> details -> pay ->
// confirm shape) as JSON: steps with URL, GET|POST, params, expected
// status and variable extraction. The engine runs the baseline flow
// with a memory-only cookie jar, then adversarial variants against
// fresh sessions:
//   * step-skip        — jump straight to the final step;
//   * step-replay      — repeat a consumed step (coupon/token reuse);
//   * price tamper     — send a tampered low/negative numeric value
//                        (price/amount/total/qty) in its designated step;
//   * order inversion  — only where the user defines it
//                        (checks.orderInversion): final step before the
//                        penultimate one.
// Caps: <=8 steps, <=30 workflow requests total across scenarios.
// POSTs happen ONLY inside the user-defined workflow. Denylisted path
// segments are refused everywhere except the exact workflow step URLs
// the user designated (documented exception, like the logout check);
// every other scope rule is re-checked per request by the Tier 2
// choke-point. Extracted variable VALUES, parameter values, cookie
// values and response bodies never enter findings/coverage/report —
// names, paths, statuses and verdicts only. Use safe test data only:
// workflow steps are state-changing by design.
import { finding } from "./checks.js";
import { CookieJar, getSetCookies } from "./auth-flow.js";

export const MAX_WORKFLOW_STEPS = 8;
export const MAX_WORKFLOW_REQUESTS = 30;
const MAX_PARAMS_PER_STEP = 20;
const MAX_EXTRACT_PER_STEP = 10;
const VAR_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const VAR_REF = /\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}/g;
const PRICE_PARAM = /^(price|amount|total|cost|fee|charge|subtotal|grand_?total)$/i;
const QTY_PARAM = /^(qty|quantity|count|units|items)$/i;
const CONSUMABLE_PARAM = /(coupon|voucher|promo|token|code|otp|gift_?card|discount)/i;

export function workflowVariableRefs(text) {
  return [...String(text ?? "").matchAll(VAR_REF)].map((m) => m[1]);
}

// Substitute {{var}} from extracted values. Returns { ok, value,
// missing } — unresolved variables are never sent as literal templates.
export function substituteTemplate(text, vars, { encode = false } = {}) {
  const missing = [];
  const value = String(text ?? "").replace(VAR_REF, (whole, name) => {
    if (!(name in (vars || {}))) { missing.push(name); return whole; }
    const v = String(vars[name]);
    return encode ? encodeURIComponent(v) : v;
  });
  return { ok: missing.length === 0, value, missing };
}

function jsonPathLite(body, path) {
  let data;
  try { data = JSON.parse(String(body || "")); } catch { return undefined; }
  const tokens = [];
  const rest = String(path).slice(1); // drop leading $
  const re = /\.([A-Za-z_][A-Za-z0-9_-]*)|\[(\d+)\]/g;
  let consumed = "";
  for (const m of rest.matchAll(re)) {
    tokens.push(m[1] ?? Number(m[2]));
    consumed += m[0];
  }
  if (consumed !== rest || !tokens.length) return undefined;
  let cur = data;
  for (const t of tokens) {
    if (cur === null || typeof cur !== "object") return undefined;
    cur = cur[t];
    if (cur === undefined) return undefined;
  }
  return (typeof cur === "string" || typeof cur === "number" || typeof cur === "boolean")
    ? String(cur) : undefined;
}

function compileExtractSpec(spec) {
  // Returns { kind: "jsonpath"|"regex", path?, regex?, group? } | { error }
  if (typeof spec === "string") {
    if (spec.startsWith("$.")) return { kind: "jsonpath", path: spec };
    spec = { regex: spec };
  }
  if (!spec || typeof spec !== "object") return { error: "extract spec must be a regex string, a $.json.path string, or {regex|jsonPath}" };
  if (typeof spec.jsonPath === "string") {
    if (!spec.jsonPath.startsWith("$.") || spec.jsonPath.length > 200)
      return { error: "jsonPath must look like $.order.id (jsonpath-lite: .keys and [indexes] only)" };
    return { kind: "jsonpath", path: spec.jsonPath };
  }
  if (typeof spec.regex === "string") {
    if (!spec.regex || spec.regex.length > 200)
      return { error: "extract regex must be 1-200 characters" };
    // ReDoS guard: reject nested quantifiers, the classic catastrophic
    // shape. Extraction runs over capped bodies, but a user regex must
    // not be able to hang the engine.
    if (/\([^)]*[+*][^)]*\)\s*[+*{]/.test(spec.regex) || /\\[1-9]/.test(spec.regex))
      return { error: "extract regex rejected: nested quantifiers/backreferences are not allowed" };
    let regex;
    try { regex = new RegExp(spec.regex); } catch { return { error: "extract regex does not compile" }; }
    const group = spec.group === undefined ? 1 : spec.group;
    if (!Number.isInteger(group) || group < 0 || group > 9)
      return { error: "extract group must be an integer 0-9" };
    return { kind: "regex", regex, group };
  }
  return { error: "extract spec must be a regex string, a $.json.path string, or {regex|jsonPath}" };
}

// extractVariables(body, extractSpec) -> { values, extractedNames }
// Values are memory-only; callers report names, never values.
export function extractVariables(body, extractSpec) {
  const values = {};
  for (const [name, spec] of Object.entries(extractSpec || {})) {
    const compiled = spec?.kind ? spec : compileExtractSpec(spec);
    if (compiled.error) continue;
    let v;
    if (compiled.kind === "jsonpath") v = jsonPathLite(body, compiled.path);
    else {
      const m = String(body || "").match(compiled.regex);
      v = m ? (m[compiled.group] ?? m[0]) : undefined;
    }
    if (typeof v === "string" && v.length <= 512) values[name] = v;
  }
  return { values, extractedNames: Object.keys(values).sort() };
}

export function tamperValueFor(param, original) {
  const n = Number(original);
  if (QTY_PARAM.test(param)) return "-1";
  if (PRICE_PARAM.test(param)) return Number.isFinite(n) && n > 0.01 ? "0.01" : "-1";
  return null;
}

export function isTamperParam(param, value) {
  return (PRICE_PARAM.test(param) || QTY_PARAM.test(param)) &&
    value !== undefined && value !== null && String(value).trim() !== "" &&
    Number.isFinite(Number(value));
}

export function isConsumableStep(step) {
  return step.consumable === true || step.replay === true ||
    Object.keys(step.params || {}).some((p) => CONSUMABLE_PARAM.test(p));
}

// Success = expected status (or any 2xx/3xx when unspecified) AND the
// success marker present when defined AND no failure marker present.
export function workflowStepSuccess(step, res) {
  if (!res || res.denied || res.error || !res.status) return false;
  const expected = step.expectStatus
    ? (Array.isArray(step.expectStatus) ? step.expectStatus : [step.expectStatus])
    : null;
  const statusOk = expected ? expected.includes(res.status)
    : res.status >= 200 && res.status < 400;
  if (!statusOk) return false;
  const body = String(res.body || "").toLowerCase();
  if (step.failureIncludes && body.includes(step.failureIncludes.toLowerCase()))
    return false;
  if (step.successIncludes && !body.includes(step.successIncludes.toLowerCase()))
    return false;
  return true;
}

// validateWorkflowDefinition(input, { baseUrl }) -> { ok, errors,
// workflow } — normalized steps with absolute URL templates ({{var}}
// preserved), compiled extract specs, checks config, variable names.
// Errors are generic: they never echo parameter/extracted values.
export function validateWorkflowDefinition(input, { baseUrl } = {}) {
  const errors = [];
  let def = input;
  if (typeof def === "string") {
    if (def.length > 20_000) return { ok: false, errors: ["Workflow JSON is too large (cap 20000 characters)."] };
    try { def = JSON.parse(def); } catch { return { ok: false, errors: ["Workflow definition is not valid JSON."] }; }
  }
  if (!def || typeof def !== "object" || Array.isArray(def))
    return { ok: false, errors: ["Workflow definition must be a JSON object with a steps array."] };
  if (!Array.isArray(def.steps) || def.steps.length < 2)
    errors.push(`Workflow needs at least 2 steps (got ${Array.isArray(def.steps) ? def.steps.length : 0}).`);
  if (Array.isArray(def.steps) && def.steps.length > MAX_WORKFLOW_STEPS)
    errors.push(`Workflow has ${def.steps.length} steps; cap is ${MAX_WORKFLOW_STEPS}.`);
  const checksIn = (def.checks && typeof def.checks === "object") ? def.checks : {};
  const checks = {
    skip: checksIn.skip !== false,
    replay: checksIn.replay !== false,
    tamper: checksIn.tamper !== false,
    orderInversion: checksIn.orderInversion === true, // only where defined
  };
  const steps = [];
  const extractedSoFar = new Set();
  const variableNames = new Set();
  for (const [i, raw] of (Array.isArray(def.steps) ? def.steps : []).entries()) {
    const label = `Step ${i + 1}`;
    if (!raw || typeof raw !== "object") { errors.push(`${label}: must be an object.`); continue; }
    const name = typeof raw.name === "string" && raw.name.trim()
      ? raw.name.trim().slice(0, 80) : `Step ${i + 1}`;
    const method = String(raw.method || "GET").toUpperCase();
    if (!["GET", "POST"].includes(method))
      errors.push(`${label} (${name}): method must be GET or POST.`);
    if (typeof raw.url !== "string" || !raw.url.trim() || raw.url.length > 2048) {
      errors.push(`${label} (${name}): url is required (max 2048 characters).`);
      continue;
    }
    // Variables may not control scheme/host: substitution is for path,
    // query and parameter values only, always encoded in URLs.
    const hostPart = raw.url.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").split(/[/?#]/)[0];
    if (hostPart.includes("{{"))
      errors.push(`${label} (${name}): {{variables}} are not allowed in the scheme/host part of the URL.`);
    const placeholderUrl = raw.url.trim().replace(VAR_REF, "bfc-var");
    let absolute;
    try {
      absolute = new URL(placeholderUrl, baseUrl || undefined);
    } catch {
      errors.push(`${label} (${name}): url does not resolve${baseUrl ? " against the target" : " (use an absolute URL)"}.`);
      continue;
    }
    if (!["http:", "https:"].includes(absolute.protocol))
      errors.push(`${label} (${name}): url scheme must be http/https.`);
    if (absolute.username || absolute.password)
      errors.push(`${label} (${name}): embedded credentials in workflow URLs are rejected.`);
    // Rebuild the absolute template: resolve relative URLs against the
    // base, then restore {{var}} placeholders (placeholder is a safe
    // path segment, so resolution cannot mangle the template shape).
    let urlTemplate = absolute.toString();
    {
      let idx = 0;
      const refs = workflowVariableRefs(raw.url);
      urlTemplate = urlTemplate.replace(/bfc-var/g, () => `{{${refs[idx++] || "var"}}}`);
    }
    const params = {};
    if (raw.params !== undefined) {
      if (!raw.params || typeof raw.params !== "object" || Array.isArray(raw.params))
        errors.push(`${label} (${name}): params must be an object of scalar values.`);
      else {
        const entries = Object.entries(raw.params);
        if (entries.length > MAX_PARAMS_PER_STEP)
          errors.push(`${label} (${name}): params cap is ${MAX_PARAMS_PER_STEP}.`);
        for (const [k, v] of entries.slice(0, MAX_PARAMS_PER_STEP)) {
          if (!/^[A-Za-z0-9_.\-]{1,64}$/.test(k)) {
            errors.push(`${label} (${name}): invalid param name.`); continue;
          }
          if (!["string", "number", "boolean"].includes(typeof v) ||
              String(v).length > 512) {
            errors.push(`${label} (${name}): param "${k}" must be a scalar of at most 512 characters.`);
            continue;
          }
          params[k] = v;
        }
      }
    }
    let expectStatus;
    if (raw.expectStatus !== undefined) {
      const list = Array.isArray(raw.expectStatus) ? raw.expectStatus : [raw.expectStatus];
      if (!list.length || list.some((s) => !Number.isInteger(s) || s < 100 || s > 599))
        errors.push(`${label} (${name}): expectStatus must be an HTTP status or array of statuses.`);
      else expectStatus = Array.isArray(raw.expectStatus) ? list : list[0];
    }
    const extract = {};
    if (raw.extract !== undefined) {
      if (!raw.extract || typeof raw.extract !== "object" || Array.isArray(raw.extract))
        errors.push(`${label} (${name}): extract must be an object mapping variable names to regex/jsonpath specs.`);
      else {
        const entries = Object.entries(raw.extract);
        if (entries.length > MAX_EXTRACT_PER_STEP)
          errors.push(`${label} (${name}): extract cap is ${MAX_EXTRACT_PER_STEP} variables.`);
        for (const [varName, spec] of entries.slice(0, MAX_EXTRACT_PER_STEP)) {
          if (!VAR_NAME.test(varName)) {
            errors.push(`${label} (${name}): invalid extract variable name.`); continue;
          }
          const compiled = compileExtractSpec(spec);
          if (compiled.error) {
            errors.push(`${label} (${name}): extract "${varName}": ${compiled.error}.`); continue;
          }
          extract[varName] = compiled;
          variableNames.add(varName);
        }
      }
    }
    // Referenced variables must be extracted by an earlier step, so the
    // baseline flow is executable in order. (The skip scenario reuses
    // baseline-extracted identifiers in a fresh session — see runner.)
    for (const ref of [...workflowVariableRefs(raw.url),
      ...Object.values(params).flatMap((v) => workflowVariableRefs(String(v)))]) {
      variableNames.add(ref);
      if (!extractedSoFar.has(ref))
        errors.push(`${label} (${name}): variable {{${ref}}} is used before any earlier step extracts it.`);
    }
    for (const varName of Object.keys(extract)) extractedSoFar.add(varName);
    const marker = (v) => typeof v === "string" && v ? v.slice(0, 200) : undefined;
    steps.push({
      index: i, name, method, url: urlTemplate,
      scopeUrl: absolute.toString(), // placeholder form for scope checks
      path: absolute.pathname,
      params, expectStatus, extract,
      successIncludes: marker(raw.successIncludes ?? raw.successMarker),
      failureIncludes: marker(raw.failureIncludes ?? raw.failureMarker),
      consumable: raw.consumable === true || raw.replay === true,
      tamper: raw.tamper === true ? true : raw.tamper === false ? false : undefined,
      bodyType: raw.bodyType === "json" ? "json" : "form",
    });
  }
  if (errors.length) return { ok: false, errors };
  return {
    ok: true, errors: [],
    workflow: {
      name: typeof def.name === "string" && def.name.trim()
        ? def.name.trim().slice(0, 80) : "User workflow",
      checks, steps, variableNames: [...variableNames].sort(),
    },
  };
}

function mergeCookieHeaders(authHeaders, jar, url) {
  const headers = { ...(authHeaders || {}) };
  const jarCookie = jar.headerFor(url);
  if (!jarCookie) return headers;
  const jarNames = new Set(jarCookie.split(";").map((p) => p.split("=")[0].trim().toLowerCase()));
  const authCookie = headers.cookie || headers.Cookie;
  delete headers.cookie; delete headers.Cookie;
  const kept = authCookie
    ? authCookie.split(";").map((p) => p.trim()).filter(Boolean)
        .filter((p) => !jarNames.has(p.split("=")[0].trim().toLowerCase()))
    : [];
  headers.cookie = [...kept, jarCookie].join("; ");
  return headers;
}

// runWorkflow({ workflow (validated), request, scopeDecider,
//   authHeaders?, maxRequests? }) -> { findings, negatives, coverage,
//   advanced, outcome, requestsUsed }
// `request` is the Tier 2 choke-point: scope/budget/spacing per call.
export async function runWorkflow({ workflow, request, scopeDecider,
  authHeaders = {}, maxRequests = MAX_WORKFLOW_REQUESTS } = {}) {
  const findings = [], negatives = [], coverage = [];
  const cap = Math.min(maxRequests, MAX_WORKFLOW_REQUESTS);
  const advanced = {
    enabled: true, name: workflow.name,
    steps: workflow.steps.map((s) => ({ name: s.name, method: s.method, path: s.path })),
    variableNames: workflow.variableNames,
    checks: workflow.checks, requestsUsed: 0, requestCap: cap,
    scenarios: [],
    verdicts: { baseline: "not-run", skip: "not-run", replay: "not-run",
      tamper: "not-run", orderInversion: "not-run" },
    valuesStored: false,
  };
  // Scope pre-check: every designated step URL must pass the gate, or
  // be denied ONLY for its denylisted path segment (the documented
  // exact-URL exception). Any other denial = zero workflow requests.
  for (const step of workflow.steps) {
    const decision = scopeDecider(step.scopeUrl);
    if (!decision.allowed &&
        !(decision.reasons.length === 1 && /denylisted/.test(decision.reasons[0]))) {
      advanced.enabled = false;
      advanced.verdicts = { baseline: "inconclusive", skip: "inconclusive",
        replay: "inconclusive", tamper: "inconclusive", orderInversion: "inconclusive" };
      coverage.push(`Workflow "${workflow.name}" not run: step "${step.name}" (${step.path}) ` +
        `is outside scope — ${decision.reasons.join(" ")} Zero workflow requests were sent.`);
      return { findings, negatives, coverage, advanced,
        outcome: "inconclusive", requestsUsed: 0 };
    }
  }

  let used = 0;
  // Execute one step in a scenario session. Returns a result record;
  // never throws. Values stay in `session.vars` (memory-only).
  async function executeStep(session, step, { tamperParam = null } = {}) {
    const trace = { name: step.name, method: step.method, path: step.path,
      status: null, success: false, extracted: [] };
    if (used >= cap) { trace.note = "workflow-request-cap"; return { trace, success: false, stopped: true }; }
    const urlSub = substituteTemplate(step.url, session.vars, { encode: true });
    const params = {};
    const missing = [...urlSub.missing];
    for (const [k, v] of Object.entries(step.params)) {
      if (k === tamperParam) { params[k] = tamperValueFor(k, v); continue; }
      const sub = substituteTemplate(String(v), session.vars);
      missing.push(...sub.missing);
      params[k] = sub.value;
    }
    if (missing.length) {
      trace.note = `unresolved-variable:${[...new Set(missing)].join(",")}`;
      return { trace, success: false, unresolved: true };
    }
    const url = new URL(urlSub.value);
    let body;
    const headers = mergeCookieHeaders(authHeaders, session.jar, url.toString());
    if (step.method === "GET") {
      for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
    } else if (step.bodyType === "json") {
      headers["content-type"] = "application/json";
      body = JSON.stringify(params);
    } else {
      headers["content-type"] = "application/x-www-form-urlencoded";
      body = new URLSearchParams(params).toString();
    }
    const finalUrl = url.toString();
    trace.path = url.pathname;
    used++;
    advanced.requestsUsed = used;
    const res = await request(finalUrl, {
      method: step.method, body, headers, followRedirects: false,
      // Denylist exception: this exact user-designated workflow URL
      // only; the choke-point still enforces every other scope rule
      // and refuses if the denial has any other reason.
      scopeException: { exactUrl: finalUrl },
    });
    if (!res) { trace.note = "engine-budget-exhausted"; return { trace, success: false, stopped: true }; }
    if (res.denied) { trace.note = "scope-denied"; return { trace, success: false, denied: true }; }
    if (res.error) { trace.note = "request-error"; return { trace, success: false }; }
    session.jar.absorb(getSetCookies(res.headers), finalUrl);
    trace.status = res.status;
    const { values, extractedNames } = extractVariables(res.body, step.extract);
    Object.assign(session.vars, values);
    trace.extracted = extractedNames;
    trace.success = workflowStepSuccess(step, res);
    return { trace, success: trace.success, status: res.status };
  }

  async function runSequence(kind, sequence, { seedVars = {} } = {}) {
    const session = { jar: new CookieJar(), vars: { ...seedVars } };
    const scenario = { kind, steps: [], verdict: "inconclusive" };
    advanced.scenarios.push(scenario);
    const results = [];
    for (const item of sequence) {
      const r = await executeStep(session, item.step,
        { tamperParam: item.tamperParam || null });
      scenario.steps.push(r.trace);
      results.push(r);
      if (!r.success && item.breakOnFailure !== false) break;
    }
    return { scenario, results, session };
  }

  const steps = workflow.steps;
  const finalStep = steps[steps.length - 1];
  const asSequence = (list) => list.map((step) => ({ step }));

  // --- baseline ---
  const baseline = await runSequence("baseline", asSequence(steps));
  const baselineOk = baseline.results.length === steps.length &&
    baseline.results.every((r) => r.success);
  advanced.verdicts.baseline = baselineOk ? "clean" : "inconclusive";
  baseline.scenario.verdict = advanced.verdicts.baseline;
  if (!baselineOk)
    coverage.push(`Workflow "${workflow.name}": baseline flow did not complete ` +
      `(${baseline.results.filter((r) => r.success).length}/${steps.length} step(s) succeeded); ` +
      `replay/tamper/inversion verdicts need a working baseline and are inconclusive. ` +
      `Check step URLs, params, expectStatus and success markers with safe test data.`);

  // --- step-skip: final step in a FRESH session (no cookies, no
  // prior-step server state). Baseline-extracted identifiers may be
  // reused — an attacker who started the flow knows them; what is
  // tested is whether the server enforces prior-step state. ---
  if (workflow.checks.skip) {
    const skip = await runSequence("skip", asSequence([finalStep]),
      { seedVars: baseline.session.vars });
    const r = skip.results[0];
    if (r?.success) {
      advanced.verdicts.skip = "finding";
      findings.push(finding({
        checkId: "workflow.step-skip",
        title: `Workflow step-skip: final step "${finalStep.name}" succeeds without prior steps`,
        cwe: "CWE-841", severity: "high",
        confidence: baselineOk ? "confirmed" : "probable",
        url: finalStep.scopeUrl,
        evidence: `In a fresh session (no cookies from earlier steps), ${finalStep.method} ${finalStep.path} ` +
          `succeeded (HTTP ${r.status}) without executing the ${steps.length - 1} prior step(s) of workflow ` +
          `"${workflow.name}"${baselineOk ? ", which completes normally in order" : ""}. ` +
          `Baseline-extracted identifiers were reused where the final step references them; no prior-step ` +
          `server state existed in the fresh session. Parameter/extracted values are never reported.`,
        impact: "Server does not enforce workflow state: users can jump to completion (confirm/order/approve) without the required prior steps (payment, verification, review).",
        remediation: "Enforce a server-side state machine: each step verifies the session/order is in the expected prior state before acting; never trust client-side step ordering.",
        bountyEligibility: "eligible-if-confirmed",
      }));
    } else if (r?.unresolved || r?.stopped || r?.denied) {
      advanced.verdicts.skip = "inconclusive";
      coverage.push(`Workflow step-skip inconclusive: final step could not be attempted (${r.trace.note || "no result"}).`);
    } else {
      advanced.verdicts.skip = "clean";
      negatives.push(`Workflow step-skip: final step "${finalStep.name}" rejected in a fresh session ` +
        `(HTTP ${r?.status ?? "—"}); prior-step state appears enforced.`);
    }
    skip.scenario.verdict = advanced.verdicts.skip;
  }

  // --- price/quantity tamper ---
  // Prefer a monetary parameter over a quantity one: price tamper is
  // the higher-impact proof when both exist in the workflow.
  const tamperStep = workflow.checks.tamper
    ? steps.find((s) => s.tamper !== false &&
        Object.entries(s.params).some(([k, v]) => PRICE_PARAM.test(k) && isTamperParam(k, v))) ||
      steps.find((s) => s.tamper !== false &&
        Object.entries(s.params).some(([k, v]) => isTamperParam(k, v)))
    : null;
  if (workflow.checks.tamper && !tamperStep) {
    advanced.verdicts.tamper = "not-tested";
    coverage.push("Workflow price/quantity tamper not tested: no step carries a numeric " +
      "price/amount/total/qty parameter (mark one with \"tamper\": true and a numeric param).");
  } else if (tamperStep && baselineOk) {
    const param = (Object.entries(tamperStep.params)
      .find(([k, v]) => PRICE_PARAM.test(k) && isTamperParam(k, v)) ||
      Object.entries(tamperStep.params)
        .find(([k, v]) => isTamperParam(k, v)))[0];
    const idx = tamperStep.index;
    const sequence = [
      ...asSequence(steps.slice(0, idx)),
      { step: tamperStep, tamperParam: param, breakOnFailure: false },
      ...asSequence(steps.slice(idx + 1)),
    ];
    const run = await runSequence("tamper", sequence);
    const tamperResult = run.results[idx];
    const preOk = run.results.slice(0, idx).every((r) => r.success);
    const restOk = run.results.length === steps.length &&
      run.results.slice(idx + 1).every((r) => r.success);
    if (!preOk || !tamperResult || tamperResult.stopped || tamperResult.denied) {
      advanced.verdicts.tamper = "inconclusive";
      coverage.push("Workflow price/quantity tamper inconclusive: flow could not reach or complete the tampered step.");
    } else if (tamperResult.success) {
      advanced.verdicts.tamper = "finding";
      findings.push(finding({
        checkId: "workflow.price-tamper",
        title: `Workflow price/quantity tamper accepted at step "${tamperStep.name}" (${param})`,
        cwe: "CWE-841", severity: "high",
        confidence: restOk ? "confirmed" : "probable",
        url: tamperStep.scopeUrl,
        evidence: `Re-ran workflow "${workflow.name}" in a fresh session with parameter "${param}" ` +
          `tampered to ${tamperValueFor(param, tamperStep.params[param])} at step "${tamperStep.name}" ` +
          `(${tamperStep.method} ${tamperStep.path}, HTTP ${tamperResult.status} — accepted)` +
          `${restOk ? " and the remaining step(s) completed, so the tampered value carried through the flow" : " (later steps did not all complete)"}. ` +
          `Original parameter values are never reported; safe test data only.`,
        impact: "Client-supplied price/quantity is trusted: users can set their own price (or negative quantity) for orders/payments.",
        remediation: "Recompute price/quantity server-side from the catalogue/cart state; ignore or reject client-supplied monetary values that differ from server state.",
        bountyEligibility: "eligible-if-confirmed",
      }));
    } else {
      advanced.verdicts.tamper = "clean";
      negatives.push(`Workflow price/quantity tamper: tampered "${param}" at step "${tamperStep.name}" ` +
        `rejected (HTTP ${tamperResult.status}); server-side value appears enforced.`);
    }
    run.scenario.verdict = advanced.verdicts.tamper;
  } else if (tamperStep) {
    advanced.verdicts.tamper = "inconclusive";
  }

  // --- step replay (consumed step reuse) ---
  const replayStep = workflow.checks.replay
    ? steps.find((s) => isConsumableStep(s)) : null;
  if (workflow.checks.replay && !replayStep) {
    advanced.verdicts.replay = "not-tested";
    coverage.push("Workflow step-replay not tested: no consumable step designated " +
      "(mark a coupon/token step with \"consumable\": true, or give it a coupon/token parameter).");
  } else if (replayStep && baselineOk) {
    const idx = replayStep.index;
    const sequence = [...asSequence(steps.slice(0, idx + 1)),
      { step: replayStep, breakOnFailure: false }];
    const run = await runSequence("replay", sequence);
    const first = run.results[idx];
    const second = run.results[idx + 1];
    if (!first?.success || !second || second.stopped || second.denied) {
      advanced.verdicts.replay = "inconclusive";
      coverage.push("Workflow step-replay inconclusive: consumable step could not be executed twice.");
    } else if (second.success) {
      advanced.verdicts.replay = "finding";
      findings.push(finding({
        checkId: "workflow.step-replay",
        title: `Workflow step replay: consumed step "${replayStep.name}" accepted twice`,
        cwe: "CWE-841", severity: "medium", confidence: "confirmed",
        url: replayStep.scopeUrl,
        evidence: `In one fresh session, step "${replayStep.name}" (${replayStep.method} ${replayStep.path}) ` +
          `succeeded (HTTP ${first.status}) and then succeeded again when immediately repeated ` +
          `(HTTP ${second.status}) with identical parameters. A coupon/token/one-time step must be ` +
          `consumed exactly once. Parameter values are never reported.`,
        impact: "One-time values (coupons, vouchers, tokens, approvals) can be reused for repeated benefit.",
        remediation: "Mark coupons/tokens/steps consumed server-side atomically on first use; reject replays with 409/400.",
        bountyEligibility: "eligible-if-confirmed",
      }));
    } else {
      advanced.verdicts.replay = "clean";
      negatives.push(`Workflow step-replay: repeated step "${replayStep.name}" rejected ` +
        `(HTTP ${second.status}); consumption appears enforced.`);
    }
    run.scenario.verdict = advanced.verdicts.replay;
  } else if (replayStep) {
    advanced.verdicts.replay = "inconclusive";
  }

  // --- order inversion (only where defined) ---
  if (workflow.checks.orderInversion && baselineOk && steps.length >= 2) {
    const penultimate = steps[steps.length - 2];
    const sequence = [...asSequence(steps.slice(0, -2)),
      { step: finalStep, breakOnFailure: false },
      { step: penultimate, breakOnFailure: false }];
    const run = await runSequence("order-inversion", sequence);
    const finalResult = run.results[steps.length - 2];
    const preOk = run.results.slice(0, steps.length - 2).every((r) => r.success);
    if (!preOk || !finalResult || finalResult.stopped || finalResult.denied) {
      advanced.verdicts.orderInversion = "inconclusive";
      coverage.push("Workflow order-inversion inconclusive: flow could not reach the inverted steps.");
    } else if (finalResult.success) {
      advanced.verdicts.orderInversion = "finding";
      findings.push(finding({
        checkId: "workflow.order-inversion",
        title: `Workflow order inversion: "${finalStep.name}" succeeds before "${penultimate.name}"`,
        cwe: "CWE-841", severity: "high", confidence: "confirmed",
        url: finalStep.scopeUrl,
        evidence: `With the last two steps swapped, final step "${finalStep.name}" ` +
          `(${finalStep.method} ${finalStep.path}) succeeded (HTTP ${finalResult.status}) before ` +
          `"${penultimate.name}" had run, in a fresh session. Step ordering is not enforced server-side.`,
        impact: "Completion/confirmation can happen before payment/verification steps, breaking the business workflow's guarantees.",
        remediation: "Enforce step ordering with a server-side state machine keyed to the session/order; reject out-of-order transitions.",
        bountyEligibility: "eligible-if-confirmed",
      }));
    } else {
      advanced.verdicts.orderInversion = "clean";
      negatives.push(`Workflow order inversion: "${finalStep.name}" before "${penultimate.name}" ` +
        `rejected (HTTP ${finalResult.status}); ordering appears enforced.`);
    }
    run.scenario.verdict = advanced.verdicts.orderInversion;
  } else if (workflow.checks.orderInversion) {
    advanced.verdicts.orderInversion = "inconclusive";
  }

  coverage.push(`Workflow "${workflow.name}" (opt-in, Phase 5A): ${steps.length} user-designated step(s), ` +
    `${used} workflow request(s) across baseline/skip/tamper/replay${workflow.checks.orderInversion ? "/inversion" : ""} ` +
    `scenarios (caps ${MAX_WORKFLOW_STEPS} steps / ${cap} requests). POSTs only inside the designated workflow; ` +
    `denylisted segments refused except the exact designated step URLs. Cookie jars are per-scenario and ` +
    `memory-only; extracted/parameter/cookie values and bodies are never reported (names/paths/statuses only). ` +
    `Safe test data only — steps are state-changing by design.`);
  const outcome = findings.length ? "finding"
    : baselineOk ? "clean" : "inconclusive";
  return { findings, negatives, coverage, advanced, outcome, requestsUsed: used };
}
