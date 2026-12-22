#!/usr/bin/env node
// BugFinder Creed self-hosted bounty runner (slice 8).
//
// Runs the same Tier 2 engine/planner/triage/report pipeline as the hosted
// app, from the hunter's own machine and IP, under a program scope file
// the hunter wrote from the program brief. This exists because hosted
// active scanning of third-party bounty targets is the wrong shape:
// software cannot confirm a program authorizes automated scanning, and
// several programs prohibit it outright despite wide in-scope lists.
//
// Hard gates, in order, before any target request:
//   1. Program scope file must validate.
//   2. automationAllowed must be exactly true (false/"unknown" refuse).
//   3. Target must match in-scope patterns and no out-of-scope pattern,
//      plus every hosted scope rule (sensitive TLDs, private IPs,
//      denylisted paths, ports 80/443, no embedded credentials).
//   4. DRY-RUN BY DEFAULT: prints the plan and sends zero target requests.
//   5. A real run additionally requires --confirm AND
//      --i-have-authorization AND a complete attestation in the scope file.
// Outputs are local files only. Nothing is ever auto-submitted.
import { execFile } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  validateProgramScope, decideProgramScope, automationGate, attestationGate,
} from "../lib/program-scope.js";
import { runTier2 } from "../lib/tier2.js";
import { generateGroundedReport } from "../lib/report-gen.js";
import { exportBountyReport } from "../lib/bounty-export.js";
import { buildNucleiCommand, parseNucleiJsonl } from "../lib/nuclei-adapter.js";
import { applyTriage } from "../lib/triage.js";
import { redactSecrets } from "../lib/redact.js";
import { parseHar } from "../lib/har.js";
import { parseOpenApi } from "../lib/openapi.js";
import { parseAuthHeaders } from "../lib/auth-headers.js";
import { credentialsFromEnv, AUTH_FLOW_CREDENTIAL_ENV } from "../lib/auth-flow.js";
import { validateWorkflowDefinition } from "../lib/workflow.js";
import { validateRaceConfig } from "../lib/race.js";
import { validateGraphqlDeepConfig } from "../lib/graphql-deep.js";
import {
  validateUploadConfig, validateSstiConfig, validateXxeConfig,
} from "../lib/upload-checks.js";
import { validateCacheConfig } from "../lib/cache-checks.js";
import { applyAudit7bFlag, AUDIT7B_USAGE, audit7bRequested, buildAudit7bRunnerConfig } from "../lib/audit7b-runner.js";
import {
  validateWsConfig, httpUpgradeProbe, nativeWsConnect,
} from "../lib/ws-checks.js";
import { runDomExec } from "./dom-runner.mjs";
import { sourcesFromReport, DOM_EXEC_HONESTY } from "../lib/dom-exec.js";

export const RUNNER_VERSION = "runner-0.1.0";

export function parseArgs(argv) {
  const args = { planner: undefined, nuclei: false, confirm: false, authorized: false,
    authAHeaders: [], authBHeaders: [], graphql: false, corsDeep: false, rateLimit: false,
    storedXss: false, storedXssPost: false, domXss: false, authHardening: false,
    logoutInvalidation: false, apiFuzz: false, massAssignmentPost: false, blindSsrf: false, domExec: false,
    authFlow: false, workflow: undefined,
    raceParams: [], graphqlDeep: false, ssti: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--program") args.program = argv[++i];
    else if (a === "--target") args.target = argv[++i];
    else if (a === "--out") args.out = argv[++i];
    else if (a === "--planner") args.planner = argv[++i];
    else if (a === "--har") args.har = argv[++i];
    else if (a === "--openapi") args.openapi = argv[++i];
    else if (a === "--auth-a-header") args.authAHeaders.push(argv[++i]);
    else if (a === "--auth-b-header") args.authBHeaders.push(argv[++i]);
    else if (a === "--idor-a-url") args.idorAUrl = argv[++i];
    else if (a === "--idor-b-url") args.idorBUrl = argv[++i];
    else if (a === "--graphql") args.graphql = true;
    else if (a === "--graphql-path") { args.graphql = true; args.graphqlPath = argv[++i]; }
    else if (a === "--cors-deep") args.corsDeep = true;
    else if (a === "--rate-limit") args.rateLimit = true;
    else if (a === "--rate-limit-path") { args.rateLimit = true; args.rateLimitPath = argv[++i]; }
    else if (a === "--stored-xss") args.storedXss = true;
    else if (a === "--stored-xss-post") { args.storedXss = true; args.storedXssPost = true; }
    else if (a === "--stored-submit-url") { args.storedXss = true; args.storedSubmitUrl = argv[++i]; }
    else if (a === "--stored-listing-url") args.storedListingUrl = argv[++i];
    else if (a === "--stored-param") args.storedParam = argv[++i];
    else if (a === "--dom-xss") args.domXss = true;
    else if (a === "--dom-exec") args.domExec = true;
    else if (a === "--dom-exec-screenshot") { args.domExec = true; args.domExecScreenshot = true; }
    else if (a === "--auth-hardening") args.authHardening = true;
    else if (a === "--logout-url") { args.logoutInvalidation = true; args.logoutUrl = argv[++i]; }
    else if (a === "--protected-url") args.protectedUrl = argv[++i];
    else if (a === "--api-fuzz") args.apiFuzz = true;
    else if (a === "--mass-assignment-url") { args.apiFuzz = true; args.massAssignmentUrl = argv[++i]; }
    else if (a === "--mass-assignment-post") { args.apiFuzz = true; args.massAssignmentPost = true; }
    else if (a === "--auth-flow") args.authFlow = true;
    else if (a === "--login-url") { args.authFlow = true; args.loginUrl = argv[++i]; }
    else if (a === "--transfer-url") { args.authFlow = true; args.transferUrl = argv[++i]; }
    else if (a === "--test-user-a-env") args.testUserAEnv = argv[++i];
    else if (a === "--test-pass-a-env") args.testPassAEnv = argv[++i];
    else if (a === "--test-user-b-env") args.testUserBEnv = argv[++i];
    else if (a === "--test-pass-b-env") args.testPassBEnv = argv[++i];
    else if (a === "--workflow") args.workflow = argv[++i];
    else if (a === "--race-url") args.raceUrl = argv[++i];
    else if (a === "--race-expected") args.raceExpected = argv[++i];
    else if (a === "--race-count") args.raceCount = argv[++i];
    else if (a === "--race-bursts") args.raceBursts = argv[++i];
    else if (a === "--race-method") args.raceMethod = argv[++i];
    else if (a === "--race-variant") args.raceVariant = argv[++i];
    else if (a === "--race-param") args.raceParams.push(argv[++i]);
    else if (a === "--race-success-includes") args.raceSuccessIncludes = argv[++i];
    else if (a === "--graphql-deep") args.graphqlDeep = true;
    else if (a === "--graphql-deep-path") { args.graphqlDeep = true; args.graphqlDeepPath = argv[++i]; }
    else if (a === "--graphql-sensitive-field") { args.graphqlDeep = true; args.graphqlSensitiveField = argv[++i]; }
    else if (a === "--upload-url") args.uploadUrl = argv[++i];
    else if (a === "--upload-field") args.uploadField = argv[++i];
    else if (a === "--upload-listing-url") args.uploadListingUrl = argv[++i];
    else if (a === "--upload-served-base") args.uploadServedBase = argv[++i];
    else if (a === "--ssti") args.ssti = true;
    else if (a === "--ssti-url") { args.ssti = true; args.sstiUrl = argv[++i]; }
    else if (a === "--ssti-param") { args.ssti = true; args.sstiParam = argv[++i]; }
    else if (a === "--xxe-url") args.xxeUrl = argv[++i];
    else if (a === "--xxe-no-external-canary") args.xxeExternalCanary = false;
    else if (a === "--xxe-canary-base") args.xxeCanaryBase = argv[++i];
    else if (a === "--cache-url") args.cacheUrl = argv[++i];
    else if (a === "--cache-authenticated") args.cacheAuthenticated = true;
    else if (a === "--websocket-url") args.websocketUrl = argv[++i];
    else if (a === "--websocket-no-auth-expected") args.websocketAuthExpected = false;
    else if (a.startsWith("--audit7b")) { if (!applyAudit7bFlag(args, a, () => argv[++i])) throw new Error(`Unknown argument: ${a} (see --help)`); }
    else if (a === "--auth-crawl") args.authCrawl = true;
    else if (a === "--authz-matrix") args.authzMatrix = true;
    else if (a === "--blind-ssrf") args.blindSsrf = true;
    else if (a === "--canary-base") { args.blindSsrf = true; args.canaryBase = argv[++i]; }
    else if (a === "--nuclei") args.nuclei = true;
    else if (a === "--confirm") args.confirm = true;
    else if (a === "--i-have-authorization") args.authorized = true;
    else if (a === "--help" || a === "-h") args.help = true;
    else throw new Error(`Unknown argument: ${a} (see --help)`);
  }
  return args;
}

export const USAGE = `BugFinder Creed self-hosted bounty runner (${RUNNER_VERSION})

Usage:
  node runner/run.mjs --program programs/<program>.json --target https://host/path [options]

Options:
  --program <file>          Program scope JSON (required; see programs/TEMPLATE.json)
  --target <url>            Target URL inside the program scope (required)
  --out <dir>               Output directory (default: runner-output/<host>-<timestamp>)
  --planner agent|baseline  Tier 2 check ordering (default: eval-gate default)
  --har <file>              HAR recording -> crawl seeds (parsed locally; cookie/
                            token values and POST bodies are stripped, never sent)
  --openapi <file>          OpenAPI JSON spec -> GET seeds (YAML not supported)
  --auth-a-header "N: v"    Test Account A header (repeatable). PREFERRED: env
  --auth-b-header "N: v"    BFC_AUTH_A / BFC_AUTH_B ("Name: value" lines) so
                            secrets stay out of shell history. Memory-only:
                            never written to outputs/audit.
  --idor-a-url <url>        Object URL owned by Account A (with --idor-b-url:
  --idor-b-url <url>        object owned by B) -> two-account IDOR differential
  --graphql [--graphql-path /graphql]
                            One fixed read-only introspection POST (opt-in)
  --cors-deep               CORS Origin-variant probe (<=4 GETs, no credentials)
  --rate-limit [--rate-limit-path /path]
                            Opt-in rate-limit presence probe (<=20 GETs, stops
                            on 429/5xx). Default OFF.
  --stored-xss [--stored-submit-url <url> --stored-listing-url <url> --stored-param comment]
                            Stored-XSS canary submit + listing re-fetch (<=2).
                            --stored-xss-post additionally allows POST forms
                            (state-changing, separate opt-in).
  --dom-xss                 DOM XSS static source->sink analysis on <=3
                            same-host bundles (candidate only, no execution)
  --dom-exec                DOM XSS EXECUTION proof in headless Chrome on
                            YOUR machine (Phase 4A, runner-only; hosted app
                            never executes target JS). Needs playwright-core
                            + system Chrome (never auto-downloaded):
                            npm i -D playwright-core. <=5 pages, scope-gated.
                            --dom-exec-screenshot also saves local PNGs.
  --auth-hardening          Session-cookie Domain/Path scope (+ reset-token
                            sample via env BFC_RESET_TOKEN_SAMPLE, never stored)
  --logout-url <url> [--protected-url <url>]
                            Logout-invalidation check: the ONE denylist
                            exception, exact user-supplied URL only, needs
                            Account A auth. Your test session will log out.
  --api-fuzz                Type-confusion + OPTIONS/HEAD probes from
                            --openapi operations/seeds (<=10 requests)
  --mass-assignment-url <url> --mass-assignment-post
                            One harmless-field (bfc_probe:true) POST to the
                            designated endpoint (separate opt-in)
  --auth-flow --login-url <url> [--protected-url <url>] [--transfer-url <url>]
                            Form-login automation with YOUR test accounts
                            (Phase 4B, opt-in). Credentials ONLY from env
                            BFC_TEST_USER_A/BFC_TEST_PASS_A (+ _B for the
                            second account); --test-user-a-env NAME etc.
                            reference alternative env var NAMES. There is
                            deliberately no flag for a username/password
                            value. <=3 login attempts total, one per
                            account, never retried; MFA/CAPTCHA/lockout
                            stop for a manual step. Captured sessions feed
                            IDOR/auth checks; CSRF + session-fixation
                            checks included. Values memory-only.
  --workflow <file>         Multi-step workflow testing (Phase 5A, opt-in):
                            user-designated steps JSON (see
                            programs/workflow-lab.json). Baseline flow with
                            cookie jar + {{variable}} extraction, then
                            fresh-session step-skip, price/quantity tamper,
                            consumed-step replay, and order inversion only
                            if checks.orderInversion is set. Caps <=8 steps /
                            <=30 workflow requests. POSTs ONLY inside the
                            designated workflow; denylisted segments refused
                            except the exact designated step URLs. Safe test
                            data only; parameter/extracted/cookie values
                            never written to outputs (names/paths/statuses).
  --race-url <url> --race-expected <n> [--race-count 10] [--race-bursts 1]
                            Race-condition burst (Phase 5B, opt-in): fire
                            --race-count (2-20, default 10) identical
                            parallel requests at ONE user-designated
                            endpoint (<=2 bursts, no retries) with
                            Account A auth, and flag a probable race
                            (CWE-362) if successes exceed --race-expected
                            (how many times it may legitimately succeed
                            in total, e.g. 1 for a single-use coupon).
                            --race-method GET|POST (default POST),
                            --race-variant single-use|limit-overrun,
                            --race-param name=value (repeatable; test
                            data only — values never written to plan/
                            logs/outputs), --race-success-includes <text>
                            success marker. SAFE TEST DATA ONLY: use a
                            test coupon/account you can afford to
                            consume; a won race consumes it repeatedly.
                            Lab: --race-url .../lab/redeem
                            --race-expected 1 --race-param coupon=LABRACE
                            --race-param runId=<fresh-value>
  --graphql-deep [--graphql-deep-path /graphql]
                            GraphQL deep checks (Phase 5C, opt-in):
                            batching (array of 5 __typename queries),
                            field-suggestion leakage, depth-10 nested
                            fragments, 50-alias amplification, mutation
                            over GET (harmless __typename only — no real
                            mutation is ever sent), APQ hash probing
                            (note only). <=12 GraphQL requests total.
                            --graphql-sensitive-field me.email also
                            compares that designated field as Account A
                            vs unauthenticated (value never recorded;
                            designate a field that SHOULD require auth).
                            Lab: --graphql-deep-path /lab/graphql-deep
                            --graphql-sensitive-field me.email (safe twin
                            /lab/graphql-deep-safe; Account A via
                            BFC_AUTH_A="x-lab-user: alice").

  --upload-url <url> [--upload-field file] [--upload-listing-url <url>]
                            File-upload canaries (Phase 6A, opt-in): <=4
                            harmless marker files (plain text, .php.txt
                            double extension, .txt%00.txt name, SVG
                            script-shaped comment — NO code uploaded) to
                            ONE designated multipart endpoint, served-back
                            + listing checks, cleanup guidance in report.
                            --upload-served-base <url> if stored files are
                            served from a known base path. Lab:
                            --upload-url .../lab/upload (safe twin
                            /lab/upload-safe)
  --ssti [--ssti-url <url> --ssti-param name]
                            SSTI arithmetic canaries (Phase 6A, opt-in):
                            {{7*7}}/${7*7}/#{7*7} marker-wrapped on <=6
                            discovered params, or one designated param;
                            {{7*'7'}} distinction probe after a hit. No
                            object access/code execution. Lab:
                            --ssti-url .../lab/render --ssti-param name
  --xxe-url <url> [--xxe-canary-base <origin>] [--xxe-no-external-canary]
                            XXE canaries (Phase 6A, opt-in): <=2 XML POSTs
                            to ONE designated endpoint — single internal
                            entity marker, plus external entity to our
                            signed canary when --xxe-canary-base (or
                            --canary-base) is given. No billion-laughs,
                            parameter entities or file://. Lab:
                            --xxe-url .../lab/xml (safe twin /lab/xml-safe)
  --cache-url <url> [--cache-authenticated]
                            Web-cache poisoning canaries (Phase 6B,
                            opt-in): <=10 GETs to ONE designated URL;
                            unkeyed-header canaries (X-Forwarded-Host,
                            X-Original-URL, X-Rewrite-URL, Forwarded)
                            each under a UNIQUE bfc_cb cache-buster so
                            only our isolated cache key can be
                            affected (a cache ignoring the query
                            string would not be isolated; canary
                            values are harmless .example.invalid
                            hosts). Verify request is unauthenticated
                            without the header. --cache-authenticated
                            marks the page authenticated-looking for
                            Cache-Control analysis. Lab:
                            --cache-url .../lab/cache (safe twin
                            /lab/cache-safe)
  --websocket-url <url> [--websocket-no-auth-expected]
                            WebSocket checks (Phase 6B, opt-in): <=6
                            probes to ONE designated endpoint — raw
                            Upgrade handshakes with Origin/auth
                            control (cross-origin + Account A auth =
                            CSWSH shape CWE-352, origin validation
                            CWE-1385, unauthenticated CWE-862) plus
                            a native WebSocket echo canary
                            (unauthenticated, headerless — the
                            browser-style API cannot set headers).
                            Auth is expected by default;
                            --websocket-no-auth-expected for public
                            sockets. Lab mock: --websocket-url
                            wss://.../lab/ws (safe twin /lab/ws-safe;
                            HTTP mock — Next handlers cannot
                            complete an upgrade)
  --auth-crawl / --authz-matrix
                            Phase 7A opt-ins: stateful per-identity
                            crawl unauth/A/B (<=10 pages each, jar/
                            headers, logout never followed, expiry
                            detected, role profiles compared) and
                            authorization matrix unauth/A/B x object
                            endpoints (IDOR pair + discovered, <=6)
                            x GET, horizontal/vertical, hash-only.
                            Needs --auth-flow or BFC_AUTH_A/B.
                            Lab: --idor-a-url .../lab/authz/1
                            --idor-b-url .../lab/authz/2 (safe twin
                            /lab/authz-safe/*)
${AUDIT7B_USAGE}
  --blind-ssrf --canary-base https://bugfinder-creed.vercel.app
                            Inject signed canary URLs into URL-like params;
                            tokens minted/polled via the canary deployment
  --nuclei                  Also run curated Nuclei templates IF a nuclei binary is
                            already installed (never downloaded; candidates only)
  --confirm                 Actually run (default is dry-run: plan only, 0 requests)
  --i-have-authorization    Required with --confirm: you attest the brief allows
                            automated testing of this target and you are authorized

Gates: automationAllowed must be true in the scope file, attestation must be
complete, target must be in scope. In-scope does not mean scanner-allowed.
Outputs (local only, never auto-submitted): report.json, grounded-report.md,
bounty-hackerone.md, bounty-bugcrowd.md, audit.log`;

function identificationFor(program) {
  const suffix = program.identification?.userAgentSuffix;
  const base = "BugFinderCreed/0.2 Tier2 (+https://github.com/Adventureronline/bugfinder-creed; self-hosted program-scope runner)";
  return {
    userAgent: suffix ? `${base} ${suffix}` : base,
    headers: { ...(program.identification?.headers || {}) },
  };
}

function defaultNucleiRunner(argv) {
  return new Promise((resolve) => {
    execFile(argv[0], argv.slice(1), { timeout: 180_000, maxBuffer: 8 * 1024 * 1024 },
      (err, stdout, stderr) => resolve({ err, stdout: stdout || "", stderr: stderr || "" }));
  });
}
function defaultWhichNuclei() {
  return new Promise((resolve) => {
    execFile("nuclei", ["-version"], { timeout: 10_000 }, (err) => resolve(!err));
  });
}

// runRunner(opts) -> { ok, exitCode, dryRun, refusals[], warnings[],
//   plan, report?, outputs?, auditLines[] }
// Injectable for tests: programData (object, skips file read), fetcher,
// nucleiRunner, whichNuclei, log, now.
export async function runRunner(opts = {}) {
  const log = opts.log || ((line) => console.log(line));
  const auditLines = [];
  const audit = (action, detail) => {
    const line = `${new Date().toISOString()} ${action} ${redactSecrets(String(detail)).replace(/\s+/g, " ")}`;
    auditLines.push(line);
    return line;
  };
  const refusals = [];
  const warnings = [];

  // --- load + validate program scope ---
  let raw = opts.programData;
  if (raw === undefined) {
    if (!opts.program) refusals.push("Missing --program <file>.");
    else {
      try { raw = JSON.parse(await readFile(opts.program, "utf8")); }
      catch (e) { refusals.push(`Cannot read/parse program scope file ${opts.program}: ${e.message}`); }
    }
  }
  let program = null;
  if (raw !== undefined && !refusals.length) {
    const v = validateProgramScope(raw);
    warnings.push(...v.warnings);
    if (!v.ok) refusals.push(...v.errors.map((e) => `Program scope invalid: ${e}`));
    else program = v.program;
  }
  if (!opts.target) refusals.push("Missing --target <url>.");
  if (opts.planner !== undefined && !["agent", "baseline"].includes(opts.planner))
    refusals.push(`--planner must be "agent" or "baseline".`);

  // --- Phase 2B advanced inputs (seeds + test-account auth) ---
  // Auth values: env BFC_AUTH_A/B preferred (keeps secrets out of shell
  // history); --auth-*-header flags override. Memory-only either way.
  const env = opts.env || process.env;
  const authInput = (flagLines, envValue, direct) => {
    if (direct !== undefined) return direct;
    if (flagLines?.length) return flagLines.join("\n");
    if (envValue) return String(envValue).replace(/\\n/g, "\n");
    return undefined;
  };
  const authParsedA = parseAuthHeaders(authInput(opts.authAHeaders, env.BFC_AUTH_A, opts.authA));
  const authParsedB = parseAuthHeaders(authInput(opts.authBHeaders, env.BFC_AUTH_B, opts.authB));
  if (!authParsedA.ok) refusals.push(`Account A auth headers invalid: ${authParsedA.error}`);
  if (!authParsedB.ok) refusals.push(`Account B auth headers invalid: ${authParsedB.error}`);
  const wantIdor = Boolean(opts.idorAUrl || opts.idorBUrl);
  if (wantIdor && !(opts.idorAUrl && opts.idorBUrl))
    refusals.push("IDOR differential needs both --idor-a-url and --idor-b-url.");
  const checks = {
    idor: wantIdor, graphql: opts.graphql === true,
    corsDeep: opts.corsDeep === true, rateLimit: opts.rateLimit === true,
    storedXss: opts.storedXss === true, storedXssPost: opts.storedXssPost === true,
    domXss: opts.domXss === true, authHardening: opts.authHardening === true,
    logoutInvalidation: opts.logoutInvalidation === true,
    apiFuzz: opts.apiFuzz === true,
    massAssignmentPost: opts.massAssignmentPost === true,
    blindSsrf: opts.blindSsrf === true, domExec: opts.domExec === true,
    authFlow: opts.authFlow === true,
    workflow: Boolean(opts.workflow || opts.workflowData !== undefined),
    race: Boolean(opts.raceUrl || opts.raceData !== undefined),
    graphqlDeep: opts.graphqlDeep === true || opts.graphqlDeepData !== undefined,
    upload: Boolean(opts.uploadUrl || opts.uploadData !== undefined),
    ssti: opts.ssti === true || opts.sstiData !== undefined,
    xxe: Boolean(opts.xxeUrl || opts.xxeData !== undefined),
    cache: Boolean(opts.cacheUrl || opts.cacheData !== undefined),
    websocket: Boolean(opts.websocketUrl || opts.websocketData !== undefined),
    authCrawl: opts.authCrawl === true,
    authzMatrix: opts.authzMatrix === true,
    audit7b: audit7bRequested(opts),
  };
  // Phase 4B credentials: env only. Flags reference env var NAMES,
  // never values, so secrets stay out of shell history/process lists.
  const credentialEnvNames = {
    a: { user: opts.testUserAEnv || AUTH_FLOW_CREDENTIAL_ENV.a.user,
         pass: opts.testPassAEnv || AUTH_FLOW_CREDENTIAL_ENV.a.pass },
    b: { user: opts.testUserBEnv || AUTH_FLOW_CREDENTIAL_ENV.b.user,
         pass: opts.testPassBEnv || AUTH_FLOW_CREDENTIAL_ENV.b.pass },
  };
  const ENV_NAME_RE = /^[A-Z_][A-Z0-9_]*$/;
  for (const spec of [credentialEnvNames.a, credentialEnvNames.b])
    for (const name of [spec.user, spec.pass])
      if (!ENV_NAME_RE.test(name))
        refusals.push(`Credential env var name "${String(name).slice(0, 40)}" is invalid; flags reference env var NAMES (e.g. BFC_TEST_USER_A), never credential values.`);
  const flowCredentials = credentialsFromEnv(env, credentialEnvNames);
  if (wantIdor && (!authParsedA.names.length || !authParsedB.names.length) &&
      !(opts.authFlow === true && flowCredentials.a && flowCredentials.b))
    refusals.push("IDOR differential needs both test accounts: set BFC_AUTH_A/BFC_AUTH_B (preferred), --auth-a-header/--auth-b-header, or --auth-flow with BFC_TEST_*_A/_B credentials.");
  if (checks.authFlow) {
    if (!opts.loginUrl)
      refusals.push("Auth flow needs --login-url <url> (the login page on the in-scope host).");
    if (!flowCredentials.a)
      refusals.push(`Auth flow needs Account A credentials in env ${credentialEnvNames.a.user}/${credentialEnvNames.a.pass} (values are never accepted as flags).`);
    const bPartial = Boolean(env[credentialEnvNames.b.user]) !== Boolean(env[credentialEnvNames.b.pass]);
    if (bPartial)
      refusals.push(`Account B credentials are half-configured: set both ${credentialEnvNames.b.user} and ${credentialEnvNames.b.pass}, or neither.`);
  }
  if (checks.logoutInvalidation && !opts.logoutUrl)
    refusals.push("Logout-invalidation check needs --logout-url <url> (explicit, yours).");
  if (checks.logoutInvalidation && !authParsedA.names.length)
    refusals.push("Logout-invalidation check needs Account A auth: set BFC_AUTH_A (preferred) or --auth-a-header.");
  if (checks.blindSsrf && !opts.canaryBase && !opts.canary)
    refusals.push("Blind-SSRF check needs --canary-base <deployment-origin> (tokens are minted/polled there).");
  let seeds = [];
  let apiOperations = [];
  const seedNotes = [];
  const targetHost = (() => { try { return new URL(opts.target).hostname; } catch { return null; } })();
  for (const [kind, file, data] of [["har", opts.har, opts.harData], ["openapi", opts.openapi, opts.openapiData]]) {
    if (!file && data === undefined) continue;
    let text = data;
    if (text === undefined) {
      try { text = await readFile(file, "utf8"); }
      catch (e) { refusals.push(`Cannot read ${kind} file ${file}: ${e.message}`); continue; }
    }
    const parsed = kind === "har"
      ? parseHar(text, { host: targetHost })
      : parseOpenApi(text, { host: targetHost, baseUrl: opts.target });
    if (!parsed.ok) { refusals.push(`${kind} import failed: ${parsed.error}`); continue; }
    seeds = [...seeds, ...parsed.seeds].slice(0, 50);
    if (parsed.operations?.length)
      apiOperations = [...apiOperations, ...parsed.operations].slice(0, 50);
    seedNotes.push(`${kind}: ${parsed.seeds.length} seed(s) kept, ` +
      `${parsed.stats.nonGetDropped || 0} non-GET dropped, ${parsed.stats.offHostDropped || 0} off-host dropped, ` +
      `${parsed.stats.sensitiveParamsStripped || 0} credential param(s) stripped`);
  }

  // --- Phase 5A workflow definition (user-designated steps) ---
  let workflowDef;
  let workflowSummary = null;
  if (checks.workflow) {
    let rawWorkflow = opts.workflowData;
    if (rawWorkflow === undefined) {
      try { rawWorkflow = JSON.parse(await readFile(opts.workflow, "utf8")); }
      catch (e) { refusals.push(`Cannot read/parse workflow file ${opts.workflow}: ${e.message}`); }
    }
    if (rawWorkflow !== undefined) {
      const validated = validateWorkflowDefinition(rawWorkflow,
        { baseUrl: opts.target || undefined });
      if (!validated.ok)
        refusals.push(...validated.errors.map((e) => `Workflow definition invalid: ${e}`));
      else {
        workflowDef = rawWorkflow;
        workflowSummary = {
          name: validated.workflow.name,
          steps: validated.workflow.steps.map((st) =>
            ({ name: st.name, method: st.method, path: st.path })),
          variableNames: validated.workflow.variableNames,
          checks: validated.workflow.checks,
          valuesStored: false,
        };
        // Step scope pre-check (dry-run included): designated steps
        // must be in program scope; a denylisted segment is the one
        // documented exact-URL exception, anything else refuses.
        if (program) {
          for (const step of validated.workflow.steps) {
            const d = decideProgramScope(step.scopeUrl, program);
            if (!d.allowed &&
                !(d.reasons.length === 1 && /denylisted/.test(d.reasons[0])))
              refusals.push(`Workflow step "${step.name}" (${step.path}) is outside program scope: ${d.reasons.join(" ")}`);
          }
        }
      }
    }
  }

  // --- Phase 5B race config (user-designated endpoint) ---
  let raceDef;
  let raceSummary = null;
  if (checks.race) {
    let rawRace = opts.raceData;
    if (rawRace === undefined) {
      const params = {};
      for (const line of opts.raceParams || []) {
        const eq = String(line).indexOf("=");
        if (eq <= 0) {
          refusals.push(`--race-param must look like name=value (got "${String(line).slice(0, 40)}").`);
          continue;
        }
        params[String(line).slice(0, eq)] = String(line).slice(eq + 1);
      }
      rawRace = {
        url: opts.raceUrl,
        method: opts.raceMethod || "POST",
        params,
        expectedMaxSuccess: opts.raceExpected === undefined
          ? undefined : Number(opts.raceExpected),
        count: opts.raceCount === undefined ? undefined : Number(opts.raceCount),
        bursts: opts.raceBursts === undefined ? undefined : Number(opts.raceBursts),
        variant: opts.raceVariant,
        successIncludes: opts.raceSuccessIncludes,
      };
    }
    const validated = validateRaceConfig(rawRace,
      { baseUrl: opts.target || undefined });
    if (!validated.ok)
      refusals.push(...validated.errors.map((e) => `Race config invalid: ${e}`));
    else {
      raceDef = rawRace;
      raceSummary = {
        method: validated.race.method,
        path: validated.race.path,
        paramNames: validated.race.paramNames,
        expectedMaxSuccess: validated.race.expectedMaxSuccess,
        count: validated.race.count,
        bursts: validated.race.bursts,
        variant: validated.race.variant,
        valuesStored: false,
      };
      // Designated-endpoint scope pre-check (dry-run included): a
      // denylisted segment is the documented exact-URL exception;
      // anything else outside program scope refuses the run.
      if (program) {
        const d = decideProgramScope(validated.race.url, program);
        if (!d.allowed &&
            !(d.reasons.length === 1 && /denylisted/.test(d.reasons[0])))
          refusals.push(`Race endpoint (${validated.race.path}) is outside program scope: ${d.reasons.join(" ")}`);
      }
    }
  }

  // --- Phase 5C GraphQL deep config (designated/detected endpoint) ---
  let graphqlDeepDef;
  let graphqlDeepSummary = null;
  if (checks.graphqlDeep) {
    const rawDeep = opts.graphqlDeepData !== undefined ? opts.graphqlDeepData : {
      ...(opts.graphqlDeepPath ? { url: opts.graphqlDeepPath } : {}),
      ...(opts.graphqlSensitiveField
        ? { sensitiveField: opts.graphqlSensitiveField } : {}),
    };
    const targetBase = opts.target || undefined;
    const withUrl = rawDeep && typeof rawDeep === "object" && !rawDeep.url && targetBase
      ? { ...rawDeep, url: new URL(opts.graphqlPath || "/graphql", targetBase).toString() }
      : rawDeep;
    const validated = validateGraphqlDeepConfig(withUrl, { baseUrl: targetBase });
    if (!validated.ok)
      refusals.push(...validated.errors.map((e) => `GraphQL deep config invalid: ${e}`));
    else {
      graphqlDeepDef = withUrl;
      graphqlDeepSummary = {
        path: validated.config.path,
        sensitiveField: validated.config.sensitiveField,
        batchSize: validated.config.batchSize,
        depth: validated.config.depth,
        aliasCount: validated.config.aliasCount,
        plannedRequests: validated.config.plannedRequests,
        valuesStored: false,
      };
      if (program && validated.config.url) {
        const d = decideProgramScope(validated.config.url, program);
        if (!d.allowed)
          refusals.push(`GraphQL deep endpoint (${validated.config.path}) is outside program scope: ${d.reasons.join(" ")}`);
      }
    }
  }


  // --- Phase 6A upload/SSTI/XXE canary configs (designated endpoints) ---
  let uploadDef, uploadSummary = null;
  if (checks.upload) {
    const rawUpload = opts.uploadData !== undefined ? opts.uploadData : {
      url: opts.uploadUrl,
      ...(opts.uploadField ? { field: opts.uploadField } : {}),
      ...(opts.uploadListingUrl ? { listingUrl: opts.uploadListingUrl } : {}),
      ...(opts.uploadServedBase ? { servedBaseUrl: opts.uploadServedBase } : {}),
    };
    const validated = validateUploadConfig(rawUpload,
      { baseUrl: opts.target || undefined });
    if (!validated.ok)
      refusals.push(...validated.errors.map((e) => `Upload config invalid: ${e}`));
    else {
      uploadDef = rawUpload;
      uploadSummary = { path: validated.config.path,
        field: validated.config.field,
        listingPath: validated.config.listingPath,
        plannedRequests: validated.config.plannedRequests,
        contentStored: false };
      if (program) {
        for (const u of [validated.config.url, validated.config.listingUrl].filter(Boolean)) {
          const d = decideProgramScope(u, program);
          if (!d.allowed &&
              !(d.reasons.length === 1 && /denylisted/.test(d.reasons[0])))
            refusals.push(`Upload endpoint (${new URL(u).pathname}) is outside program scope: ${d.reasons.join(" ")}`);
        }
      }
    }
  }
  let sstiDef, sstiSummary = null;
  if (checks.ssti) {
    const rawSsti = opts.sstiData !== undefined ? opts.sstiData : {
      ...(opts.sstiUrl ? { url: opts.sstiUrl } : {}),
      ...(opts.sstiParam ? { param: opts.sstiParam } : {}),
    };
    const validated = validateSstiConfig(rawSsti,
      { baseUrl: opts.target || undefined });
    if (!validated.ok)
      refusals.push(...validated.errors.map((e) => `SSTI config invalid: ${e}`));
    else {
      sstiDef = rawSsti;
      sstiSummary = { designated: validated.config.designated,
        path: validated.config.path, param: validated.config.param };
      if (program && validated.config.url) {
        const d = decideProgramScope(validated.config.url, program);
        if (!d.allowed)
          refusals.push(`SSTI endpoint (${validated.config.path}) is outside program scope: ${d.reasons.join(" ")}`);
      }
    }
  }
  let xxeDef, xxeSummary = null;
  if (checks.xxe) {
    const rawXxe = opts.xxeData !== undefined ? opts.xxeData : {
      url: opts.xxeUrl,
      ...(opts.xxeExternalCanary === false ? { externalCanary: false } : {}),
    };
    const validated = validateXxeConfig(rawXxe,
      { baseUrl: opts.target || undefined });
    if (!validated.ok)
      refusals.push(...validated.errors.map((e) => `XXE config invalid: ${e}`));
    else {
      xxeDef = rawXxe;
      xxeSummary = { path: validated.config.path,
        externalCanary: validated.config.externalCanary,
        canaryBaseConfigured: Boolean(opts.xxeCanaryBase || opts.canaryBase),
        plannedRequests: validated.config.plannedRequests,
        bodiesStored: false };
      if (program) {
        const d = decideProgramScope(validated.config.url, program);
        if (!d.allowed &&
            !(d.reasons.length === 1 && /denylisted/.test(d.reasons[0])))
          refusals.push(`XXE endpoint (${validated.config.path}) is outside program scope: ${d.reasons.join(" ")}`);
      }
    }
  }

  // --- Phase 6B cache/WebSocket configs (designated URL/endpoint) ---
  let cacheDef, cacheSummary = null;
  if (checks.cache) {
    const rawCache = opts.cacheData !== undefined ? opts.cacheData : {
      url: opts.cacheUrl,
      ...(opts.cacheAuthenticated ? { authenticated: true } : {}),
    };
    const validated = validateCacheConfig(rawCache,
      { baseUrl: opts.target || undefined });
    if (!validated.ok)
      refusals.push(...validated.errors.map((e) => `Cache config invalid: ${e}`));
    else {
      cacheDef = rawCache;
      cacheSummary = { path: validated.config.path,
        authenticated: validated.config.authenticated,
        headers: validated.config.headers,
        plannedRequests: validated.config.plannedRequests,
        valuesStored: false };
      if (program) {
        const d = decideProgramScope(validated.config.url, program);
        if (!d.allowed &&
            !(d.reasons.length === 1 && /denylisted/.test(d.reasons[0])))
          refusals.push(`Cache URL (${validated.config.path}) is outside program scope: ${d.reasons.join(" ")}`);
      }
    }
  }
  let websocketDef, websocketSummary = null;
  if (checks.websocket) {
    const rawWs = opts.websocketData !== undefined ? opts.websocketData : {
      url: opts.websocketUrl,
      ...(opts.websocketAuthExpected === false ? { authExpected: false } : {}),
    };
    const validated = validateWsConfig(rawWs,
      { baseUrl: opts.target || undefined });
    if (!validated.ok)
      refusals.push(...validated.errors.map((e) => `WebSocket config invalid: ${e}`));
    else {
      websocketDef = rawWs;
      websocketSummary = { path: validated.config.path,
        authExpected: validated.config.authExpected,
        plannedRequests: validated.config.plannedRequests,
        valuesStored: false };
      if (program) {
        const d = decideProgramScope(validated.config.httpUrl, program);
        if (!d.allowed &&
            !(d.reasons.length === 1 && /denylisted/.test(d.reasons[0])))
          refusals.push(`WebSocket endpoint (${validated.config.path}) is outside program scope: ${d.reasons.join(" ")}`);
      }
    }
  }

  // --- Phase 7B audit families (designated endpoints) ---
  let audit7bDef, audit7bSummary = null;
  if (checks.audit7b) {
    const built = buildAudit7bRunnerConfig(opts,
      { program, decideProgramScope, env });
    refusals.push(...built.refusals);
    audit7bDef = built.def;
    audit7bSummary = built.summary;
  }

  // --- gates that apply even to dry-run ---
  let decision = null;
  if (program && opts.target) {
    const gate = automationGate(program);
    if (!gate.ok) refusals.push(...gate.reasons);
    decision = decideProgramScope(opts.target, program);
    if (!decision.allowed) refusals.push(...decision.reasons.map((r) => `Scope: ${r}`));
  }

  const dryRun = !opts.confirm;
  const attestation = program ? attestationGate(program) : { ok: false, reasons: [] };
  if (!dryRun) {
    if (!opts.authorized)
      refusals.push("Real run requires --i-have-authorization in addition to --confirm. Dry-run is the default for a reason.");
    if (program && !attestation.ok)
      refusals.push(...attestation.reasons.map((r) => `Attestation: ${r}`));
  } else if (program && !attestation.ok) {
    warnings.push(`Attestation incomplete (required before a real run): ${attestation.reasons.join(" ")}`);
  }

  const plan = program ? {
    runner: RUNNER_VERSION,
    program: program.program,
    platform: program.platform,
    briefUrl: program.briefUrl,
    target: opts.target || null,
    host: decision?.host || null,
    scopeDecision: decision ? { allowed: decision.allowed, reasons: decision.reasons } : null,
    automationAllowed: program.automationAllowed,
    dryRun,
    budgets: {
      maxRequests: program.maxRequests,
      rateLimitPerSec: program.rateLimitPerSec,
      minIntervalMs: Math.ceil(1000 / program.rateLimitPerSec),
      planner: opts.planner || "(eval-gate default)",
      nuclei: opts.nuclei ? "requested (curated allowlist, candidates only, if binary present)" : "off",
    },
    identification: identificationFor(program),
    attestationComplete: attestation.ok,
    advanced: {
      seeds: seeds.length, seedNotes,
      authAHeaderNames: authParsedA.names, authBHeaderNames: authParsedB.names,
      authFlow: checks.authFlow ? {
        loginPath: (() => { try { return new URL(opts.loginUrl).pathname; } catch { return null; } })(),
        transferPath: (() => { try { return opts.transferUrl ? new URL(opts.transferUrl).pathname : null; } catch { return null; } })(),
        accountsConfigured: { a: Boolean(flowCredentials.a), b: Boolean(flowCredentials.b) },
        credentialEnvNames,
        credentialsStored: false,
      } : null,
      checks,
      workflow: workflowSummary,
      race: raceSummary,
      graphqlDeep: graphqlDeepSummary,
      upload: uploadSummary,
      ssti: sstiSummary,
      xxe: xxeSummary,
      cache: cacheSummary,
      websocket: websocketSummary,
      audit7b: audit7bSummary,
    },
  } : null;

  for (const w of warnings) log(`warning: ${w}`);
  if (plan) {
    log(`Program: ${plan.program} (${plan.platform})${plan.briefUrl ? ` — brief: ${plan.briefUrl}` : ""}`);
    log(`Target: ${plan.target}  host: ${plan.host}`);
    log(`Scope decision: ${decision?.allowed ? "ALLOWED" : "DENIED"} — ${(decision?.reasons || []).join(" ")}`);
    log(`Budgets: <=${plan.budgets.maxRequests} engine requests, <=${plan.budgets.rateLimitPerSec} req/s ` +
        `(>=${plan.budgets.minIntervalMs}ms spacing), planner=${plan.budgets.planner}, nuclei=${plan.budgets.nuclei}`);
    if (plan.advanced.seeds || plan.advanced.authAHeaderNames.length || plan.advanced.authBHeaderNames.length ||
        Object.values(plan.advanced.checks).some(Boolean))
      log(`Advanced: seeds=${plan.advanced.seeds} checks=${Object.entries(plan.advanced.checks).filter(([, v]) => v).map(([k]) => k).join(",") || "none"} ` +
          `authA=[${plan.advanced.authAHeaderNames.join(",")}] authB=[${plan.advanced.authBHeaderNames.join(",")}] (values memory-only, never stored)` +
          (plan.advanced.authFlow
            ? ` authFlow(login=${plan.advanced.authFlow.loginPath} accounts A=${plan.advanced.authFlow.accountsConfigured.a} B=${plan.advanced.authFlow.accountsConfigured.b} via env ${credentialEnvNames.a.user}/${credentialEnvNames.a.pass}${plan.advanced.authFlow.accountsConfigured.b ? ` + ${credentialEnvNames.b.user}/${credentialEnvNames.b.pass}` : ""}; values never shown/stored)`
            : "") +
          (plan.advanced.workflow
            ? ` workflow="${plan.advanced.workflow.name}" steps=[${plan.advanced.workflow.steps.map((st) => `${st.method} ${st.path}`).join(" -> ")}] vars=[${plan.advanced.workflow.variableNames.join(",")}] (values never shown/stored)`
            : "") +
          (plan.advanced.race
            ? ` race=${plan.advanced.race.method} ${plan.advanced.race.path} count=${plan.advanced.race.count}x${plan.advanced.race.bursts} expectedMaxSuccess=${plan.advanced.race.expectedMaxSuccess} params=[${plan.advanced.race.paramNames.join(",")}] (values never shown/stored; safe test data only)`
            : "") +
          (plan.advanced.graphqlDeep
            ? ` graphqlDeep=${plan.advanced.graphqlDeep.path} planned=${plan.advanced.graphqlDeep.plannedRequests}req batch=x${plan.advanced.graphqlDeep.batchSize} depth=${plan.advanced.graphqlDeep.depth} aliases=${plan.advanced.graphqlDeep.aliasCount}${plan.advanced.graphqlDeep.sensitiveField ? ` sensitiveField=${plan.advanced.graphqlDeep.sensitiveField}` : ""} (read-only shapes, no real mutation; values never shown/stored)`
            : "") +
          (plan.advanced.upload
            ? ` upload=${plan.advanced.upload.path} field=${plan.advanced.upload.field} planned<=${plan.advanced.upload.plannedRequests}req (<=4 harmless marker files, no code; cleanup guidance in report)`
            : "") +
          (plan.advanced.ssti
            ? ` ssti=${plan.advanced.ssti.designated ? `${plan.advanced.ssti.path}?${plan.advanced.ssti.param}=` : "discovered-params<=6"} (arithmetic canaries only)`
            : "") +
          (plan.advanced.xxe
            ? ` xxe=${plan.advanced.xxe.path} planned<=${plan.advanced.xxe.plannedRequests}req externalCanary=${plan.advanced.xxe.externalCanary && plan.advanced.xxe.canaryBaseConfigured ? "signed-canary" : "off"} (single internal entity; no file://)`
            : "") +
          (plan.advanced.cache
            ? ` cache=${plan.advanced.cache.path} planned<=${plan.advanced.cache.plannedRequests}req headers=[${plan.advanced.cache.headers.join(",")}] (unique bfc_cb buster per header; only our isolated cache key affected)`
            : "") +
          (plan.advanced.websocket
            ? ` websocket=${plan.advanced.websocket.path} planned<=${plan.advanced.websocket.plannedRequests}probes authExpected=${plan.advanced.websocket.authExpected} (raw Upgrade handshake + native echo; values never shown/stored)`
            : "") +
          (plan.advanced.audit7b
            ? ` audit7b=[${plan.advanced.audit7b.families.join(",")}] planned<=${plan.advanced.audit7b.plannedRequests}req paths=[${plan.advanced.audit7b.paths.join(",")}] (designated endpoints, canary-safe; values never shown/stored)`
            : "") +
          (seedNotes.length ? `; ${seedNotes.join("; ")}` : ""));
    log(`Identification: User-Agent "${plan.identification.userAgent}"` +
        (Object.keys(plan.identification.headers).length
          ? `, headers: ${Object.keys(plan.identification.headers).join(", ")}` : ""));
  }
  audit("runner.plan",
    `program=${program?.program || "?"} host=${decision?.host || "?"} path=${decision?.path || "-"} ` +
    `dryRun=${dryRun} automationAllowed=${program?.automationAllowed} scopeAllowed=${decision?.allowed}`);

  if (refusals.length) {
    for (const r of refusals) log(`REFUSED: ${r}`);
    audit("runner.refused", `reasons=${refusals.length} first=${refusals[0]}`);
    return { ok: false, exitCode: 2, dryRun, refusals, warnings, plan, auditLines };
  }

  if (dryRun) {
    log("DRY-RUN: plan only — zero target requests sent. " +
        "To run for real: add --confirm --i-have-authorization (attestation must be complete).");
    audit("runner.dry-run", "requests=0");
    return { ok: true, exitCode: 0, dryRun: true, refusals, warnings, plan, auditLines };
  }

  // Blind-SSRF canary client (Phase 3B): mint/poll via the canary
  // deployment's signed endpoints. Injectable opts.canary for tests.
  const canaryBase = opts.canaryBase || opts.xxeCanaryBase;
  const canary = opts.canary || ((checks.blindSsrf || checks.xxe) && canaryBase ? {
    create: async () => {
      const base = String(canaryBase).replace(/\/$/, "");
      const r = await fetch(`${base}/api/canary/create`, { method: "POST",
        signal: AbortSignal.timeout(10_000) });
      if (!r.ok) throw new Error(`canary create HTTP ${r.status}`);
      const data = await r.json();
      return { url: data.url, poll: async () => {
        const s = await fetch(`${base}/api/canary/${data.token}/status`,
          { signal: AbortSignal.timeout(10_000) });
        if (!s.ok) return { hit: false };
        return s.json();
      } };
    },
  } : null);

  // --- real run: same engine, program-scope decider ---
  const scopeDecider = (url) => decideProgramScope(url, program);
  const report = await runTier2(opts.target, {
    scopeDecider,
    scopeInfo: { type: "program", program: program.program, platform: program.platform },
    identification: identificationFor(program),
    planner: opts.planner,
    fetcher: opts.fetcher,
    auditFn: async (host, action, detail) => { audit(action, `host=${host} ${detail}`); },
    limits: {
      maxRequests: program.maxRequests,
      minIntervalMs: Math.ceil(1000 / program.rateLimitPerSec),
      maxDurationMs: Math.min(600_000, Math.ceil((program.maxRequests / program.rateLimitPerSec) * 1000) + 120_000),
    },
    limitCeilings: { maxRequests: 300, maxDurationMs: 600_000 },
    seeds, checks,
    authA: authParsedA.headers, authB: authParsedB.headers,
    idorObjects: wantIdor ? [{ aUrl: opts.idorAUrl, bUrl: opts.idorBUrl }] : [],
    graphqlUrl: opts.graphqlPath, rateLimitUrl: opts.rateLimitPath,
    storedXss: opts.storedSubmitUrl ? {
      submitUrl: opts.storedSubmitUrl, listingUrl: opts.storedListingUrl,
      param: opts.storedParam || "comment",
      method: opts.storedXssPost ? "POST" : "GET",
    } : undefined,
    apiOperations, canary, workflow: workflowDef, race: raceDef,
    graphqlDeep: graphqlDeepDef, upload: uploadDef, ssti: sstiDef,
    xxe: xxeDef, cache: cacheDef, websocket: websocketDef, audit7b: audit7bDef,
    // Phase 6B runner-side WebSocket transport: raw Upgrade probe
    // (Origin/auth control) + native WebSocket echo. Injectable
    // for tests; hosted mode never passes these (handshake-only).
    wsHandshake: opts.wsHandshake || (checks.websocket
      ? ({ url, headers, origin }) => httpUpgradeProbe({ url, headers, origin })
      : undefined),
    wsConnect: opts.wsConnect || (checks.websocket
      ? ({ url, message }) => nativeWsConnect({ url, message })
      : undefined),
    logoutUrl: opts.logoutUrl, protectedUrl: opts.protectedUrl,
    massAssignmentUrl: opts.massAssignmentUrl,
    resetTokenSample: env.BFC_RESET_TOKEN_SAMPLE || undefined,
    authFlow: checks.authFlow ? {
      loginUrl: opts.loginUrl,
      protectedUrl: opts.protectedUrl,
      transferUrl: opts.transferUrl,
      accounts: flowCredentials,
    } : undefined,
  });

  // --- optional curated Nuclei (candidates only) ---
  if (opts.nuclei) {
    const which = opts.whichNuclei || defaultWhichNuclei;
    if (!(await which())) {
      const note = "Nuclei: --nuclei requested but no nuclei binary found on PATH; skipped (never downloaded). Engine results unaffected.";
      report.coverage.push(note);
      audit("nuclei.skipped", "binary-not-found");
      log(note);
    } else {
      const argv = buildNucleiCommand({
        target: report.target.startUrl,
        rateLimitPerSec: program.rateLimitPerSec,
        identification: identificationFor(program),
      });
      audit("nuclei.start", `argv=${argv.slice(0, 8).join(" ")} ... rate<=${program.rateLimitPerSec}/s tags-allowlisted severity-capped`);
      const runner = opts.nucleiRunner || defaultNucleiRunner;
      const { err, stdout } = await runner(argv);
      const parsed = parseNucleiJsonl(stdout, { targetHost: report.target.host });
      report.findings = applyTriage([...report.findings, ...parsed.findings]);
      report.summary = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
      for (const f of report.findings) report.summary[f.severity] = (report.summary[f.severity] || 0) + 1;
      report.coverage.push(
        `Nuclei (curated allowlist tags, intrusive categories excluded, severity capped at high, ` +
        `rate <=${program.rateLimitPerSec}/s, interactsh disabled): ${parsed.findings.length} candidate finding(s)` +
        `${parsed.malformed ? `, ${parsed.malformed} malformed output line(s) skipped` : ""}` +
        `${parsed.offScope ? `, ${parsed.offScope} off-host result(s) dropped` : ""}` +
        `${err ? `; nuclei exited with an error (${redactSecrets(String(err.message || err)).slice(0, 120)})` : ""}. ` +
        `Template matches are candidates, never confirmed.`);
      audit("nuclei.finish", `candidates=${parsed.findings.length} malformed=${parsed.malformed} offScope=${parsed.offScope}`);
    }
  }

  // --- Phase 4A: DOM execution proof (runner-side browser only) ---
  if (checks.domExec) {
    const domExec = await runDomExec({
      target: opts.target,
      sources: sourcesFromReport(report),
      scopeDecider,
      identification: identificationFor(program),
      browserFactory: opts.domBrowserFactory,
      importer: opts.domImporter,
      screenshotDir: opts.domExecScreenshot ? (opts.out || "runner-output") : undefined,
      log,
    });
    report.advanced = report.advanced || {};
    report.advanced.domExec = {
      skipped: domExec.skipped, reason: domExec.reason || null,
      token: domExec.token, pagesVisited: domExec.pagesVisited,
      results: domExec.results.map(({ url, injectionPoint, source, verdict, markerInDom, navError, screenshot }) =>
        ({ url, injectionPoint, source, verdict, markerInDom, navError, screenshot })),
      skippedSources: domExec.skippedSources,
    };
    if (domExec.skipped) {
      report.coverage.push(`DOM execution proof skipped: ${domExec.reason} ${DOM_EXEC_HONESTY}`);
      audit("dom-exec.skipped", domExec.reason);
    } else {
      report.findings = applyTriage([...report.findings, ...domExec.findings]);
      report.summary = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
      for (const f of report.findings) report.summary[f.severity] = (report.summary[f.severity] || 0) + 1;
      report.coverage.push(
        `DOM execution proof (headless Chrome on hunter machine, <=5 scope-gated pages): ` +
        `${domExec.results.map((r) => `${r.injectionPoint}=${r.verdict}`).join(", ") || "no pages"}. ` +
        `Confirmed = canary hook executed; probable = marker reached DOM without observed execution; ` +
        `inconclusive is not proof of safety.`);
      audit("dom-exec.finish", `pages=${domExec.pagesVisited} findings=${domExec.findings.length}`);
    }
  }

  // --- outputs (local files only; never auto-submitted) ---
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const outDir = opts.out || path.join("runner-output", `${report.target.host}-${stamp}`);
  await mkdir(outDir, { recursive: true });
  const grounded = generateGroundedReport(report);
  audit("runner.finish",
    `host=${report.target.host} requests=${report.requestsUsed}/${report.requestBudget} ` +
    `findings=${report.findings.length} confirmed=${report.findings.filter((f) => f.confidence === "confirmed").length} out=${outDir}`);
  const outputs = {
    reportJson: path.join(outDir, "report.json"),
    groundedReport: path.join(outDir, "grounded-report.md"),
    bountyHackerOne: path.join(outDir, "bounty-hackerone.md"),
    bountyBugcrowd: path.join(outDir, "bounty-bugcrowd.md"),
    auditLog: path.join(outDir, "audit.log"),
  };
  await writeFile(outputs.reportJson, JSON.stringify(report, null, 2) + "\n");
  await writeFile(outputs.groundedReport, grounded.markdown);
  await writeFile(outputs.bountyHackerOne, exportBountyReport(report, "hackerone"));
  await writeFile(outputs.bountyBugcrowd, exportBountyReport(report, "bugcrowd"));
  await writeFile(outputs.auditLog, auditLines.join("\n") + "\n");
  log(`Done: ${report.findings.length} finding(s), ${report.requestsUsed}/${report.requestBudget} requests. ` +
      `Outputs in ${outDir}/ (report.json, grounded-report.md, bounty-*.md, audit.log). ` +
      `Review manually — nothing was submitted anywhere.`);
  return { ok: true, exitCode: 0, dryRun: false, refusals, warnings, plan, report, outputs, auditLines };
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1]);
if (isMain) {
  let args;
  try { args = parseArgs(process.argv.slice(2)); }
  catch (e) { console.error(e.message); console.error(USAGE); process.exit(2); }
  if (args.help) { console.log(USAGE); process.exit(0); }
  runRunner(args)
    .then((r) => process.exit(r.exitCode))
    .catch((e) => {
      if (e.status === 403) {
        console.error(`REFUSED by scope gate: ${(e.reasons || []).join(" ")}`);
        process.exit(2);
      }
      console.error(`Runner failed: ${e.message}`);
      process.exit(1);
    });
}
