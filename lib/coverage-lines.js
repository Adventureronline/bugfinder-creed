// Phase 7A split: Tier 2 coverage-line builder.
// Coverage lines for a Tier 2 run (extracted from tier2.js for
// deploy size; pure string building from engine counters).
export function buildCoverageLines(ctx) {
  const { coverage, stats, limits, kept, EXPOSED_PATHS, advanced,
    idorPairs, plannerMode, PLANNER_VERSION, earlyStop, BASELINE_ORDER, opts } = ctx;
  const { wantGraphql, wantGraphqlDeep, wantCorsDeep, wantRateLimit,
    wantStoredXss, wantStoredXssPost, wantDomXss, wantAuthHardening,
    wantLogoutCheck, wantApiFuzz, wantMassAssignmentPost, wantAuthFlow,
    wantWorkflow, wantRace, wantUpload, wantSsti, wantXxe, wantCache,
    wantWebsocket, wantAuthCrawl, wantAuthzMatrix, wantBlindSsrf, wantAudit7b } = ctx;
  coverage.push(`Reflected-XSS canary: tested ${stats.xss.tested} parameter instance(s) (cap ${limits.maxXssParams}); ${stats.xss.clean} clean.`);
  const xssCandidates = kept.filter((c) => c.type === "xss").length;
  if (xssCandidates > stats.xss.tested)
    coverage.push(`XSS coverage gap: ${xssCandidates - stats.xss.tested} parameter instance(s) were not canary-tested (cap, budget or planner early-stop).`);
  coverage.push(`SQLi differential: tested ${stats.sqli.tested} parameter instance(s) (cap ${limits.maxSqliParams}, redirect-named params excluded); ${stats.sqli.clean} clean. No extraction, no time-based probes.`);
  coverage.push(stats.redirect.tested || kept.some((c) => c.type === "redirect")
    ? `Open redirect: tested ${stats.redirect.tested} redirect-named parameter(s); ${stats.redirect.clean} clean.`
    : "Open redirect: no redirect-named parameters (url/next/redirect/return/to/…) discovered in crawl — not tested.");
  coverage.push(`Exposed files: probed ${stats.exposed.tested} of ${EXPOSED_PATHS.length} curated path(s) against a random-path soft-404 baseline; ${stats.exposed.clean} clean. File contents are never stored or returned.`);
  if (advanced.checks.idor)
    coverage.push(`IDOR differential: tested ${stats.idor.tested} direction(s) across ${idorPairs.length} object pair(s) ` +
      `(cap ${limits.maxIdorObjects} pairs, 6 GETs/pair: owner/cross/unauthenticated); ${stats.idor.clean} clean. ` +
      `Bodies compared in memory only — status/size/sha256 stored, content never. ` +
      `Test-account header values are memory-only and appear nowhere in this report.`);
  if (wantGraphql)
    coverage.push(`GraphQL introspection: ${stats.graphql.tested} fixed read-only POST query to ${advanced.graphql?.path || "(not run)"} ` +
      `(documented exception to GET-only; cap ${limits.maxGraphqlRequests} request, no mutation, no data query).`);
  if (wantGraphqlDeep && advanced.graphqlDeep?.enabled)
    coverage.push(`GraphQL deep (opt-in, Phase 5C): ${advanced.graphqlDeep.requestsUsed}/${advanced.graphqlDeep.requestCap} ` +
      `read-only probe request(s) to ${advanced.graphqlDeep.path} ` +
      `(batch x${advanced.graphqlDeep.batchSize}, depth ${advanced.graphqlDeep.depth}, ` +
      `${advanced.graphqlDeep.aliasCount} aliases, field suggestions, GET-mutation shape, APQ note` +
      `${advanced.graphqlDeep.sensitiveField
        ? `, authz field "${advanced.graphqlDeep.sensitiveField}" Account A vs unauthenticated (value never recorded)`
        : "; no sensitive field designated, authz probe skipped"}). ` +
      `No real mutation was sent; verdicts per probe in the advanced section.`);
  if (wantCorsDeep)
    coverage.push(`CORS deep probe: ${advanced.corsDeep?.variants.length ?? 0} attacker Origin variant(s) ` +
      `(evil/null/suffix-trick/http-downgrade, cap ${limits.maxCorsDeepRequests}); no credentials sent.`);
  if (wantRateLimit)
    coverage.push(`Rate-limit probe (opt-in): ${advanced.rateLimit?.requests ?? 0} GET(s) to ${advanced.rateLimit?.path || "(not run)"} ` +
      `(cap ${limits.maxRateLimitRequests}, engine spacing applies, stops on 429/5xx).`);
  if (wantStoredXss)
    coverage.push(`Stored-XSS canary (opt-in): tested ${stats.storedXss.tested} submission(s) (cap ${limits.maxStoredXssSubmissions}, ` +
      `${wantStoredXssPost ? "GET + POST forms" : "GET forms only; POST needs separate opt-in"}); ${stats.storedXss.clean} clean. ` +
      `Canary is non-script; confirmed findings include cleanup guidance for the test entry.`);
  if (wantDomXss)
    coverage.push(`DOM XSS static analysis (opt-in): analyzed ${stats.domXss.tested} same-host bundle(s) (cap ${limits.maxDomXssBundles}); ` +
      `source->sink flows are candidates — no JavaScript executed, reachability unproven.`);
  if (wantAuthHardening || wantLogoutCheck)
    coverage.push(`Auth hardening (opt-in): cookie-scope from observed Set-Cookie headers` +
      `${wantLogoutCheck ? "; logout invalidation via the single documented denylist exception for the exact user-supplied logout URL" : ""}` +
      `${opts.resetTokenSample ? "; reset-token sample pattern analysed in memory (value never stored)" : ""}.`);
  if (wantApiFuzz)
    coverage.push(`API schema fuzzing (opt-in): ${stats.apiFuzz.tested} probe(s) executed (cap ${limits.maxApiFuzzRequests} requests; ` +
      `GET/HEAD/OPTIONS${wantMassAssignmentPost ? " + one harmless-field mass-assignment POST to the designated endpoint" : "; mass-assignment POST not opted in"}).`);
  if (wantAuthFlow)
    coverage.push(`Auth flow (opt-in, Phase 4B): form login with supplied test accounts ` +
      `(cap ${limits.maxLoginAttempts} attempts total, one per account, never retried; ` +
      `MFA/CAPTCHA/lockout stop for a manual step). Session cookies captured in memory only ` +
      `feed later checks when no manual auth headers were supplied; CSRF/session findings are ` +
      `candidate/probable from form/cookie evidence — state-changing forms are inspected, never submitted.`);
  if (wantWorkflow && advanced.workflow?.enabled)
    coverage.push(`Workflow (opt-in, Phase 5A): verdicts baseline=${advanced.workflow.verdicts.baseline}, ` +
      `skip=${advanced.workflow.verdicts.skip}, tamper=${advanced.workflow.verdicts.tamper}, ` +
      `replay=${advanced.workflow.verdicts.replay}, orderInversion=${advanced.workflow.verdicts.orderInversion}; ` +
      `step trace (names/paths/statuses, variable names only) in the advanced section.`);
  if (wantRace && advanced.race?.enabled)
    coverage.push(`Race condition (opt-in, Phase 5B): ${advanced.race.method} ${advanced.race.path} ` +
      `fired as ${advanced.race.requestsUsed} identical parallel request(s) ` +
      `(${advanced.race.countPerBurst}/burst x ${advanced.race.burstsRun} burst(s), cap ${limits.maxRaceCount}/burst, ` +
      `${limits.maxRaceBursts} bursts, no retries, redirects not followed); ` +
      `${advanced.race.successes} success(es) vs stated limit ${advanced.race.expectedMaxSuccess} ` +
      `-> ${advanced.race.verdict}. Safe test data only — a successful race consumes the ` +
      `resource multiple times by design. Parameter/auth values never recorded.`);

  if (wantUpload && advanced.upload?.enabled)
    coverage.push(`Upload canaries (opt-in, Phase 6A): ${advanced.upload.uploadsPlanned} harmless marker file(s) ` +
      `(plain text, .php.txt double extension, .txt%00.txt name, SVG script-shaped comment — no code uploaded) ` +
      `to designated ${advanced.upload.path} field "${advanced.upload.field}", ` +
      `${advanced.upload.requestsUsed}/${advanced.upload.requestCap} request(s) incl. served-back/listing fetches; ` +
      `verdict ${advanced.upload.verdict}. ${advanced.upload.cleanup}`);
  if (wantSsti && stats.ssti.tested)
    coverage.push(`SSTI canaries (opt-in, Phase 6A): arithmetic template probes ` +
      `({{7*7}}/${7*7}/#{7*7} marker-wrapped + {{7*'7'}} distinction after a hit) on ` +
      `${stats.ssti.tested} parameter(s) (cap ${limits.maxSstiParams}); ${stats.ssti.clean} clean. ` +
      `No object access or code execution attempted.`);
  if (wantXxe && advanced.xxe?.enabled)
    coverage.push(`XXE canaries (opt-in, Phase 6A): ${advanced.xxe.requestsUsed}/${advanced.xxe.requestCap} XML POST(s) ` +
      `to designated ${advanced.xxe.path} (single internal entity marker` +
      `${advanced.xxe.external.attempted ? " + external entity to our signed canary" : `; external entity not attempted (${advanced.xxe.external.reason})`}); ` +
      `verdict ${advanced.xxe.verdict}. No billion-laughs, parameter entities or file:// attempted.`);
  if (wantCache && advanced.cache?.enabled)
    coverage.push(`Cache poisoning (opt-in, Phase 6B): ${advanced.cache.requestsUsed}/${advanced.cache.requestCap} ` +
      `GET(s) to designated ${advanced.cache.path}; unkeyed-header canaries ` +
      `(${advanced.cache.headers.map((h) => `${h.name}=${h.verdict}`).join(", ")}) each under a ` +
      `unique bfc_cb cache-buster so only our isolated cache key could be ` +
      `affected (a cache ignoring the query string would not be isolated; ` +
      `canary values are harmless .example.invalid hosts). ` +
      `Cache-Control: ${advanced.cache.cache.cacheControl || "(absent)"}; ` +
      `Vary: ${advanced.cache.cache.vary.join(", ") || "(absent)"}; verdict ${advanced.cache.verdict}.`);
  if (wantWebsocket && advanced.websocket?.enabled)
    coverage.push(`WebSocket (opt-in, Phase 6B): ${advanced.websocket.requestsUsed}/${advanced.websocket.requestCap} ` +
      `probe(s) to designated ${advanced.websocket.path} in ${advanced.websocket.mode} mode; ` +
      `cross-origin=${advanced.websocket.probes.crossOrigin?.verdict || "not-run"}, ` +
      `unauthenticated=${advanced.websocket.probes.unauth?.verdict || "not-run"}` +
      `${advanced.websocket.probes.echo ? `, echo=${advanced.websocket.probes.echo.echoed ? "verbatim" : "no-echo"}` : ""}; ` +
      `verdict ${advanced.websocket.verdict}.` +
      (advanced.websocket.limitation ? ` ${advanced.websocket.limitation}` : ""));
  if (wantAuthCrawl && advanced.authCrawl?.enabled)
    coverage.push(`Stateful auth crawl (opt-in, Phase 7A): per-identity profiles unauth/A/B ` +
      `(cap ${limits.maxAuthCrawlPages} pages/identity, session jar/headers attached, logout links never followed, ` +
      `expiry detected); only-authenticated routes: ${advanced.authCrawl.onlyAuthenticated.length}, ` +
      `only-unauthenticated: ${advanced.authCrawl.onlyUnauthenticated.length}` +
      `${advanced.authCrawl.sessionExpired.length ? `; session expired: ${advanced.authCrawl.sessionExpired.join(", ")}` : ""}.`);
  if (wantAuthzMatrix && advanced.authzMatrix?.enabled)
    coverage.push(`Authorization matrix (opt-in, Phase 7A): ${advanced.authzMatrix.rows.length} endpoint(s) x unauth/A/B; ` +
      `verdicts ${advanced.authzMatrix.rows.map((r) => `${r.path}=${r.verdicts.join("+")}`).join(", ")}.`);
  if (wantAudit7b && advanced.audit7b?.enabled)
    coverage.push(`Audit 7B families (opt-in, Phase 7B): ${advanced.audit7b.requestsUsed}/${advanced.audit7b.requestCap} ` +
      `request(s); families ${advanced.audit7b.families.join(", ")}; verdicts ` +
      `${Object.entries(advanced.audit7b.verdicts).map(([k, v]) => `${k}=${v.verdict}`).join(", ")}. ` +
      `Designated endpoints only, canary-safe (public-file traversal shape, example.invalid identities, ` +
      `OAuth redirects never followed, rate-limit probe stops on lockout).`);
  coverage.push("Phase 7A audit artefacts: scope-policy snapshot + decision log, redacted replay corpus " +
    "(method/path/param names/status/body hash only), and coverage ledger with blind spots are in this report.");
  if (wantBlindSsrf)
    coverage.push(`Blind-SSRF canary (opt-in): tested ${stats.blindSsrf.tested} URL-like parameter(s) (cap ${limits.maxBlindSsrfParams}); ` +
      `canary is our own signed public endpoint (1h expiry, fixed-text response, IP stored only as salted hash).`);
  coverage.push(plannerMode === "agent"
    ? `Planner: agent (${PLANNER_VERSION}) ordered check-instances by expected value per request from structured signals only (param/path/reflection/tech/outcome bandit), re-planning after each result${earlyStop ? `; stopped early — ${earlyStop}` : ""}. No LLM; deterministic scope/budget code decided what could run. Decision trace below.`
    : `Planner: deterministic baseline (fixed order ${BASELINE_ORDER.join(" → ")}). Decision trace below.`);
}

// Tier 2 limits line (extracted from tier2.js for deploy size).
export function tier2LimitsText(program) {
  return program
    ? "Limits: GET only except documented opt-in POSTs (fixed read-only GraphQL introspection; stored-XSS form submission and mass-assignment probe behind separate opt-ins; form-login POST with supplied test accounts behind the auth-flow opt-in, <=3 attempts, MFA/CAPTCHA/lockout stop; POST steps inside a user-designated workflow behind the workflow opt-in, <=8 steps/<=30 requests, safe test data only; one user-designated race endpoint behind the race opt-in, <=20 parallel identical requests/burst, <=2 bursts, stated expected-success limit, safe test coupon/account only; GraphQL deep probes behind their opt-in, read-only __typename shapes + one designated sensitive-field read, <=12 requests, no real mutation; upload canaries behind their opt-in, <=4 harmless marker files to one designated endpoint, no code uploaded; XXE canaries behind their opt-in, <=2 XML POSTs to one designated endpoint, single internal entity + optional signed-canary external entity; cache canaries behind their opt-in, <=10 GETs to one designated URL each under a unique bfc_cb cache-buster; WebSocket probes behind their opt-in, <=6 handshake/echo probes to one designated endpoint, hosted handshake-only; Phase 7B audit families behind their opt-in, designated endpoints only, <=40 requests total, canary-safe); no JavaScript execution; test-account auth headers (if supplied) are memory-only and never stored. Self-hosted runner under attested program scope; curated Nuclei candidates, if requested, are listed separately and are never confirmed. Clean means no findings from these checks, never \"secure\"."
    : "Limits: GET only except documented opt-in POSTs (fixed read-only GraphQL introspection; stored-XSS form submission and mass-assignment probe behind separate opt-ins; form-login POST with supplied test accounts behind the auth-flow opt-in, <=3 attempts, MFA/CAPTCHA/lockout stop; POST steps inside a user-designated workflow behind the workflow opt-in, <=8 steps/<=30 requests, safe test data only; one user-designated race endpoint behind the race opt-in, <=20 parallel identical requests/burst, <=2 bursts, stated expected-success limit, safe test coupon/account only; GraphQL deep probes behind their opt-in, read-only __typename shapes + one designated sensitive-field read, <=12 requests, no real mutation; upload canaries behind their opt-in, <=4 harmless marker files to one designated endpoint, no code uploaded; XXE canaries behind their opt-in, <=2 XML POSTs to one designated endpoint, single internal entity + optional signed-canary external entity; cache canaries behind their opt-in, <=10 GETs to one designated URL each under a unique bfc_cb cache-buster; WebSocket probes behind their opt-in, <=6 handshake probes to one designated endpoint, handshake-only hosted; Phase 7B audit families behind their opt-in, designated endpoints only, <=40 requests total, canary-safe); no JavaScript execution, no Nuclei templates in the hosted engine (curated Nuclei ships in the self-hosted runner, slice 8); test-account auth headers (if supplied) are memory-only and never stored. Clean means no findings from these checks, never \"secure\".";
}
