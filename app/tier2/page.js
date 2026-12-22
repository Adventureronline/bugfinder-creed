"use client";
import { useEffect, useRef, useState } from "react";
import { Tier2Report } from "../../components/Tier2Report.js";
import { parseHar } from "../../lib/har.js";
import { parseOpenApi } from "../../lib/openapi.js";

const fieldStyle = {
  width: "100%", background: "#0d1220", border: "1px solid var(--line)",
  borderRadius: 10, color: "var(--text)", padding: "10px 12px",
  fontFamily: "var(--mono)", fontSize: 13, margin: "4px 0 10px",
};

export default function Tier2() {
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [reasons, setReasons] = useState([]);
  const [report, setReport] = useState(null);
  const [planner, setPlanner] = useState("default");
  const [elapsed, setElapsed] = useState(0);
  // Phase 2B advanced state. HAR/OpenAPI files are parsed in the
  // browser; only stripped seed URLs are sent. Auth header values are
  // sent per-request for the run and never stored by the server.
  const [seeds, setSeeds] = useState([]);
  const [seedInfo, setSeedInfo] = useState("");
  const [authA, setAuthA] = useState("");
  const [authB, setAuthB] = useState("");
  const [idorAUrl, setIdorAUrl] = useState("");
  const [idorBUrl, setIdorBUrl] = useState("");
  const [checkIdor, setCheckIdor] = useState(false);
  const [checkGraphql, setCheckGraphql] = useState(false);
  const [graphqlPath, setGraphqlPath] = useState("/graphql");
  const [checkCorsDeep, setCheckCorsDeep] = useState(false);
  const [checkRateLimit, setCheckRateLimit] = useState(false);
  const [rateLimitPath, setRateLimitPath] = useState("");
  // Phase 3B advanced state (all opt-in, default off)
  const [apiOperations, setApiOperations] = useState([]);
  const [checkStoredXss, setCheckStoredXss] = useState(false);
  const [storedXssPost, setStoredXssPost] = useState(false);
  const [storedSubmit, setStoredSubmit] = useState("");
  const [storedListing, setStoredListing] = useState("");
  const [storedParam, setStoredParam] = useState("comment");
  const [checkDomXss, setCheckDomXss] = useState(false);
  const [checkAuthHardening, setCheckAuthHardening] = useState(false);
  const [checkLogout, setCheckLogout] = useState(false);
  const [logoutPath, setLogoutPath] = useState("");
  const [protectedPath, setProtectedPath] = useState("");
  const [resetToken, setResetToken] = useState("");
  const [checkApiFuzz, setCheckApiFuzz] = useState(false);
  const [massAssignPost, setMassAssignPost] = useState(false);
  const [massAssignPath, setMassAssignPath] = useState("");
  const [checkBlindSsrf, setCheckBlindSsrf] = useState(false);
  // Phase 4B auth flow state. Credentials are per-request, memory-only:
  // sent once for the run, never stored server-side, and cleared from
  // this page as soon as the run finishes.
  const [checkAuthFlow, setCheckAuthFlow] = useState(false);
  const [loginPath, setLoginPath] = useState("");
  const [transferPath, setTransferPath] = useState("");
  const [testUserA, setTestUserA] = useState("");
  const [testPassA, setTestPassA] = useState("");
  const [testUserB, setTestUserB] = useState("");
  const [testPassB, setTestPassB] = useState("");
  // Phase 5A workflow state. The definition may contain test-data
  // parameter values: sent per-request, never stored server-side, and
  // cleared from this page as soon as the run finishes.
  const [checkWorkflow, setCheckWorkflow] = useState(false);
  const [workflowJson, setWorkflowJson] = useState("");
  // Phase 5B race state. Parameter values may be a test coupon:
  // sent per-request, never stored server-side, cleared after run.
  const [checkRace, setCheckRace] = useState(false);
  const [racePath, setRacePath] = useState("");
  const [raceMethod, setRaceMethod] = useState("POST");
  const [raceParams, setRaceParams] = useState("");
  const [raceExpected, setRaceExpected] = useState("1");
  const [raceCount, setRaceCount] = useState("10");
  const [raceBursts, setRaceBursts] = useState("1");
  const [raceVariant, setRaceVariant] = useState("single-use");
  const [raceSuccess, setRaceSuccess] = useState("");
  // Phase 5C GraphQL deep state (opt-in, default off).
  const [checkGraphqlDeep, setCheckGraphqlDeep] = useState(false);
  const [graphqlDeepPath, setGraphqlDeepPath] = useState("/lab/graphql-deep");
  const [graphqlSensitiveField, setGraphqlSensitiveField] = useState("");
  // Phase 6A upload/SSTI/XXE canary state (opt-in, default off).
  const [checkUpload, setCheckUpload] = useState(false);
  const [uploadPath, setUploadPath] = useState("");
  const [uploadField, setUploadField] = useState("file");
  const [uploadListingPath, setUploadListingPath] = useState("");
  const [checkSsti, setCheckSsti] = useState(false);
  const [sstiPath, setSstiPath] = useState("");
  const [sstiParam, setSstiParam] = useState("");
  const [checkXxe, setCheckXxe] = useState(false);
  const [xxePath, setXxePath] = useState("");
  // Phase 6B cache/WebSocket state (opt-in, default off).
  const [checkCache, setCheckCache] = useState(false);
  const [cachePath, setCachePath] = useState("");
  const [cacheAuthenticated, setCacheAuthenticated] = useState(false);
  const [checkWebsocket, setCheckWebsocket] = useState(false);
  const [websocketPath, setWebsocketPath] = useState("");
  const [websocketAuthExpected, setWebsocketAuthExpected] = useState(true);
  // Phase 7A stateful auth crawl + authorization matrix (opt-in).
  const [checkAuthCrawl, setCheckAuthCrawl] = useState(false);
  const [checkAuthzMatrix, setCheckAuthzMatrix] = useState(false);
  // Phase 7B audit families (opt-in; grouped designated endpoints).
  const [checkAudit7b, setCheckAudit7b] = useState(false);
  const [audit7bJson, setAudit7bJson] = useState("");
  const timer = useRef(null);
  useEffect(() => () => clearInterval(timer.current), []);

  function targetHost() {
    try { return new URL(/^https?:\/\//i.test(url.trim()) ? url.trim() : `https://${url.trim()}`).hostname; }
    catch { return null; }
  }
  async function onSeedFile(kind, file) {
    if (!file) return;
    setSeedInfo("");
    try {
      const text = await file.text();
      const host = targetHost();
      const parsed = kind === "har"
        ? parseHar(text, { host })
        : parseOpenApi(text, { host, baseUrl: url.trim() ? (/^https?:\/\//i.test(url.trim()) ? url.trim() : `https://${url.trim()}`) : null });
      if (!parsed.ok) { setSeedInfo(`${kind.toUpperCase()} import failed: ${parsed.error}`); return; }
      setSeeds((prev) => [...prev, ...parsed.seeds].slice(0, 50));
      if (parsed.operations?.length)
        setApiOperations((prev) => [...prev, ...parsed.operations].slice(0, 50));
      const st = parsed.stats;
      setSeedInfo(`${kind.toUpperCase()} parsed in your browser: ${parsed.seeds.length} seed(s) kept` +
        `${st.nonGetDropped ? `, ${st.nonGetDropped} non-GET dropped` : ""}` +
        `${st.offHostDropped ? `, ${st.offHostDropped} off-host dropped` : ""}` +
        `${st.sensitiveParamsStripped ? `, ${st.sensitiveParamsStripped} credential param(s) stripped` : ""}` +
        `. Header values and POST bodies never leave this page` +
        `${parsed.headerNames.length ? ` (auth header names seen: ${parsed.headerNames.join(", ")})` : ""}.`);
    } catch (e) {
      setSeedInfo(`${kind.toUpperCase()} import failed: ${e.message}`);
    }
  }

  async function run(e) {
    e.preventDefault(); setBusy(true); setErr(""); setReasons([]); setReport(null); setElapsed(0);
    const started = Date.now();
    timer.current = setInterval(() => setElapsed(Math.floor((Date.now() - started) / 1000)), 500);
    const target = /^https?:\/\//i.test(url.trim()) ? url.trim() : `https://${url.trim()}`;
    const abs = (v) => { try { return new URL(v.trim(), target).toString(); } catch { return v.trim(); } };
    let raceParamsObj;
    if (checkRace && raceParams.trim()) {
      try { raceParamsObj = JSON.parse(raceParams); }
      catch {
        setErr("Race params are not valid JSON. Fix them and retry — nothing was sent.");
        setBusy(false); clearInterval(timer.current); return;
      }
    }
    let workflowDef;
    if (checkWorkflow) {
      try { workflowDef = JSON.parse(workflowJson); }
      catch {
        setErr("Workflow definition is not valid JSON. Fix it and retry — nothing was sent.");
        setBusy(false); clearInterval(timer.current); return;
      }
    }
    let audit7bDef;
    if (checkAudit7b) {
      try { audit7bDef = JSON.parse(audit7bJson); }
      catch {
        setErr("Audit 7B config is not valid JSON. Fix it and retry — nothing was sent.");
        setBusy(false); clearInterval(timer.current); return;
      }
    }
    const body = {
      url: target,
      ...(planner !== "default" ? { planner } : {}),
      ...(seeds.length ? { seeds } : {}),
      ...(authA.trim() ? { authA: authA.trim() } : {}),
      ...(authB.trim() ? { authB: authB.trim() } : {}),
      checks: { idor: checkIdor, graphql: checkGraphql, corsDeep: checkCorsDeep, rateLimit: checkRateLimit,
        storedXss: checkStoredXss, storedXssPost, domXss: checkDomXss,
        authHardening: checkAuthHardening, logoutInvalidation: checkLogout,
        apiFuzz: checkApiFuzz, massAssignmentPost: massAssignPost, blindSsrf: checkBlindSsrf,
        authFlow: checkAuthFlow, workflow: checkWorkflow, race: checkRace,
        graphqlDeep: checkGraphqlDeep, upload: checkUpload,
        ssti: checkSsti, xxe: checkXxe,
        cache: checkCache, websocket: checkWebsocket,
        authCrawl: checkAuthCrawl, authzMatrix: checkAuthzMatrix, audit7b: checkAudit7b },
      ...(checkAuthFlow ? { authFlow: {
        ...(loginPath.trim() ? { loginUrl: abs(loginPath) } : {}),
        ...(protectedPath.trim() ? { protectedUrl: abs(protectedPath) } : {}),
        ...(transferPath.trim() ? { transferUrl: abs(transferPath) } : {}),
        accounts: {
          ...(testUserA && testPassA ? { a: { username: testUserA, password: testPassA } } : {}),
          ...(testUserB && testPassB ? { b: { username: testUserB, password: testPassB } } : {}),
        } } } : {}),
      ...(apiOperations.length ? { apiOperations } : {}),
      ...(checkStoredXss && storedSubmit.trim() ? { storedXss: {
        submitUrl: abs(storedSubmit), param: storedParam.trim() || "comment",
        method: storedXssPost ? "POST" : "GET",
        ...(storedListing.trim() ? { listingUrl: abs(storedListing) } : {}) } } : {}),
      ...(checkLogout && logoutPath.trim() ? { logoutUrl: abs(logoutPath) } : {}),
      ...(protectedPath.trim() ? { protectedUrl: abs(protectedPath) } : {}),
      ...(checkAuthHardening && resetToken.trim() ? { resetTokenSample: resetToken.trim() } : {}),
      ...(checkApiFuzz && massAssignPath.trim() ? { massAssignmentUrl: abs(massAssignPath) } : {}),
      ...((checkIdor || checkAuthzMatrix) && idorAUrl.trim() && idorBUrl.trim()
        ? { idorObjects: [{ aUrl: abs(idorAUrl), bUrl: abs(idorBUrl) }] } : {}),
      ...(checkGraphql && graphqlPath.trim() ? { graphqlUrl: abs(graphqlPath) } : {}),
      ...(checkRateLimit && rateLimitPath.trim() ? { rateLimitUrl: abs(rateLimitPath) } : {}),
      ...(checkWorkflow ? { workflow: workflowDef } : {}),
      ...(checkGraphqlDeep ? { graphqlDeep: {
        ...(graphqlDeepPath.trim() ? { url: abs(graphqlDeepPath) } : {}),
        ...(graphqlSensitiveField.trim()
          ? { sensitiveField: graphqlSensitiveField.trim() } : {}),
      } } : {}),
      ...(checkUpload ? { upload: {
        url: abs(uploadPath.trim() || target),
        field: uploadField.trim() || "file",
        ...(uploadListingPath.trim() ? { listingUrl: abs(uploadListingPath) } : {}),
      } } : {}),
      ...(checkSsti ? { ssti: {
        ...(sstiPath.trim() ? { url: abs(sstiPath) } : {}),
        ...(sstiParam.trim() ? { param: sstiParam.trim() } : {}),
      } } : {}),
      ...(checkXxe ? { xxe: { url: abs(xxePath.trim() || target) } } : {}),
      ...(checkCache ? { cache: { url: abs(cachePath.trim() || target),
        authenticated: cacheAuthenticated } } : {}),
      ...(checkWebsocket ? { websocket: {
        url: abs(websocketPath.trim() || target),
        authExpected: websocketAuthExpected } } : {}),
      ...(checkAudit7b ? { audit7b: audit7bDef } : {}),
      ...(checkRace ? { race: {
        url: abs(racePath.trim() || target), method: raceMethod,
        ...(raceParamsObj ? { params: raceParamsObj } : {}),
        expectedMaxSuccess: Number(raceExpected),
        count: Number(raceCount), bursts: Number(raceBursts),
        variant: raceVariant,
        ...(raceSuccess.trim() ? { successIncludes: raceSuccess.trim() } : {}),
      } } : {}),
    };
    try {
      const r = await fetch("/api/tier2", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify(body), signal: AbortSignal.timeout(125000),
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) { setReasons(data.reasons || []); throw new Error(data.error || `Tier 2 failed (HTTP ${r.status}).`); }
      setReport(data);
    } catch (e2) {
      setErr(e2.name === "TimeoutError" ? "Tier 2 timed out — the target may be very slow. Try again later." : e2.message);
    } finally {
      setBusy(false); clearInterval(timer.current);
      // Credentials never linger on the page after a run.
      setTestUserA(""); setTestPassA(""); setTestUserB(""); setTestPassB("");
      setWorkflowJson(""); // may contain test-data values; never linger
      setRaceParams(""); // may contain a test coupon; never linger
      setAudit7bJson(""); // may contain a reset token sample; never linger
    }
  }
  return (<div>
    <p className="badge conf-confirmed">Tier 2 · active · verified hosts only</p>
    <h1 style={{ fontSize: 40 }}>Active checks, behind the gate</h1>
    <p className="lede">Bounded crawl (same exact host, ≤25 pages), reflected-XSS canary, SQLi differential, open-redirect proof and exposed-file checks — GET only except documented opt-in POSTs in Advanced, ≤120 requests, every request re-checked against the scope gate. The host must be <a href="/verify">ownership-verified</a> first; unverified hosts are denied before a single request is sent.</p>
    <form className="scanbox" onSubmit={run}>
      <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://your-verified-host.example/lab" aria-label="Verified-host URL for Tier 2" required />
      <button disabled={busy}>{busy ? `Running… ${elapsed}s` : "Run Tier 2"}</button>
    </form>
    <p className="muted small"><label>Planner:{" "}
      <select value={planner} onChange={(e) => setPlanner(e.target.value)} aria-label="Tier 2 planner">
        <option value="default">Default (eval gate decides)</option>
        <option value="agent">Agent (adaptive expected-value ordering)</option>
        <option value="baseline">Baseline (fixed order)</option>
      </select></label>{" "}
      The agent planner only chooses check order and may stop early; scope gate and budgets are identical. No LLM — see <a href="/models">/models</a> for the measured comparison.</p>
    <details className="card">
      <summary style={{ cursor: "pointer" }}><strong>Advanced (Phase 2B): HAR/OpenAPI seeds, two-account IDOR, GraphQL, CORS deep, rate-limit</strong></summary>
      <p className="muted small">All advanced checks stay behind the same scope gate and budgets. Test-account auth headers are <strong>never stored</strong> — they are used in memory for this run only and appear nowhere in the report (header names only). Use your own test accounts only.</p>
      <div className="grid">
        <div>
          <label className="small">HAR file (parsed in your browser; cookies/tokens stripped)
            <input type="file" accept=".har,.json" style={fieldStyle}
              onChange={(e) => onSeedFile("har", e.target.files?.[0])} /></label>
          <label className="small">OpenAPI JSON spec (YAML not supported — convert to JSON)
            <input type="file" accept=".json" style={fieldStyle}
              onChange={(e) => onSeedFile("openapi", e.target.files?.[0])} /></label>
          {seedInfo && <p className="muted small">{seedInfo}</p>}
          {seeds.length > 0 && <p className="muted small">{seeds.length} seed(s) queued.{" "}
            <button type="button" onClick={() => { setSeeds([]); setSeedInfo(""); }}>Clear seeds</button></p>}
        </div>
        <div>
          <label className="small">Account A auth headers (one per line, e.g. <span className="mono">Cookie: session=…</span>) — never stored
            <textarea value={authA} onChange={(e) => setAuthA(e.target.value)} rows={2}
              style={fieldStyle} autoComplete="off" spellCheck={false} placeholder={"x-lab-user: alice"} /></label>
          <label className="small">Account B auth headers — never stored
            <textarea value={authB} onChange={(e) => setAuthB(e.target.value)} rows={2}
              style={fieldStyle} autoComplete="off" spellCheck={false} placeholder={"x-lab-user: bob"} /></label>
        </div>
      </div>
      <p className="small"><label><input type="checkbox" checked={checkIdor} onChange={(e) => setCheckIdor(e.target.checked)} />{" "}
        <strong>IDOR differential</strong> — fetch each account&apos;s object as owner / other account / unauthenticated (6 GETs; bodies hashed, never stored)</label></p>
      {checkIdor && <div className="grid">
        <label className="small">Object URL owned by A
          <input value={idorAUrl} onChange={(e) => setIdorAUrl(e.target.value)} style={fieldStyle} placeholder="/lab/object/1" /></label>
        <label className="small">Object URL owned by B
          <input value={idorBUrl} onChange={(e) => setIdorBUrl(e.target.value)} style={fieldStyle} placeholder="/lab/object/2" /></label>
      </div>}
      <p className="small"><label><input type="checkbox" checked={checkGraphql} onChange={(e) => setCheckGraphql(e.target.checked)} />{" "}
        <strong>GraphQL introspection</strong> — one fixed read-only POST query (documented exception to GET-only)</label></p>
      {checkGraphql && <label className="small">GraphQL path
        <input value={graphqlPath} onChange={(e) => setGraphqlPath(e.target.value)} style={fieldStyle} placeholder="/graphql" /></label>}
      <p className="small"><label><input type="checkbox" checked={checkCorsDeep} onChange={(e) => setCheckCorsDeep(e.target.checked)} />{" "}
        <strong>CORS deep probe</strong> — evil / null / suffix-trick / http-downgrade Origin variants (≤4 GETs, no credentials sent)</label></p>
      <p className="small"><label><input type="checkbox" checked={checkRateLimit} onChange={(e) => setCheckRateLimit(e.target.checked)} />{" "}
        <strong>Rate-limit presence</strong> (opt-in) — up to 20 GETs to a harmless path, stops on 429/5xx</label></p>
      {checkRateLimit && <label className="small">Harmless path for rate-limit probe (default: target URL)
        <input value={rateLimitPath} onChange={(e) => setRateLimitPath(e.target.value)} style={fieldStyle} placeholder="/lab" /></label>}
      <hr />
      <p className="muted small"><strong>Phase 3B deeper checks</strong> — every one opt-in, default off, same scope gate and budgets.</p>
      <p className="small"><label><input type="checkbox" checked={checkStoredXss} onChange={(e) => setCheckStoredXss(e.target.checked)} />{" "}
        <strong>Stored XSS</strong> — submit a non-script canary (≤2), re-fetch the listing page, confirmed only if it persisted unescaped. Cleanup guidance included.</label></p>
      {checkStoredXss && <div>
        <div className="grid">
          <label className="small">Submit URL (blank = discover comment form in crawl)
            <input value={storedSubmit} onChange={(e) => setStoredSubmit(e.target.value)} style={fieldStyle} placeholder="/lab/comment" /></label>
          <label className="small">Listing URL (default: submit URL / form page)
            <input value={storedListing} onChange={(e) => setStoredListing(e.target.value)} style={fieldStyle} placeholder="/lab/comment" /></label>
          <label className="small">Parameter
            <input value={storedParam} onChange={(e) => setStoredParam(e.target.value)} style={fieldStyle} placeholder="comment" /></label>
        </div>
        <p className="small"><label><input type="checkbox" checked={storedXssPost} onChange={(e) => setStoredXssPost(e.target.checked)} />{" "}
          Allow POST form submission (state-changing; separate opt-in)</label></p>
      </div>}
      <p className="small"><label><input type="checkbox" checked={checkDomXss} onChange={(e) => setCheckDomXss(e.target.checked)} />{" "}
        <strong>DOM XSS static analysis</strong> — source→sink tracing in ≤3 same-host bundles (candidate only, nothing executed)</label></p>
      <p className="small muted">Execution proof is runner-only (Phase 4A): the hosted app never executes target JavaScript — free-tier serverless cannot run a real browser reliably. Use the self-hosted runner with <span className="mono">--dom-exec</span> + your own Chrome (playwright-core) to confirm a DOM candidate in a real browser.</p>
      <p className="small"><label><input type="checkbox" checked={checkAuthHardening} onChange={(e) => setCheckAuthHardening(e.target.checked)} />{" "}
        <strong>Auth hardening</strong> — session-cookie Domain/Path scope, optional reset-token sample pattern (value never stored)</label></p>
      {checkAuthHardening && <label className="small">Sample password-reset token (optional; analysed in memory, never stored/reported)
        <input value={resetToken} onChange={(e) => setResetToken(e.target.value)} style={fieldStyle}
          autoComplete="off" spellCheck={false} placeholder="paste one sample token from your own test account" /></label>}
      <p className="small"><label><input type="checkbox" checked={checkLogout} onChange={(e) => setCheckLogout(e.target.checked)} />{" "}
        <strong>Logout invalidation</strong> — fetch protected page with Account A auth, hit your logout URL once (the single denylist exception), re-fetch. Your test session will be logged out.</label></p>
      {checkLogout && <div className="grid">
        <label className="small">Logout URL (explicit, yours)
          <input value={logoutPath} onChange={(e) => setLogoutPath(e.target.value)} style={fieldStyle} placeholder="/lab/logout" /></label>
        <label className="small">Protected URL (default: target URL)
          <input value={protectedPath} onChange={(e) => setProtectedPath(e.target.value)} style={fieldStyle} placeholder="/lab/protected" /></label>
      </div>}
      <p className="small"><label><input type="checkbox" checked={checkApiFuzz} onChange={(e) => setCheckApiFuzz(e.target.checked)} />{" "}
        <strong>API schema fuzzing</strong> — type confusion + OPTIONS/HEAD method check from your OpenAPI spec/seeds (≤10 requests)</label></p>
      {checkApiFuzz && <div>
        <label className="small">Mass-assignment designated endpoint (optional)
          <input value={massAssignPath} onChange={(e) => setMassAssignPath(e.target.value)} style={fieldStyle} placeholder="/lab/api/profile" /></label>
        <p className="small"><label><input type="checkbox" checked={massAssignPost} onChange={(e) => setMassAssignPost(e.target.checked)} />{" "}
          Allow mass-assignment POST with one harmless field (<span className="mono">bfc_probe:true</span>; separate opt-in)</label></p>
      </div>}
      <p className="small"><label><input type="checkbox" checked={checkBlindSsrf} onChange={(e) => setCheckBlindSsrf(e.target.checked)} />{" "}
        <strong>Blind SSRF canary</strong> — inject our signed canary URL into URL-like params (≤3); a recorded hit confirms server-side fetching</label></p>
      <hr />
      <p className="muted small"><strong>Phase 4B auth flow</strong> — form login with your own test accounts. Credentials are <strong>per-request and memory-only</strong>: never stored, logged or reported (account labels + cookie names only), and cleared from this page after the run. One login attempt per account (cap 3 total, never retried); MFA/CAPTCHA/lockout stop the flow for a manual step — never bypassed. Captured sessions feed IDOR/auth checks above. Prefer the self-hosted runner with <span className="mono">BFC_TEST_USER_A/BFC_TEST_PASS_A</span> env vars for real programs.</p>
      <p className="small"><label><input type="checkbox" checked={checkAuthFlow} onChange={(e) => setCheckAuthFlow(e.target.checked)} />{" "}
        <strong>Auth flow automation</strong> — login-form discovery + CSRF token extraction, session capture, fixation/timeout checks, state-changing-form CSRF inspection (forms inspected, never submitted)</label></p>
      {checkAuthFlow && <div>
        <div className="grid">
          <label className="small">Login URL/path (blank = discover from crawl/target)
            <input value={loginPath} onChange={(e) => setLoginPath(e.target.value)} style={fieldStyle} placeholder="/lab/login" /></label>
          <label className="small">Protected URL/path after login (optional; shared with logout check)
            <input value={protectedPath} onChange={(e) => setProtectedPath(e.target.value)} style={fieldStyle} placeholder="/lab/account" /></label>
          <label className="small">State-changing form page for CSRF inspection (optional, e.g. transfer)
            <input value={transferPath} onChange={(e) => setTransferPath(e.target.value)} style={fieldStyle} placeholder="/lab/transfer" /></label>
        </div>
        <div className="grid">
          <label className="small">Test Account A username — never stored
            <input value={testUserA} onChange={(e) => setTestUserA(e.target.value)} style={fieldStyle}
              autoComplete="off" spellCheck={false} placeholder="alice (lab)" /></label>
          <label className="small">Test Account A password — never stored
            <input type="password" value={testPassA} onChange={(e) => setTestPassA(e.target.value)} style={fieldStyle}
              autoComplete="off" spellCheck={false} placeholder="lab password (see /lab)" /></label>
          <label className="small">Test Account B username (optional, for IDOR) — never stored
            <input value={testUserB} onChange={(e) => setTestUserB(e.target.value)} style={fieldStyle}
              autoComplete="off" spellCheck={false} placeholder="bob (lab)" /></label>
          <label className="small">Test Account B password — never stored
            <input type="password" value={testPassB} onChange={(e) => setTestPassB(e.target.value)} style={fieldStyle}
              autoComplete="off" spellCheck={false} placeholder="lab password (see /lab)" /></label>
        </div>
      </div>}
      <hr />
      <p className="muted small"><strong>Phase 5A multi-step workflow</strong> — you designate the ordered steps (cart → details → pay → confirm shape); the engine runs the baseline flow, then adversarial variants in fresh sessions: <strong>step-skip</strong> (final step first), <strong>price/quantity tamper</strong>, <strong>step replay</strong> (consumed coupon/token step repeated), and <strong>order inversion</strong> only if you set <span className="mono">checks.orderInversion</span>. Caps: ≤8 steps, ≤30 workflow requests. POSTs happen <strong>only inside your designated workflow</strong>; denylisted path segments are refused except your exact designated step URLs; every other scope rule is re-checked per request. Cookie jars are per-scenario and memory-only; extracted/parameter/cookie values never appear in the report (names/paths/statuses only) and the JSON is cleared from this page after the run. <strong>Safe test data only</strong> — steps are state-changing by design. Variables: extract with <span className="mono">{"{\"orderId\": \"$.orderId\"}"}</span> or a regex, reuse as <span className="mono">{"{{orderId}}"}</span>.</p>
      <p className="small"><label><input type="checkbox" checked={checkWorkflow} onChange={(e) => setCheckWorkflow(e.target.checked)} />{" "}
        <strong>Workflow testing</strong> — baseline + skip/tamper/replay{", "}inversion where defined. Try the lab twins: paste the definition from <span className="mono">programs/workflow-lab.json</span> in the repo (vulnerable <span className="mono">/lab/checkout/*</span>; change to <span className="mono">checkout-safe</span> for the fixed twin).</label></p>
      {checkWorkflow && <label className="small">Workflow definition JSON — never stored, cleared after the run
        <textarea value={workflowJson} onChange={(e) => setWorkflowJson(e.target.value)} rows={10}
          style={fieldStyle} autoComplete="off" spellCheck={false}
          placeholder={'{"name":"Lab checkout","checks":{"orderInversion":true},"steps":[{"name":"cart","url":"/lab/checkout/cart","method":"POST","params":{"item":"lab-widget","qty":1},"expectStatus":200,"successIncludes":"\"ok\":true","extract":{"orderId":"$.orderId"}},{"name":"details","url":"/lab/checkout/details","method":"POST","params":{"coupon":"LAB10"},"consumable":true,"successIncludes":"\"ok\":true"},{"name":"pay","url":"/lab/checkout/pay","method":"POST","params":{"price":90},"tamper":true,"successIncludes":"\"ok\":true"},{"name":"confirm","url":"/lab/checkout/confirm","method":"POST","params":{"orderId":"{{orderId}}"},"successIncludes":"\"confirmed\":true"}]}'} /></label>}
      <hr />
      <p className="muted small"><strong>Phase 5B race condition</strong> — you designate ONE endpoint and state how many times it may legitimately succeed in total (e.g. <span className="mono">1</span> for a single-use coupon). The engine fires identical requests in one synchronized parallel burst (default 10, cap 20/burst, ≤2 bursts, no retries, redirects not followed) with Account A auth, and flags a <strong>probable</strong> race (CWE-362) if successes exceed your stated limit. <strong>Safe test data only</strong> — use a test coupon/account you can afford to consume: a successful race check consumes the resource multiple times by design. Parameter values are never stored or reported (names only) and are cleared from this page after the run. Zero successes is inconclusive (already consumed / wrong auth), never clean.</p>
      <p className="small"><label><input type="checkbox" checked={checkRace} onChange={(e) => setCheckRace(e.target.checked)} />{" "}
        <strong>Race-condition burst</strong> — try the lab twins: <span className="mono">POST /lab/redeem</span> (check-then-act: parallel succeeds many times) vs <span className="mono">/lab/redeem-safe</span> (atomic: exactly one), params <span className="mono">{"{\"coupon\":\"LABRACE\",\"runId\":\"use-a-fresh-value\"}"}</span>, expected <span className="mono">1</span>. Use a fresh <span className="mono">runId</span> every run. Hosted caveat: lab state is per-instance, so parallel requests landing on different serverless instances can skew counts — the runner/local proof is authoritative.</label></p>
      {checkRace && <div>
        <div className="grid">
          <label className="small">Designated endpoint URL/path
            <input value={racePath} onChange={(e) => setRacePath(e.target.value)} style={fieldStyle} placeholder="/lab/redeem" /></label>
          <label className="small">Method
            <select value={raceMethod} onChange={(e) => setRaceMethod(e.target.value)} style={fieldStyle} aria-label="Race method">
              <option value="POST">POST</option>
              <option value="GET">GET</option>
            </select></label>
          <label className="small">Variant
            <select value={raceVariant} onChange={(e) => setRaceVariant(e.target.value)} style={fieldStyle} aria-label="Race variant">
              <option value="single-use">single-use (coupon/token)</option>
              <option value="limit-overrun">limit-overrun (quantity/balance ceiling)</option>
            </select></label>
        </div>
        <label className="small">Params JSON (test data only; never stored, cleared after run)
          <textarea value={raceParams} onChange={(e) => setRaceParams(e.target.value)} rows={2}
            style={fieldStyle} autoComplete="off" spellCheck={false}
            placeholder={'{"coupon":"LABRACE","runId":"change-me-fresh-value"}'} /></label>
        <div className="grid">
          <label className="small">Expected max successes (total)
            <input value={raceExpected} onChange={(e) => setRaceExpected(e.target.value)} style={fieldStyle} inputMode="numeric" placeholder="1" /></label>
          <label className="small">Parallel requests per burst (2–20)
            <input value={raceCount} onChange={(e) => setRaceCount(e.target.value)} style={fieldStyle} inputMode="numeric" placeholder="10" /></label>
          <label className="small">Bursts (1–2, no retries)
            <input value={raceBursts} onChange={(e) => setRaceBursts(e.target.value)} style={fieldStyle} inputMode="numeric" placeholder="1" /></label>
          <label className="small">Success marker in response body (optional)
            <input value={raceSuccess} onChange={(e) => setRaceSuccess(e.target.value)} style={fieldStyle} placeholder={'"redeemed":true'} /></label>
        </div>
      </div>}
      <hr />
      <p className="muted small"><strong>Phase 5C GraphQL deep</strong> — abuse shapes that survive introspection being off, all read-only <span className="mono">__typename</span> probes (≤12 GraphQL requests total, same scope gate/budgets): <strong>batching</strong> (array of 5 operations in one POST), <strong>field suggestions</strong> (&ldquo;Did you mean&rdquo; schema leakage), <strong>depth</strong> (10 nested fragments), <strong>alias amplification</strong> (50 aliases), <strong>mutation over GET</strong> (harmless <span className="mono">mutation {"{ __typename }"}</span> only — no real mutation is ever sent), <strong>APQ</strong> hash probing (note only). Optionally designate a <strong>sensitive field</strong> that should require auth (e.g. <span className="mono">me.email</span>): it is read as Account A and unauthenticated, and only presence/type is recorded — the value never appears in the report.</p>
      <p className="small"><label><input type="checkbox" checked={checkGraphqlDeep} onChange={(e) => setCheckGraphqlDeep(e.target.checked)} />{" "}
        <strong>GraphQL deep checks</strong> — try the lab twins: <span className="mono">/lab/graphql-deep</span> (batching + suggestions + no depth/alias limits + GET mutation + sensitive field public) vs <span className="mono">/lab/graphql-deep-safe</span> (all rejected; sensitive field needs Account A <span className="mono">x-lab-user: alice</span>), sensitive field <span className="mono">me.email</span> or <span className="mono">labSecret</span>.</label></p>
      {checkGraphqlDeep && <div className="grid">
        <label className="small">GraphQL endpoint URL/path
          <input value={graphqlDeepPath} onChange={(e) => setGraphqlDeepPath(e.target.value)} style={fieldStyle} placeholder="/lab/graphql-deep" /></label>
        <label className="small">Sensitive field path (optional; should require auth)
          <input value={graphqlSensitiveField} onChange={(e) => setGraphqlSensitiveField(e.target.value)} style={fieldStyle} placeholder="me.email" /></label>
      </div>}

      <hr />
      <p className="muted small"><strong>Phase 6A upload + SSTI/XXE canaries</strong> — designated endpoints only, harmless markers only. <strong>Upload:</strong> ≤4 files (plain text, <span className="mono">.php.txt</span> double extension, <span className="mono">.txt%00.txt</span> name, SVG with a script-shaped comment) — <strong>no code is ever uploaded</strong>; served-back content-type/disposition, predictable paths and upload-dir listing are checked, and findings carry cleanup guidance naming the canary files. <strong>SSTI:</strong> arithmetic canaries <span className="mono">{"{{7*7}}"}</span>/<span className="mono">{"${7*7}"}</span>/<span className="mono">{"#{7*7}"}</span> on ≤6 params (designated or discovered), plus a <span className="mono">{"{{7*'7'}}"}</span> distinction probe after a hit; no object access. <strong>XXE:</strong> ≤2 XML POSTs to your designated endpoint — one single internal entity marker, plus an external entity to our signed canary when configured; no billion-laughs, parameter entities or <span className="mono">file://</span>.</p>
      <p className="small"><label><input type="checkbox" checked={checkUpload} onChange={(e) => setCheckUpload(e.target.checked)} />{" "}
        <strong>File-upload canaries</strong> — lab twins: <span className="mono">/lab/upload</span> (accepts/serves inline + listing) vs <span className="mono">/lab/upload-safe</span> (allowlist, random name, attachment).</label></p>
      {checkUpload && <div className="grid">
        <label className="small">Designated upload endpoint URL/path
          <input value={uploadPath} onChange={(e) => setUploadPath(e.target.value)} style={fieldStyle} placeholder="/lab/upload" /></label>
        <label className="small">Multipart field name
          <input value={uploadField} onChange={(e) => setUploadField(e.target.value)} style={fieldStyle} placeholder="file" /></label>
        <label className="small">Upload-dir listing URL/path (optional)
          <input value={uploadListingPath} onChange={(e) => setUploadListingPath(e.target.value)} style={fieldStyle} placeholder="/lab/upload?list=1" /></label>
      </div>}
      <p className="small"><label><input type="checkbox" checked={checkSsti} onChange={(e) => setCheckSsti(e.target.checked)} />{" "}
        <strong>SSTI arithmetic canaries</strong> — lab twins: <span className="mono">/lab/render?name=</span> (evaluates) vs <span className="mono">/lab/render-safe</span> (escaped literal). Leave endpoint/param empty to probe discovered params.</label></p>
      {checkSsti && <div className="grid">
        <label className="small">Designated endpoint URL/path (optional)
          <input value={sstiPath} onChange={(e) => setSstiPath(e.target.value)} style={fieldStyle} placeholder="/lab/render" /></label>
        <label className="small">Designated param (with endpoint)
          <input value={sstiParam} onChange={(e) => setSstiParam(e.target.value)} style={fieldStyle} placeholder="name" /></label>
      </div>}
      <p className="small"><label><input type="checkbox" checked={checkXxe} onChange={(e) => setCheckXxe(e.target.checked)} />{" "}
        <strong>XXE entity canaries</strong> — lab twins: <span className="mono">/lab/xml</span> (expands; external only to our canary) vs <span className="mono">/lab/xml-safe</span> (DOCTYPE rejected).</label></p>
      {checkXxe && <div className="grid">
        <label className="small">Designated XML endpoint URL/path
          <input value={xxePath} onChange={(e) => setXxePath(e.target.value)} style={fieldStyle} placeholder="/lab/xml" /></label>
      </div>}
      <hr />
      <p className="muted small"><strong>Phase 6B cache poisoning + WebSocket</strong> — designated URL/endpoint only. <strong>Cache:</strong> unkeyed-header canaries (<span className="mono">X-Forwarded-Host</span>, <span className="mono">X-Original-URL</span>, <span className="mono">X-Rewrite-URL</span>, <span className="mono">Forwarded</span>) with harmless <span className="mono">.example.invalid</span> values, each under a <strong>unique <span className="mono">bfc_cb</span> cache-buster</strong> so only our isolated cache key can be affected — real users are never served the canary (a cache ignoring the query string would not be isolated; that caveat is in the report). Verify request is unauthenticated without the header; ≤10 GETs. <strong>WebSocket (hosted = handshake-probe only):</strong> serverless fetch cannot complete an upgrade or exchange frames, so hosted probes analyse handshake status/headers only (cross-origin + Account A auth = CSWSH shape, unauthenticated acceptance); full raw-handshake + native echo runs in the self-hosted runner (<span className="mono">--websocket-url</span>).</p>
      <p className="small"><label><input type="checkbox" checked={checkCache} onChange={(e) => setCheckCache(e.target.checked)} />{" "}
        <strong>Cache-poisoning canaries</strong> — lab twins: <span className="mono">/lab/cache</span> (reflects unkeyed headers, caches under buster key, public + session cookie) vs <span className="mono">/lab/cache-safe</span> (ignores headers, private/no-store).</label></p>
      {checkCache && <div className="grid">
        <label className="small">Designated URL/path
          <input value={cachePath} onChange={(e) => setCachePath(e.target.value)} style={fieldStyle} placeholder="/lab/cache" /></label>
        <label className="small"><input type="checkbox" checked={cacheAuthenticated} onChange={(e) => setCacheAuthenticated(e.target.checked)} />{" "}
          Page is authenticated-looking (Cache-Control analysis)</label>
      </div>}
      <p className="small"><label><input type="checkbox" checked={checkWebsocket} onChange={(e) => setCheckWebsocket(e.target.checked)} />{" "}
        <strong>WebSocket handshake probes</strong> — lab mock twins: <span className="mono">/lab/ws</span> (any Origin, no auth) vs <span className="mono">/lab/ws-safe</span> (cross-origin 403, unauthenticated 401; needs Account A <span className="mono">x-lab-user: alice</span>). HTTP mocks — Next handlers cannot complete an upgrade.</label></p>
      {checkWebsocket && <div className="grid">
        <label className="small">Designated WebSocket endpoint URL/path
          <input value={websocketPath} onChange={(e) => setWebsocketPath(e.target.value)} style={fieldStyle} placeholder="/lab/ws" /></label>
        <label className="small"><input type="checkbox" checked={websocketAuthExpected} onChange={(e) => setWebsocketAuthExpected(e.target.checked)} />{" "}
          Endpoint should require auth (unauthenticated acceptance is a finding)</label>
      </div>}
      <hr />
      <p className="muted small"><strong>Phase 7A stateful auth crawl + authorization matrix</strong> — needs an authenticated identity: enable Phase 4B auth flow with your test accounts, or supply Account A/B headers above. <strong>Auth crawl:</strong> per-identity crawl (unauth/A/B, ≤10 pages each) with the session cookie jar attached; logout links are never followed; session expiry (login redirect/form, 401) is detected and labelled; per-role route profiles compared. <strong>Authorization matrix:</strong> unauth/A/B × object endpoints (IDOR pair fields above + discovered object URLs, ≤6) × GET; horizontal = cross-account owner-like read, vertical = unauthenticated owner-like read / admin-shaped reachability; bodies hash-compared only. Every report also carries a scope-policy snapshot + decision log, redacted replay corpus, and coverage ledger with blind spots.</p>
      <p className="small"><label><input type="checkbox" checked={checkAuthCrawl} onChange={(e) => setCheckAuthCrawl(e.target.checked)} />{" "}
        <strong>Stateful authenticated crawl</strong> — lab: auth flow login <span className="mono">/lab/login</span> then crawl; account page links object + logout (logout must be skipped).</label></p>
      <p className="small"><label><input type="checkbox" checked={checkAuthzMatrix} onChange={(e) => setCheckAuthzMatrix(e.target.checked)} />{" "}
        <strong>Authorization matrix</strong> — lab twins: <span className="mono">/lab/authz/1</span>+<span className="mono">/lab/authz/2</span> (anyone reads any object) vs <span className="mono">/lab/authz-safe/1</span> (owner-only; A=<span className="mono">x-lab-user: alice</span>, B=<span className="mono">x-lab-user: bob</span> in IDOR fields above).</label></p>
      <hr />
      <p className="muted small"><strong>Phase 7B audit families</strong> — missing check families from the ChatGPT+Claude audit, grouped behind one opt-in with <strong>user-designated endpoints per family</strong> (JSON below), ≤40 requests total. Traversal targets a known public-file shape/lab marker only (never sensitive files); NoSQL/command/LDAP/XPath differentials with echo canary; host-header + reset-link canary (example.invalid, no real email); cache deception (.css confusion); OAuth redirect_uri/state/PKCE (redirects never followed, no code exchange); reset token sample analysed in memory, never sent/stored; mass assignment/BFLA canary fields; prototype-pollution canary key; HPP differential; deserialization format, SRI and frame-ancestors passive analysis; sensitive-endpoint rate limit ≤10 invalid attempts, stops on lockout. Lab twins: <span className="mono">/lab/audit7b/file</span>, <span className="mono">login-json</span>, <span className="mono">host</span>, <span className="mono">account</span>, <span className="mono">oauth/authorize</span>, <span className="mono">profile</span>, <span className="mono">merge</span>, <span className="mono">echo-param</span>, <span className="mono">sensitive-login</span> (safe twins under <span className="mono">/lab/audit7b-safe/</span>); frame test at <a href="/lab/frame-test">/lab/frame-test</a>.</p>
      <p className="small"><label><input type="checkbox" checked={checkAudit7b} onChange={(e) => setCheckAudit7b(e.target.checked)} />{" "}
        <strong>Audit 7B families</strong> — paste grouped JSON, e.g. <span className="mono">{`{"traversal":{"url":"/lab/audit7b/file","param":"file"},"injection":{"url":"/lab/audit7b/login-json"}}`}</span>. Cleared after the run.</label></p>
      {checkAudit7b && <div className="grid">
        <label className="small">Designated endpoints JSON (families: traversal, injection, hostHeader, cacheDeception, oauth, reset, massAssignment, prototype, hpp, deserialization, sensitiveRateLimit; SRI/clickjacking passive)
          <textarea value={audit7bJson} onChange={(e) => setAudit7bJson(e.target.value)} rows={5}
            style={fieldStyle} autoComplete="off" spellCheck={false}
            placeholder={'{"traversal":{"url":"/lab/audit7b/file","param":"file"}}'} /></label>
      </div>}
    </details>
    {busy && <div className="progress" role="status"><strong>Actively checking {url}</strong>
      <div className="muted small">Crawling, then canary/differential/redirect/exposed-file probes with ≥200ms spacing. Budget ≤120 requests / ≤90s — this bar is elapsed time, not a made-up percentage.</div>
      <div className="bar"><i style={{ width: `${Math.min(96, elapsed * 1.2)}%` }} /></div></div>}
    {err && <div className="err" role="alert">{err}
      {reasons.length > 0 && <ul>{reasons.map((r) => <li key={r}>{r}</li>)}</ul>}
      {reasons.length > 0 && <p>Verify ownership at <a href="/verify">/verify</a>, then retry.</p>}</div>}
    <p className="muted small">Try it on our own verified host: <span className="mono">https://bugfinder-creed.vercel.app/lab</span> — the <a href="/lab">lab fixtures</a> are deliberately vulnerable fake pages with fixed twins, so confirmed findings there are expected and labelled. Rate limit 3 runs/hour/IP, 10-minute per-host cooldown. No JavaScript execution, no exploitation, no data extraction — ever. POSTs happen only behind separate opt-ins (GraphQL introspection query, stored-XSS form, mass-assignment probe, auth-flow form login with your test accounts, steps inside your designated workflow, one designated race-endpoint burst, GraphQL deep read-only probes, designated upload/XXE canary endpoints, designated cache/WebSocket probes).</p>
    {report && <Tier2Report report={report} />}
  </div>);
}
