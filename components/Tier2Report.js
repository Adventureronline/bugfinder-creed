"use client";
import { FindingCard } from "./Report.js";
import { GroundedReport, BountyExportButtons } from "./GroundedReport.js";
import { Phase7Sections, FixVerifyButtons } from "./Phase7Report.js";
import { ChainSections, AdjudicateButtons } from "./Phase7cReport.js";
export function Tier2Report({ report }) {
  const s = report.summary || {};
  const planner = report.planner || null;
  return (<div>
    <div className="card">
      <h3>Tier 2 report · {report.target.host}</h3>
      <p className="muted small">Start URL <span className="mono">{report.target.startUrl}</span> · {report.startedAt} · ruleset {report.rulesetVersion}
        {report.persisted ? <> · shareable link <a href={`/tier2/${report.id}`}>/tier2/{report.id}</a> (anyone with the link can view)</> : null}</p>
      <p>
        <span className="badge sev-critical">critical {s.critical || 0}</span>
        <span className="badge sev-high">high {s.high || 0}</span>
        <span className="badge sev-medium">medium {s.medium || 0}</span>
        <span className="badge sev-low">low {s.low || 0}</span>
        <span className="badge sev-info">info {s.info || 0}</span>
      </p>
      <p className="muted">Budget used: {report.requestsUsed}/{report.requestBudget} target requests · crawled {report.crawl.pages} page(s), {report.crawl.paramsFound} parameter instance(s)
        {report.stoppedEarly ? <> · <strong>stopped early:</strong> {report.stoppedEarly}</> : null}</p>
      {planner && <p className="muted small">Planner: <strong>{planner.mode}</strong> ({planner.version},
        default is {planner.defaultMode} per the eval gate on <a href="/models">/models</a>)
        {planner.firstConfirmedAtRequest !== null && planner.firstConfirmedAtRequest !== undefined
          ? <> · first confirmed finding at request {planner.firstConfirmedAtRequest}</> : null}
        {typeof planner.requestsSavedVsBaselineEstimate === "number"
          ? <> · requests vs baseline estimate: {planner.requestsSavedVsBaselineEstimate >= 0
              ? `${planner.requestsSavedVsBaselineEstimate} saved` : `${-planner.requestsSavedVsBaselineEstimate} extra`}
              {" "}(estimate {planner.baselineEstimateRequests})</> : null}
        {planner.earlyStop ? <> · planner early-stop: {planner.earlyStop}</> : null}
        {planner.scopeDroppedProposals ? <> · {planner.scopeDroppedProposals} proposal(s) dropped by scope gate</> : null}
      </p>}
      {report.persisted && <p><a className="btn ghost" href={`/tier2/${report.id}/print`}>Print / Save PDF</a></p>}
      {report.persistenceNote && <p className="muted small">{report.persistenceNote}</p>}
      {report.triage && <p className="muted small">{report.triage} <a href="/models">Model card</a></p>}
    </div>
    {report.findings.length === 0
      ? <div className="card"><h3>No findings from these active checks</h3><p className="muted">That means the checks below found nothing — never that the site is secure.</p></div>
      : report.findings.map((f) => (
        <details key={f.id}>
          <summary style={{ cursor: "pointer", margin: "10px 0" }}>
            <span className={`badge sev-${f.severity}`}>{f.severity}</span>
            <span className={`badge conf-${f.confidence}`}>{f.confidence}</span> {f.title}
          </summary>
          <FindingCard f={f} />
          {report.persisted ? <FixVerifyButtons reportId={report.id} finding={f} /> : null}
          <AdjudicateButtons report={report} finding={f} />
        </details>))}
    <div className="card"><h3>Checks that ran clean</h3>
      {report.negatives.length
        ? <ul>{report.negatives.map((n) => <li key={n}>{n}</li>)}</ul>
        : <p className="muted">None recorded.</p>}</div>
    {planner?.trace?.length ? <div className="card"><h3>Planner decision trace</h3>
      <p className="muted small">Ordered decisions with reason codes{planner.mode === "agent" ? " and expected-value scores (expected findings per request)" : ""}.
        The planner sees structured signals only — never raw page text — and every request was scope-checked before fetching.</p>
      <ol className="small">
        {planner.trace.map((t) => (
          <li key={t.step}><span className="mono">{t.action}</span> {t.target}
            {" "}→ {t.outcome}
            {typeof t.score === "number" ? <> · EV {t.score}</> : null}
            {t.reasons?.length ? <> · <span className="muted">{t.reasons.join(", ")}</span></> : null}
            {" "}<span className="muted">(requests so far: {t.requestsUsedAfter})</span></li>))}
      </ol></div> : null}
    <Phase7Sections report={report} />
    <ChainSections report={report} />
    {report.advanced && (report.advanced.idor?.length || report.advanced.graphql ||
      report.advanced.corsDeep || report.advanced.rateLimit || report.advanced.seeds?.supplied ||
      report.advanced.storedXss?.length || report.advanced.domXss?.length ||
      report.advanced.authHardening || report.advanced.apiFuzz?.length ||
      report.advanced.blindSsrf?.length || report.advanced.authFlow ||
      report.advanced.workflow || report.advanced.race || report.advanced.graphqlDeep ||
      report.advanced.upload || report.advanced.ssti?.length || report.advanced.xxe ||
      report.advanced.cache || report.advanced.websocket || report.advanced.audit7b) ? (
      <div className="card"><h3>Advanced checks (Phase 2B/3B/4B/5A/5B/5C/6A/6B/7A/7B)</h3>
        {report.advanced.seeds?.supplied ? <p className="muted small">Seeds: {report.advanced.seeds.supplied} supplied, {report.advanced.seeds.queued} queued, {report.advanced.seeds.dropped} dropped (never fetched).</p> : null}
        {(report.advanced.auth?.aHeaderNames?.length || report.advanced.auth?.bHeaderNames?.length) ?
          <p className="muted small">Test-account headers used (names only, values never stored): A [{report.advanced.auth.aHeaderNames.join(", ")}] · B [{report.advanced.auth.bHeaderNames.join(", ")}]</p> : null}
        {report.advanced.idor?.length ? <ul className="small">{report.advanced.idor.map((d, i) => (
          <li key={i}>IDOR {d.direction} <span className="mono">{d.objectPath}</span> → <strong>{d.verdict}</strong>
            {" "}(owner HTTP {d.owner.status}/{d.owner.size}B, cross HTTP {d.cross.status}/{d.cross.size}B,
            unauth HTTP {d.unauth.status}/{d.unauth.size}B; bodies hashed, never stored)</li>))}</ul> : null}
        {report.advanced.graphql ? <p className="muted small">GraphQL introspection <span className="mono">{report.advanced.graphql.path}</span>: HTTP {report.advanced.graphql.status} → {report.advanced.graphql.verdict}{report.advanced.graphql.typeCount ? ` (${report.advanced.graphql.typeCount} types)` : ""}</p> : null}
        {report.advanced.corsDeep ? <p className="muted small">CORS deep probe <span className="mono">{report.advanced.corsDeep.path}</span>: {report.advanced.corsDeep.variants.length} Origin variant(s) → {report.advanced.corsDeep.verdict}</p> : null}
        {report.advanced.rateLimit ? <p className="muted small">Rate-limit probe <span className="mono">{report.advanced.rateLimit.path}</span>: {report.advanced.rateLimit.requests} request(s) [{report.advanced.rateLimit.statuses.join(", ")}] → {report.advanced.rateLimit.verdict}</p> : null}
        {report.advanced.storedXss?.length ? <ul className="small">{report.advanced.storedXss.map((d, i) => (
          <li key={i}>Stored XSS {d.method} <span className="mono">{d.submitPath}?{d.param}=</span> → listing <span className="mono">{d.listingPath}</span>: <strong>{d.verdict}</strong></li>))}</ul> : null}
        {report.advanced.domXss?.length ? <ul className="small">{report.advanced.domXss.map((d, i) => (
          <li key={i}>DOM XSS static analysis <span className="mono">{d.path}</span>: {d.flows} source→sink flow(s) (candidate)</li>))}</ul> : null}
        {report.advanced.authHardening ? <p className="muted small">Auth hardening:
          {report.advanced.authHardening.cookieScope ? <> cookie scope ({report.advanced.authHardening.cookieScope.cookiesObserved} cookie(s) observed, {report.advanced.authHardening.cookieScope.findings} finding(s))</> : null}
          {report.advanced.authHardening.logout ? <> · logout <span className="mono">{report.advanced.authHardening.logout.logoutPath}</span> → {report.advanced.authHardening.logout.verdict} (protected HTTP {report.advanced.authHardening.logout.beforeStatus} → {report.advanced.authHardening.logout.afterStatus})</> : null}
          {report.advanced.authHardening.resetToken ? <> · reset-token sample: {report.advanced.authHardening.resetToken.verdict || report.advanced.authHardening.resetToken.error} (value never stored)</> : null}
        </p> : null}
        {report.advanced.apiFuzz?.length ? <ul className="small">{report.advanced.apiFuzz.map((d, i) => (
          <li key={i}>API fuzz {d.kind} <span className="mono">{d.path}</span>{d.param ? <> ?{d.param}=</> : null}: HTTP {d.status} → <strong>{d.verdict}</strong></li>))}</ul> : null}
        {report.advanced.authFlow ? <div className="small">
          <p className="muted">Auth flow (Phase 4B): login <span className="mono">{report.advanced.authFlow.loginPath}</span>
            {report.advanced.authFlow.protectedPath ? <> · protected <span className="mono">{report.advanced.authFlow.protectedPath}</span></> : null}
            {report.advanced.authFlow.transferPath ? <> · transfer <span className="mono">{report.advanced.authFlow.transferPath}</span></> : null}
            {" "}· {report.advanced.authFlow.attempts}/{report.advanced.authFlow.maxAttempts} login attempt(s)
            {report.advanced.authFlow.stoppedReason ? <> · stopped: {report.advanced.authFlow.stoppedReason}</> : null}
            {" "}· credentials/cookie values never stored</p>
          {report.advanced.authFlow.accounts?.length ? <ul>{report.advanced.authFlow.accounts.map((a) => (
            <li key={a.label}>Account {a.label}: <strong>{a.status}</strong>
              {a.sessionCookieNames?.length ? <> · session cookie(s): {a.sessionCookieNames.join(", ")}</> : null}
              {a.authCaptured ? <> · session captured for later checks (memory-only)</> : null}
              {a.manualStep ? <> · manual step: {a.manualStep}</> : null}
              {a.steps?.length ? <span className="muted"> · steps: {a.steps.map((st) => `${st.method} ${st.path}→${st.status}`).join(", ")}</span> : null}
            </li>))}</ul> : null}
          {report.advanced.authFlow.csrf ? <p className="muted">CSRF: {report.advanced.authFlow.csrf.formsChecked} state-changing form(s) inspected (never submitted)
            {report.advanced.authFlow.csrf.sameSite ? <> · session SameSite={report.advanced.authFlow.csrf.sameSite}</> : <> · session SameSite absent</>}
            {report.advanced.authFlow.csrf.details?.length ? <> · {report.advanced.authFlow.csrf.details.map((d) => `${d.actionPath}: ${d.verdict}`).join(", ")}</> : null}</p> : null}
          {report.advanced.authFlow.session?.concurrentSession ? <p className="muted">Concurrent sessions: {report.advanced.authFlow.session.concurrentSession}</p> : null}
        </div> : null}
        {report.advanced.workflow ? <div className="small">
          <p className="muted">Workflow (Phase 5A): <strong>{report.advanced.workflow.name || "User workflow"}</strong>
            {report.advanced.workflow.enabled === false
              ? <> · not run ({report.advanced.workflow.reason})</>
              : <> · {report.advanced.workflow.steps?.length} step(s) · {report.advanced.workflow.requestsUsed}/{report.advanced.workflow.requestCap} workflow request(s)
                {" "}· verdicts: {Object.entries(report.advanced.workflow.verdicts || {}).map(([k, v]) => `${k}=${v}`).join(", ")}
                {report.advanced.workflow.variableNames?.length
                  ? <> · variables (names only): {report.advanced.workflow.variableNames.join(", ")}</> : null}
                {" "}· parameter/extracted/cookie values never stored</>}</p>
          {report.advanced.workflow.scenarios?.length ? <ul>
            {report.advanced.workflow.scenarios.map((sc) => (
              <li key={sc.kind}>{sc.kind} → <strong>{sc.verdict}</strong>
                <span className="muted"> · {sc.steps.map((st) =>
                  `${st.method} ${st.path}→${st.status ?? "—"}${st.success ? "✓" : "✗"}${st.extracted?.length ? ` [extracted: ${st.extracted.join(",")}]` : ""}${st.note ? ` (${st.note})` : ""}`).join(" · ")}</span>
              </li>))}</ul> : null}
        </div> : null}
        {report.advanced.race ? <div className="small">
          <p className="muted">Race condition (Phase 5B):{" "}
            {report.advanced.race.enabled === false
              ? <>not run ({report.advanced.race.reason})</>
              : <><span className="mono">{report.advanced.race.method} {report.advanced.race.path}</span>
                {" "}· {report.advanced.race.requestsUsed} parallel request(s)
                ({report.advanced.race.countPerBurst}/burst × {report.advanced.race.burstsRun} burst(s))
                {" "}· <strong>{report.advanced.race.successes} success(es)</strong> vs stated limit {report.advanced.race.expectedMaxSuccess}
                {" "}· {report.advanced.race.failures} rejected · {report.advanced.race.serverErrors} server error(s)
                {" "}→ <strong>{report.advanced.race.verdict}</strong>
                {report.advanced.race.paramNames?.length
                  ? <> · params (names only): {report.advanced.race.paramNames.join(", ")}</> : null}
                {" "}· parameter/auth values never stored</>}</p>
          {report.advanced.race.bursts?.length ? <ul>
            {report.advanced.race.bursts.map((b) => (
              <li key={b.burst}>burst {b.burst}: {b.successes} success / {b.failures} rejected / {b.serverErrors} server error(s)
                <span className="muted"> · statuses {Object.entries(b.statusDistribution).map(([st, n]) => `${st}×${n}`).join(", ")}
                {" "}· release spread {b.timing.releaseSpreadMs}ms · median {b.timing.medianMs}ms · burst {b.timing.burstDurationMs}ms</span>
              </li>))}</ul> : null}
        </div> : null}
        {report.advanced.graphqlDeep ? <div className="small">
          <p className="muted">GraphQL deep (Phase 5C):{" "}
            {report.advanced.graphqlDeep.enabled === false
              ? <>not run ({report.advanced.graphqlDeep.reason})</>
              : <><span className="mono">{report.advanced.graphqlDeep.path}</span>
                {" "}· {report.advanced.graphqlDeep.requestsUsed}/{report.advanced.graphqlDeep.requestCap} probe request(s)
                {" "}· batch ×{report.advanced.graphqlDeep.batchSize} · depth {report.advanced.graphqlDeep.depth}
                {" "}· {report.advanced.graphqlDeep.aliasCount} aliases
                {report.advanced.graphqlDeep.sensitiveField
                  ? <> · sensitive field <span className="mono">{report.advanced.graphqlDeep.sensitiveField}</span> (value never recorded)</> : null}
                {" "}· no real mutation sent</>}</p>
          {report.advanced.graphqlDeep.probes?.length ? <ul>
            {report.advanced.graphqlDeep.probes.map((pr) => (
              <li key={pr.kind}>{pr.kind} → <strong>{pr.verdict}</strong>
                <span className="muted"> · HTTP {pr.status}
                {pr.detail?.executed !== undefined ? ` · executed ${pr.detail.executed}` : ""}
                {pr.detail?.suggestions?.length ? ` · suggestions: ${pr.detail.suggestions.join(", ")}` : ""}
                {pr.detail?.apq ? ` · APQ ${pr.detail.apq}` : ""}
                {pr.kind === "authz" ? ` · unauthenticated data: ${pr.detail?.unauthenticatedData ? "YES" : "no"}` : ""}
                {" "}· {pr.reasons?.join("; ")}</span>
              </li>))}</ul> : null}
        </div> : null}

        {report.advanced.upload ? <div className="small">
          <p className="muted">Upload canaries (Phase 6A):{" "}
            {report.advanced.upload.enabled === false
              ? <>not run ({report.advanced.upload.reason})</>
              : <><span className="mono">{report.advanced.upload.path}</span> field <span className="mono">{report.advanced.upload.field}</span>
                {" "}· {report.advanced.upload.requestsUsed}/{report.advanced.upload.requestCap} request(s)
                {" "}→ <strong>{report.advanced.upload.verdict}</strong>
                {" "}· harmless marker content only, no code uploaded</>}</p>
          {report.advanced.upload.files?.length ? <ul>
            {report.advanced.upload.files.map((f) => (
              <li key={f.filename}><span className="mono">{f.filename}</span> ({f.kind}):
                {" "}upload HTTP {f.uploadStatus} {f.accepted ? "accepted" : "rejected"}
                {f.servedStatus ? <> · served HTTP {f.servedStatus} as {f.servedContentType || "unknown type"}
                  {f.disposition ? ` (${f.disposition})` : " (inline)"}
                  {f.markerServed ? " · marker served" : ""}</> : null}
                {f.predictablePath ? <> · predictable path <span className="mono">{f.storedPath}</span></> : null}
              </li>))}</ul> : null}
          {report.advanced.upload.listing ? <p className="muted">Listing <span className="mono">{report.advanced.upload.listing.path}</span>: HTTP {report.advanced.upload.listing.status} · {report.advanced.upload.listing.isListing ? "directory listing" : "not a listing"}{report.advanced.upload.listing.namesCanary ? " naming canary file(s)" : ""}</p> : null}
          {report.advanced.upload.cleanup ? <p className="muted">{report.advanced.upload.cleanup}</p> : null}
        </div> : null}
        {report.advanced.ssti?.length ? <ul className="small">{report.advanced.ssti.map((d, i) => (
          <li key={i}>SSTI canaries <span className="mono">{d.path}?{d.param}=</span> → <strong>{d.verdict}</strong>
            {d.syntaxHit ? <> · {d.syntaxHit} evaluated</> : null}
            {d.distinction ? <> · distinction: {d.distinction}</> : null}
            <span className="muted"> · {d.probes.map((pr) => `${pr.syntax}:${pr.verdict}`).join(", ")}</span></li>))}</ul> : null}
        {report.advanced.xxe ? <p className="muted small">XXE canaries (Phase 6A):{" "}
          {report.advanced.xxe.enabled === false
            ? <>not run ({report.advanced.xxe.reason})</>
            : <><span className="mono">{report.advanced.xxe.path}</span>
              {" "}· {report.advanced.xxe.requestsUsed}/{report.advanced.xxe.requestCap} XML POST(s)
              {" "}· internal entity: {report.advanced.xxe.internal.verdict}
              {" "}· external canary: {report.advanced.xxe.external.attempted
                ? (report.advanced.xxe.external.hit ? "HIT" : "not fetched")
                : `not attempted (${report.advanced.xxe.external.reason})`}
              {" "}→ <strong>{report.advanced.xxe.verdict}</strong> · bodies never stored</>}</p> : null}
        {report.advanced.cache ? <div className="small">
          <p className="muted">Cache poisoning canaries (Phase 6B):{" "}
            {report.advanced.cache.enabled === false
              ? <>not run ({report.advanced.cache.reason})</>
              : <><span className="mono">{report.advanced.cache.path}</span>
                {" "}· {report.advanced.cache.requestsUsed}/{report.advanced.cache.requestCap} GET(s)
                {" "}→ <strong>{report.advanced.cache.verdict}</strong>
                {" "}· unique bfc_cb cache-buster per header (only our isolated cache key affected)
                {" "}· Cache-Control: {report.advanced.cache.cache.cacheControl || "(absent)"}
                {" "}· Vary: {report.advanced.cache.cache.vary.join(", ") || "(absent)"}</>}</p>
          {report.advanced.cache.headers?.length ? <ul>
            {report.advanced.cache.headers.map((h) => (
              <li key={h.name}><span className="mono">{h.name}</span>:{" "}
                reflected {h.reflected ? "YES" : "no"} · cached {h.cached ? "YES" : "no"}
                {" "}→ <strong>{h.verdict}</strong>
                {" "}(poison HTTP {h.poisonStatus}{h.verifyStatus ? `, verify HTTP ${h.verifyStatus}` : ""})</li>))}</ul> : null}
        </div> : null}
        {report.advanced.websocket ? <div className="small">
          <p className="muted">WebSocket checks (Phase 6B):{" "}
            {report.advanced.websocket.enabled === false
              ? <>not run ({report.advanced.websocket.reason})</>
              : <><span className="mono">{report.advanced.websocket.path}</span>
                {" "}· {report.advanced.websocket.mode} mode
                {" "}· {report.advanced.websocket.requestsUsed}/{report.advanced.websocket.requestCap} probe(s)
                {" "}→ <strong>{report.advanced.websocket.verdict}</strong>
                {" "}· cross-origin: {report.advanced.websocket.probes.crossOrigin?.verdict || "not-run"}
                {" "}· unauthenticated: {report.advanced.websocket.probes.unauth?.verdict || "not-run"}
                {report.advanced.websocket.probes.echo
                  ? <> · echo: {report.advanced.websocket.probes.echo.echoed ? "verbatim" : "no-echo"}</> : null}</>}</p>
          {report.advanced.websocket.limitation
            ? <p className="muted">{report.advanced.websocket.limitation}</p> : null}
        </div> : null}
        {report.advanced.audit7b ? <div className="small">
          <p className="muted">Audit families (Phase 7B):{" "}
            {report.advanced.audit7b.enabled === false
              ? <>not run ({report.advanced.audit7b.reason})</>
              : <>{report.advanced.audit7b.requestsUsed}/{report.advanced.audit7b.requestCap} request(s)
                {" "}→ <strong>{report.advanced.audit7b.outcome}</strong>
                {" "}· designated endpoints only, canary-safe; values never stored</>}</p>
          {report.advanced.audit7b.verdicts ? <ul>
            {Object.entries(report.advanced.audit7b.verdicts).map(([family, v]) => (
              <li key={family}><span className="mono">{family}</span>
                {v.path ? <> <span className="mono">{v.path}</span></> : null}
                {" "}→ <strong>{v.verdict}</strong></li>))}</ul> : null}
        </div> : null}
        {report.advanced.blindSsrf?.length ? <ul className="small">{report.advanced.blindSsrf.map((d, i) => (
          <li key={i}>Blind SSRF canary <span className="mono">{d.path}?{d.param}=</span>: target HTTP {d.targetStatus}, canary hit: <strong>{d.hit ? "YES" : "no"}</strong>{d.hitAt ? ` at ${d.hitAt}` : ""}</li>))}</ul> : null}
      </div>) : null}
    <div className="card"><h3>Coverage &amp; limits</h3>
      <ul>{report.coverage.map((c) => <li key={c}>{c}</li>)}</ul></div>
    <GroundedReport report={report} />
    <BountyExportButtons report={report} />
  </div>);
}
