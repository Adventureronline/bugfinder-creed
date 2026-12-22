"use client";
import { useState } from "react";

// Phase 7A report sections: coverage ledger, scope snapshot +
// policy log, replay corpus, auth-crawl profiles, authorization
// matrix. All values are the redacted summaries stored in the
// report — no secrets exist client-side to leak.
export function Phase7Sections({ report }) {
  const ledger = report.coverageLedger;
  const snap = report.scopeSnapshot;
  const replay = report.replay;
  const authCrawl = report.advanced?.authCrawl;
  const matrix = report.advanced?.authzMatrix;
  if (!ledger && !snap && !replay && !authCrawl && !matrix) return null;
  return (<>
    {ledger ? <div className="card"><h3>Coverage ledger (Phase 7A)</h3>
      <p className="muted small">Surface: {ledger.surface.pagesCrawled} page(s) crawled of {ledger.surface.urlsDiscovered} discovered ·{" "}
        {ledger.surface.paramsFound} parameter(s) · {ledger.surface.getForms} GET form(s) ·{" "}
        {ledger.surface.postFormsRecordedNotSubmitted} POST form(s) recorded, never submitted.{" "}
        Checks: {ledger.totals.run}/{ledger.totals.proposed} instance(s) run,{" "}
        {ledger.totals.skipped} skipped, {ledger.totals.inconclusive} inconclusive,{" "}
        {ledger.totals.scopeBlockedProposals} scope-blocked. Requests {ledger.totals.requestsUsed}/{ledger.totals.requestBudget}.</p>
      {ledger.identityReach ? <p className="muted small">Identity reach:{" "}
        {ledger.identityReach.profiles.map((p) =>
          `${p.identity}: ${p.routesVisited} route(s), ${p.authenticatedRoutes} authenticated${p.sessionExpired ? " (session expired)" : ""}`).join(" · ")}
        {ledger.identityReach.onlyAuthenticated.length
          ? <> · only-authenticated: <span className="mono">{ledger.identityReach.onlyAuthenticated.join(", ")}</span></> : null}</p> : null}
      <ul className="small">{ledger.checks.filter((c) => c.proposed || c.run).map((c) => (
        <li key={c.type}><span className="mono">{c.type}</span>: proposed {c.proposed}, run {c.run}
          {" "}(findings {c.findings}, clean {c.clean}, inconclusive {c.inconclusive}, skipped {c.skipped}, not run {c.notRun})</li>))}
      </ul>
      <p className="muted small"><strong>Blind spots:</strong></p>
      <ul className="small">{ledger.blindSpots.map((b) => <li key={b}>{b}</li>)}</ul>
    </div> : null}
    {snap ? <div className="card"><h3>Scope-policy snapshot (Phase 7A)</h3>
      <p className="muted small">Policy {snap.policyVersion} · ruleset {snap.rulesetVersion} · captured {snap.capturedAt} ·{" "}
        snapshot <span className="mono">{snap.snapshotHash}</span> · host <span className="mono">{snap.host}</span>
        {snap.authorization.type === "program"
          ? <> · program scope ({snap.authorization.program || "unnamed"}), automation allowed: {String(snap.authorization.automationAllowed)}, attested: {String(snap.authorization.attested)}</>
          : <> · ownership-verified until {snap.authorization.verificationExpiresAt || "unknown"}</>}
        {" "}· budget ≤{snap.budget.maxRequests} requests / {snap.budget.maxDurationMs}ms · auth method {snap.auth.method}
        {snap.auth.aHeaderNames.length ? <> · A headers [{snap.auth.aHeaderNames.join(", ")}]</> : null}
        {snap.auth.bHeaderNames.length ? <> · B headers [{snap.auth.bHeaderNames.join(", ")}]</> : null}
        {" "}(names only, credentials never stored)</p>
      <p className="muted small">Exclusions: exact host only, http/https ports 80/443, denylisted segments{" "}
        <span className="mono">{snap.exclusions.denylistedPathSegments.join(", ")}</span>, sensitive suffixes{" "}
        <span className="mono">{snap.exclusions.sensitiveSuffixes.join(", ")}</span>, private/metadata hosts denied.
        Categories: {Object.entries(snap.categories).filter(([, v]) => v).map(([k]) => k).join(", ") || "base checks only"}.</p>
      {report.policyLog ? <details><summary className="small" style={{ cursor: "pointer" }}>
        Policy decision log: {report.policyLog.allowed} allow / {report.policyLog.denied} deny
        {report.policyLog.truncated ? ` (${report.policyLog.truncated} truncated)` : ""}</summary>
        <ul className="small">{report.policyLog.entries.map((e, i) => (
          <li key={i}><span className="mono">{e.decision}</span> {e.check} <span className="mono">{e.target}</span>
            {" "}<span className="muted">{e.reason}</span></li>))}
        </ul></details> : null}
    </div> : null}
    {authCrawl?.enabled ? <div className="card"><h3>Stateful auth crawl (Phase 7A)</h3>
      {authCrawl.profiles.map((p) => (
        <p key={p.identity} className="muted small"><strong>{p.identity}</strong> ({p.sessionSource}):{" "}
          {p.routes.length} route(s), {p.authenticatedRoutes.length} authenticated
          {p.logoutLinksSkipped ? `, ${p.logoutLinksSkipped} logout link(s) never followed` : ""}
          {p.sessionExpired ? ` · SESSION EXPIRED (${p.expiryReason})` : ""}
          <br /><span className="mono">{p.routes.map((r) => `${r.path}:${r.status}`).join(" ")}</span></p>))}
      <p className="muted small">Only-authenticated: <span className="mono">{authCrawl.onlyAuthenticated.join(", ") || "none"}</span>
        {" "}· only-unauthenticated: <span className="mono">{authCrawl.onlyUnauthenticated.join(", ") || "none"}</span></p>
    </div> : null}
    {matrix?.enabled ? <div className="card"><h3>Authorization matrix (Phase 7A)</h3>
      <ul className="small">{matrix.rows.map((r) => (
        <li key={r.path}><span className="mono">{r.path}</span> owner {r.owner || "unknown"} ({r.source}):
          {" "}unauth {r.cells.unauth.status} / A {r.cells.A.status} / B {r.cells.B.status}
          {" "}→ <strong>{r.verdicts.join(", ")}</strong>
          {" "}<span className="muted">(body hash/size only, content never stored)</span></li>))}
      </ul></div> : null}
    {replay ? <div className="card"><h3>Replay corpus (Phase 7A)</h3>
      <p className="muted small">{replay.total} redacted exchange summar{replay.total === 1 ? "y" : "ies"}
        {replay.truncated ? ` (${replay.truncated} truncated)` : ""} by check:{" "}
        {Object.entries(replay.byCheck).map(([k, v]) => `${k} ${v}`).join(", ")}. {replay.note}</p>
      <details><summary className="small" style={{ cursor: "pointer" }}>Show exchanges</summary>
        <ol className="small">{replay.entries.map((e) => (
          <li key={e.seq}><span className="mono">{e.check}{e.identity ? `/${e.identity}` : ""}</span>{" "}
            {e.request.method} <span className="mono">{e.request.path}</span>
            {e.request.paramNames.length ? <>?{e.request.paramNames.join("&")}=…</> : null}
            {" "}→ {e.response.status || e.response.outcome}
            {e.response.bodyLength !== undefined
              ? <> · {e.response.bodyLength}B sha256 {String(e.response.bodySha256).slice(0, 12)}…</> : null}
          </li>))}
        </ol></details>
    </div> : null}
  </>);
}

// Per-finding fix lifecycle buttons (persisted reports only).
// Claim + single-check retest; opt-in configs/auth are not stored,
// so retest of those checks may honestly return inconclusive here
// and should be re-run from /tier2 Advanced with config supplied.
export function FixVerifyButtons({ reportId, finding }) {
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);
  if (!reportId) return null;
  async function call(url, body) {
    setBusy(true); setMsg("");
    try {
      const r = await fetch(url, { method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body) });
      const data = await r.json().catch(() => ({}));
      if (data.verdict) setMsg(`Retest verdict: ${data.verdict.state} — ${data.verdict.reason}`);
      else if (data.state) setMsg(`Fix state: ${data.state}`);
      else setMsg(data.error || `HTTP ${r.status}`);
    } catch { setMsg("Request failed."); }
    setBusy(false);
  }
  return (<p className="small">
    <button type="button" className="btn ghost" disabled={busy}
      onClick={() => call("/api/tier2/fix-verify",
        { reportId, findingId: finding.id, action: "claim" })}>
      Mark fix claimed</button>{" "}
    <button type="button" className="btn ghost" disabled={busy}
      onClick={() => call("/api/tier2/retest",
        { reportId, findingId: finding.id })}>
      Retest this finding</button>
    {msg ? <span className="muted"> {msg}</span> : null}
  </p>);
}
