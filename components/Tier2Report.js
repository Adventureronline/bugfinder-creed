"use client";
import { FindingCard } from "./Report.js";
import { GroundedReport, BountyExportButtons } from "./GroundedReport.js";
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
    <div className="card"><h3>Coverage &amp; limits</h3>
      <ul>{report.coverage.map((c) => <li key={c}>{c}</li>)}</ul></div>
    <GroundedReport report={report} />
    <BountyExportButtons report={report} />
  </div>);
}
