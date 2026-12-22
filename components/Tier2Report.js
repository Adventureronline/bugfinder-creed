"use client";
import { FindingCard } from "./Report.js";
export function Tier2Report({ report }) {
  const s = report.summary || {};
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
    <div className="card"><h3>Coverage &amp; limits</h3>
      <ul>{report.coverage.map((c) => <li key={c}>{c}</li>)}</ul></div>
  </div>);
}
