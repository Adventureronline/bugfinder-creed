"use client";
import { useState } from "react";

// Phase 7C report sections: exploit chains (hypotheses, cited),
// OWASP coverage accounting, semantic test plan, adjudication buttons.
export function ChainSections({ report }) {
  const chains = report.chains || [];
  const owasp = report.owaspCoverage;
  const semantic = report.advanced?.semantic;
  if (!chains.length && !owasp && !semantic) return null;
  return (<>
    {chains.length ? <div className="card">
      <h3>Exploit-chain hypotheses ({chains.length})</h3>
      <p className="muted small">Assembled from cited findings; confidence = weakest step.
        No chain was executed against this target.</p>
      {chains.map((c) => (<div key={c.id}>
        <p><span className={`badge conf-${c.confidence}`}>{c.confidence}</span>{" "}
          <strong>{c.title}</strong> · proof: {c.proofStatus}</p>
        <p className="small">{c.impact}</p>
        <ol className="small">{c.reproducibleSequence.map((s) => <li key={s} className="mono">{s}</li>)}</ol>
        <p className="muted small">Preconditions: {c.preconditions.join("; ")}. {c.proofNote}</p>
      </div>))}
    </div> : null}
    {semantic?.tests?.length ? <div className="card">
      <h3>Semantic test plan ({semantic.tests.length})</h3>
      <p className="muted small">{semantic.note}</p>
      <ul className="small">{semantic.tests.map((t) => (
        <li key={t.id}><span className="mono">{t.field}</span> @ {t.location} → {t.category}
          {" "}[{t.status || t.execution}] — {t.rationale}</li>))}</ul>
    </div> : null}
    {owasp ? <div className="card">
      <h3>OWASP coverage accounting</h3>
      <p className="muted small">{owasp.note} Historical precision: {owasp.historicalPrecision.basis}</p>
      {[["Top 10 (2021)", owasp.top10], ["API Top 10 (2023)", owasp.apiTop10]].map(([name, rows]) => (
        <div key={name}><h4>{name}</h4><ul className="small">
          {rows.map((r) => <li key={r.category}>
            <strong>{r.status === "tested" ? "✓ tested" : "— not tested"}</strong>{" "}
            {r.category}: <span className="muted">{r.why}</span></li>)}
        </ul></div>))}
    </div> : null}
  </>);
}

export function AdjudicateButtons({ report, finding }) {
  const [msg, setMsg] = useState("");
  if (!report.persisted) return null;
  const kind = report.tier === 2 ? "tier2" : "scan";
  async function send(label) {
    const downgradeTo = label === "downgraded"
      ? window.prompt("Downgrade to severity (critical/high/medium/low/info):", "low") : undefined;
    if (label === "downgraded" && !downgradeTo) return;
    const r = await fetch("/api/adjudication", { method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ kind, reportId: report.id, findingId: finding.id,
        label, downgradeTo, reportToken: report.id }) });
    const j = await r.json().catch(() => ({}));
    setMsg(r.ok ? `Labelled ${label}. ${j.note || ""}` : (j.error || "Failed."));
  }
  return (<p className="small">Adjudicate:{" "}
    {["confirmed", "rejected", "downgraded"].map((l) => (
      <button key={l} className="btn ghost" onClick={() => send(l)}>{l}</button>))}
    {msg ? <span className="muted"> {msg}</span> : null}</p>);
}
