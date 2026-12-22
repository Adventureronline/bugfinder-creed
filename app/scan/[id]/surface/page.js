"use client";
import { use } from "react";
import { useScan, Tabs, Missing } from "../../../../components/Report.js";
export default function Surface({ params }) {
  const { id } = use(params); const { scan, missing } = useScan(id);
  if (missing) return <Missing />; if (!scan) return <p className="muted">Loading…</p>;
  const s = scan.surface;
  return (<div><h1 style={{ fontSize: 34 }}>Attack surface</h1><p className="mono muted">{scan.target.domain}</p>
    <Tabs id={id} on="surface" />
    <div className="card"><h3>Subdomains from Certificate Transparency ({s.subdomains.length})</h3>
      <p className="muted small">{s.subdomainNote}</p>
      {s.subdomains.length ? <p className="mono">{s.subdomains.join(" · ")}</p> : <p className="muted">None returned (source may have been unavailable — see coverage).</p>}</div>
    <div className="card"><h3>Scripts on scanned page ({s.scripts.length})</h3>
      {s.scripts.length ? <ul className="mono">{s.scripts.map((x, i) => <li key={i}>{x}</li>)}</ul> : <p className="muted">None.</p>}</div>
    <div className="card"><h3>API-like endpoints referenced in HTML ({s.endpoints.length})</h3>
      {s.endpoints.length ? <ul className="mono">{s.endpoints.map((x, i) => <li key={i}>{x}</li>)}</ul> : <p className="muted">None observed in served HTML (JS-rendered routes are not executed in Tier 1).</p>}
      <p className="muted small">Forms on page: {s.formCount}. Endpoints are observed, not probed.</p></div>
  </div>);
}
