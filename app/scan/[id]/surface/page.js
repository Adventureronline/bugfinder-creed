"use client";
import { use } from "react";
import { useScan, Tabs, Missing } from "../../../../components/Report.js";
export default function Surface({ params }) {
  const { id } = use(params); const { scan, missing } = useScan(id);
  if (missing) return <Missing />; if (!scan) return <p className="muted">Loading…</p>;
  const s = scan.surface;
  return (<div><h1 style={{ fontSize: 34 }}>Attack surface</h1><p className="mono muted">{scan.target.domain}</p>
    <Tabs id={id} on="surface" />
    <div className="card"><h3>Subdomains from Certificate Transparency (showing {s.subdomains.length}{s.subdomainTotal > s.subdomains.length ? ` of ${s.subdomainTotal}` : ""}{s.subdomainPartial ? " · first page / partial" : ""})</h3>
      <p className="muted small">{s.subdomainNote}{s.subdomainSource ? ` Source: ${s.subdomainSource}.` : ""}{s.subdomainPartial ? " Partial list — not a complete enumeration of subdomains." : ""}</p>
      {s.subdomains.length ? <p className="mono">{s.subdomains.join(" · ")}</p> : <p className="muted">None returned (source may have been unavailable — see coverage).</p>}</div>
    <div className="card"><h3>Scripts on scanned page ({s.scripts.length})</h3>
      {s.scripts.length ? <ul className="mono">{s.scripts.map((x, i) => <li key={i}>{x}</li>)}</ul> : <p className="muted">None.</p>}</div>
    <div className="card"><h3>API-like endpoints referenced in HTML ({s.endpoints.length})</h3>
      {s.endpoints.length ? <ul className="mono">{s.endpoints.map((x, i) => <li key={i}>{x}</li>)}</ul> : <p className="muted">None observed in served HTML (JS-rendered routes are not executed in Tier 1).</p>}
      <p className="muted small">Forms on page: {s.formCount}{s.formActions?.length ? ` · actions: ${s.formActions.join(", ")}` : ""}. Endpoints are observed, not probed.</p></div>
    {s.externalHosts?.length > 0 && <div className="card"><h3>Resource hosts referenced ({s.externalHosts.length})</h3>
      <table><tbody>{s.externalHosts.map((h) => <tr key={h.host + h.kind}><td className="mono">{h.host}</td><td>{h.kind} · {h.count} reference{h.count > 1 ? "s" : ""}</td></tr>)}</tbody></table>
      <p className="muted small">From script/link/img/iframe sources in served HTML. Third-party hosts are inventory only — not scanned.</p></div>}
    {s.internalPaths?.length > 0 && <div className="card"><h3>Internal path samples (showing {s.internalPaths.length} of {s.internalPathTotal ?? s.internalPaths.length})</h3>
      <p className="mono">{s.internalPaths.join(" · ")}</p>
      <p className="muted small">Anchor hrefs observed on the scanned page; not crawled in Tier 1.</p></div>}
  </div>);
}
