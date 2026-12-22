"use client";
import { use } from "react";
import { useScan, Tabs, Missing, download, toMarkdown } from "../../../components/Report.js";
export default function Overview({ params }) {
  const { id } = use(params); const { scan, missing } = useScan(id);
  if (missing) return <Missing />; if (!scan) return <p className="muted">Loading report…</p>;
  const c = scan.counts;
  return (<div>
    <h1 style={{ fontSize: 34 }}>Scan {scan.id}</h1>
    <p className="mono">{scan.target.finalUrl}</p>
    <p className="muted small">Tier {scan.tier} passive · ruleset {scan.rulesetVersion} · {scan.startedAt} · {(scan.durationMs / 1000).toFixed(1)}s · {scan.requestsUsed}/{scan.requestBudget} target requests · sources: {scan.sources.join(", ")}</p>
    <Tabs id={id} on="overview" />
    <div className="grid">
      {["critical","high","medium","low","info"].map((s) => <div className="card" key={s}><div className="stat">{c[s] || 0}</div><span className={`badge sev-${s}`}>{s}</span></div>)}
    </div>
    <div className="card"><h3>By confidence</h3>
      {["confirmed","probable","candidate","informational"].map((s) => <span key={s} className={`badge conf-${s}`}>{s}: {c[s] || 0}</span>)}
      <p className="muted small">No aggregate security score — counts, coverage and evidence only.</p></div>
    <div className="card"><h3>Target profile</h3>
      <table><tbody>
        <tr><td>Final URL / status</td><td className="mono">{scan.target.finalUrl} · HTTP {scan.target.status}</td></tr>
        <tr><td>Redirect chain</td><td className="mono">{scan.target.redirectChain.map((r) => `${r.status} ${r.url}`).join(" → ")}</td></tr>
        <tr><td>Technology (evidence-based)</td><td>{scan.profile.tech.length ? scan.profile.tech.map((t) => `${t.name} (${t.evidence})`).join("; ") : "none fingerprinted"}</td></tr>
        <tr><td>JS libraries</td><td>{scan.profile.libraries.length ? scan.profile.libraries.map((l) => `${l.package}@${l.version}`).join(", ") : "no versioned libraries detected"}</td></tr>
        <tr><td>TLS</td><td>{scan.profile.tls ? `${scan.profile.tls.protocol || "?"} · issuer ${scan.profile.tls.issuer || "?"} · expires in ${scan.profile.tls.daysToExpiry} days · valid: ${String(scan.profile.tls.authorized)}` : "n/a"}</td></tr>
        <tr><td>Domain</td><td>{scan.profile.domain ? `registered ${scan.profile.domain.registered || "?"} (${scan.profile.domain.ageDays ?? "?"} days) · expires ${scan.profile.domain.expires || "?"} · registrar ${scan.profile.domain.registrar || "?"}` : "RDAP unavailable"}</td></tr>
        <tr><td>security.txt</td><td>{scan.profile.securityTxt ? "present" : "not found"}</td></tr>
      </tbody></table></div>
    <div className="card"><h3>Coverage — what this scan did not do</h3><ul>{scan.coverage.map((x, i) => <li key={i}>{x}</li>)}</ul></div>
    <div className="card"><h3>Checks that ran clean ({scan.negatives.length})</h3>
      <ul>{scan.negatives.map((n, i) => <li key={i}><span className="ok">✓</span> {n}</li>)}</ul></div>
    <p>
      <button className="btn ghost" onClick={() => download(`bugfinder-${scan.id}.json`, JSON.stringify(scan, null, 2), "application/json")}>Download JSON</button>{" "}
      <button className="btn ghost" onClick={() => download(`bugfinder-${scan.id}.md`, toMarkdown(scan), "text/markdown")}>Download Markdown</button>{" "}
      <a className="btn ghost" href={`/scan/${id}/findings`}>View {scan.findings.length} findings →</a>
    </p>
  </div>);
}
